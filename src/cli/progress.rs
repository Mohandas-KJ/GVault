//! Live terminal progress indicators for LAN discovery.

use std::io::{self, Write};
use std::time::Duration;

use crossterm::{
    cursor,
    execute,
    terminal::{Clear, ClearType},
};

use crate::cli::Theme;
use crate::discovery::DiscoveredServer;

const SPINNER_FRAMES: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

/// Renders live discovery progress on a single updating status line while
/// streaming newly discovered servers above it.
pub struct DiscoveryDisplay {
    theme: Theme,
    frame: usize,
    total_timeout: Duration,
    last_status: String,
    status_visible: bool,
    interactive_tty: bool,
}

impl DiscoveryDisplay {
    pub fn new(theme: Theme, total_timeout: Duration, interactive_tty: bool) -> Self {
        Self {
            theme,
            frame: 0,
            total_timeout,
            last_status: "Initializing probes...".to_string(),
            status_visible: false,
            interactive_tty,
        }
    }

    pub fn set_status(&mut self, status: impl Into<String>) {
        self.last_status = status.into();
    }

    pub fn print_header(&self) -> io::Result<()> {
        let mut out = io::stdout();
        writeln!(out)?;
        write!(out, "{}", self.theme.section_header("LAN SMB DISCOVERY"))?;
        writeln!(
            out,
            "{} Scanning local network (timeout: {}s)...",
            self.theme.badge_info(),
            self.total_timeout.as_secs()
        )?;
        if self.interactive_tty {
            writeln!(
                out,
                "{}",
                self.theme.dim("    [Enter] Stop & select   [m] Manual host   [q] Quit")
            )?;
        }
        writeln!(out)?;
        out.flush()
    }

    pub fn print_server_found(&mut self, index: usize, server: &DiscoveredServer) -> io::Result<()> {
        self.clear_status_line()?;
        let mut out = io::stdout();
        let name = server.display_name();
        let sources = server.sources_summary();
        let link_local_tag = if server.is_link_local {
            format!(" {}", self.theme.paint("[link-local]", Theme::WARNING, false))
        } else {
            String::new()
        };
        let ip_display = if name == server.ip.to_string() {
            String::new()
        } else {
            format!(" ({})", server.ip)
        };

        writeln!(
            out,
            "  {} {} {}{}{} {}",
            self.theme.badge_ok(),
            self.theme.paint(&format!("[{}]", index), Theme::ACCENT, true),
            self.theme.paint(&name, Theme::HIGHLIGHT, true),
            self.theme.dim(&ip_display),
            link_local_tag,
            self.theme.dim(&format!("via {}", sources)),
        )?;
        out.flush()
    }

    pub fn tick(&mut self, elapsed: Duration, found_count: usize) -> io::Result<()> {
        if !self.interactive_tty {
            return Ok(());
        }
        let spinner = SPINNER_FRAMES[self.frame % SPINNER_FRAMES.len()];
        self.frame = self.frame.wrapping_add(1);

        let total_secs = self.total_timeout.as_secs().max(1);
        let elapsed_secs = elapsed.as_secs().min(total_secs);
        let remaining_secs = total_secs.saturating_sub(elapsed_secs);
        let bar = render_progress_bar(elapsed_secs, total_secs, 16);

        let mut out = io::stdout();
        write!(
            out,
            "\r  {} {} {} {:>3}s left | {} found | {}",
            self.theme.paint(spinner, Theme::PRIMARY, true),
            self.theme.paint(&bar, Theme::ACCENT, false),
            self.theme.dim(&format!("{:>3}s/{}s", elapsed_secs, total_secs)),
            remaining_secs,
            found_count,
            self.theme.dim(&truncate(&self.last_status, 34)),
        )?;
        execute!(out, Clear(ClearType::UntilNewLine))?;
        out.flush()?;
        self.status_visible = true;
        Ok(())
    }

    pub fn finish(&mut self, elapsed: Duration, found_count: usize, stopped_early: bool) -> io::Result<()> {
        self.clear_status_line()?;
        let mut out = io::stdout();
        let reason = if stopped_early {
            "stopped early by user"
        } else if found_count > 0 {
            "scan complete"
        } else {
            "timeout reached"
        };
        writeln!(
            out,
            "  {} Discovery finished in {:.1}s ({}, {} server{} found).",
            if found_count > 0 {
                self.theme.badge_ok()
            } else {
                self.theme.badge_warn()
            },
            elapsed.as_secs_f32(),
            reason,
            found_count,
            if found_count == 1 { "" } else { "s" }
        )?;
        out.flush()
    }

    pub fn clear_status_line(&mut self) -> io::Result<()> {
        if self.status_visible {
            let mut out = io::stdout();
            execute!(out, cursor::MoveToColumn(0), Clear(ClearType::CurrentLine))?;
            out.flush()?;
            self.status_visible = false;
        }
        Ok(())
    }
}

fn render_progress_bar(current: u64, total: u64, width: usize) -> String {
    let ratio = (current as f64 / total.max(1) as f64).clamp(0.0, 1.0);
    let filled = (ratio * width as f64).round() as usize;
    let empty = width.saturating_sub(filled);
    format!("[{}{}]", "█".repeat(filled), "░".repeat(empty))
}

fn truncate(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let collected: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{}…", collected.chars().take(max_chars.saturating_sub(1)).collect::<String>())
    } else {
        collected
    }
}

/// Live terminal progress display for Phase 3 streaming transfers.
pub struct TransferDisplay {
    theme: Theme,
    interactive_tty: bool,
    last_render: std::time::Instant,
    line_visible: bool,
}

impl TransferDisplay {
    pub fn new(theme: Theme, interactive_tty: bool) -> Self {
        Self {
            theme,
            interactive_tty,
            last_render: std::time::Instant::now() - Duration::from_secs(10),
            line_visible: false,
        }
    }

    pub fn update_progress(
        &mut self,
        completed_chunks: u64,
        total_chunks: u64,
        resumed_chunks: u64,
        raw_bytes_done: u64,
        stored_bytes_done: u64,
        total_raw_bytes: u64,
        elapsed: Duration,
    ) {
        if !self.interactive_tty {
            return;
        }
        let is_done = completed_chunks >= total_chunks;
        if !is_done && self.last_render.elapsed() < Duration::from_millis(120) {
            return;
        }
        self.last_render = std::time::Instant::now();

        let pct = if total_raw_bytes > 0 {
            (raw_bytes_done as f64 / total_raw_bytes as f64 * 100.0).clamp(0.0, 100.0)
        } else {
            100.0
        };
        let bar = render_progress_bar(raw_bytes_done, total_raw_bytes.max(1), 20);
        let raw_mbps = if elapsed.as_secs_f64() > 0.05 {
            (raw_bytes_done as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64()
        } else {
            0.0
        };
        let wire_mbps = if elapsed.as_secs_f64() > 0.05 {
            (stored_bytes_done as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64()
        } else {
            0.0
        };
        let eta = if raw_mbps > 0.1 && total_raw_bytes > raw_bytes_done {
            let rem_mb = (total_raw_bytes - raw_bytes_done) as f64 / (1024.0 * 1024.0);
            format_eta(Duration::from_secs_f64(rem_mb / raw_mbps))
        } else {
            "--".to_string()
        };
        let resumed_note = if resumed_chunks > 0 {
            format!(" ({} resumed)", resumed_chunks)
        } else {
            String::new()
        };

        let mut out = io::stdout();
        let _ = write!(
            out,
            "\r  {} {:>5.1}% | {}/{} | {:.1} MB/s raw ({:.1} wire) | ETA {} | {}/{} chunks{}",
            self.theme.paint(&bar, Theme::PRIMARY, false),
            pct,
            crate::scanner::analyzer::format_bytes(raw_bytes_done),
            crate::scanner::analyzer::format_bytes(total_raw_bytes),
            raw_mbps,
            wire_mbps,
            eta,
            completed_chunks,
            total_chunks,
            self.theme.dim(&resumed_note),
        );
        let _ = execute!(out, Clear(ClearType::UntilNewLine));
        let _ = out.flush();
        self.line_visible = true;
    }

    pub fn update_verifying(&mut self, verified: usize, total: usize) {
        if !self.interactive_tty {
            return;
        }
        let mut out = io::stdout();
        let _ = write!(
            out,
            "\r  {} Verifying package integrity: {}/{} chunks...",
            self.theme.badge_info(),
            verified,
            total
        );
        let _ = execute!(out, Clear(ClearType::UntilNewLine));
        let _ = out.flush();
        self.line_visible = true;
    }

    pub fn clear(&mut self) {
        if self.line_visible {
            let mut out = io::stdout();
            let _ = execute!(out, cursor::MoveToColumn(0), Clear(ClearType::CurrentLine));
            let _ = out.flush();
            self.line_visible = false;
        }
    }
}

fn format_eta(d: Duration) -> String {
    let secs = d.as_secs();
    if secs >= 3600 {
        format!("{}h{:02}m", secs / 3600, (secs % 3600) / 60)
    } else if secs >= 60 {
        format!("{}m{:02}s", secs / 60, secs % 60)
    } else {
        format!("{}s", secs)
    }
}

/// Live terminal progress display for Phase 4 restoration and deep verification.
pub struct RestoreDisplay {
    theme: Theme,
    interactive_tty: bool,
    last_render: std::time::Instant,
    line_visible: bool,
}

impl RestoreDisplay {
    pub fn new(theme: Theme, interactive_tty: bool) -> Self {
        Self {
            theme,
            interactive_tty,
            last_render: std::time::Instant::now() - Duration::from_secs(10),
            line_visible: false,
        }
    }

    pub fn update_chunks(
        &mut self,
        completed_chunks: usize,
        total_chunks: usize,
        raw_bytes_done: u64,
        stored_bytes_done: u64,
        total_raw_bytes: u64,
        elapsed: Duration,
    ) {
        if !self.interactive_tty {
            return;
        }
        let done = completed_chunks >= total_chunks;
        if !done && self.last_render.elapsed() < Duration::from_millis(120) {
            return;
        }
        self.last_render = std::time::Instant::now();

        let pct = if total_raw_bytes > 0 {
            (raw_bytes_done as f64 / total_raw_bytes as f64 * 100.0).clamp(0.0, 100.0)
        } else {
            100.0
        };
        let bar = render_progress_bar(raw_bytes_done, total_raw_bytes.max(1), 20);
        let raw_mbps = if elapsed.as_secs_f64() > 0.05 {
            (raw_bytes_done as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64()
        } else {
            0.0
        };
        let wire_mbps = if elapsed.as_secs_f64() > 0.05 {
            (stored_bytes_done as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64()
        } else {
            0.0
        };
        let eta = if raw_mbps > 0.1 && total_raw_bytes > raw_bytes_done {
            let rem_mb = (total_raw_bytes - raw_bytes_done) as f64 / (1024.0 * 1024.0);
            format_eta(Duration::from_secs_f64(rem_mb / raw_mbps))
        } else {
            "--".to_string()
        };

        let mut out = io::stdout();
        let _ = write!(
            out,
            "\r  {} {:>5.1}% | {}/{} | {:.1} MB/s raw ({:.1} wire) | ETA {} | {}/{} chunks",
            self.theme.paint(&bar, Theme::ACCENT, false),
            pct,
            crate::scanner::analyzer::format_bytes(raw_bytes_done),
            crate::scanner::analyzer::format_bytes(total_raw_bytes),
            raw_mbps,
            wire_mbps,
            eta,
            completed_chunks,
            total_chunks,
        );
        let _ = execute!(out, Clear(ClearType::UntilNewLine));
        let _ = out.flush();
        self.line_visible = true;
    }

    pub fn update_verifying_files(&mut self, verified: usize, total: usize) {
        if !self.interactive_tty {
            return;
        }
        let done = verified >= total;
        if !done && self.last_render.elapsed() < Duration::from_millis(120) {
            return;
        }
        self.last_render = std::time::Instant::now();

        let mut out = io::stdout();
        let _ = write!(
            out,
            "\r  {} Verifying restored files (BLAKE3): {}/{}...",
            self.theme.badge_info(),
            verified,
            total
        );
        let _ = execute!(out, Clear(ClearType::UntilNewLine));
        let _ = out.flush();
        self.line_visible = true;
    }

    pub fn clear(&mut self) {
        if self.line_visible {
            let mut out = io::stdout();
            let _ = execute!(out, cursor::MoveToColumn(0), Clear(ClearType::CurrentLine));
            let _ = out.flush();
            self.line_visible = false;
        }
    }
}
