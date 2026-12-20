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
