//! Terminal UI, hackerish theme palette, and colored GVault banner.

pub mod menu;
pub mod progress;

use std::io::{self, IsTerminal, Write};

use crossterm::style::{Attribute, Color, ResetColor, SetAttribute, SetForegroundColor};

/// Exact ASCII art banner imported from `ai/Banner.txt` (without triple quotes).
pub const BANNER_LINES: &[&str] = &[
    " ██████╗ ██╗   ██╗ █████╗ ██╗   ██╗██╗  ████████╗",
    "██╔════╝ ██║   ██║██╔══██╗██║   ██║██║  ╚══██╔══╝",
    "██║  ███╗██║   ██║███████║██║   ██║██║     ██║   ",
    "██║   ██║╚██╗ ██╔╝██╔══██║██║   ██║██║     ██║   ",
    "╚██████╔╝ ╚████╔╝ ██║  ██║╚██████╔╝███████╗██║   ",
    " ╚═════╝   ╚═══╝  ╚═╝  ╚═╝ ╚═════╝ ╚══════╝╚═╝   ",
    "                                                 ",
];

/// Display width (in terminal columns) of each banner row.
pub const BANNER_WIDTH: usize = 49;

/// Hackerish phosphor-CRT terminal palette.
#[derive(Debug, Clone, Copy)]
pub struct Theme {
    pub color_enabled: bool,
}

impl Theme {
    /// Detect whether color output should be enabled (honors `--no-color`, `NO_COLOR`, and TTY).
    pub fn detect(force_no_color: bool) -> Self {
        let env_no_color = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
        let is_tty = io::stdout().is_terminal();
        Self {
            color_enabled: !force_no_color && !env_no_color && is_tty,
        }
    }

    /// Create a theme with color explicitly toggled (useful for tests).
    pub const fn new(color_enabled: bool) -> Self {
        Self { color_enabled }
    }

    pub const ACCENT: Color = Color::Rgb { r: 0, g: 255, b: 198 };       // Electric cyan-mint
    pub const PRIMARY: Color = Color::Rgb { r: 0, g: 230, b: 118 };      // Matrix green
    pub const SUCCESS: Color = Color::Rgb { r: 57, g: 255, b: 136 };     // Bright phosphor green
    pub const WARNING: Color = Color::Rgb { r: 255, g: 196, b: 0 };      // Amber terminal
    pub const ERROR: Color = Color::Rgb { r: 255, g: 82, b: 82 };        // Alert red
    pub const MUTED: Color = Color::Rgb { r: 92, g: 138, b: 122 };       // Dim sage-teal
    pub const BEVEL: Color = Color::Rgb { r: 16, g: 98, b: 79 };         // Dark cyber teal
    pub const HIGHLIGHT: Color = Color::Rgb { r: 224, g: 255, b: 244 };  // Ice white-mint
    pub const VERSION_TAG: Color = Color::Rgb { r: 78, g: 168, b: 138 }; // Subtle corner badge

    /// Row-by-row gradient for solid block glyphs (`█`).
    pub fn block_color(row: usize) -> Color {
        match row {
            0 => Color::Rgb { r: 0, g: 255, b: 209 },   // #00FFD1 electric cyan
            1 => Color::Rgb { r: 0, g: 245, b: 160 },   // #00F5A0 neon mint
            2 => Color::Rgb { r: 0, g: 230, b: 118 },   // #00E676 matrix green
            3 => Color::Rgb { r: 16, g: 212, b: 98 },   // #10D462 vivid emerald
            4 => Color::Rgb { r: 8, g: 180, b: 84 },    // #08B454 terminal green
            _ => Color::Rgb { r: 0, g: 143, b: 76 },    // #008F4C deep phosphor
        }
    }

    /// Row-by-row stepped shadow gradient for box-drawing bevels (`╔═╗║╚╝`).
    pub fn bevel_color(row: usize) -> Color {
        match row {
            0 => Color::Rgb { r: 18, g: 112, b: 98 },
            1 => Color::Rgb { r: 14, g: 96, b: 82 },
            2 => Color::Rgb { r: 11, g: 80, b: 68 },
            3 => Color::Rgb { r: 9, g: 66, b: 56 },
            4 => Color::Rgb { r: 8, g: 54, b: 46 },
            _ => Color::Rgb { r: 6, g: 44, b: 36 },
        }
    }

    pub fn paint(&self, text: &str, color: Color, bold: bool) -> String {
        if !self.color_enabled {
            return text.to_string();
        }
        let mut out = String::with_capacity(text.len() + 24);
        if bold {
            out.push_str(&format!("{}", SetAttribute(Attribute::Bold)));
        }
        out.push_str(&format!("{}{}{}", SetForegroundColor(color), text, ResetColor));
        if bold {
            out.push_str(&format!("{}", SetAttribute(Attribute::Reset)));
        }
        out
    }

    pub fn dim(&self, text: &str) -> String {
        if !self.color_enabled {
            return text.to_string();
        }
        format!(
            "{}{}{}{}",
            SetAttribute(Attribute::Dim),
            SetForegroundColor(Self::MUTED),
            text,
            SetAttribute(Attribute::Reset)
        )
    }

    pub fn section_header(&self, title: &str) -> String {
        let rule_len = BANNER_WIDTH.saturating_sub(title.chars().count() + 4);
        let rule = "─".repeat(rule_len);
        if !self.color_enabled {
            return format!("┌─ {} {}\n", title, rule);
        }
        format!(
            "{} {} {}\n",
            self.paint("┌─", Self::BEVEL, false),
            self.paint(title, Self::ACCENT, true),
            self.paint(&rule, Self::BEVEL, false),
        )
    }

    pub fn divider(&self) -> String {
        self.paint(&"─".repeat(BANNER_WIDTH), Self::BEVEL, false)
    }

    pub fn badge_ok(&self) -> String {
        self.paint("[+]", Self::SUCCESS, true)
    }

    pub fn badge_info(&self) -> String {
        self.paint("[*]", Self::ACCENT, true)
    }

    pub fn badge_warn(&self) -> String {
        self.paint("[!]", Self::WARNING, true)
    }

    pub fn badge_err(&self) -> String {
        self.paint("[x]", Self::ERROR, true)
    }

    /// Render the exact `Banner.txt` art with hackerish truecolor shading and
    /// `v<VERSION>` placed in the exact bottom-right corner.
    pub fn render_banner(&self, version: &str) -> String {
        let version_label = format!("v{}", version.trim_start_matches('v'));
        let mut out = String::with_capacity(2048);
        out.push('\n');

        let last_idx = BANNER_LINES.len() - 1;
        for (row, line) in BANNER_LINES.iter().enumerate() {
            if row == last_idx {
                let pad = BANNER_WIDTH.saturating_sub(version_label.chars().count());
                out.push_str(&" ".repeat(pad));
                if self.color_enabled {
                    out.push_str(&format!(
                        "{}{}{}{}",
                        SetAttribute(Attribute::Dim),
                        SetForegroundColor(Self::VERSION_TAG),
                        version_label,
                        SetAttribute(Attribute::Reset)
                    ));
                } else {
                    out.push_str(&version_label);
                }
                out.push('\n');
                continue;
            }

            if !self.color_enabled {
                out.push_str(line);
                out.push('\n');
                continue;
            }

            let block_c = Self::block_color(row);
            let bevel_c = Self::bevel_color(row);
            let mut active_color: Option<Color> = None;

            for ch in line.chars() {
                let target_color = match ch {
                    '█' => Some(block_c),
                    '╔' | '═' | '╗' | '║' | '╚' | '╝' => Some(bevel_c),
                    _ => None,
                };
                if target_color != active_color {
                    if let Some(c) = target_color {
                        out.push_str(&format!("{}", SetForegroundColor(c)));
                    } else {
                        out.push_str(&format!("{}", ResetColor));
                    }
                    active_color = target_color;
                }
                out.push(ch);
            }
            if active_color.is_some() {
                out.push_str(&format!("{}", ResetColor));
            }
            out.push('\n');
        }

        // Subtle hacker-terminal rule & tagline underneath
        out.push_str(&self.divider());
        out.push('\n');
        out.push_str(&self.dim("  INTELLIGENT SMB STORAGE & TRANSFER UTILITY"));
        out.push('\n');
        out.push_str(&self.divider());
        out.push('\n');

        out
    }

    /// Print the banner directly to stdout and flush.
    pub fn print_banner(&self, version: &str) -> io::Result<()> {
        let mut stdout = io::stdout();
        write!(stdout, "{}", self.render_banner(version))?;
        stdout.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn banner_lines_have_consistent_width() {
        for (i, line) in BANNER_LINES.iter().enumerate() {
            assert_eq!(
                line.chars().count(),
                BANNER_WIDTH,
                "banner line {} should be {} columns wide",
                i,
                BANNER_WIDTH
            );
        }
    }

    #[test]
    fn plain_banner_places_version_bottom_right() {
        let theme = Theme::new(false);
        let rendered = theme.render_banner("1.0");
        let lines: Vec<&str> = rendered.lines().collect();
        // Leading blank line + 6 glyph lines + 1 version corner line
        let version_line = lines[7];
        assert_eq!(version_line.chars().count(), BANNER_WIDTH);
        assert!(version_line.ends_with("v1.0"));
        assert!(version_line.trim_end().ends_with("v1.0"));
    }

    #[test]
    fn colored_banner_contains_truecolor_ansi_and_version() {
        let theme = Theme::new(true);
        let rendered = theme.render_banner("1.0");
        assert!(rendered.contains("\x1b[38;2;"));
        assert!(rendered.contains("v1.0"));
        assert!(rendered.contains("██████"));
    }
}
