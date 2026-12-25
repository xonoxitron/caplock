//! Obsidian-Cyan Vault terminal theme (`owo-colors`) and structured output helpers.

use std::fmt;

use owo_colors::OwoColorize as _;
use serde::Serialize;

/// Sentinel error indicating that a command already rendered its final error/JSON payload
/// (e.g., `audit-mcp --fail-on-findings --json` or a rejected `revoke --json`) so `main`
/// should exit non-zero without printing a second JSON document or duplicate error banner.
#[derive(Debug)]
pub struct AlreadyReportedError;

impl fmt::Display for AlreadyReportedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("command failed after reporting structured output")
    }
}

impl std::error::Error for AlreadyReportedError {}

/// Terminal styling context for the Obsidian-Cyan Vault CLI theme.
#[derive(Debug, Clone, Copy)]
pub struct Theme {
    /// Whether ANSI styling is enabled.
    pub color: bool,
    /// Whether machine-readable JSON output is requested.
    pub json: bool,
}

impl Theme {
    /// Creates a new [`Theme`] honoring `--json`, `--no-color`, and the `NO_COLOR` env var.
    #[must_use]
    pub fn new(json: bool, no_color: bool) -> Self {
        let env_no_color = std::env::var_os("NO_COLOR").is_some();
        Self {
            color: !json && !no_color && !env_no_color,
            json,
        }
    }

    /// Prints `value` as pretty JSON to stdout.
    ///
    /// # Errors
    /// Returns an error if serialization fails.
    pub fn print_json<T: Serialize>(self, value: &T) -> anyhow::Result<()> {
        if self.json {
            println!("{}", serde_json::to_string_pretty(value)?);
        }
        Ok(())
    }

    /// Prints an Obsidian-Cyan Vault top banner box.
    pub fn banner(self, title: &str, subtitle: &str) {
        if self.json {
            return;
        }
        let border = "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━";
        if self.color {
            println!("{}", border.truecolor(0, 229, 255));
            println!(
                "  {}  {}",
                "◈ CAPLOCK".truecolor(0, 229, 255).bold(),
                title.truecolor(248, 250, 252).bold()
            );
            println!("  {}", subtitle.truecolor(148, 163, 184));
            println!("{}", border.truecolor(30, 41, 59));
        } else {
            println!("{border}");
            println!("  [CAPLOCK] {title}");
            println!("  {subtitle}");
            println!("{border}");
        }
    }

    /// Prints a styled section header.
    pub fn section(self, index: &str, heading: &str) {
        if self.json {
            return;
        }
        println!();
        if self.color {
            println!(
                "{} {} {}",
                "▸".truecolor(124, 77, 255).bold(),
                format!("[{index}]").truecolor(0, 229, 255).bold(),
                heading.truecolor(248, 250, 252).bold()
            );
            println!(
                "  {}",
                "──────────────────────────────────────────────────────────────────────────"
                    .truecolor(51, 65, 85)
            );
        } else {
            println!("> [{index}] {heading}");
            println!(
                "  --------------------------------------------------------------------------"
            );
        }
    }

    /// Prints an aligned key-value row.
    pub fn kv(self, key: &str, value: &str) {
        if self.json {
            return;
        }
        if self.color {
            println!(
                "    {:<22} {}",
                key.truecolor(148, 163, 184),
                value.truecolor(248, 250, 252)
            );
        } else {
            println!("    {key:<22} {value}");
        }
    }

    /// Prints a cyan-highlighted key-value row (for cryptographic hashes, hex tags, URIs).
    pub fn kv_cyan(self, key: &str, value: &str) {
        if self.json {
            return;
        }
        if self.color {
            println!(
                "    {:<22} {}",
                key.truecolor(148, 163, 184),
                value.truecolor(0, 229, 255)
            );
        } else {
            println!("    {key:<22} {value}");
        }
    }

    /// Prints an emerald `[PASS]` badge line.
    pub fn pass(self, msg: &str) {
        if self.json {
            return;
        }
        if self.color {
            println!(
                "  {} {}",
                " PASS "
                    .on_truecolor(16, 185, 129)
                    .truecolor(11, 15, 25)
                    .bold(),
                msg.truecolor(248, 250, 252)
            );
        } else {
            println!("  [PASS] {msg}");
        }
    }

    /// Prints a crimson `[BLOCK]` / `[DENY]` badge line (for attacks defeated!).
    pub fn block(self, label: &str, msg: &str) {
        if self.json {
            return;
        }
        if self.color {
            println!(
                "  {} {}",
                format!(" {label} ")
                    .on_truecolor(244, 63, 94)
                    .truecolor(248, 250, 252)
                    .bold(),
                msg.truecolor(248, 250, 252)
            );
        } else {
            println!("  [{label}] {msg}");
        }
    }

    /// Prints an amber `[WARN]` badge line.
    pub fn warn_line(self, label: &str, msg: &str) {
        if self.json {
            return;
        }
        if self.color {
            println!(
                "  {} {}",
                format!(" {label} ")
                    .on_truecolor(245, 158, 11)
                    .truecolor(11, 15, 25)
                    .bold(),
                msg.truecolor(248, 250, 252)
            );
        } else {
            println!("  [{label}] {msg}");
        }
    }

    /// Prints a violet `[VAULT]` / `[LIVE]` informational badge line.
    pub fn live(self, label: &str, msg: &str) {
        if self.json {
            return;
        }
        if self.color {
            println!(
                "  {} {}",
                format!(" {label} ")
                    .on_truecolor(124, 77, 255)
                    .truecolor(248, 250, 252)
                    .bold(),
                msg.truecolor(248, 250, 252)
            );
        } else {
            println!("  [{label}] {msg}");
        }
    }

    /// Formats a crisp cyan pill string (for latency or status annotations).
    #[must_use]
    pub fn pill(self, text: &str) -> String {
        if self.color {
            format!("{}", text.truecolor(0, 229, 255).bold())
        } else {
            text.to_string()
        }
    }

    /// Formats a crisp emerald string.
    #[must_use]
    pub fn emerald(self, text: &str) -> String {
        if self.color {
            format!("{}", text.truecolor(16, 185, 129).bold())
        } else {
            text.to_string()
        }
    }

    /// Formats a crisp amber string.
    #[must_use]
    pub fn amber(self, text: &str) -> String {
        if self.color {
            format!("{}", text.truecolor(245, 158, 11).bold())
        } else {
            text.to_string()
        }
    }

    /// Prints a horizontal summary footer bar.
    pub fn footer(self, summary: &str) {
        if self.json {
            return;
        }
        let border = "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━";
        println!();
        if self.color {
            println!("{}", border.truecolor(0, 229, 255));
            println!("  {}", summary.truecolor(16, 185, 129).bold());
            println!("{}", border.truecolor(0, 229, 255));
        } else {
            println!("{border}");
            println!("  {summary}");
            println!("{border}");
        }
    }
}
