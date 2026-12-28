//! Unified cross-OS enterprise CLI binary (`caplock`) for the CAPLOCK cryptographic agentic
//! authority, FIDES `(C,I)` taint IFC, `<50 ms` epoch revocation, and keyless LLM broker mesh.

#![forbid(unsafe_code)]

mod cli;
mod commands;
mod crypto;
mod theme;

use std::process::ExitCode;

use clap::Parser as _;
use cli::{Cli, Command};
use serde_json::json;
use theme::Theme;

#[tokio::main]
async fn main() -> ExitCode {
    let parsed = Cli::parse();
    let theme = Theme::new(parsed.json, parsed.no_color);

    let result = match parsed.command {
        Command::Wrap(args) => commands::wrap::run(args, theme).await,
        Command::Seal { action } => commands::seal::run(action, theme),
        Command::Token { action } => commands::token::run(action, theme),
        Command::Ebdp { action } => commands::ebdp::run(action, theme),
        Command::Lineage { action } => commands::lineage::run(action, theme),
        Command::Revoke(args) => commands::revoke::run(args, theme).await,
        Command::AuditMcp(args) => commands::audit_mcp::run(args, theme).await,
        Command::Demo(args) => commands::demo::run(args, theme).await,
        Command::Bench(args) => commands::bench::run(args, theme).await,
        Command::Init(args) => commands::init::run(&args, theme),
        Command::Mcp(args) => commands::mcp::run(&args),
        Command::Report(args) => commands::report::run(&args, theme),
        Command::Policy { action } => commands::policy::run(action, theme),
        Command::Receipt { action } => commands::receipt::run(action, theme),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            if err.is::<theme::AlreadyReportedError>() {
                return ExitCode::FAILURE;
            }
            if theme.json {
                let err_json = json!({
                    "ok": false,
                    "error": format!("{err:#}")
                });
                println!("{err_json}");
            } else {
                theme.block("ERROR", &format!("{err:#}"));
            }
            ExitCode::FAILURE
        }
    }
}
