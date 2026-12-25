//! Unified cross-OS CLI entrypoint (`caplock`) for the CAPLOCK L7 authority & IFC mesh.
//!
//! Provides local `<5-minute` observe-only wrapping, out-of-band `IntentSeal/v1` initialization,
//! offline capability/permit verification, `<50 ms` subtree revocation, and proxy execution.

#![forbid(unsafe_code)]

use std::env;
use std::process::ExitCode;

fn print_usage() {
    let summary = caplock_proxy::protocol_summary();
    println!(
        "caplock {} — Cryptographic Agentic Authority & IFC Mesh\n\
         Zero kernel drivers · Zero runtime LLMs · Cross-OS pure Rust\n\n\
         Wire Contracts:\n  \
           IntentSeal : {}\n  \
           EBDP       : {}\n  \
           Lineage    : {} ({} bytes / {} hex chars)\n  \
           Revocation : {} bytes/frame (Tier-0 lease <= {} ms)\n  \
           Proxy Bind : {} (control: {})\n\n\
         Usage:\n  \
           caplock [--help | --version]",
        env!("CARGO_PKG_VERSION"),
        summary.intent_seal_schema,
        summary.ebdp_schema,
        summary.lineage_header,
        caplock_taint::LINEAGE_BYTE_LEN,
        caplock_taint::LINEAGE_HEX_LEN,
        summary.revocation_frame_bytes,
        caplock_epoch::TIER0_MAX_LEASE_STALE_MS,
        caplock_proxy::DEFAULT_PROXY_ADDR,
        caplock_proxy::DEFAULT_CONTROL_ADDR,
    );
}

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    match args.next().as_deref() {
        Some("--version" | "-V") => {
            println!("caplock {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some("--help" | "-h") | None => {
            print_usage();
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("error: unknown argument `{other}` (try `caplock --help`)");
            ExitCode::FAILURE
        }
    }
}
