//! `caplock receipt verify` - Offline `O(N)` batch-verified Ed25519 & BLAKE3 forensic
//! audit-ledger verifier for tamper-evident hash-chained `ActionReceipt/v1` NDJSON logs.

use anyhow::{anyhow, bail, Context as _, Result};
use caplock_proxy::{
    verify_receipt_chain_file, ReceiptChainFailureKind, ReceiptChainVerifyOptions,
};

use crate::cli::{ReceiptCommand, ReceiptVerifyArgs};
use crate::commands::report::{load_receipts_for_report, render_zero_js_html_report, ReportBundle};
use crate::crypto::load_pubkey_32;
use crate::theme::{AlreadyReportedError, Theme};

/// Dispatches `caplock receipt` subcommands.
///
/// # Errors
/// Returns an error if the verifying key or input log cannot be loaded, or returns
/// [`AlreadyReportedError`] after emitting structured failure diagnostics when verification fails.
pub fn run(action: ReceiptCommand, theme: Theme) -> Result<()> {
    match action {
        ReceiptCommand::Verify(args) => run_verify(args, theme),
    }
}

#[allow(clippy::too_many_lines)]
fn run_verify(args: ReceiptVerifyArgs, theme: Theme) -> Result<()> {
    let pubkey = load_pubkey_32(&args.pubkey).context("invalid --pubkey")?;
    let meta = std::fs::metadata(&args.path)
        .with_context(|| format!("failed reading receipt log `{}`", args.path.display()))?;
    if !meta.is_file() {
        bail!(
            "receipt log `{}` must be a regular file",
            args.path.display()
        );
    }
    let opts = ReceiptChainVerifyOptions {
        expected_start_seq: args.start_seq,
        expected_start_prev_digest: args.start_prev_digest,
        expected_tail_digest: args.expected_tail_digest,
        allow_unchained: args.allow_unchained,
        verify_dsse: args.verify_dsse,
    };

    let report = verify_receipt_chain_file(&args.path, &pubkey, &opts).map_err(|e| {
        anyhow!(
            "failed verifying receipt log `{}`: {e}",
            args.path.display()
        )
    })?;

    if let Some(ref html_path) = args.html_out {
        let sampled = load_receipts_for_report(&args.path, 250).unwrap_or_default();
        let bundle = ReportBundle {
            title: format!("CAPLOCK Receipt Audit Ledger: {}", args.path.display()),
            receipt_log_path: Some(args.path.display().to_string()),
            receipt_chain: Some(report.clone()),
            receipts: sampled,
            ..ReportBundle::default()
        };
        let html = render_zero_js_html_report(&bundle);
        if let Some(parent) = html_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        std::fs::write(html_path, html)
            .with_context(|| format!("failed writing HTML report `{}`", html_path.display()))?;
    }

    if report.valid {
        if theme.json {
            theme.print_json(&report)?;
        } else {
            theme.banner(
                "ACTION RECEIPT HASH-CHAIN VERIFIER",
                "O(N) batch-verified Ed25519 signatures & BLAKE3 tamper-evident audit ledger",
            );
            theme.pass(&format!(
                "Receipt chain `{}` verified ({} total, {} chained)",
                args.path.display(),
                report.total_records,
                report.chained_records
            ));
            theme.kv("Total Records", &report.total_records.to_string());
            theme.kv("Chained Records", &report.chained_records.to_string());
            if let (Some(first), Some(last)) = (report.first_seq, report.last_seq) {
                theme.kv("Sequence Range", &format!("{first}..={last}"));
            }
            if let Some(ref tail) = report.tail_digest {
                theme.kv_cyan("Tail Digest", tail);
            }
            theme.kv(
                "Verification Mode",
                if opts.verify_dsse {
                    "Ed25519 + BLAKE3 chain + strict DSSE"
                } else {
                    "Ed25519 + BLAKE3 chain"
                },
            );
            theme.kv("Elapsed", &format!("{:.2} ms", report.elapsed_ms));
            theme.footer("ALL RECEIPT SIGNATURES & HASH-CHAIN LINKS VALID");
        }
        return Ok(());
    }

    if theme.json {
        theme.print_json(&report)?;
    } else {
        theme.banner(
            "ACTION RECEIPT HASH-CHAIN VERIFIER",
            "O(N) batch-verified Ed25519 signatures & BLAKE3 tamper-evident audit ledger",
        );
        theme.block(
            "TAMPERED",
            &format!(
                "Receipt chain `{}` FAILED integrity verification",
                args.path.display()
            ),
        );
        theme.kv("Records Checked", &report.total_records.to_string());
        theme.kv("Chained Records", &report.chained_records.to_string());
        if let Some(ref fail) = report.failure {
            theme.kv("Line Number", &fail.line_number.to_string());
            if let Some(ref rid) = fail.receipt_id {
                theme.kv_cyan("Receipt ID", rid);
            }
            if let Some(seq) = fail.chain_seq {
                theme.kv("Chain Seq", &seq.to_string());
            }
            theme.kv("Failure Kind", &format_failure_kind(&fail.kind));
            theme.kv("Detail", &fail.detail);
        }
        theme.kv("Elapsed", &format!("{:.2} ms", report.elapsed_ms));
    }

    Err(AlreadyReportedError.into())
}

fn format_failure_kind(kind: &ReceiptChainFailureKind) -> String {
    match kind {
        ReceiptChainFailureKind::InvalidJson => "InvalidJson".to_string(),
        ReceiptChainFailureKind::LineTooLarge => "LineTooLarge".to_string(),
        ReceiptChainFailureKind::InvalidSchema => "InvalidSchema".to_string(),
        ReceiptChainFailureKind::MissingChainFields => "MissingChainFields".to_string(),
        ReceiptChainFailureKind::SequenceGap { expected, actual } => {
            format!("SequenceGap (expected={expected}, actual={actual})")
        }
        ReceiptChainFailureKind::PrevDigestMismatch { expected, actual } => {
            format!("PrevDigestMismatch (expected={expected}, actual={actual})")
        }
        ReceiptChainFailureKind::InvalidSignature => "InvalidSignature".to_string(),
        ReceiptChainFailureKind::DsseMismatch => "DsseMismatch".to_string(),
        ReceiptChainFailureKind::TailDigestMismatch { expected, actual } => {
            format!("TailDigestMismatch (expected={expected}, actual={actual})")
        }
        ReceiptChainFailureKind::EmptyLog => "EmptyLog".to_string(),
    }
}
