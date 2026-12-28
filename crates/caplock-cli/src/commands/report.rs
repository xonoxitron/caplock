//! `caplock report` - Zero-JS Dark/Light self-contained HTML+SVG Policy, MCP Audit & Receipt Report.
//!
//! Security invariants:
//! - ZERO `<script>` tags, ZERO inline `on*=` event handlers, ZERO external CDNs or fonts.
//! - Strict CSP `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:;">`.
//! - Pure CSS automatic Dark/Light mode (`prefers-color-scheme`) plus zero-JS CSS checkbox toggle.
//! - Complete HTML entity escaping on every dynamic field.

use std::fmt::Write as _;
use std::fs::File;
use std::io::{BufRead as _, BufReader};
use std::path::Path;

use anyhow::{bail, Context as _, Result};
use caplock_proxy::{
    parse_and_compile_policy_toml_with_base_dir, verify_receipt_chain_file, ActionReceiptV1,
    CompiledPolicy, McpAuditReport, ReceiptChainReport, ReceiptChainVerifyOptions, ReceiptDecision,
    SignedActionReceipt, MAX_RECEIPT_NDJSON_LINE_BYTES,
};
use serde::Serialize;

use crate::cli::ReportArgs;
use crate::commands::audit_mcp::audit_config_file;
use crate::crypto::load_pubkey_32;
use crate::theme::Theme;

/// Maximum receipt rows embedded directly into the HTML timeline table (anti-bloat bound).
const MAX_HTML_TIMELINE_ROWS: usize = 250;

/// Aggregated policy, receipt ledger, and MCP audit data rendered by [`render_zero_js_html_report`].
#[derive(Debug, Default)]
pub struct ReportBundle {
    /// Report title.
    pub title: String,
    /// Optional policy source path label.
    pub policy_path: Option<String>,
    /// Optional compiled policy summary.
    pub policy_summary: Option<PolicyReportSummary>,
    /// Optional receipt NDJSON log path label.
    pub receipt_log_path: Option<String>,
    /// Optional verified receipt hash-chain report.
    pub receipt_chain: Option<ReceiptChainReport>,
    /// Sampled receipt records (for decision/latency SVG charts & timeline).
    pub receipts: Vec<ActionReceiptV1>,
    /// Optional MCP config audit report.
    pub mcp_audit: Option<McpAuditReport>,
}

/// Serializable summary of a compiled `caplock.toml` policy for HTML/JSON reporting.
#[derive(Debug, Clone, Serialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct PolicyReportSummary {
    /// BLAKE3 digest of raw `caplock.toml`.
    pub policy_digest: String,
    /// Operational mode (`observe` / `enforce`).
    pub mode: String,
    /// Egress mode (`strict_allowlist` / `airgapped_deny_all` / `public_only`).
    pub egress_mode: String,
    /// Whether `IMDSv4` blocking is active.
    pub block_imds_ipv4: bool,
    /// Whether `IMDSv6` blocking is active.
    pub block_imds_ipv6: bool,
    /// Whether RFC1918/ULA/CGNAT blocking is active.
    pub block_private_rfc1918: bool,
    /// Allowlisted egress domains.
    pub allow_domains: Vec<String>,
    /// Custom taint rule count.
    pub custom_rules_count: usize,
    /// Custom declassifier count.
    pub custom_declassifiers_count: usize,
    /// Compiled in-process C7 Wasm declassifier count.
    pub c7_wasm_loaded_count: usize,
    /// Passive `CHeaT` canary count.
    pub canaries_count: usize,
    /// Velocity circuit breaker status.
    pub velocity_enabled: bool,
    /// Fail-closed receipt persistence toggle.
    pub fail_closed_on_receipt_error: bool,
}

#[derive(Serialize)]
struct HtmlReportOut<'a> {
    ok: bool,
    format: &'static str,
    zero_js: bool,
    out: String,
    bytes: usize,
    receipts_verified: Option<bool>,
    policy_summary: &'a Option<PolicyReportSummary>,
    receipt_chain: &'a Option<ReceiptChainReport>,
}

#[derive(Serialize)]
struct JsonReportOut<'a> {
    title: &'a str,
    policy_path: &'a Option<String>,
    policy_summary: &'a Option<PolicyReportSummary>,
    receipt_log_path: &'a Option<String>,
    receipt_chain: &'a Option<ReceiptChainReport>,
    receipts_sampled: usize,
    mcp_audit: &'a Option<McpAuditReport>,
}

impl PolicyReportSummary {
    /// Builds a [`PolicyReportSummary`] from a compiled policy.
    #[must_use]
    pub fn from_compiled(compiled: &CompiledPolicy) -> Self {
        let eg = compiled.egress_policy.as_ref();
        Self {
            policy_digest: compiled.raw_digest.clone(),
            mode: compiled
                .mode
                .map_or_else(|| "enforce".to_string(), |m| m.as_str().to_string()),
            egress_mode: eg.map_or_else(
                || "public_only (default)".to_string(),
                |e| e.mode.as_str().to_string(),
            ),
            block_imds_ipv4: eg.is_none_or(|e| e.block_imds_ipv4),
            block_imds_ipv6: eg.is_none_or(|e| e.block_imds_ipv6),
            block_private_rfc1918: eg.is_none_or(|e| e.block_private_rfc1918_from_agents),
            allow_domains: eg.map_or_else(Vec::new, |e| e.allow_domains.clone()),
            custom_rules_count: compiled.custom_rules_count,
            custom_declassifiers_count: compiled.custom_declassifiers_count,
            c7_wasm_loaded_count: compiled.compiled_c7_declassifiers.len(),
            canaries_count: compiled.canaries.len(),
            velocity_enabled: compiled.velocity_policy.as_ref().is_some_and(|v| v.enabled),
            fail_closed_on_receipt_error: compiled.fail_closed_on_receipt_error.unwrap_or(false),
        }
    }
}

/// Loads up to `max_rows` receipts from an NDJSON file for timeline/chart rendering.
///
/// # Errors
/// Returns an error if the file cannot be read or is not a regular file.
pub fn load_receipts_for_report(path: &Path, max_rows: usize) -> Result<Vec<ActionReceiptV1>> {
    let meta = std::fs::symlink_metadata(path)
        .with_context(|| format!("failed reading receipt log `{}`", path.display()))?;
    if !meta.file_type().is_file() {
        bail!("receipt log `{}` must be a regular file", path.display());
    }
    let file = File::open(path)
        .with_context(|| format!("failed opening receipt log `{}`", path.display()))?;
    let mut reader = BufReader::new(file);
    let mut receipts = Vec::new();
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            break;
        }
        if line.len() > MAX_RECEIPT_NDJSON_LINE_BYTES {
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parsed = serde_json::from_str::<SignedActionReceipt>(trimmed)
            .map(|s| s.receipt)
            .or_else(|_| serde_json::from_str::<ActionReceiptV1>(trimmed));
        if let Ok(r) = parsed {
            receipts.push(r);
            if receipts.len() >= max_rows {
                break;
            }
        }
    }
    Ok(receipts)
}

/// Executes `caplock report [--html] [--policy ...] [--receipts ... --pubkey ...] [--mcp-config ...] [--out ...]`.
///
/// # Errors
/// Returns an error if no inputs are provided or if reading/validation/writing fails.
#[allow(clippy::too_many_lines)]
pub fn run(args: &ReportArgs, theme: Theme) -> Result<()> {
    if args.policy.is_none() && args.receipts.is_none() && args.mcp_config.is_none() {
        bail!("provide at least one of --policy <caplock.toml>, --receipts <log.ndjson>, or --mcp-config <mcp.json>");
    }

    let mut bundle = ReportBundle {
        title: args
            .title
            .clone()
            .unwrap_or_else(|| "CAPLOCK v0.5.0 Policy & Cryptographic Audit Report".to_string()),
        ..ReportBundle::default()
    };

    if let Some(ref policy_path) = args.policy {
        let raw = std::fs::read_to_string(policy_path)
            .with_context(|| format!("failed reading policy `{}`", policy_path.display()))?;
        let compiled = parse_and_compile_policy_toml_with_base_dir(&raw, policy_path.parent())
            .map_err(|e| anyhow::anyhow!("policy validation failed: {e}"))?;
        bundle.policy_path = Some(policy_path.display().to_string());
        bundle.policy_summary = Some(PolicyReportSummary::from_compiled(&compiled));
    }

    if let Some(ref receipt_path) = args.receipts {
        bundle.receipt_log_path = Some(receipt_path.display().to_string());
        bundle.receipts = load_receipts_for_report(receipt_path, MAX_HTML_TIMELINE_ROWS)?;
        if let Some(ref pk_spec) = args.pubkey {
            let pubkey = load_pubkey_32(pk_spec).context("invalid --pubkey")?;
            let opts = ReceiptChainVerifyOptions {
                allow_unchained: args.allow_unchained,
                verify_dsse: args.verify_dsse,
                ..ReceiptChainVerifyOptions::default()
            };
            let chain_report = verify_receipt_chain_file(receipt_path, &pubkey, &opts)
                .map_err(|e| anyhow::anyhow!("failed verifying receipt chain: {e}"))?;
            bundle.receipt_chain = Some(chain_report);
        }
    }

    if let Some(ref mcp_path) = args.mcp_config {
        let audit = audit_config_file(mcp_path, None)?;
        bundle.mcp_audit = Some(audit);
    }

    if args.html
        || args
            .out
            .as_ref()
            .is_some_and(|p| p.extension().is_some_and(|e| e == "html"))
    {
        let html = render_zero_js_html_report(&bundle);
        if let Some(ref out_path) = args.out {
            if let Some(parent) = out_path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            std::fs::write(out_path, &html)
                .with_context(|| format!("failed writing HTML report `{}`", out_path.display()))?;
            if theme.json {
                theme.print_json(&HtmlReportOut {
                    ok: true,
                    format: "html",
                    zero_js: true,
                    out: out_path.display().to_string(),
                    bytes: html.len(),
                    receipts_verified: bundle.receipt_chain.as_ref().map(|c| c.valid),
                    policy_summary: &bundle.policy_summary,
                    receipt_chain: &bundle.receipt_chain,
                })?;
            } else {
                theme.pass(&format!(
                    "Wrote zero-JS Dark/Light HTML+SVG report to `{}` ({} bytes)",
                    out_path.display(),
                    html.len()
                ));
            }
        } else {
            print!("{html}");
        }
        return Ok(());
    }

    let json_report = JsonReportOut {
        title: &bundle.title,
        policy_path: &bundle.policy_path,
        policy_summary: &bundle.policy_summary,
        receipt_log_path: &bundle.receipt_log_path,
        receipt_chain: &bundle.receipt_chain,
        receipts_sampled: bundle.receipts.len(),
        mcp_audit: &bundle.mcp_audit,
    };

    if let Some(ref out_path) = args.out {
        std::fs::write(out_path, serde_json::to_string_pretty(&json_report)?)?;
        if theme.json {
            theme.print_json(&json_report)?;
        } else {
            theme.pass(&format!("Wrote JSON report to `{}`", out_path.display()));
        }
    } else if theme.json {
        theme.print_json(&json_report)?;
    } else {
        theme.banner(
            "POLICY & CRYPTOGRAPHIC AUDIT REPORT",
            "Pass --html (and optional --out report.html) for self-contained Zero-JS Dark/Light HTML+SVG output",
        );
        if let Some(ref pol) = bundle.policy_summary {
            theme.kv_cyan("Policy Digest", &pol.policy_digest);
            theme.kv(
                "Mode / Egress",
                &format!("{} / {}", pol.mode, pol.egress_mode),
            );
        }
        if let Some(ref ch) = bundle.receipt_chain {
            theme.kv(
                "Receipt Chain",
                &format!(
                    "{} ({} records, {} chained)",
                    if ch.valid { "VALID" } else { "TAMPERED" },
                    ch.total_records,
                    ch.chained_records
                ),
            );
        }
        if let Some(ref mcp) = bundle.mcp_audit {
            theme.kv(
                "MCP Audit",
                &format!(
                    "risk {}/100 ({} findings)",
                    mcp.risk_score,
                    mcp.findings.len()
                ),
            );
        }
    }

    Ok(())
}

/// Strictly escapes HTML special characters so untrusted receipt/policy fields can never inject markup.
#[must_use]
pub fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Renders a single-file, zero-JavaScript, Dark/Light HTML+SVG Policy & Cryptographic Audit Report.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn render_zero_js_html_report(bundle: &ReportBundle) -> String {
    let mut html = String::with_capacity(16_384);
    let title = html_escape(&bundle.title);

    let _ = writeln!(html, "<!DOCTYPE html>");
    let _ = writeln!(html, "<html lang=\"en\">");
    let _ = writeln!(html, "<head>");
    let _ = writeln!(html, "<meta charset=\"utf-8\">");
    let _ = writeln!(
        html,
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
    );
    let _ = writeln!(
        html,
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; script-src 'none'; style-src 'unsafe-inline'; img-src data:;\">"
    );
    let _ = writeln!(html, "<title>{title}</title>");
    html.push_str(REPORT_CSS);
    let _ = writeln!(html, "</head>");
    let _ = writeln!(html, "<body>");
    // Pure-CSS zero-JS theme switcher checkbox!
    let _ = writeln!(
        html,
        "<input type=\"checkbox\" id=\"caplock-theme-toggle\" class=\"theme-toggle-input\" aria-label=\"Toggle Light/Dark theme\">"
    );
    let _ = writeln!(html, "<div class=\"page\">");
    let _ = writeln!(html, "<header class=\"topbar\">");
    let _ = writeln!(html, "<div class=\"brand\">");
    let _ = writeln!(
        html,
        "<svg width=\"32\" height=\"32\" viewBox=\"0 0 32 32\" aria-hidden=\"true\"><rect x=\"2\" y=\"2\" width=\"28\" height=\"28\" rx=\"7\" fill=\"none\" stroke=\"#00E5FF\" stroke-width=\"2\"/><path d=\"M16 7 L23 11 V17 C23 21.5 19.8 24.4 16 26 C12.2 24.4 9 21.5 9 17 V11 Z\" fill=\"rgba(0,229,255,0.16)\" stroke=\"#00E5FF\" stroke-width=\"1.8\"/><circle cx=\"16\" cy=\"16\" r=\"2.6\" fill=\"#10B981\"/></svg>"
    );
    let _ = writeln!(
        html,
        "<div><h1>{title}</h1><p class=\"subtitle\">Zero-JS Self-Contained Cryptographic Audit Report (CAPLOCK v{} | Apache-2.0)</p></div>",
        env!("CARGO_PKG_VERSION")
    );
    let _ = writeln!(html, "</div>");
    let _ = writeln!(
        html,
        "<label for=\"caplock-theme-toggle\" class=\"theme-btn\">Toggle Light / Dark</label>"
    );
    let _ = writeln!(html, "</header>");

    // Section 1: Policy-as-Code Posture
    if let Some(ref pol) = bundle.policy_summary {
        let _ = writeln!(html, "<section class=\"card\">");
        let _ = writeln!(html, "<h2>Declarative Policy-as-Code Posture</h2>");
        if let Some(ref p) = bundle.policy_path {
            let _ = writeln!(
                html,
                "<p class=\"mono muted\">Source: {} | Digest: <code>{}</code></p>",
                html_escape(p),
                html_escape(&pol.policy_digest)
            );
        }
        let _ = writeln!(html, "<div class=\"grid\">");
        push_stat_card(&mut html, "Proxy Mode", &pol.mode.to_uppercase(), "accent");
        push_stat_card(&mut html, "Egress Mode", &pol.egress_mode, "accent");
        push_stat_card(
            &mut html,
            "Cloud IMDS Shield",
            if pol.block_imds_ipv4 && pol.block_imds_ipv6 {
                "IPv4 + IPv6 BLOCKED"
            } else {
                "PARTIAL"
            },
            if pol.block_imds_ipv4 && pol.block_imds_ipv6 {
                "pass"
            } else {
                "warn"
            },
        );
        push_stat_card(
            &mut html,
            "RFC1918 / ULA / CGNAT",
            if pol.block_private_rfc1918 {
                "BLOCKED"
            } else {
                "PERMITTED"
            },
            if pol.block_private_rfc1918 {
                "pass"
            } else {
                "warn"
            },
        );
        push_stat_card(
            &mut html,
            "Taint Rules / C7 Wasm",
            &format!(
                "{} rules / {} decl ({} Wasm)",
                pol.custom_rules_count, pol.custom_declassifiers_count, pol.c7_wasm_loaded_count
            ),
            "accent",
        );
        push_stat_card(
            &mut html,
            "Audit Durability",
            if pol.fail_closed_on_receipt_error {
                "FAIL-CLOSED (503)"
            } else {
                "METRICS ALERT"
            },
            if pol.fail_closed_on_receipt_error {
                "pass"
            } else {
                "warn"
            },
        );
        let _ = writeln!(html, "</div>");
        if !pol.allow_domains.is_empty() {
            let escaped: Vec<String> = pol
                .allow_domains
                .iter()
                .map(|d| format!("<code>{}</code>", html_escape(d)))
                .collect();
            let _ = writeln!(
                html,
                "<p class=\"muted\">Egress Allowlisted Domains: {}</p>",
                escaped.join(" ")
            );
        }
        let _ = writeln!(html, "</section>");
    }

    // Section 2: Receipt Chain Verification & SVG Distribution Charts
    if bundle.receipt_chain.is_some() || !bundle.receipts.is_empty() {
        let _ = writeln!(html, "<section class=\"card\">");
        let _ = writeln!(
            html,
            "<h2>Tamper-Evident ActionReceipt/v1 Audit Ledger</h2>"
        );
        if let Some(ref chain) = bundle.receipt_chain {
            let badge_cls = if chain.valid {
                "badge-pass"
            } else {
                "badge-deny"
            };
            let badge_txt = if chain.valid {
                "CRYPTOGRAPHIC CHAIN VALID"
            } else {
                "CHAIN TAMPER DETECTED"
            };
            let _ = writeln!(
                html,
                "<p><span class=\"badge {badge_cls}\">{badge_txt}</span> Records: <strong>{}</strong> | Chained: <strong>{}</strong> | Verify Time: <strong>{:.2} ms</strong></p>",
                chain.total_records, chain.chained_records, chain.elapsed_ms
            );
            if let Some(ref tail) = chain.tail_digest {
                let _ = writeln!(
                    html,
                    "<p class=\"mono muted\">BLAKE3 Tail Digest: <code>{}</code></p>",
                    html_escape(tail)
                );
            }
            if let Some(ref fail) = chain.failure {
                let _ = writeln!(
                    html,
                    "<div class=\"alert\">Line {}: {} ({})</div>",
                    fail.line_number,
                    html_escape(&fail.detail),
                    html_escape(&format!("{:?}", fail.kind))
                );
            }
        }

        if !bundle.receipts.is_empty() {
            let allow_cnt = bundle
                .receipts
                .iter()
                .filter(|r| r.decision == ReceiptDecision::Allow)
                .count();
            let deny_cnt = bundle
                .receipts
                .iter()
                .filter(|r| r.decision == ReceiptDecision::Deny)
                .count();
            let shadow_cnt = bundle
                .receipts
                .iter()
                .filter(|r| r.decision == ReceiptDecision::ShadowFinding)
                .count();

            render_decision_svg(&mut html, allow_cnt, deny_cnt, shadow_cnt);
            render_latency_svg(&mut html, &bundle.receipts);

            let _ = writeln!(html, "<div class=\"table-wrap\"><table>");
            let _ = writeln!(
                html,
                "<thead><tr><th>Seq</th><th>Decision</th><th>Reason</th><th>Route</th><th>Target</th><th>Taint (C,I)</th><th>Latency</th></tr></thead><tbody>"
            );
            for r in &bundle.receipts {
                let (dec_str, dec_cls) = match r.decision {
                    ReceiptDecision::Allow => ("ALLOW", "badge-pass"),
                    ReceiptDecision::Deny => ("DENY", "badge-deny"),
                    ReceiptDecision::ShadowFinding => ("SHADOW", "badge-warn"),
                };
                let seq_str = r
                    .chain_seq
                    .map_or_else(|| "-".to_string(), |s| s.to_string());
                let _ = writeln!(
                    html,
                    "<tr><td class=\"mono\">{seq_str}</td><td><span class=\"badge {dec_cls}\">{dec_str}</span></td><td class=\"mono\">{}</td><td>{}</td><td class=\"mono\">{}</td><td class=\"mono\">0x{:08x}, 0x{:04x}</td><td class=\"mono\">{} us</td></tr>",
                    html_escape(&r.reason_code),
                    html_escape(&r.route_kind),
                    html_escape(&r.target_uri),
                    r.taint_c,
                    r.taint_i,
                    r.decision_latency_us
                );
            }
            let _ = writeln!(html, "</tbody></table></div>");
        }
        let _ = writeln!(html, "</section>");
    }

    // Section 3: MCP Security Audit Findings
    if let Some(ref mcp) = bundle.mcp_audit {
        let _ = writeln!(html, "<section class=\"card\">");
        let _ = writeln!(html, "<h2>MCP Configuration Security Audit</h2>");
        let badge_cls = if mcp.passed {
            "badge-pass"
        } else {
            "badge-deny"
        };
        let _ = writeln!(
            html,
            "<p><span class=\"badge {badge_cls}\">RISK SCORE {}/100</span> Endpoint: <code>{}</code> | Findings: <strong>{}</strong></p>",
            mcp.risk_score,
            html_escape(&mcp.endpoint),
            mcp.findings.len()
        );
        if !mcp.findings.is_empty() {
            let _ = writeln!(html, "<div class=\"table-wrap\"><table>");
            let _ = writeln!(
                html,
                "<thead><tr><th>Severity</th><th>Rule / CWE</th><th>Kind</th><th>Subject</th><th>Detail</th></tr></thead><tbody>"
            );
            for f in &mcp.findings {
                let sev_cls = match f.severity {
                    caplock_proxy::AuditSeverity::Critical => "badge-deny",
                    caplock_proxy::AuditSeverity::High => "badge-warn",
                    _ => "badge-info",
                };
                let _ = writeln!(
                    html,
                    "<tr><td><span class=\"badge {sev_cls}\">{:?}</span></td><td class=\"mono\">{} / {}</td><td class=\"mono\">{:?}</td><td class=\"mono\">{}</td><td>{}</td></tr>",
                    f.severity,
                    html_escape(f.rule_id.as_deref().unwrap_or("-")),
                    html_escape(f.cwe_id.as_deref().unwrap_or("-")),
                    f.kind,
                    html_escape(f.subject.as_deref().unwrap_or("-")),
                    html_escape(&f.detail)
                );
            }
            let _ = writeln!(html, "</tbody></table></div>");
        }
        let _ = writeln!(html, "</section>");
    }

    let _ = writeln!(
        html,
        "<footer class=\"footer\">Generated offline by CAPLOCK v{} (Zero JavaScript, Zero External Assets, Strict CSP)</footer>",
        env!("CARGO_PKG_VERSION")
    );
    let _ = writeln!(html, "</div></body></html>");
    html
}

fn push_stat_card(html: &mut String, label: &str, value: &str, tone: &str) {
    let _ = writeln!(
        html,
        "<div class=\"stat stat-{tone}\"><div class=\"stat-label\">{}</div><div class=\"stat-value\">{}</div></div>",
        html_escape(label),
        html_escape(value)
    );
}

#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
fn render_decision_svg(html: &mut String, allow: usize, deny: usize, shadow: usize) {
    let total = (allow + deny + shadow).max(1) as f64;
    let bar_w = 560.0_f64;
    let w_allow = ((allow as f64 / total) * bar_w).round() as u32;
    let w_deny = ((deny as f64 / total) * bar_w).round() as u32;
    let w_shadow = (bar_w as u32).saturating_sub(w_allow.saturating_add(w_deny));

    let _ = writeln!(html, "<div class=\"svg-box\">");
    let _ = writeln!(
        html,
        "<svg viewBox=\"0 0 600 72\" width=\"100%\" role=\"img\" aria-label=\"Receipt Decision Distribution\">"
    );
    let _ = writeln!(
        html,
        "<text x=\"20\" y=\"18\" fill=\"currentColor\" font-size=\"12\" font-weight=\"600\">Decision Breakdown: ALLOW={allow} | DENY={deny} | SHADOW={shadow}</text>"
    );
    let _ = writeln!(
        html,
        "<rect x=\"20\" y=\"28\" width=\"{w_allow}\" height=\"22\" rx=\"3\" fill=\"#10B981\"/>"
    );
    let _ = writeln!(
        html,
        "<rect x=\"{}\" y=\"28\" width=\"{w_deny}\" height=\"22\" fill=\"#F43F5E\"/>",
        20 + w_allow
    );
    let _ = writeln!(
        html,
        "<rect x=\"{}\" y=\"28\" width=\"{w_shadow}\" height=\"22\" rx=\"3\" fill=\"#F59E0B\"/>",
        20 + w_allow + w_deny
    );
    let _ = writeln!(html, "</svg></div>");
}

#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
fn render_latency_svg(html: &mut String, receipts: &[ActionReceiptV1]) {
    let labels = ["<=50us", "<=250us", "<=1ms", "<=5ms", ">5ms"];
    let mut buckets = [0_usize; 5];
    for r in receipts {
        let idx = if r.decision_latency_us <= 50 {
            0
        } else if r.decision_latency_us <= 250 {
            1
        } else if r.decision_latency_us <= 1_000 {
            2
        } else if r.decision_latency_us <= 5_000 {
            3
        } else {
            4
        };
        buckets[idx] += 1;
    }
    let max_cnt = buckets.iter().copied().max().unwrap_or(1).max(1) as f64;
    let _ = writeln!(html, "<div class=\"svg-box\">");
    let _ = writeln!(
        html,
        "<svg viewBox=\"0 0 600 130\" width=\"100%\" role=\"img\" aria-label=\"PDP Latency Histogram\">"
    );
    let _ = writeln!(
        html,
        "<text x=\"20\" y=\"18\" fill=\"currentColor\" font-size=\"12\" font-weight=\"600\">Enforcement Decision Latency Histogram (microseconds)</text>"
    );
    for (idx, (&cnt, &lbl)) in buckets.iter().zip(labels.iter()).enumerate() {
        let x = 24 + (idx as u32) * 112;
        let h = ((cnt as f64 / max_cnt) * 66.0).round() as u32;
        let y = 98_u32.saturating_sub(h);
        let _ = writeln!(
            html,
            "<rect x=\"{x}\" y=\"{y}\" width=\"84\" height=\"{h}\" rx=\"4\" fill=\"#00E5FF\" fill-opacity=\"0.85\"/>"
        );
        let _ = writeln!(
            html,
            "<text x=\"{}\" y=\"{}\" text-anchor=\"middle\" fill=\"currentColor\" font-size=\"11\">{cnt}</text>",
            x + 42,
            y.saturating_sub(4).max(28)
        );
        let _ = writeln!(
            html,
            "<text x=\"{}\" y=\"116\" text-anchor=\"middle\" fill=\"currentColor\" font-size=\"11\">{lbl}</text>",
            x + 42
        );
    }
    let _ = writeln!(html, "</svg></div>");
}

const REPORT_CSS: &str = r"<style>
:root {
  --bg: #0b0f19;
  --surface: #111827;
  --border: #1e293b;
  --text: #f8fafc;
  --muted: #94a3b8;
  --accent: #00e5ff;
  --pass: #10b981;
  --deny: #f43f5e;
  --warn: #f59e0b;
}
@media (prefers-color-scheme: light) {
  :root {
    --bg: #f8fafc;
    --surface: #ffffff;
    --border: #e2e8f0;
    --text: #0f172a;
    --muted: #475569;
    --accent: #0284c7;
  }
}
.theme-toggle-input { position: absolute; opacity: 0; pointer-events: none; }
.theme-toggle-input:checked ~ .page {
  --bg: #f8fafc;
  --surface: #ffffff;
  --border: #e2e8f0;
  --text: #0f172a;
  --muted: #475569;
  --accent: #0284c7;
}
@media (prefers-color-scheme: light) {
  .theme-toggle-input:checked ~ .page {
    --bg: #0b0f19;
    --surface: #111827;
    --border: #1e293b;
    --text: #f8fafc;
    --muted: #94a3b8;
    --accent: #00e5ff;
  }
}
* { box-sizing: border-box; }
body { margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif; }
.page { min-height: 100vh; background: var(--bg); color: var(--text); padding: 24px; }
.topbar { max-width: 1120px; margin: 0 auto 20px; display: flex; justify-content: space-between; align-items: center; gap: 16px; border-bottom: 1px solid var(--border); padding-bottom: 16px; }
.brand { display: flex; align-items: center; gap: 12px; }
.brand h1 { margin: 0; font-size: 1.3rem; }
.subtitle { margin: 2px 0 0; font-size: 0.85rem; color: var(--muted); }
.theme-btn { cursor: pointer; padding: 8px 14px; border: 1px solid var(--border); border-radius: 8px; background: var(--surface); color: var(--text); font-size: 0.82rem; font-weight: 600; }
.card { max-width: 1120px; margin: 0 auto 20px; background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 20px; }
.card h2 { margin: 0 0 12px; font-size: 1.08rem; color: var(--accent); }
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin: 14px 0; }
.stat { border: 1px solid var(--border); border-radius: 8px; padding: 12px; }
.stat-label { font-size: 0.75rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }
.stat-value { margin-top: 6px; font-size: 0.98rem; font-weight: 700; }
.stat-pass .stat-value { color: var(--pass); }
.stat-warn .stat-value { color: var(--warn); }
.stat-accent .stat-value { color: var(--accent); }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.82rem; }
.muted { color: var(--muted); }
code { background: rgba(148,163,184,0.14); padding: 2px 6px; border-radius: 4px; font-size: 0.82rem; }
.badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.75rem; font-weight: 700; }
.badge-pass { background: rgba(16,185,129,0.2); color: var(--pass); }
.badge-deny { background: rgba(244,63,94,0.2); color: var(--deny); }
.badge-warn { background: rgba(245,158,11,0.2); color: var(--warn); }
.badge-info { background: rgba(0,229,255,0.2); color: var(--accent); }
.alert { padding: 10px 14px; border-radius: 8px; background: rgba(244,63,94,0.16); border: 1px solid var(--deny); margin: 10px 0; }
.svg-box { margin: 12px 0; padding: 10px; border: 1px solid var(--border); border-radius: 8px; }
.table-wrap { overflow-x: auto; margin-top: 12px; }
table { width: 100%; border-collapse: collapse; font-size: 0.84rem; }
th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); }
th { color: var(--muted); font-weight: 600; }
.footer { max-width: 1120px; margin: 20px auto 0; text-align: center; font-size: 0.8rem; color: var(--muted); }
</style>
";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_report_is_strictly_zero_js_and_escapes_untrusted_markup() {
        let bundle = ReportBundle {
            title: "Audit <script>alert(1)</script>".to_string(),
            policy_path: Some("caplock.toml".to_string()),
            policy_summary: Some(PolicyReportSummary {
                policy_digest: "blake3:0000".to_string(),
                mode: "enforce".to_string(),
                egress_mode: "strict_allowlist".to_string(),
                block_imds_ipv4: true,
                block_imds_ipv6: true,
                block_private_rfc1918: true,
                allow_domains: vec!["api.openai.com".to_string()],
                custom_rules_count: 2,
                custom_declassifiers_count: 1,
                c7_wasm_loaded_count: 1,
                canaries_count: 1,
                velocity_enabled: true,
                fail_closed_on_receipt_error: true,
            }),
            ..ReportBundle::default()
        };
        let html = render_zero_js_html_report(&bundle);
        assert!(
            !html.contains("<script"),
            "HTML report MUST contain zero <script> tags!"
        );
        assert!(!html.contains("onerror="));
        assert!(!html.contains("onclick="));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("Content-Security-Policy"));
        assert!(html.contains("<svg "));
    }
}
