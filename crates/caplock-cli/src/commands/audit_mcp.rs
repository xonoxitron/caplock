//! `caplock audit-mcp` - Live & offline MCP security auditor for 2027 exploit classes.

use std::fs;
use std::path::Path;

use anyhow::{anyhow, bail, Context as _, Result};
use caplock_proxy::{
    analyze_oauth_metadata, audit_mcp_endpoint, looks_like_static_secret, AuditSeverity,
    McpAuditFinding, McpAuditReport, McpFindingKind, McpSecurityAuditor,
};
use caplock_token::McpManifestPinRegistry;
use serde::Serialize;
use serde_json::Value;

use crate::cli::AuditMcpArgs;
use crate::crypto::load_verified_trust_bundle;
use crate::theme::{AlreadyReportedError, Theme};

/// Audits a live MCP HTTP endpoint (`--url`) or local MCP config/manifest file (`--config`).
///
/// Exits `0` after printing the structured audit report unless `--fail-on-findings` is set and
/// `HIGH` or `CRITICAL` vulnerabilities are found.
///
/// # Errors
/// Returns an error on I/O, network probe, bundle verification, or `--fail-on-findings` failure.
pub async fn run(args: AuditMcpArgs, theme: Theme) -> Result<()> {
    if args.bundle.is_none() && args.bundle_pubkey.is_some() {
        bail!("fail-closed: --bundle-pubkey was supplied without --bundle <path>");
    }
    let pin_registry: Option<McpManifestPinRegistry> = if let Some(ref bundle_path) = args.bundle {
        let pk_spec = args.bundle_pubkey.as_deref().ok_or_else(|| {
            anyhow!("--bundle requires --bundle-pubkey <64-hex|path> for strict DSSE verification")
        })?;
        let verified = load_verified_trust_bundle(bundle_path, pk_spec)?;
        Some(verified.to_mcp_pin_registry())
    } else {
        None
    };

    let report = if let Some(ref url) = args.url {
        audit_mcp_endpoint(url, args.server_uri.as_deref(), pin_registry.as_ref())
            .await
            .map_err(|e| anyhow!("live MCP audit failed: {e}"))?
    } else if let Some(ref cfg_path) = args.config {
        audit_config_file(cfg_path, pin_registry.as_ref())?
    } else {
        bail!("provide either --url <url> or --config <path>");
    };

    let gate_failed = args.fail_on_findings && !report.passed;
    let gate_error = if gate_failed {
        Some(format!(
            "MCP security audit failed (risk_score={}/100, {} finding(s))",
            report.risk_score,
            report.findings.len()
        ))
    } else {
        None
    };

    if theme.json {
        #[derive(Serialize)]
        struct AuditOut<'a> {
            ok: bool,
            #[serde(skip_serializing_if = "Option::is_none")]
            error: Option<String>,
            critical_count: usize,
            high_count: usize,
            medium_count: usize,
            info_count: usize,
            report: &'a McpAuditReport,
        }
        let critical_count = count_severity(&report, AuditSeverity::Critical);
        let high_count = count_severity(&report, AuditSeverity::High);
        let medium_count = count_severity(&report, AuditSeverity::Medium);
        let info_count = count_severity(&report, AuditSeverity::Info);
        theme.print_json(&AuditOut {
            ok: !gate_failed,
            error: gate_error.clone(),
            critical_count,
            high_count,
            medium_count,
            info_count,
            report: &report,
        })?;
    } else {
        render_report(&report, theme);
    }

    if gate_failed {
        if theme.json {
            return Err(anyhow::Error::new(AlreadyReportedError));
        }
        bail!(
            "{}",
            gate_error.unwrap_or_else(|| "MCP security audit failed".to_string())
        );
    }
    Ok(())
}

/// Audits a local MCP client configuration (`mcpServers` / `servers`) or raw `tools/list` JSON.
///
/// Combines [`McpSecurityAuditor::audit_mcp_config_json`] with deep inspection of inline
/// `headers` static key leaks, unauthenticated remote endpoints, inline `oauth_metadata` DCR/PKCE,
/// and inline `tools` prompt-injection & Unicode TR39 traps.
pub(crate) fn audit_config_file(
    path: &Path,
    pin_registry: Option<&McpManifestPinRegistry>,
) -> Result<McpAuditReport> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("failed reading MCP config `{}`", path.display()))?;
    let json: Value = serde_json::from_str(&raw)
        .with_context(|| format!("invalid JSON in MCP config `{}`", path.display()))?;
    let label = path.display().to_string();
    audit_config_value(&label, &json, pin_registry)
}

/// Audits an in-memory MCP config JSON object (`mcpServers` / `servers`) or raw `tools/list` payload.
#[allow(clippy::too_many_lines)]
pub(crate) fn audit_config_value(
    label: &str,
    json: &Value,
    pin_registry: Option<&McpManifestPinRegistry>,
) -> Result<McpAuditReport> {
    if !json.is_object() {
        bail!("MCP config `{label}` must be a JSON object (`mcpServers` or `tools/list` payload)");
    }

    // Direct `tools/list` payload format (`{ "tools": [...] }` or `{ "result": { "tools": [...] } }`)
    if json.get("tools").is_some() || json.get("result").and_then(|r| r.get("tools")).is_some() {
        let payload = json.get("result").unwrap_or(json);
        return McpSecurityAuditor::analyze_tools_list_payload(label, payload, pin_registry, false)
            .map_err(|e| anyhow!("tools/list audit failed: {e}"));
    }

    let mut report = McpSecurityAuditor::audit_mcp_config_json(label, json, pin_registry);

    if let Some(servers) = json
        .get("mcpServers")
        .and_then(Value::as_object)
        .or_else(|| json.get("servers").and_then(Value::as_object))
    {
        let mut total_tools = 0_usize;
        for (name, cfg) in servers {
            // Check unauthenticated remote MCP endpoint declaration (40.55% live exposure class)
            if let Some(url) = cfg.get("url").and_then(Value::as_str) {
                let has_auth_header =
                    cfg.get("headers")
                        .and_then(Value::as_object)
                        .is_some_and(|h| {
                            h.iter().any(|(k, v)| {
                                (k.eq_ignore_ascii_case("authorization")
                                    || k.eq_ignore_ascii_case("x-api-key")
                                    || k.eq_ignore_ascii_case("x-caplock-token"))
                                    && v.as_str().is_some_and(|s| !s.trim().is_empty())
                            })
                        });
                let explicit_unauth = cfg
                    .get("auth")
                    .and_then(Value::as_str)
                    .is_some_and(|a| a.eq_ignore_ascii_case("none"));
                let url_lower = url.trim().to_ascii_lowercase();
                if explicit_unauth
                    || (!has_auth_header
                        && (url_lower.starts_with("http://") || url_lower.starts_with("https://")))
                {
                    report.auth_enforced = false;
                    report.findings.push(McpAuditFinding::new(
                        McpFindingKind::UnauthenticatedEndpoint,
                        AuditSeverity::Critical,
                        Some(name.clone()),
                        format!(
                            "Remote MCP server `{name}` ({url}) declares no authentication (40.55% zero-auth exposure)"
                        ),
                    ));
                }
            }

            // Check static API keys hardcoded inside `headers`
            if let Some(headers) = cfg.get("headers").and_then(Value::as_object) {
                for (hk, hv) in headers {
                    if let Some(val) = hv.as_str() {
                        if looks_like_static_secret(val) {
                            report.findings.push(McpAuditFinding::new(
                                McpFindingKind::UnauthenticatedEndpoint,
                                AuditSeverity::High,
                                Some(format!("{name}.headers.{hk}")),
                                format!(
                                    "Static API key hardcoded in MCP header `{hk}`; migrate to CAPLOCK keyless broker"
                                ),
                            ));
                        }
                    }
                }
            }

            // Check inline OAuth metadata for open DCR / missing PKCE S256
            if let Some(oauth_meta) = cfg
                .get("oauth_metadata")
                .or_else(|| cfg.get("oauthMetadata"))
            {
                let mut oauth_findings = analyze_oauth_metadata(oauth_meta);
                for f in &mut oauth_findings {
                    f.subject = Some(format!(
                        "{name} ({})",
                        f.subject.as_deref().unwrap_or("oauth")
                    ));
                }
                report.findings.extend(oauth_findings);
            }

            // Check inline `tools` or `tools_list` for prompt injections & Unicode TR39 traps
            let tools_payload = cfg
                .get("tools_list")
                .cloned()
                .or_else(|| cfg.get("tools").map(|t| serde_json::json!({ "tools": t })));
            if let Some(tp) = tools_payload {
                let server_uri = format!("mcp://{name}");
                let sub = McpSecurityAuditor::analyze_tools_list_payload(
                    &server_uri,
                    &tp,
                    pin_registry,
                    false,
                )
                .map_err(|e| anyhow!("failed analyzing tools for `{name}`: {e}"))?;
                total_tools = total_tools.saturating_add(sub.tool_count);
                for f in sub.findings {
                    // Avoid duplicate UnpinnedManifest already emitted per server by audit_mcp_config_json
                    if f.kind == McpFindingKind::UnpinnedManifest {
                        continue;
                    }
                    report.findings.push(f);
                }
            }
        }
        if total_tools > 0 {
            report.tool_count = total_tools;
        }
    }

    // Recompute aggregate risk score & pass flag deterministically
    let risk_score = report
        .findings
        .iter()
        .fold(0_u8, |acc, f| {
            let weight = match f.severity {
                AuditSeverity::Info => 5,
                AuditSeverity::Medium => 15,
                AuditSeverity::High => 25,
                AuditSeverity::Critical => 40,
            };
            acc.saturating_add(weight)
        })
        .min(100);
    report.risk_score = risk_score;
    report.passed = !report
        .findings
        .iter()
        .any(|f| matches!(f.severity, AuditSeverity::High | AuditSeverity::Critical));
    Ok(report)
}

fn count_severity(report: &McpAuditReport, sev: AuditSeverity) -> usize {
    report.findings.iter().filter(|f| f.severity == sev).count()
}

fn render_report(report: &McpAuditReport, theme: Theme) {
    theme.banner(
        "MCP SECURITY AUDITOR (2027 EXPLOIT MATRIX)",
        "Zero-auth endpoints · Open OAuth DCR · Prompt injections · Unicode TR39 · Static key leaks",
    );
    theme.kv_cyan("Target", &report.endpoint);
    theme.kv(
        "Auth Enforced",
        if report.auth_enforced {
            "yes"
        } else {
            "no (exposed)"
        },
    );
    theme.kv("Tools / Servers", &report.tool_count.to_string());
    if let Some(ref digest) = report.manifest_digest {
        theme.kv_cyan("Manifest Digest", digest);
    }

    let critical = count_severity(report, AuditSeverity::Critical);
    let high = count_severity(report, AuditSeverity::High);
    let medium = count_severity(report, AuditSeverity::Medium);
    let info = count_severity(report, AuditSeverity::Info);

    theme.kv(
        "Risk Score",
        &format!(
            "{}/100 (CRITICAL={}, HIGH={}, MEDIUM={}, INFO={})",
            report.risk_score, critical, high, medium, info
        ),
    );

    if report.findings.is_empty() {
        theme.pass("Zero MCP security findings detected.");
        return;
    }

    theme.section(
        "FINDINGS",
        &format!("{} Deterministic Security Findings", report.findings.len()),
    );
    for (idx, finding) in report.findings.iter().enumerate() {
        let subj = finding
            .subject
            .as_deref()
            .map_or_else(String::new, |s| format!(" [{s}]"));
        let msg = format!(
            "#{:<2} {:?}{} - {}",
            idx + 1,
            finding.kind,
            subj,
            finding.detail
        );
        match finding.severity {
            AuditSeverity::Critical => theme.block("CRIT", &msg),
            AuditSeverity::High => theme.warn_line("HIGH", &msg),
            AuditSeverity::Medium => theme.warn_line("MED ", &msg),
            AuditSeverity::Info => theme.live("INFO", &msg),
        }
    }

    if report.passed {
        theme.footer("MCP AUDIT PASSED - Zero HIGH/CRITICAL exposures detected");
    } else {
        theme.footer(&format!(
            "MCP AUDIT COMPLETE - Risk {}/100 ({} findings). Wrap behind `caplock wrap --enforce` + BuildTrustBundle/v1 pinning.",
            report.risk_score,
            report.findings.len()
        ));
    }
}
