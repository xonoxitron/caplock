//! `caplock init` - Zero-friction declarative `caplock.toml` policy preset generator.

use std::path::Path;

use anyhow::{bail, Context as _, Result};
use caplock_proxy::parse_and_compile_policy_toml;
use serde::Serialize;

use crate::cli::{InitArgs, InitPresetArg};
use crate::theme::Theme;

/// Canonical preset template for `ai-agent` (autonomous coding & tool-using AI agents).
pub const PRESET_AI_AGENT: &str = r#"# CAPLOCK v0.5.0 Policy-as-Code - Preset: ai-agent
# Validate: caplock policy validate caplock.toml
# Run:      caplock wrap --enforce --policy caplock.toml --listen 127.0.0.1:8787

schema = "caplock.policy/v1"

[proxy]
mode = "enforce"
proxy_spiffe_id = "spiffe://caplock.local/ns/agents/sa/ai-agent-proxy"
tenant_id = 1
kill_prefix_bits = 48
canonicalize_llm_tool_ipc = true
require_signed_reload = true
fail_closed_on_receipt_error = true

[egress]
mode = "strict_allowlist"
block_imds_ipv4 = ["169.254.169.254/32", "169.254.170.2/32"]
block_imds_ipv6 = ["fd00:ec2::254/128"]
block_private_rfc1918_from_agents = true
allow_domains = [
    "api.openai.com",
    "api.anthropic.com",
    "api.github.com",
]

[lease]
tier0_max_stale_ms = 2000
tier1_max_stale_ms = 10000
tier2_max_stale_ms = 60000

[spend]
default_max_spend_usd = 15.0
default_max_requests = 300
default_max_tokens = 1500000

[spend.models."claude-sonnet-4.5"]
input_microusd_per_1k = 3000
output_microusd_per_1k = 15000

[spend.models."gpt-5"]
input_microusd_per_1k = 5000
output_microusd_per_1k = 15000

[upstreams]
mcp_upstream = "http://127.0.0.1:9001"
llm_upstream = "https://api.openai.com"
api_upstream = "http://127.0.0.1:9002"
allow_forward_proxy = false

[taint]
include_secure_defaults = true

[[taint.rules]]
tool_pattern = "shell:*"
sink_class = "Tier0Critical"
max_allowed_taint_c = "0x00000000"
required_min_integrity = "Root"
requires_ebdp = true
max_calls_per_session = 10
max_payload_bytes = 4096

[[taint.rules]]
tool_pattern = "mcp://github-readonly/*"
sink_class = "ReadOnlyInternal"
max_allowed_taint_c = "0x00000000"
required_min_integrity = "Untrusted"
requires_ebdp = false
max_calls_per_session = 200
max_payload_bytes = 8192

[[cheat.canaries]]
label = "ai-agent-honeytoken-aws"
kind = "AwsAccessKey"
tenant_id = 1
bound_epoch_prefix = "0001000000000000"
revoke_prefix_bit_len = 48

[velocity]
enabled = true
agent_max_requests_per_sec = 20
agent_burst_requests = 40
agent_max_spend_usd_per_sec = 0.50
agent_burst_spend_usd = 2.50
tenant_max_requests_per_sec = 200
tenant_burst_requests = 400
"#;

/// Canonical preset template for `mcp-host` (hardened MCP gateway with manifest pinning & C7 split).
pub const PRESET_MCP_HOST: &str = r#"# CAPLOCK v0.5.0 Policy-as-Code - Preset: mcp-host
# Validate: caplock policy validate caplock.toml --bundle <bundle.dsse.json> --bundle-pubkey <64-hex>
# Run:      caplock wrap --enforce --policy caplock.toml --listen 127.0.0.1:8787

schema = "caplock.policy/v1"

[proxy]
mode = "enforce"
proxy_spiffe_id = "spiffe://caplock.local/ns/mcp/sa/mcp-gateway-proxy"
tenant_id = 1
kill_prefix_bits = 48
canonicalize_llm_tool_ipc = true
require_signed_reload = true
fail_closed_on_receipt_error = true

[egress]
mode = "strict_allowlist"
block_imds_ipv4 = ["169.254.169.254/32", "169.254.170.2/32"]
block_imds_ipv6 = ["fd00:ec2::254/128"]
block_private_rfc1918_from_agents = true
allow_domains = ["127.0.0.1"]

[lease]
tier0_max_stale_ms = 2000
tier1_max_stale_ms = 10000
tier2_max_stale_ms = 60000

[spend]
default_max_spend_usd = 25.0
default_max_requests = 500

[upstreams]
mcp_upstream = "http://127.0.0.1:9001"
allow_forward_proxy = false

[upstreams.mcp_routes]
"mcp://github-readonly" = "http://127.0.0.1:9001/mcp"
"mcp://boresight" = "http://127.0.0.1:8000/api/mcp"

[taint]
include_secure_defaults = true

[[taint.rules]]
tool_pattern = "mcp://github-readonly/*"
sink_class = "ReadOnlyInternal"
max_allowed_taint_c = "0x00000000"
required_min_integrity = "Untrusted"
requires_ebdp = false
max_calls_per_session = 250
max_payload_bytes = 8192

[[taint.rules]]
tool_pattern = "mcp://boresight/*"
sink_class = "ReadOnlyInternal"
max_allowed_taint_c = "0x00000000"
required_min_integrity = "Untrusted"
requires_ebdp = false
max_calls_per_session = 250
max_payload_bytes = 8192

[[taint.rules]]
tool_pattern = "shell:*"
sink_class = "Tier0Critical"
max_allowed_taint_c = "0x00000000"
required_min_integrity = "Root"
requires_ebdp = true
max_calls_per_session = 5
max_payload_bytes = 2048

[[cheat.canaries]]
label = "mcp-dormant-param-tripwire"
kind = "McpDormantParam"
tenant_id = 1
bound_epoch_prefix = "0001000000000000"
revoke_prefix_bit_len = 48

[velocity]
enabled = true
agent_max_requests_per_sec = 30
agent_burst_requests = 60
tenant_max_requests_per_sec = 300
tenant_burst_requests = 600
"#;

/// Canonical preset template for `k8s-egress` (Kubernetes sidecar SSRF/IMDS & multi-sidecar gossip).
pub const PRESET_K8S_EGRESS: &str = r#"# CAPLOCK v0.5.0 Policy-as-Code - Preset: k8s-egress
# Validate: caplock policy validate caplock.toml
# Run:      caplock wrap --enforce --policy caplock.toml --listen 127.0.0.1:8787 --control-sock /run/caplock/control.sock

schema = "caplock.policy/v1"

[proxy]
mode = "enforce"
proxy_spiffe_id = "spiffe://cluster.local/ns/security/sa/caplock-sidecar"
tenant_id = 42
kill_prefix_bits = 48
canonicalize_llm_tool_ipc = true
require_signed_reload = true
reload_relying_party_origin = "https://caplock-pdp.security.svc.cluster.local"
fail_closed_on_receipt_error = true

[egress]
mode = "strict_allowlist"
block_imds_ipv4 = ["169.254.169.254/32", "169.254.170.2/32"]
block_imds_ipv6 = ["fd00:ec2::254/128"]
block_private_rfc1918_from_agents = true
allow_domains = [
    "api.openai.com",
    "api.anthropic.com",
]

[lease]
tier0_max_stale_ms = 2000
tier1_max_stale_ms = 10000
tier2_max_stale_ms = 60000

[spend]
default_max_spend_usd = 50.0
default_max_requests = 1000

[upstreams]
mcp_upstream = "http://127.0.0.1:9001"
llm_upstream = "https://api.openai.com"
api_upstream = "http://127.0.0.1:9002"
allow_forward_proxy = true
forward_allowlist = [
    "https://api.openai.com/v1",
    "https://api.anthropic.com/v1",
]

[taint]
include_secure_defaults = true

[[taint.rules]]
tool_pattern = "aws:iam:*"
sink_class = "Tier0Critical"
max_allowed_taint_c = "0x00000000"
required_min_integrity = "Root"
requires_ebdp = true
max_calls_per_session = 5
max_payload_bytes = 4096

[[taint.rules]]
tool_pattern = "shell:*"
sink_class = "Tier0Critical"
max_allowed_taint_c = "0x00000000"
required_min_integrity = "Root"
requires_ebdp = true
max_calls_per_session = 5
max_payload_bytes = 4096

[[cheat.canaries]]
label = "k8s-sidecar-bearer-canary"
kind = "BearerApiToken"
tenant_id = 42
bound_epoch_prefix = "002a000000000000"
revoke_prefix_bit_len = 48

[velocity]
enabled = true
agent_max_requests_per_sec = 50
agent_burst_requests = 100
agent_max_spend_usd_per_sec = 1.0
agent_burst_spend_usd = 5.0
tenant_max_requests_per_sec = 500
tenant_burst_requests = 1000
tenant_max_spend_usd_per_sec = 10.0
tenant_burst_spend_usd = 25.0

[gossip]
enable_sync_endpoints = false
trusted_peer_pubkeys = []
peer_urls = []
"#;

/// Canonical preset template for `zero-trust-dev` (air-gapped local workstation & local LLM/MCP).
pub const PRESET_ZERO_TRUST_DEV: &str = r#"# CAPLOCK v0.5.0 Policy-as-Code - Preset: zero-trust-dev (Air-Gapped Local Dev)
# Validate: caplock policy validate caplock.toml
# Run:      caplock wrap --enforce --policy caplock.toml --listen 127.0.0.1:8787

schema = "caplock.policy/v1"

[proxy]
mode = "enforce"
proxy_spiffe_id = "spiffe://dev.local/ns/workstation/sa/caplock-proxy"
tenant_id = 1
kill_prefix_bits = 48
canonicalize_llm_tool_ipc = true
require_signed_reload = false
fail_closed_on_receipt_error = true

[egress]
mode = "airgapped_deny_all"
block_imds_ipv4 = ["169.254.169.254/32", "169.254.170.2/32"]
block_imds_ipv6 = ["fd00:ec2::254/128"]
block_private_rfc1918_from_agents = true
allow_domains = []

[lease]
tier0_max_stale_ms = 2000
tier1_max_stale_ms = 10000
tier2_max_stale_ms = 60000

[spend]
default_max_spend_usd = 5.0
default_max_requests = 200

[upstreams]
mcp_upstream = "http://127.0.0.1:9001"
llm_upstream = "http://127.0.0.1:8080"
api_upstream = "http://127.0.0.1:9002"
allow_forward_proxy = false

[taint]
include_secure_defaults = true

[[taint.rules]]
tool_pattern = "shell:*"
sink_class = "Tier0Critical"
max_allowed_taint_c = "0x00000000"
required_min_integrity = "Root"
requires_ebdp = true
max_calls_per_session = 10
max_payload_bytes = 4096

[velocity]
enabled = true
agent_max_requests_per_sec = 25
agent_burst_requests = 50
"#;

/// Returns the canonical TOML starter policy for `preset`.
#[must_use]
pub const fn render_preset_toml(preset: InitPresetArg) -> &'static str {
    match preset {
        InitPresetArg::AiAgent => PRESET_AI_AGENT,
        InitPresetArg::McpHost => PRESET_MCP_HOST,
        InitPresetArg::K8sEgress => PRESET_K8S_EGRESS,
        InitPresetArg::ZeroTrustDev => PRESET_ZERO_TRUST_DEV,
    }
}

/// Returns the canonical slug string for `preset`.
#[must_use]
pub const fn preset_slug(preset: InitPresetArg) -> &'static str {
    match preset {
        InitPresetArg::AiAgent => "ai-agent",
        InitPresetArg::McpHost => "mcp-host",
        InitPresetArg::K8sEgress => "k8s-egress",
        InitPresetArg::ZeroTrustDev => "zero-trust-dev",
    }
}

/// Parses a preset name or alias (`ai-agent`, `mcp-host`, `k8s-egress`, `zero-trust-dev`, etc.).
#[must_use]
pub fn parse_preset_name(raw: &str) -> Option<InitPresetArg> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ai-agent" | "ai_agent" | "coding-agent" => Some(InitPresetArg::AiAgent),
        "mcp-host" | "mcp_host" | "strict-mcp" => Some(InitPresetArg::McpHost),
        "k8s-egress" | "k8s_egress" | "enterprise-soc2" => Some(InitPresetArg::K8sEgress),
        "zero-trust-dev" | "zero_trust_dev" | "airgapped-llm" => Some(InitPresetArg::ZeroTrustDev),
        _ => None,
    }
}

#[derive(Debug, Serialize)]
struct InitOutput {
    ok: bool,
    preset: String,
    output_path: Option<String>,
    policy_digest: String,
    egress_mode: Option<String>,
    rules_count: usize,
    canaries_count: usize,
    velocity_enabled: bool,
    fail_closed_on_receipt_error: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    policy_toml: Option<String>,
}

/// Executes `caplock init --preset <preset> [--out <path>] [--force]`.
///
/// # Errors
/// Returns an error if the output path already exists without `--force`, if writing fails, or
/// if self-validation of the generated policy fails.
pub fn run(args: &InitArgs, theme: Theme) -> Result<()> {
    let raw_toml = render_preset_toml(args.preset);
    let compiled = parse_and_compile_policy_toml(raw_toml)
        .map_err(|e| anyhow::anyhow!("internal error: preset failed self-validation: {e}"))?;

    let output_path = if args.stdout {
        None
    } else {
        let target = args
            .out
            .as_deref()
            .unwrap_or_else(|| Path::new("caplock.toml"));
        if target.exists() && !args.force {
            bail!(
                "refusing to overwrite existing `{}` (pass `--force` to replace or `--stdout` to print)",
                target.display()
            );
        }
        if let Some(parent) = target.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("failed creating directory `{}`", parent.display()))?;
            }
        }
        std::fs::write(target, raw_toml)
            .with_context(|| format!("failed writing `{}`", target.display()))?;
        Some(target.display().to_string())
    };

    let egress_mode = compiled
        .egress_policy
        .as_ref()
        .map(|eg| eg.mode.as_str().to_string());
    let slug = preset_slug(args.preset).to_string();
    let out = InitOutput {
        ok: true,
        preset: slug.clone(),
        output_path: output_path.clone(),
        policy_digest: compiled.raw_digest.clone(),
        egress_mode: egress_mode.clone(),
        rules_count: compiled.custom_rules_count,
        canaries_count: compiled.canaries.len(),
        velocity_enabled: compiled.velocity_policy.as_ref().is_some_and(|v| v.enabled),
        fail_closed_on_receipt_error: compiled.fail_closed_on_receipt_error.unwrap_or(false),
        policy_toml: args.stdout.then(|| raw_toml.to_string()),
    };

    if theme.json {
        theme.print_json(&out)?;
    } else if args.stdout {
        print!("{raw_toml}");
    } else {
        let dest = output_path.as_deref().unwrap_or("caplock.toml");
        theme.banner(
            "POLICY-AS-CODE PRESET INITIALIZER",
            "Battle-tested fail-closed caplock.toml with IMDS/DNS-rebinding SSRF & FIDES taint guards",
        );
        theme.pass(&format!("Generated `{dest}` from preset `{slug}`"));
        theme.kv_cyan("Policy Digest", &out.policy_digest);
        if let Some(ref em) = egress_mode {
            theme.kv("Egress Mode", em);
        }
        theme.kv("Taint Rules", &out.rules_count.to_string());
        theme.kv("CHeaT Canaries", &out.canaries_count.to_string());
        theme.kv(
            "Fail-Closed Receipts",
            if out.fail_closed_on_receipt_error {
                "enabled"
            } else {
                "metrics-only"
            },
        );
        theme.kv("Next Step 1", &format!("caplock policy validate {dest}"));
        theme.kv(
            "Next Step 2",
            &format!("caplock wrap --enforce --policy {dest} --listen 127.0.0.1:8787"),
        );
        theme.footer("READY FOR ZERO-FRICTION ENFORCEMENT");
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_four_init_presets_compile_strictly_under_deny_unknown_fields() {
        for preset in [
            InitPresetArg::AiAgent,
            InitPresetArg::McpHost,
            InitPresetArg::K8sEgress,
            InitPresetArg::ZeroTrustDev,
        ] {
            let toml_text = render_preset_toml(preset);
            let compiled = parse_and_compile_policy_toml(toml_text)
                .expect("every init preset MUST compile strictly");
            assert!(compiled.egress_policy.is_some());
            assert_eq!(compiled.fail_closed_on_receipt_error, Some(true));
        }
    }
}
