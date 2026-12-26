//! `caplock policy validate` — Offline validation of declarative `caplock.toml` policies
//! and optional `IntentSeal/v1` (`CAPLOCK_POLICY_UPDATE`) signature verification.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context as _, Result};
use caplock_proxy::{
    parse_and_compile_policy_toml, verify_policy_intent_seal, DEFAULT_PROXY_SPIFFE_ID,
};
use intentseal_verify::IntentSealV1;
use serde::Serialize;

use crate::cli::{PolicyCommand, PolicyValidateArgs};
use crate::crypto::load_pubkey_32;
use crate::theme::Theme;

#[derive(Debug, Serialize)]
#[allow(clippy::struct_excessive_bools)]
struct PolicyValidateOutput {
    valid: bool,
    path: String,
    policy_digest: String,
    mode: Option<String>,
    proxy_spiffe_id: Option<String>,
    tenant_id: Option<u16>,
    custom_rules_count: usize,
    custom_declassifiers_count: usize,
    canaries_count: usize,
    model_pricing_count: usize,
    velocity_enabled: bool,
    gossip_sync_enabled: bool,
    trusted_gossip_peers: usize,
    seal_verified: bool,
    verified_seal_id: Option<String>,
}

/// Dispatches `caplock policy` subcommands.
///
/// # Errors
/// Returns an error if the policy file or optional `IntentSeal/v1` fails validation.
pub fn run(action: PolicyCommand, theme: Theme) -> Result<()> {
    match action {
        PolicyCommand::Validate(args) => run_validate(&args, theme),
    }
}

fn read_regular_file_to_string(path: &Path, label: &str) -> Result<String> {
    let meta = std::fs::metadata(path)
        .with_context(|| format!("failed reading {label} `{}`", path.display()))?;
    if !meta.is_file() {
        bail!("{label} path `{}` must be a regular file", path.display());
    }
    std::fs::read_to_string(path)
        .with_context(|| format!("failed reading {label} `{}`", path.display()))
}

fn run_validate(args: &PolicyValidateArgs, theme: Theme) -> Result<()> {
    let raw_toml = read_regular_file_to_string(&args.policy, "policy file")?;

    let compiled = parse_and_compile_policy_toml(&raw_toml)
        .map_err(|e| anyhow::anyhow!("policy validation failed: {e}"))?;

    let mut seal_verified = false;
    let mut verified_seal_id = None;

    if let Some(ref seal_path) = args.seal {
        let seal_raw = read_regular_file_to_string(seal_path, "policy seal")?;
        let seal: IntentSealV1 = serde_json::from_str(&seal_raw)
            .with_context(|| format!("invalid IntentSeal/v1 JSON in `{}`", seal_path.display()))?;

        let pubkey = if let Some(ref spec) = args.pubkey {
            load_pubkey_32(spec).context("invalid --pubkey")?
        } else if let Some(pk) = compiled.reload_seal_pubkey {
            pk
        } else {
            bail!(
                "--seal requires --pubkey <64-hex|path> or `proxy.reload_seal_pubkey` in caplock.toml"
            );
        };

        let expected_spiffe = args
            .proxy_spiffe_id
            .as_deref()
            .or(compiled.proxy_spiffe_id.as_deref())
            .unwrap_or(DEFAULT_PROXY_SPIFFE_ID);
        let expected_origin = args
            .expected_origin
            .as_deref()
            .or(compiled.reload_relying_party_origin.as_deref());
        let now_sec = if args.skip_expiry {
            None
        } else {
            Some(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs()),
            )
        };

        let verified = verify_policy_intent_seal(
            &raw_toml,
            &seal,
            &pubkey,
            expected_spiffe,
            expected_origin,
            now_sec,
        )
        .map_err(|e| anyhow::anyhow!("policy IntentSeal/v1 verification failed: {e}"))?;

        seal_verified = true;
        verified_seal_id = Some(verified.seal_id);
    } else if args.pubkey.is_some() {
        bail!("--pubkey was supplied without --seal <path>");
    }

    let has_velocity_section = compiled.velocity_policy.is_some();
    let has_gossip_section = compiled.gossip_policy.is_some();
    let velocity_enabled = compiled.velocity_policy.as_ref().is_some_and(|v| v.enabled);
    let gossip_sync_enabled = compiled
        .gossip_policy
        .as_ref()
        .and_then(|g| g.enable_sync_endpoints)
        .unwrap_or(false);
    let trusted_gossip_peers = compiled
        .gossip_policy
        .as_ref()
        .map_or(0, |g| g.trusted_peer_pubkeys.len());

    let output = PolicyValidateOutput {
        valid: true,
        path: args.policy.display().to_string(),
        policy_digest: compiled.raw_digest,
        mode: compiled.mode.map(|m| m.as_str().to_string()),
        proxy_spiffe_id: compiled.proxy_spiffe_id,
        tenant_id: compiled.tenant_id,
        custom_rules_count: compiled.custom_rules_count,
        custom_declassifiers_count: compiled.custom_declassifiers_count,
        canaries_count: compiled.canaries.len(),
        model_pricing_count: compiled.model_pricing.len(),
        velocity_enabled,
        gossip_sync_enabled,
        trusted_gossip_peers,
        seal_verified,
        verified_seal_id,
    };

    if theme.json {
        theme.print_json(&output)?;
    } else {
        render_validate_summary(&output, has_velocity_section, has_gossip_section, theme);
    }

    Ok(())
}

fn render_validate_summary(
    output: &PolicyValidateOutput,
    has_velocity_section: bool,
    has_gossip_section: bool,
    theme: Theme,
) {
    theme.banner(
        "POLICY-AS-CODE VALIDATOR",
        "Declarative caplock.toml schema, SSRF, taint lattice & IntentSeal/v1 check",
    );
    theme.pass(&format!("Policy `{}` is valid", output.path));
    theme.kv_cyan("Policy Digest", &output.policy_digest);
    if let Some(ref mode) = output.mode {
        theme.kv("Proxy Mode", mode);
    }
    if let Some(ref spiffe) = output.proxy_spiffe_id {
        theme.kv_cyan("Proxy SPIFFE ID", spiffe);
    }
    theme.kv("Taint Rules", &output.custom_rules_count.to_string());
    theme.kv(
        "Declassifiers",
        &output.custom_declassifiers_count.to_string(),
    );
    theme.kv("CHeaT Canaries", &output.canaries_count.to_string());
    theme.kv("Model Schedules", &output.model_pricing_count.to_string());
    if has_velocity_section {
        theme.kv(
            "Velocity Limiter",
            if output.velocity_enabled {
                "enabled"
            } else {
                "disabled"
            },
        );
    }
    if has_gossip_section {
        theme.kv(
            "Gossip Sync",
            &format!(
                "{} ({} trusted peer{})",
                if output.gossip_sync_enabled {
                    "enabled"
                } else {
                    "disabled"
                },
                output.trusted_gossip_peers,
                if output.trusted_gossip_peers == 1 {
                    ""
                } else {
                    "s"
                }
            ),
        );
    }
    if output.seal_verified {
        theme.pass(&format!(
            "IntentSeal/v1 CAPLOCK_POLICY_UPDATE verified (seal_id={})",
            output.verified_seal_id.as_deref().unwrap_or("unknown")
        ));
    }
}
