//! `caplock policy validate` — Offline validation of declarative `caplock.toml` policies
//! and optional `IntentSeal/v1` (`CAPLOCK_POLICY_UPDATE`) signature verification.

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

fn run_validate(args: &PolicyValidateArgs, theme: Theme) -> Result<()> {
    let raw_toml = std::fs::read_to_string(&args.policy)
        .with_context(|| format!("failed reading policy file `{}`", args.policy.display()))?;

    let compiled = parse_and_compile_policy_toml(&raw_toml)
        .map_err(|e| anyhow::anyhow!("policy validation failed: {e}"))?;

    let mut seal_verified = false;
    let mut verified_seal_id = None;

    if let Some(ref seal_path) = args.seal {
        let seal_raw = std::fs::read_to_string(seal_path)
            .with_context(|| format!("failed reading policy seal `{}`", seal_path.display()))?;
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
        seal_verified,
        verified_seal_id,
    };

    if theme.json {
        theme.print_json(&output)?;
    } else {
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
        if output.seal_verified {
            theme.pass(&format!(
                "IntentSeal/v1 CAPLOCK_POLICY_UPDATE verified (seal_id={})",
                output.verified_seal_id.as_deref().unwrap_or("unknown")
            ));
        }
    }

    Ok(())
}
