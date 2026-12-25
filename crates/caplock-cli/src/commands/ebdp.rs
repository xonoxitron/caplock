//! `caplock ebdp mint|verify` — Single-use execution-bound `EBDP/v1` canonical call-hash permits.

use std::fs;
use std::path::Path;
use std::time::Instant;

use anyhow::{anyhow, Context as _, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use caplock_epoch::{format_epoch_prefix, parse_epoch_prefix_hex};
use caplock_taint::TaintLabel;
use caplock_token::{
    compute_ebdp_call_digest, sign_ebdp_permit, verify_ebdp_permit, EbdpCallBinding, EbdpPermit,
    EbdpReplayGuard, EbdpTaintState, EpochWatermark, EBDP_SCHEMA_V1,
};
use intentseal_verify::ed25519_verifying_key_from_seed;
use rand::rngs::OsRng;
use rand::RngCore as _;
use serde::Serialize;
use uuid::Uuid;

use crate::cli::{EbdpCommand, EbdpMintArgs, EbdpVerifyArgs};
use crate::crypto::{
    load_captoken_arg, load_json_arg, load_pubkey_32, load_seed_32, load_verified_trust_bundle,
    now_unix_sec, parse_taint_c, parse_taint_i, write_output_file,
};
use crate::theme::Theme;

/// Dispatches `caplock ebdp mint|verify`.
///
/// # Errors
/// Returns an error if permit minting or strict verification fails.
pub fn run(cmd: EbdpCommand, theme: Theme) -> Result<()> {
    match cmd {
        EbdpCommand::Mint(args) => run_mint(*args, theme),
        EbdpCommand::Verify(args) => run_verify(&args, theme),
    }
}

#[allow(clippy::too_many_lines)]
fn run_mint(args: EbdpMintArgs, theme: Theme) -> Result<()> {
    if args.bundle.is_none() && args.bundle_pubkey.is_some() {
        anyhow::bail!("fail-closed: --bundle-pubkey was supplied without --bundle <path>");
    }
    if args.ttl_sec == 0 {
        anyhow::bail!("--ttl-sec must be >= 1");
    }
    let pdp_seed = load_seed_32(&args.pdp_key).context("invalid --pdp-key")?;
    let pdp_pubkey = ed25519_verifying_key_from_seed(&pdp_seed);
    let canonical_args = load_json_arg(&args.args)?;

    let (ibct_digest, agent_checksum, branch_prefix) = if let Some(ref tok_arg) = args.token {
        let tok = load_captoken_arg(tok_arg)?;
        let chk = tok.blocks.last().map_or_else(
            || tok.authority.agent_checksum.clone(),
            |b| b.agent_checksum.clone(),
        );
        let ep = if let Some(ref explicit_ep) = args.epoch_prefix {
            let _ = parse_epoch_prefix_hex(explicit_ep)
                .map_err(|e| anyhow!("invalid --epoch-prefix: {e}"))?;
            explicit_ep.clone()
        } else {
            format_epoch_prefix(tok.authority.epoch_prefix)
        };
        (
            tok.ibct_digest(),
            args.agent_checksum.clone().unwrap_or(chk),
            ep,
        )
    } else {
        let ibct = args.ibct_digest.clone().ok_or_else(|| {
            anyhow!("provide either --token <b64|path> or explicit --ibct-digest, --agent-checksum, --epoch-prefix")
        })?;
        let chk = args
            .agent_checksum
            .clone()
            .ok_or_else(|| anyhow!("--agent-checksum is required when --token is omitted"))?;
        let ep = args
            .epoch_prefix
            .clone()
            .ok_or_else(|| anyhow!("--epoch-prefix is required when --token is omitted"))?;
        let _ = parse_epoch_prefix_hex(&ep).map_err(|e| anyhow!("invalid --epoch-prefix: {e}"))?;
        (ibct, chk, ep)
    };

    let manifest_hash = if let Some(ref mh) = args.manifest_hash {
        mh.clone()
    } else if let Some(ref bundle_path) = args.bundle {
        let pk_spec = args.bundle_pubkey.as_deref().ok_or_else(|| {
            anyhow!("--bundle requires --bundle-pubkey <64-hex|path> for strict DSSE verification")
        })?;
        let verified = load_verified_trust_bundle(bundle_path, pk_spec)?;
        let server_key = args.mcp_server.as_deref().unwrap_or(&args.target_uri);
        verified
            .pinned_mcp_manifests()
            .get(server_key)
            .cloned()
            .ok_or_else(|| {
                anyhow!("MCP server `{server_key}` not found in BuildTrustBundle pins")
            })?
    } else {
        anyhow::bail!(
            "provide either --manifest-hash <blake3:...> or --bundle <path> --bundle-pubkey <hex>"
        );
    };

    let taint_c = parse_taint_c(&args.taint_c)?;
    let taint_i = parse_taint_i(&args.taint_i)?;
    let label = TaintLabel::new(taint_c, taint_i);

    let mut nonce_raw = [0_u8; 32];
    OsRng.fill_bytes(&mut nonce_raw);
    let nonce = format!("base64url:{}", URL_SAFE_NO_PAD.encode(nonce_raw));
    let exp = now_unix_sec().saturating_add(args.ttl_sec);

    let binding = EbdpCallBinding {
        target_uri: &args.target_uri,
        tool_name: &args.tool,
        canonical_args: &canonical_args,
        agent_checksum: &agent_checksum,
        nonce: &nonce,
        exp,
    };
    let call_digest =
        compute_ebdp_call_digest(&binding).map_err(|e| anyhow!("call_digest failed: {e}"))?;

    let mut permit = EbdpPermit {
        schema: EBDP_SCHEMA_V1.to_string(),
        permit_id: Uuid::now_v7().to_string(),
        ibct_digest,
        agent_checksum,
        call_digest,
        tool_manifest_hash: manifest_hash,
        taint_state: EbdpTaintState::from_taint_label(label, args.declassifier),
        step_seq: args.step_seq,
        epoch_watermark: EpochWatermark {
            tenant_epoch: args.tenant_epoch,
            branch_prefix,
        },
        nonce,
        exp,
        pdp_quorum_policy_hash: args.policy_hash,
        sig: String::new(),
    };

    sign_ebdp_permit(&mut permit, &pdp_seed).map_err(|e| anyhow!("EBDP/v1 signing failed: {e}"))?;

    let permit_json = serde_json::to_string_pretty(&permit)?;
    let permit_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&permit)?);

    if let Some(ref out_path) = args.out {
        write_output_file(out_path, &permit_json)?;
    }

    if theme.json {
        #[derive(Serialize)]
        struct EbdpMintOut<'a> {
            pdp_pubkey_hex: String,
            permit_b64: String,
            written_to: Option<String>,
            permit: &'a EbdpPermit,
        }
        theme.print_json(&EbdpMintOut {
            pdp_pubkey_hex: hex::encode(pdp_pubkey),
            permit_b64,
            written_to: args.out.as_ref().map(|p| p.display().to_string()),
            permit: &permit,
        })?;
        return Ok(());
    }

    theme.banner(
        "EBDP/V1 SINGLE-USE PERMIT MINTED",
        "Execution-bound RFC 8785 JCS SHA-256 canonical call-hash",
    );
    theme.kv("Permit ID", &permit.permit_id);
    theme.kv("Tool", &args.tool);
    theme.kv("Target URI", &args.target_uri);
    theme.kv_cyan("Call Digest", &permit.call_digest);
    theme.kv_cyan("PDP PubKey", &hex::encode(pdp_pubkey));
    theme.kv_cyan("X-Caplock-Ebdp", &permit_b64);
    if let Some(ref out_path) = args.out {
        theme.pass(&format!("Saved EBDP/v1 permit to {}", out_path.display()));
    }
    Ok(())
}

fn run_verify(args: &EbdpVerifyArgs, theme: Theme) -> Result<()> {
    let permit = load_ebdp_permit(&args.permit)?;
    let pdp_pubkey = load_pubkey_32(&args.pdp_pubkey).context("invalid --pdp-pubkey")?;
    let canonical_args = load_json_arg(&args.args)?;
    let now_sec = args.now.unwrap_or_else(now_unix_sec);

    let binding = EbdpCallBinding {
        target_uri: &args.target_uri,
        tool_name: &args.tool,
        canonical_args: &canonical_args,
        agent_checksum: &args.agent_checksum,
        nonce: &permit.nonce,
        exp: permit.exp,
    };

    let guard = EbdpReplayGuard::new();
    let started = Instant::now();
    let verified = verify_ebdp_permit(
        &permit,
        &binding,
        &args.manifest_hash,
        &pdp_pubkey,
        now_sec,
        &guard,
    )
    .map_err(|e| anyhow!("EBDP/v1 verification FAILED: {e}"))?;
    let verify_us = started.elapsed().as_secs_f64() * 1_000_000.0;

    let replay_blocked = if args.test_replay {
        let replay_res = verify_ebdp_permit(
            &permit,
            &binding,
            &args.manifest_hash,
            &pdp_pubkey,
            now_sec,
            &guard,
        );
        Some(replay_res.is_err())
    } else {
        None
    };

    if theme.json {
        #[derive(Serialize)]
        struct EbdpVerifyOut {
            valid: bool,
            permit_id: String,
            call_digest: String,
            agent_checksum: String,
            branch_prefix: String,
            step_seq: u64,
            verify_us: f64,
            replay_blocked: Option<bool>,
        }
        theme.print_json(&EbdpVerifyOut {
            valid: true,
            permit_id: verified.permit_id,
            call_digest: verified.call_digest,
            agent_checksum: verified.agent_checksum,
            branch_prefix: verified.epoch_watermark.branch_prefix,
            step_seq: verified.step_seq,
            verify_us,
            replay_blocked,
        })?;
        return Ok(());
    }

    theme.banner(
        "EBDP/V1 PERMIT VERIFIED",
        "Single-use canonical call-hash & strict Ed25519 verification",
    );
    theme.pass(&format!(
        "Permit `{}` valid and single-use nonce consumed in {:.1} µs",
        verified.permit_id, verify_us
    ));
    theme.kv_cyan("Call Digest", &verified.call_digest);
    theme.kv_cyan("agent_checksum", &verified.agent_checksum);
    theme.kv("Epoch Branch", &verified.epoch_watermark.branch_prefix);
    if let Some(true) = replay_blocked {
        theme.block(
            "REPLAY BLOCKED",
            "Immediate second presentation rejected by EbdpReplayGuard",
        );
    }
    Ok(())
}

fn load_ebdp_permit(spec: &str) -> Result<EbdpPermit> {
    let trimmed = spec.trim();
    if let Ok(p) = serde_json::from_str::<EbdpPermit>(trimmed) {
        return Ok(p);
    }
    if let Ok(raw) = URL_SAFE_NO_PAD.decode(trimmed.as_bytes()) {
        if let Ok(p) = serde_json::from_slice::<EbdpPermit>(&raw) {
            return Ok(p);
        }
    }
    let path = Path::new(trimmed);
    let content = fs::read_to_string(path)
        .with_context(|| format!("failed reading EBDP/v1 permit from `{trimmed}`"))?;
    let ctrim = content.trim();
    if let Ok(p) = serde_json::from_str::<EbdpPermit>(ctrim) {
        return Ok(p);
    }
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(ctrim) {
        if let Some(p_val) = val.get("permit") {
            return serde_json::from_value(p_val.clone())
                .context("invalid nested `permit` JSON object");
        }
        if let Some(b64) = val.get("permit_b64").and_then(serde_json::Value::as_str) {
            let raw = URL_SAFE_NO_PAD
                .decode(b64.as_bytes())
                .context("invalid `permit_b64` base64url")?;
            return serde_json::from_slice(&raw).context("invalid `permit_b64` JSON");
        }
    }
    let raw = URL_SAFE_NO_PAD
        .decode(ctrim.as_bytes())
        .context("permit file is neither valid JSON nor base64url")?;
    serde_json::from_slice(&raw).context("failed parsing decoded EBDP/v1 permit")
}
