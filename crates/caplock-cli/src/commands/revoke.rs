//! `caplock revoke` — Signed NDJSON `KillSignal/v1` transmission over live Unix socket (`<50 ms`).

use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context as _, Result};
use caplock_epoch::{
    parse_epoch_prefix_hex, sign_kill_signal, KillSignalV1, KillTriggerReason, KILLSIGNAL_SCHEMA_V1,
};
use caplock_proxy::send_kill_signal_uds;
use caplock_token::SpiffeId;
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

use crate::cli::RevokeArgs;
use crate::crypto::{load_seed_32, now_unix_ms};
use crate::theme::{AlreadyReportedError, Theme};

/// Signs and transmits a `KillSignal/v1` NDJSON frame to a live `caplock wrap` control socket.
///
/// # Errors
/// Returns an error if arguments, signing, UDS transmission, or remote ACK validation fail.
#[allow(clippy::too_many_lines)]
pub async fn run(args: RevokeArgs, theme: Theme) -> Result<()> {
    if args.timeout_ms == 0 {
        bail!("--timeout-ms must be >= 1");
    }
    let _ = parse_epoch_prefix_hex(&args.epoch_prefix)
        .map_err(|e| anyhow!("invalid --epoch-prefix: {e}"))?;
    let _ = SpiffeId::parse(&args.spiffe_id).map_err(|e| anyhow!("invalid --spiffe-id: {e}"))?;
    let _ = SpiffeId::parse(&args.source_spiffe_id)
        .map_err(|e| anyhow!("invalid --source-spiffe-id: {e}"))?;

    let signing_seed = load_seed_32(&args.key).context("invalid --key")?;
    let reason = parse_kill_reason(&args.reason)?;
    let causal_cut_id = args
        .causal_cut_id
        .unwrap_or_else(|| Uuid::now_v7().to_string());
    let timestamp_ms = now_unix_ms();

    let ocsf_sha256 = args.ocsf_sha256.unwrap_or_else(|| {
        let seed_msg = format!(
            "{}:{}:{}:{:?}:{timestamp_ms}",
            args.source_spiffe_id, args.epoch_prefix, args.spiffe_id, reason
        );
        format!(
            "sha256:{}",
            hex::encode(Sha256::digest(seed_msg.as_bytes()))
        )
    });

    let mut signal = KillSignalV1 {
        schema: KILLSIGNAL_SCHEMA_V1.to_string(),
        source_spiffe_id: args.source_spiffe_id,
        epoch_prefix: args.epoch_prefix,
        spiffe_id: args.spiffe_id,
        causal_cut_id,
        trigger_reason: reason,
        ocsf_sha256,
        timestamp_ms,
        sig: String::new(),
    };
    sign_kill_signal(&mut signal, &signing_seed)
        .map_err(|e| anyhow!("failed signing KillSignal/v1: {e}"))?;

    let started = Instant::now();
    let ack = send_kill_signal_uds(
        &args.control_sock,
        &signal,
        Duration::from_millis(args.timeout_ms),
    )
    .await
    .map_err(|e| anyhow!("KillSignal/v1 UDS transmission failed: {e}"))?;
    let rtt_ms = started.elapsed().as_secs_f64() * 1_000.0;

    let ok = ack.status == "ok";
    let err_msg = if ok {
        None
    } else {
        Some(format!(
            "remote CAPLOCK proxy rejected KillSignal/v1 (error_code={})",
            ack.error_code.as_deref().unwrap_or("UNKNOWN")
        ))
    };

    if theme.json {
        #[derive(Serialize)]
        struct RevokeOut<'a> {
            ok: bool,
            #[serde(skip_serializing_if = "Option::is_none")]
            error: Option<String>,
            control_sock: String,
            rtt_ms: f64,
            ack_status: String,
            ack_id: String,
            server_latency_us: u64,
            error_code: Option<String>,
            signal: &'a KillSignalV1,
        }
        theme.print_json(&RevokeOut {
            ok,
            error: err_msg.clone(),
            control_sock: args.control_sock.display().to_string(),
            rtt_ms,
            ack_status: ack.status.clone(),
            ack_id: ack.ack_id.clone(),
            server_latency_us: ack.latency_us,
            error_code: ack.error_code.clone(),
            signal: &signal,
        })?;
    } else {
        theme.banner(
            "KILLSIGNAL/V1 SUBTREE REVOCATION",
            "Signed Ed25519 NDJSON over AF_UNIX (<50 ms SLA)",
        );
        if ok {
            theme.pass(&format!(
                "Subtree `{}` REVOKED in {:.3} ms (proxy apply: {} µs)",
                signal.epoch_prefix, rtt_ms, ack.latency_us
            ));
        } else {
            theme.block(
                "REJECTED",
                &format!(
                    "Proxy rejected KillSignal/v1: {}",
                    ack.error_code.as_deref().unwrap_or("UNKNOWN_ERROR")
                ),
            );
        }
        theme.kv_cyan("Control Socket", &args.control_sock.display().to_string());
        theme.kv_cyan("Epoch Prefix", &signal.epoch_prefix);
        theme.kv("Target SPIFFE ID", &signal.spiffe_id);
        theme.kv("Causal Cut ID", &signal.causal_cut_id);
        theme.kv("Trigger Reason", &format!("{:?}", signal.trigger_reason));
    }

    if !ok {
        return Err(anyhow::Error::new(AlreadyReportedError));
    }
    Ok(())
}

fn parse_kill_reason(raw: &str) -> Result<KillTriggerReason> {
    match raw.trim().to_ascii_uppercase().replace('-', "_").as_str() {
        "AIRLOCK_MINCUT" => Ok(KillTriggerReason::AirlockMincut),
        "JIT_LLM_EXEC" => Ok(KillTriggerReason::JitLlmExec),
        "CHEAT_CANARY" => Ok(KillTriggerReason::CheatCanary),
        "ACTPLANE_TAINT_EXFIL" => Ok(KillTriggerReason::ActplaneTaintExfil),
        "BACKPRESSURE_FLOOD" => Ok(KillTriggerReason::BackpressureFlood),
        other => bail!("unknown --reason `{other}`"),
    }
}
