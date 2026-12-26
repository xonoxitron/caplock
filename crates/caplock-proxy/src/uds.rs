//! Live bidirectional Unix Domain Socket (`AF_UNIX` `SOCK_STREAM`) control plane.
//!
//! Implements both sides of `docs/protocols/EBDP_AND_TAINT.md` §6 over bounded `<= 64 KiB` NDJSON lines:
//! - **Inbound `KillSignal/v1` Listener** (`--control-sock` / `CAPLOCK_CONTROL_SOCK`):
//!   accepts signed `KillSignalV1` lines from `BULKHEAD`, verifies Ed25519 `verify_strict` +
//!   freshness + replay protection, installs recursive subtree revocation in [`caplock_epoch::EpochTree`]
//!   (`<50 ms`), broadcasts 92-byte [`caplock_epoch::EpochRevocationFrameV1`] on
//!   [`caplock_epoch::EpochGossipHub`], logs a Class `3002` [`crate::receipts::ActionReceiptV1`],
//!   and writes NDJSON [`caplock_epoch::UdsAck`].
//! - **Outbound `ContainmentTrigger/v1` Emitter** (`--bulkhead-sock` / `BULKHEAD_TRIGGER_SOCK`):
//!   signs and transmits NDJSON [`caplock_epoch::ContainmentTriggerV1`] frames to `BULKHEAD` and
//!   parses the returned [`caplock_epoch::UdsAck`].

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use caplock_epoch::{
    apply_kill_signal, decode_kill_signal_ndjson, format_epoch_prefix, sign_containment_trigger,
    ContainmentTriggerReason, ContainmentTriggerV1, EpochError, KillSignalApplyOptions,
    KillSignalV1, UdsAck, CONTAINMENT_TRIGGER_SCHEMA_V1,
};
#[cfg(unix)]
use caplock_epoch::{
    decode_uds_ack_ndjson, encode_containment_trigger_ndjson, encode_kill_signal_ndjson,
    encode_uds_ack_ndjson, read_bounded_ndjson_line,
};
#[cfg(unix)]
use tokio::io::{AsyncWriteExt as _, BufReader};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;
#[cfg(unix)]
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tracing::{debug, warn};
use uuid::Uuid;

/// Hard maximum concurrent inbound `AF_UNIX` control-plane connections (anti-slowloris guard).
pub const MAX_CONCURRENT_UDS_CONNECTIONS: usize = 64;

/// Maximum idle duration (in seconds) waiting for the next NDJSON frame on an inbound UDS peer.
pub const DEFAULT_UDS_IDLE_TIMEOUT_SECS: u64 = 30;

use crate::error::ProxyError;
use crate::receipts::{
    generate_trace_id, ActionReceiptV1, ReceiptDecision, ACTION_RECEIPT_SCHEMA_V1,
    OCSF_CLASS_AUTHENTICATION, OCSF_VERSION,
};
use crate::state::ProxyState;

/// Lifecycle handle for a running inbound `KillSignal/v1` UDS listener.
#[derive(Debug)]
pub struct UdsControlHandle {
    sock_path: PathBuf,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl UdsControlHandle {
    /// Returns the filesystem path of the bound Unix domain socket.
    #[must_use]
    pub fn sock_path(&self) -> &Path {
        &self.sock_path
    }

    /// Gracefully stops the UDS control-plane listener and removes the socket file.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.task.await;
        let _ = std::fs::remove_file(&self.sock_path);
    }
}

/// Binds and spawns the live inbound `KillSignal/v1` NDJSON UDS listener on `sock_path`.
///
/// # Errors
/// Returns [`ProxyError::Uds`] if the socket cannot be bound (or on non-Unix platforms).
#[cfg(unix)]
pub fn spawn_kill_signal_listener(
    state: Arc<ProxyState>,
    sock_path: PathBuf,
) -> Result<UdsControlHandle, ProxyError> {
    if sock_path.symlink_metadata().is_ok() {
        std::fs::remove_file(&sock_path).map_err(|e| {
            ProxyError::Uds(format!(
                "failed to remove stale socket `{}`: {e}",
                sock_path.display()
            ))
        })?;
    }
    let listener = UnixListener::bind(&sock_path).map_err(|e| {
        ProxyError::Uds(format!(
            "failed to bind control socket `{}`: {e}",
            sock_path.display()
        ))
    })?;
    {
        use std::os::unix::fs::PermissionsExt as _;
        if let Err(e) = std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))
        {
            let _ = std::fs::remove_file(&sock_path);
            return Err(ProxyError::Uds(format!(
                "failed setting 0600 permissions on control socket `{}`: {e}",
                sock_path.display()
            )));
        }
    }

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let peer_shutdown_base = shutdown_rx.clone();
    let conn_semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_UDS_CONNECTIONS));
    let task = tokio::spawn(async move {
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            tokio::select! {
                _ = shutdown_rx.wait_for(|&flag| flag) => {
                    break;
                }
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, _peer)) => {
                            let Ok(permit) = Arc::clone(&conn_semaphore).try_acquire_owned() else {
                                warn!("control UDS connection limit ({MAX_CONCURRENT_UDS_CONNECTIONS}) reached; shedding peer");
                                drop(stream);
                                continue;
                            };
                            let st = Arc::clone(&state);
                            let peer_shutdown = peer_shutdown_base.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                handle_control_connection(st, stream, peer_shutdown).await;
                            });
                        }
                        Err(err) => {
                            warn!(error = %err, "control UDS accept error");
                        }
                    }
                }
            }
        }
    });

    Ok(UdsControlHandle {
        sock_path,
        shutdown_tx,
        task,
    })
}

/// Non-Unix stub returning a clear error when UDS sockets are unavailable.
///
/// # Errors
/// Always returns [`ProxyError::Uds`] on non-Unix targets.
#[cfg(not(unix))]
pub fn spawn_kill_signal_listener(
    _state: Arc<ProxyState>,
    _sock_path: PathBuf,
) -> Result<UdsControlHandle, ProxyError> {
    Err(ProxyError::Uds(
        "Unix Domain Socket control plane is only supported on Unix targets".to_string(),
    ))
}

#[cfg(unix)]
async fn handle_control_connection(
    state: Arc<ProxyState>,
    stream: UnixStream,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let idle_timeout = Duration::from_secs(DEFAULT_UDS_IDLE_TIMEOUT_SECS);
    let write_timeout = Duration::from_millis(state.config.uds_timeout_ms.max(100));

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        let started = Instant::now();
        let line_res = tokio::select! {
            _ = shutdown_rx.wait_for(|&flag| flag) => {
                break;
            }
            res = tokio::time::timeout(idle_timeout, read_bounded_ndjson_line(&mut reader)) => {
                if let Ok(inner) = res {
                    inner
                } else {
                    debug!("closing idle control UDS connection after {DEFAULT_UDS_IDLE_TIMEOUT_SECS}s");
                    break;
                }
            }
        };

        let line = match line_res {
            Ok(Some(line)) => line,
            Ok(None) => break,
            Err(err) => {
                let ack = error_ack("frame", &err, started);
                let _ = tokio::time::timeout(write_timeout, write_ack(&mut write_half, &ack)).await;
                break;
            }
        };

        let ack = process_kill_signal_line(&state, &line, started);
        match tokio::time::timeout(write_timeout, write_ack(&mut write_half, &ack)).await {
            Ok(Ok(())) => {}
            _ => break,
        }
    }
}

#[cfg(unix)]
async fn write_ack<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    ack: &UdsAck,
) -> Result<(), ProxyError> {
    let encoded = encode_uds_ack_ndjson(ack)?;
    writer
        .write_all(encoded.as_bytes())
        .await
        .map_err(|e| ProxyError::Uds(format!("failed writing UdsAck: {e}")))?;
    writer
        .flush()
        .await
        .map_err(|e| ProxyError::Uds(format!("failed flushing UdsAck: {e}")))?;
    Ok(())
}

/// Processes a single inbound NDJSON `KillSignal/v1` line against [`ProxyState`], returning the
/// [`UdsAck`] to send back to `BULKHEAD`.
#[must_use]
pub fn process_kill_signal_line(state: &ProxyState, line: &str, started: Instant) -> UdsAck {
    let signal = match decode_kill_signal_ndjson(line) {
        Ok(sig) => sig,
        Err(err) => return error_ack("unknown", &err, started),
    };

    let bulkhead_vk = state.resolve_bulkhead_key(&signal.source_spiffe_id);
    let mut opts = KillSignalApplyOptions::new(
        bulkhead_vk,
        state.config.proxy_signing_seed,
        state.config.tenant_id,
    )
    .with_prefix_bit_len(state.config.kill_signal_prefix_bit_len);
    opts.max_freshness_ms = state.config.kill_signal_freshness_ms;

    let now_ms = state.now_unix_ms();
    match apply_kill_signal(
        &signal,
        &state.epoch_tree,
        Some(&state.gossip_hub),
        Some(&state.kill_replay_guard),
        &opts,
        now_ms,
    ) {
        Ok(applied) => {
            let _ = state.epoch_sync_log.record_frame(applied.broadcast_wire);
            state.cap_lease.record_heartbeat_ms(now_ms);
            record_uds_receipt(
                state,
                &signal,
                ReceiptDecision::Allow,
                "KILL_SIGNAL_APPLIED",
                200,
                applied.ack.latency_us,
            );
            debug!(
                epoch_prefix = %signal.epoch_prefix,
                cut_id = %signal.causal_cut_id,
                latency_us = applied.ack.latency_us,
                "applied signed KillSignal/v1 subtree revocation"
            );
            applied.ack
        }
        Err(err) => {
            let ack = error_ack(&signal.causal_cut_id, &err, started);
            record_uds_receipt(
                state,
                &signal,
                ReceiptDecision::Deny,
                ack.error_code.as_deref().unwrap_or("KILL_SIGNAL_REJECTED"),
                403,
                ack.latency_us,
            );
            warn!(
                cut_id = %signal.causal_cut_id,
                error = %err,
                "rejected inbound KillSignal/v1"
            );
            ack
        }
    }
}

fn record_uds_receipt(
    state: &ProxyState,
    signal: &KillSignalV1,
    decision: ReceiptDecision,
    reason_code: &str,
    http_status: u16,
    latency_us: u64,
) {
    let receipt = ActionReceiptV1 {
        schema: ACTION_RECEIPT_SCHEMA_V1.to_string(),
        receipt_id: Uuid::now_v7().to_string(),
        ocsf_version: OCSF_VERSION.to_string(),
        class_uid: OCSF_CLASS_AUTHENTICATION,
        trace_id: generate_trace_id(),
        span_id: None,
        parent_span_id: None,
        timestamp_ms: state.now_unix_ms(),
        proxy_mode: state.active_mode().as_str().to_string(),
        decision,
        reason_code: reason_code.to_string(),
        proxy_spiffe_id: state.config.proxy_spiffe_id.clone(),
        actor_spiffe_id: Some(signal.source_spiffe_id.clone()),
        epoch_prefix: signal.epoch_prefix.clone(),
        agent_checksum: None,
        route_kind: "uds".to_string(),
        method: "KILL_SIGNAL_V1".to_string(),
        target_uri: signal.spiffe_id.clone(),
        tool_name: Some(format!("{:?}", signal.trigger_reason)),
        taint_c: 0,
        taint_i: 0,
        decision_latency_us: latency_us,
        http_status,
        spend_microusd: None,
        lineage_hex: None,
        chain_seq: None,
        prev_receipt_digest: None,
        sig: String::new(),
    };
    let _ = state.receipt_logger.record(receipt);
    state
        .metrics
        .record_decision("uds", http_status, decision, reason_code, latency_us);
}

fn error_ack(ack_id: &str, err: &EpochError, started: Instant) -> UdsAck {
    let code = match err {
        EpochError::SignatureVerificationFailed(_)
        | EpochError::MalformedSignature(_)
        | EpochError::InvalidVerifyingKey(_) => "INVALID_SIG",
        EpochError::StaleTimestamp { .. } => "STALE_TIMESTAMP",
        EpochError::DuplicateCausalCutId(_) => "REPLAY_DETECTED",
        EpochError::FrameTooLarge { .. } => "FRAME_TOO_LARGE",
        _ => "SCHEMA_ERROR",
    };
    let latency_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
    UdsAck {
        status: "error".to_string(),
        ack_id: ack_id.to_string(),
        error_code: Some(code.to_string()),
        latency_us,
    }
}

/// Sends a signed [`ContainmentTriggerV1`] NDJSON line to `sock_path` (`BULKHEAD` trigger socket)
/// and parses the bounded NDJSON [`UdsAck`] response.
///
/// # Errors
/// Returns [`ProxyError::Uds`] on connect/timeout/write/read/decode failure.
#[cfg(unix)]
pub async fn send_containment_trigger_uds(
    sock_path: &Path,
    trigger: &ContainmentTriggerV1,
    timeout: Duration,
) -> Result<UdsAck, ProxyError> {
    let encoded = encode_containment_trigger_ndjson(trigger)?;
    let stream = tokio::time::timeout(timeout, UnixStream::connect(sock_path))
        .await
        .map_err(|_| {
            ProxyError::Uds(format!(
                "timed out connecting to BULKHEAD trigger socket `{}`",
                sock_path.display()
            ))
        })?
        .map_err(|e| {
            ProxyError::Uds(format!(
                "failed connecting to BULKHEAD trigger socket `{}`: {e}",
                sock_path.display()
            ))
        })?;

    let (read_half, mut write_half) = stream.into_split();
    tokio::time::timeout(timeout, async {
        write_half.write_all(encoded.as_bytes()).await?;
        write_half.flush().await
    })
    .await
    .map_err(|_| ProxyError::Uds("timed out writing ContainmentTrigger/v1".to_string()))?
    .map_err(|e| ProxyError::Uds(format!("failed writing ContainmentTrigger/v1: {e}")))?;

    let mut reader = BufReader::new(read_half);
    let ack_line = tokio::time::timeout(timeout, read_bounded_ndjson_line(&mut reader))
        .await
        .map_err(|_| ProxyError::Uds("timed out awaiting BULKHEAD UdsAck".to_string()))?
        .map_err(ProxyError::from)?
        .ok_or_else(|| ProxyError::Uds("BULKHEAD closed UDS before sending UdsAck".to_string()))?;

    decode_uds_ack_ndjson(&ack_line).map_err(ProxyError::from)
}

/// Non-Unix stub for [`send_containment_trigger_uds`].
///
/// # Errors
/// Always returns [`ProxyError::Uds`] on non-Unix targets.
#[cfg(not(unix))]
pub async fn send_containment_trigger_uds(
    _sock_path: &Path,
    _trigger: &ContainmentTriggerV1,
    _timeout: Duration,
) -> Result<UdsAck, ProxyError> {
    Err(ProxyError::Uds(
        "Unix Domain Socket client is only supported on Unix targets".to_string(),
    ))
}

/// Sends a signed [`KillSignalV1`] NDJSON line to a `CAPLOCK` control socket and parses [`UdsAck`].
///
/// Useful for `caplock-cli`, `BULKHEAD` bridges, and live end-to-end integration tests.
///
/// # Errors
/// Returns [`ProxyError::Uds`] on connect/timeout/write/read/decode failure.
#[cfg(unix)]
pub async fn send_kill_signal_uds(
    sock_path: &Path,
    signal: &KillSignalV1,
    timeout: Duration,
) -> Result<UdsAck, ProxyError> {
    let encoded = encode_kill_signal_ndjson(signal)?;
    let stream = tokio::time::timeout(timeout, UnixStream::connect(sock_path))
        .await
        .map_err(|_| {
            ProxyError::Uds(format!(
                "timed out connecting to CAPLOCK control socket `{}`",
                sock_path.display()
            ))
        })?
        .map_err(|e| {
            ProxyError::Uds(format!(
                "failed connecting to CAPLOCK control socket `{}`: {e}",
                sock_path.display()
            ))
        })?;

    let (read_half, mut write_half) = stream.into_split();
    tokio::time::timeout(timeout, async {
        write_half.write_all(encoded.as_bytes()).await?;
        write_half.flush().await
    })
    .await
    .map_err(|_| ProxyError::Uds("timed out writing KillSignal/v1".to_string()))?
    .map_err(|e| ProxyError::Uds(format!("failed writing KillSignal/v1: {e}")))?;

    let mut reader = BufReader::new(read_half);
    let ack_line = tokio::time::timeout(timeout, read_bounded_ndjson_line(&mut reader))
        .await
        .map_err(|_| ProxyError::Uds("timed out awaiting CAPLOCK UdsAck".to_string()))?
        .map_err(ProxyError::from)?
        .ok_or_else(|| ProxyError::Uds("CAPLOCK closed UDS before sending UdsAck".to_string()))?;

    decode_uds_ack_ndjson(&ack_line).map_err(ProxyError::from)
}

/// Non-Unix stub for [`send_kill_signal_uds`].
///
/// # Errors
/// Always returns [`ProxyError::Uds`] on non-Unix targets.
#[cfg(not(unix))]
pub async fn send_kill_signal_uds(
    _sock_path: &Path,
    _signal: &KillSignalV1,
    _timeout: Duration,
) -> Result<UdsAck, ProxyError> {
    Err(ProxyError::Uds(
        "Unix Domain Socket client is only supported on Unix targets".to_string(),
    ))
}

/// Signs a [`ContainmentTriggerV1`], records it on `state`, and transmits it to the configured
/// `BULKHEAD` trigger UDS socket if present.
///
/// Returns `Ok(Some(ack))` when `BULKHEAD` acknowledged the trigger, `Ok(None)` when no UDS
/// target socket is configured, or logs and returns `Err` if delivery failed.
///
/// # Errors
/// Returns [`ProxyError`] if signing or UDS delivery fails.
pub async fn emit_containment_trigger(
    state: &ProxyState,
    epoch_prefix: u64,
    spiffe_id: &str,
    pid_or_sock_cookie: u64,
    reason: ContainmentTriggerReason,
    ocsf_sha256: &str,
) -> Result<Option<UdsAck>, ProxyError> {
    let mut trigger = ContainmentTriggerV1 {
        schema: CONTAINMENT_TRIGGER_SCHEMA_V1.to_string(),
        source_spiffe_id: state.config.proxy_spiffe_id.clone(),
        epoch_prefix: format_epoch_prefix(epoch_prefix),
        spiffe_id: if spiffe_id.is_empty() {
            "spiffe://caplock.local/ns/agents/sa/unknown".to_string()
        } else {
            spiffe_id.to_string()
        },
        pid_or_sock_cookie,
        trigger_reason: reason,
        ocsf_sha256: ocsf_sha256.to_string(),
        timestamp_ms: state.now_unix_ms(),
        sig: String::new(),
    };
    sign_containment_trigger(&mut trigger, &state.config.proxy_signing_seed)?;
    emit_signed_containment_trigger(state, trigger).await
}

/// Records an already-signed [`ContainmentTriggerV1`] (such as one produced by
/// [`caplock_epoch::CheatTripwire::trigger_containment`]) on `state` and emits it to `BULKHEAD`.
///
/// # Errors
/// Returns [`ProxyError::Uds`] if the configured UDS socket fails to accept or ACK the trigger.
pub async fn emit_signed_containment_trigger(
    state: &ProxyState,
    trigger: ContainmentTriggerV1,
) -> Result<Option<UdsAck>, ProxyError> {
    state.record_emitted_trigger(trigger.clone());
    let Some(ref sock_path) = state.config.bulkhead_trigger_sock else {
        return Ok(None);
    };
    let timeout = Duration::from_millis(state.config.uds_timeout_ms);
    let ack = send_containment_trigger_uds(sock_path, &trigger, timeout).await?;
    Ok(Some(ack))
}
