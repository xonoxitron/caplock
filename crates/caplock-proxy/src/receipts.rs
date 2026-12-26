//! Signed `in-toto` DSSE / OCSF `ActionReceipt/v1` forensic audit logger.
//!
//! Produces Ed25519-signed `ActionReceiptV1` records mapped to OCSF v1.3.0 Class `3002`
//! (Authentication / Control-Plane Revocation) and Class `6003` (API / MCP / LLM Activity)
//! with `OpenTelemetry` `trace_id`, `epoch_prefix`, `agent_checksum`, `(C,I)` taint masks,
//! and decision latency in microseconds, plus HMAC-SHA256 `X-Caplock-Receipt-Ref` headers.

use std::collections::VecDeque;
use std::fmt::{self, Write as _};
use std::fs::OpenOptions;
use std::io::{BufWriter, Write as _};
use std::path::PathBuf;
use std::sync::mpsc::{self, SyncSender};
use std::thread::JoinHandle;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use caplock_token::{
    compute_keyid, dsse_pae, DsseEnvelope, DsseSignature, DSSE_IN_TOTO_PAYLOAD_TYPE,
};
use ed25519_dalek::{Signer as _, SigningKey};
use hmac::{Hmac, Mac as _};
use intentseal_verify::{verify_detached_ed25519_str, write_jcs_string_into};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::error::ProxyError;

/// Canonical schema identifier for `ActionReceipt/v1` audit events.
pub const ACTION_RECEIPT_SCHEMA_V1: &str = "caplock.action_receipt/v1";

/// NUL-terminated domain separator prepended to `ActionReceipt/v1` JCS signing bytes.
pub const ACTION_RECEIPT_DOMAIN_SEP: &[u8] = b"caplock.action_receipt/v1\0";

/// OCSF schema version stamped on emitted receipts.
pub const OCSF_VERSION: &str = "1.3.0";

/// OCSF Class UID `3002`: Authentication & Control-Plane Identity/Revocation Events.
pub const OCSF_CLASS_AUTHENTICATION: u32 = 3002;

/// OCSF Class UID `6003`: API / MCP / LLM Tool Activity Events.
pub const OCSF_CLASS_API_ACTIVITY: u32 = 6003;

/// HTTP header carrying the HMAC-authenticated `ActionReceipt/v1` reference.
pub const RECEIPT_REF_HEADER_NAME: &str = "X-Caplock-Receipt-Ref";

/// Default in-memory ring-buffer capacity for [`ActionReceiptLogger`].
pub const DEFAULT_RECEIPT_RING_CAPACITY: usize = 8_192;

/// Enforcement decision recorded in an [`ActionReceiptV1`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReceiptDecision {
    /// Request passed deterministic verification and was forwarded.
    #[serde(rename = "ALLOW")]
    Allow,
    /// Request failed deterministic verification in `Enforce` mode and was rejected.
    #[serde(rename = "DENY")]
    Deny,
    /// Request violated policy in `Observe` mode; logged as a shadow finding without disruption.
    #[serde(rename = "SHADOW_FINDING")]
    ShadowFinding,
}

/// Signed OCSF Class `3002` / Class `6003` `ActionReceipt/v1` forensic audit record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionReceiptV1 {
    /// Wire schema; MUST equal `"caplock.action_receipt/v1"`.
    pub schema: String,
    /// Unique `UUIDv7` receipt identifier.
    pub receipt_id: String,
    /// OCSF schema version (`"1.3.0"`).
    pub ocsf_version: String,
    /// OCSF event class UID (`3002` = Authentication, `6003` = API Activity).
    pub class_uid: u32,
    /// 32-character lowercase hex `OpenTelemetry` `trace_id`.
    pub trace_id: String,
    /// Optional 16-character lowercase hex W3C Trace Context `span_id` minted for this proxy hop.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub span_id: Option<String>,
    /// Optional 16-character lowercase hex W3C Trace Context `parent_span_id` from incoming `traceparent`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_span_id: Option<String>,
    /// Event timestamp in Unix milliseconds.
    pub timestamp_ms: u64,
    /// Active proxy operational mode (`"observe"` or `"enforce"`).
    pub proxy_mode: String,
    /// Final decision (`ALLOW`, `DENY`, or `SHADOW_FINDING`).
    pub decision: ReceiptDecision,
    /// Machine-readable decision or error code (e.g., `"ALLOW"`, `"EBDP_REPLAY"`, `"MANIFEST_DRIFT"`).
    pub reason_code: String,
    /// Issuing CAPLOCK proxy SPIFFE ID.
    pub proxy_spiffe_id: String,
    /// Authenticated caller SPIFFE ID, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_spiffe_id: Option<String>,
    /// 16-character lowercase hex `epoch_prefix` (`"0000000000000000"` when unauthenticated).
    pub epoch_prefix: String,
    /// Verified workload `agent_checksum`, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_checksum: Option<String>,
    /// Logical L7 route category (`"mcp"`, `"llm"`, `"api"`, `"forward"`, or `"uds"`).
    pub route_kind: String,
    /// HTTP method or control-plane verb.
    pub method: String,
    /// Target endpoint or resource URI.
    pub target_uri: String,
    /// Invoked tool or operation name, if applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_name: Option<String>,
    /// 32-bit `FIDES` confidentiality compartment bitmask.
    pub taint_c: u32,
    /// 16-bit `FIDES` integrity level bitmask.
    pub taint_i: u16,
    /// Deterministic enforcement decision latency in microseconds.
    pub decision_latency_us: u64,
    /// HTTP status code returned to caller (or `200`/`403` equivalent for UDS).
    pub http_status: u16,
    /// Optional inference spend in micro-USD accounted for this request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spend_microusd: Option<u64>,
    /// Verified 32-char lowercase hex `X-Caplock-Lineage` stamped on upstream, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lineage_hex: Option<String>,
    /// Detached Ed25519 signature (`"ed25519:base64url:<86-char>"`) over `b"caplock.action_receipt/v1\0" || JCS`.
    pub sig: String,
}

/// Signed receipt bundled with its `in-toto` DSSE v1.0 envelope, SHA-256 digest, and HTTP receipt ref.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedActionReceipt {
    /// Signed OCSF `ActionReceipt/v1` record.
    pub receipt: ActionReceiptV1,
    /// Standard `in-toto` DSSE v1.0 envelope over the canonical JCS bytes of `receipt`.
    pub dsse: DsseEnvelope,
    /// Canonical `"sha256:<64-lowercase-hex>"` digest of the signing JCS bytes (usable in `ContainmentTriggerV1::ocsf_sha256`).
    pub ocsf_sha256: String,
    /// Authenticated value injected into the `X-Caplock-Receipt-Ref` HTTP header.
    pub receipt_ref: String,
}

/// Computes the canonical RFC 8785 JCS string signed by [`ActionReceiptV1`] (`"sig"` excluded)
/// in a single allocation-free-of-`Value` pass.
///
/// # Errors
/// Returns [`ProxyError::Canonicalization`] if JCS encoding fails.
pub fn action_receipt_signing_jcs(receipt: &ActionReceiptV1) -> Result<String, ProxyError> {
    let (jcs, _) = serialize_receipt_jcs_split(receipt);
    Ok(jcs)
}

/// Serializes `receipt` directly into canonical RFC 8785 JCS without `"sig"`, returning
/// `(signing_jcs, sig_insert_offset)` where `sig_insert_offset` is the exact byte index right
/// after `"schema":"..."` where `,"sig":"..."` belongs in canonical UTF-16 key order.
fn serialize_receipt_jcs_split(r: &ActionReceiptV1) -> (String, usize) {
    let mut out = String::with_capacity(512);
    out.push('{');
    let mut first = true;

    let push_opt_str = |out: &mut String, first: &mut bool, key: &str, val: Option<&str>| {
        if let Some(v) = val {
            if !*first {
                out.push(',');
            }
            *first = false;
            out.push('"');
            out.push_str(key);
            out.push_str("\":");
            write_jcs_string_into(v, out);
        }
    };
    let push_str = |out: &mut String, first: &mut bool, key: &str, val: &str| {
        if !*first {
            out.push(',');
        }
        *first = false;
        out.push('"');
        out.push_str(key);
        out.push_str("\":");
        write_jcs_string_into(val, out);
    };
    let push_u64 = |out: &mut String, first: &mut bool, key: &str, val: u64| {
        if !*first {
            out.push(',');
        }
        *first = false;
        let _ = write!(out, "\"{key}\":{val}");
    };

    // Strict RFC 8785 UTF-16 / ASCII key order across all 26 fields of ActionReceiptV1:
    push_opt_str(
        &mut out,
        &mut first,
        "actor_spiffe_id",
        r.actor_spiffe_id.as_deref(),
    );
    push_opt_str(
        &mut out,
        &mut first,
        "agent_checksum",
        r.agent_checksum.as_deref(),
    );
    push_u64(&mut out, &mut first, "class_uid", u64::from(r.class_uid));
    let decision_str = match r.decision {
        ReceiptDecision::Allow => "ALLOW",
        ReceiptDecision::Deny => "DENY",
        ReceiptDecision::ShadowFinding => "SHADOW_FINDING",
    };
    push_str(&mut out, &mut first, "decision", decision_str);
    push_u64(
        &mut out,
        &mut first,
        "decision_latency_us",
        r.decision_latency_us,
    );
    push_str(&mut out, &mut first, "epoch_prefix", &r.epoch_prefix);
    push_u64(
        &mut out,
        &mut first,
        "http_status",
        u64::from(r.http_status),
    );
    push_opt_str(
        &mut out,
        &mut first,
        "lineage_hex",
        r.lineage_hex.as_deref(),
    );
    push_str(&mut out, &mut first, "method", &r.method);
    push_str(&mut out, &mut first, "ocsf_version", &r.ocsf_version);
    push_opt_str(
        &mut out,
        &mut first,
        "parent_span_id",
        r.parent_span_id.as_deref(),
    );
    push_str(&mut out, &mut first, "proxy_mode", &r.proxy_mode);
    push_str(&mut out, &mut first, "proxy_spiffe_id", &r.proxy_spiffe_id);
    push_str(&mut out, &mut first, "reason_code", &r.reason_code);
    push_str(&mut out, &mut first, "receipt_id", &r.receipt_id);
    push_str(&mut out, &mut first, "route_kind", &r.route_kind);
    push_str(&mut out, &mut first, "schema", &r.schema);

    // `"sig"` sorts strictly between `"schema"` and `"span_id"` / `"spend_microusd"` / `"taint_c"`.
    let sig_insert_offset = out.len();

    push_opt_str(&mut out, &mut first, "span_id", r.span_id.as_deref());
    if let Some(spend) = r.spend_microusd {
        push_u64(&mut out, &mut first, "spend_microusd", spend);
    }
    push_u64(&mut out, &mut first, "taint_c", u64::from(r.taint_c));
    push_u64(&mut out, &mut first, "taint_i", u64::from(r.taint_i));
    push_str(&mut out, &mut first, "target_uri", &r.target_uri);
    push_u64(&mut out, &mut first, "timestamp_ms", r.timestamp_ms);
    push_opt_str(&mut out, &mut first, "tool_name", r.tool_name.as_deref());
    push_str(&mut out, &mut first, "trace_id", &r.trace_id);
    out.push('}');

    (out, sig_insert_offset)
}

fn sign_action_receipt_with_cached_key(
    mut receipt: ActionReceiptV1,
    signing_key: &SigningKey,
    keyid: &str,
    session_key: &[u8; 16],
) -> SignedActionReceipt {
    let (signing_jcs, sig_insert_offset) = serialize_receipt_jcs_split(&receipt);
    let ocsf_sha256 = format!(
        "sha256:{}",
        hex::encode(Sha256::digest(signing_jcs.as_bytes()))
    );

    let mut sign_msg = Vec::with_capacity(ACTION_RECEIPT_DOMAIN_SEP.len() + signing_jcs.len());
    sign_msg.extend_from_slice(ACTION_RECEIPT_DOMAIN_SEP);
    sign_msg.extend_from_slice(signing_jcs.as_bytes());
    let receipt_sig = signing_key.sign(&sign_msg);
    let mut b64_buf = [0_u8; 88];
    let b64_len = URL_SAFE_NO_PAD
        .encode_slice(receipt_sig.to_bytes(), &mut b64_buf)
        .unwrap_or(0);
    let sig_b64 = core::str::from_utf8(&b64_buf[..b64_len]).unwrap_or_default();
    let mut sig_str = String::with_capacity("ed25519:base64url:".len() + sig_b64.len());
    sig_str.push_str("ed25519:base64url:");
    sig_str.push_str(sig_b64);
    receipt.sig = sig_str;

    // Construct canonical full JCS by splicing `,"sig":"..."` directly at `sig_insert_offset`
    // (zero serde_json::Value allocations, zero sorting).
    let mut full_jcs = String::with_capacity(signing_jcs.len() + receipt.sig.len() + 10);
    full_jcs.push_str(&signing_jcs[..sig_insert_offset]);
    full_jcs.push_str(",\"sig\":");
    write_jcs_string_into(&receipt.sig, &mut full_jcs);
    full_jcs.push_str(&signing_jcs[sig_insert_offset..]);

    let pae = dsse_pae(DSSE_IN_TOTO_PAYLOAD_TYPE, full_jcs.as_bytes());
    let dsse_sig = signing_key.sign(&pae);
    let dsse = DsseEnvelope {
        payload_type: DSSE_IN_TOTO_PAYLOAD_TYPE.to_string(),
        payload: STANDARD.encode(full_jcs.as_bytes()),
        signatures: vec![DsseSignature {
            keyid: keyid.to_string(),
            sig: STANDARD.encode(dsse_sig.to_bytes()),
        }],
    };

    let receipt_ref = compute_receipt_ref(
        &receipt.receipt_id,
        &ocsf_sha256,
        receipt.lineage_hex.as_deref(),
        session_key,
    );

    SignedActionReceipt {
        receipt,
        dsse,
        ocsf_sha256,
        receipt_ref,
    }
}

/// Computes the HMAC-SHA256 authenticated `X-Caplock-Receipt-Ref` header value pairing the
/// receipt identifier, OCSF SHA-256 digest, and optional 32-hex `X-Caplock-Lineage` tag.
///
/// Format: `"v1:<receipt_id>:<64-lowercase-hex-hmac-sha256>"`.
#[must_use]
pub fn compute_receipt_ref(
    receipt_id: &str,
    ocsf_sha256: &str,
    lineage_hex: Option<&str>,
    session_key: &[u8; 16],
) -> String {
    type HmacSha256 = Hmac<Sha256>;
    // HmacSha256 accepts keys of any length; fallback unreachable for valid 16-byte key.
    let tag_hex = match HmacSha256::new_from_slice(session_key) {
        Ok(mut mac) => {
            mac.update(b"caplock.receipt_ref.v1\0");
            mac.update(receipt_id.as_bytes());
            mac.update(b"\0");
            mac.update(ocsf_sha256.as_bytes());
            mac.update(b"\0");
            if let Some(lineage) = lineage_hex {
                mac.update(lineage.as_bytes());
            }
            hex::encode(mac.finalize().into_bytes())
        }
        Err(_) => hex::encode(Sha256::digest(receipt_id.as_bytes())),
    };
    format!("v1:{receipt_id}:{tag_hex}")
}

/// Signs an [`ActionReceiptV1`] with Ed25519 (`verify_strict`-compatible) and wraps it in a
/// standard `in-toto` DSSE v1.0 [`DsseEnvelope`].
///
/// # Errors
/// Returns [`ProxyError::Canonicalization`] if JCS encoding fails.
pub fn sign_action_receipt(
    receipt: ActionReceiptV1,
    signing_seed: &[u8; 32],
    session_key: &[u8; 16],
) -> Result<SignedActionReceipt, ProxyError> {
    let sk = SigningKey::from_bytes(signing_seed);
    let keyid = compute_keyid(&sk.verifying_key().to_bytes());
    Ok(sign_action_receipt_with_cached_key(
        receipt,
        &sk,
        &keyid,
        session_key,
    ))
}

/// Strictly verifies an [`ActionReceiptV1`]'s schema, OCSF class UID, and Ed25519 signature.
///
/// Returns the verified `"sha256:<64-hex>"` digest on success.
///
/// # Errors
/// Returns [`ProxyError::Crypto`] or [`ProxyError::Canonicalization`] if verification fails.
pub fn verify_action_receipt(
    receipt: &ActionReceiptV1,
    verifying_key: &[u8; 32],
) -> Result<String, ProxyError> {
    if receipt.schema != ACTION_RECEIPT_SCHEMA_V1 {
        return Err(ProxyError::Crypto(format!(
            "unexpected ActionReceipt schema `{}`; expected `{ACTION_RECEIPT_SCHEMA_V1}`",
            receipt.schema
        )));
    }
    if receipt.class_uid != OCSF_CLASS_AUTHENTICATION
        && receipt.class_uid != OCSF_CLASS_API_ACTIVITY
    {
        return Err(ProxyError::Crypto(format!(
            "unsupported OCSF class_uid {}; expected 3002 or 6003",
            receipt.class_uid
        )));
    }
    let jcs = action_receipt_signing_jcs(receipt)?;
    verify_detached_ed25519_str(
        ACTION_RECEIPT_DOMAIN_SEP,
        jcs.as_bytes(),
        &receipt.sig,
        verifying_key,
    )
    .map_err(|e| ProxyError::Crypto(format!("ActionReceipt Ed25519 verify_strict failed: {e}")))?;

    Ok(format!(
        "sha256:{}",
        hex::encode(Sha256::digest(jcs.as_bytes()))
    ))
}

/// Generates a fresh 32-character lowercase hex `OpenTelemetry` `trace_id` (`128` bits).
#[must_use]
pub fn generate_trace_id() -> String {
    hex::encode(uuid::Uuid::new_v4().as_bytes())
}

enum SinkCommand {
    Line(String),
    Flush(SyncSender<()>),
    Shutdown,
}

struct AsyncNdjsonSink {
    tx: SyncSender<SinkCommand>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl AsyncNdjsonSink {
    fn spawn(path: PathBuf) -> Self {
        let (tx, rx) = mpsc::sync_channel::<SinkCommand>(4_096);
        let worker = std::thread::Builder::new()
            .name("caplock-receipt-sink".to_string())
            .spawn(move || {
                let mut writer: Option<BufWriter<std::fs::File>> = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&path)
                    .ok()
                    .map(BufWriter::new);

                let ensure_writer = |w: &mut Option<BufWriter<std::fs::File>>| {
                    if w.is_none() {
                        *w = OpenOptions::new()
                            .create(true)
                            .append(true)
                            .open(&path)
                            .ok()
                            .map(BufWriter::new);
                    }
                };

                while let Ok(cmd) = rx.recv() {
                    match cmd {
                        SinkCommand::Line(line) => {
                            ensure_writer(&mut writer);
                            if let Some(ref mut w) = writer {
                                let _ = w.write_all(line.as_bytes());
                            }
                            let mut should_shutdown = false;
                            while let Ok(next) = rx.try_recv() {
                                match next {
                                    SinkCommand::Line(l) => {
                                        if let Some(ref mut w) = writer {
                                            let _ = w.write_all(l.as_bytes());
                                        }
                                    }
                                    SinkCommand::Flush(ack) => {
                                        if let Some(ref mut w) = writer {
                                            let _ = w.flush();
                                        }
                                        let _ = ack.send(());
                                    }
                                    SinkCommand::Shutdown => {
                                        should_shutdown = true;
                                        break;
                                    }
                                }
                            }
                            if let Some(ref mut w) = writer {
                                let _ = w.flush();
                            }
                            if should_shutdown {
                                break;
                            }
                        }
                        SinkCommand::Flush(ack) => {
                            if let Some(ref mut w) = writer {
                                let _ = w.flush();
                            }
                            let _ = ack.send(());
                        }
                        SinkCommand::Shutdown => {
                            if let Some(ref mut w) = writer {
                                let _ = w.flush();
                            }
                            break;
                        }
                    }
                }
            })
            .ok();

        Self {
            tx,
            worker: Mutex::new(worker),
        }
    }

    fn enqueue(&self, line: String) {
        let _ = self.tx.send(SinkCommand::Line(line));
    }

    fn flush(&self) {
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        if self.tx.send(SinkCommand::Flush(ack_tx)).is_ok() {
            let _ = ack_rx.recv();
        }
    }
}

impl Drop for AsyncNdjsonSink {
    fn drop(&mut self) {
        let _ = self.tx.send(SinkCommand::Shutdown);
        if let Some(handle) = self.worker.lock().take() {
            let _ = handle.join();
        }
    }
}

/// Thread-safe signed `ActionReceipt/v1` logger backed by a bounded in-memory ring buffer,
/// precomputed Ed25519 signing key & keyid, and an optional non-blocking NDJSON audit log sink.
pub struct ActionReceiptLogger {
    signing_key: SigningKey,
    keyid: String,
    session_key: Zeroizing<[u8; 16]>,
    max_entries: usize,
    sink_path: Option<PathBuf>,
    sink: Option<AsyncNdjsonSink>,
    ring: Mutex<VecDeque<SignedActionReceipt>>,
}

impl fmt::Debug for ActionReceiptLogger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActionReceiptLogger")
            .field("signing_seed", &"<redacted>")
            .field("session_key", &"<redacted>")
            .field("keyid", &self.keyid)
            .field("max_entries", &self.max_entries)
            .field("sink_path", &self.sink_path)
            .field("buffered_entries", &self.ring.lock().len())
            .finish_non_exhaustive()
    }
}

impl ActionReceiptLogger {
    /// Creates a new [`ActionReceiptLogger`] with default ring-buffer capacity (`8,192`).
    #[must_use]
    pub fn new(signing_seed: [u8; 32], session_key: [u8; 16], sink_path: Option<PathBuf>) -> Self {
        Self::with_capacity(
            signing_seed,
            session_key,
            sink_path,
            DEFAULT_RECEIPT_RING_CAPACITY,
        )
    }

    /// Creates a new [`ActionReceiptLogger`] with an explicit ring-buffer capacity.
    #[must_use]
    pub fn with_capacity(
        signing_seed: [u8; 32],
        session_key: [u8; 16],
        sink_path: Option<PathBuf>,
        max_entries: usize,
    ) -> Self {
        let signing_key = SigningKey::from_bytes(&signing_seed);
        let keyid = compute_keyid(&signing_key.verifying_key().to_bytes());
        let sink = sink_path.clone().map(AsyncNdjsonSink::spawn);
        Self {
            signing_key,
            keyid,
            session_key: Zeroizing::new(session_key),
            max_entries: max_entries.max(1),
            sink_path,
            sink,
            ring: Mutex::new(VecDeque::new()),
        }
    }

    /// Signs `receipt` using the cached Ed25519 key, appends it to the bounded ring buffer,
    /// enqueues it on the non-blocking NDJSON file sink (if configured), and returns the
    /// [`SignedActionReceipt`].
    ///
    /// # Errors
    /// Returns [`ProxyError::Canonicalization`] if JCS encoding fails.
    pub fn record(&self, receipt: ActionReceiptV1) -> Result<SignedActionReceipt, ProxyError> {
        let signed = sign_action_receipt_with_cached_key(
            receipt,
            &self.signing_key,
            &self.keyid,
            &self.session_key,
        );

        if let Some(ref sink) = self.sink {
            if let Ok(mut line) = serde_json::to_string(&signed) {
                line.push('\n');
                sink.enqueue(line);
            }
        }

        let mut guard = self.ring.lock();
        if guard.len() >= self.max_entries {
            let _ = guard.pop_front();
        }
        guard.push_back(signed.clone());
        Ok(signed)
    }

    /// Synchronously flushes any pending lines queued for the background NDJSON file sink.
    pub fn flush(&self) {
        if let Some(ref sink) = self.sink {
            sink.flush();
        }
    }

    /// Returns the total number of receipts currently stored in the ring buffer.
    #[must_use]
    pub fn len(&self) -> usize {
        self.ring.lock().len()
    }

    /// Returns `true` if no receipts have been recorded yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ring.lock().is_empty()
    }

    /// Returns all buffered receipts in chronological order.
    #[must_use]
    pub fn all(&self) -> Vec<SignedActionReceipt> {
        self.ring.lock().iter().cloned().collect()
    }

    /// Returns up to the most recent `limit` receipts (newest last).
    #[must_use]
    pub fn recent(&self, limit: usize) -> Vec<SignedActionReceipt> {
        let guard = self.ring.lock();
        let skip = guard.len().saturating_sub(limit);
        guard.iter().skip(skip).cloned().collect()
    }

    /// Exports all buffered receipts as newline-delimited JSON (`NDJSON`).
    ///
    /// # Errors
    /// Returns [`ProxyError::Canonicalization`] if JSON serialization fails.
    pub fn export_ndjson(&self) -> Result<String, ProxyError> {
        let guard = self.ring.lock();
        let mut out = String::new();
        for item in guard.iter() {
            let line = serde_json::to_string(item)
                .map_err(|e| ProxyError::Canonicalization(format!("NDJSON export error: {e}")))?;
            out.push_str(&line);
            out.push('\n');
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signature, VerifyingKey};
    use intentseal_verify::ed25519_verifying_key_from_seed;
    use std::sync::Arc;

    fn sample_receipt(seq: u64, class_uid: u32) -> ActionReceiptV1 {
        ActionReceiptV1 {
            schema: ACTION_RECEIPT_SCHEMA_V1.to_string(),
            receipt_id: format!("rcpt-{seq:08}"),
            ocsf_version: OCSF_VERSION.to_string(),
            class_uid,
            trace_id: generate_trace_id(),
            span_id: None,
            parent_span_id: None,
            timestamp_ms: 1_798_234_810_000 + seq,
            proxy_mode: "enforce".to_string(),
            decision: ReceiptDecision::Allow,
            reason_code: "ALLOW".to_string(),
            proxy_spiffe_id: "spiffe://caplock.local/ns/sec/sa/caplock-proxy".to_string(),
            actor_spiffe_id: Some("spiffe://acme.prod/ns/agents/sa/triage".to_string()),
            epoch_prefix: "0194b8f27c417e20".to_string(),
            agent_checksum: None,
            route_kind: "api".to_string(),
            method: "POST".to_string(),
            target_uri: "/v2/test".to_string(),
            tool_name: None,
            taint_c: 0,
            taint_i: 1,
            decision_latency_us: 42,
            http_status: 200,
            spend_microusd: None,
            lineage_hex: Some("0194b8f27c417e200000000b0009b74b".to_string()),
            sig: String::new(),
        }
    }

    #[test]
    fn receipt_schema_ocsf_classes_dsse_signature_and_hmac_ref_integrity() {
        let seed = [0xA5_u8; 32];
        let pk_bytes = ed25519_verifying_key_from_seed(&seed);
        let session_key = [0x3C_u8; 16];

        // Both OCSF 3002 (Authentication) and 6003 (API Activity) verify cleanly
        for class_uid in [OCSF_CLASS_AUTHENTICATION, OCSF_CLASS_API_ACTIVITY] {
            let signed = sign_action_receipt(sample_receipt(1, class_uid), &seed, &session_key)
                .expect("sign");
            let sha = verify_action_receipt(&signed.receipt, &pk_bytes).expect("verify");
            assert_eq!(sha, signed.ocsf_sha256);

            // Strictly verify in-toto DSSE v1.0 signature bytes!
            let payload_bytes = STANDARD
                .decode(&signed.dsse.payload)
                .expect("decode dsse payload");
            let pae = dsse_pae(&signed.dsse.payload_type, &payload_bytes);
            let sig_bytes = STANDARD
                .decode(&signed.dsse.signatures[0].sig)
                .expect("decode dsse sig");
            let sig = Signature::from_slice(&sig_bytes).expect("ed25519 sig");
            let vk = VerifyingKey::from_bytes(&pk_bytes).expect("vk");
            vk.verify_strict(&pae, &sig).expect("DSSE verify_strict");
        }

        // Invalid schema and unsupported OCSF class_uid MUST fail closed
        let mut bad_schema = sign_action_receipt(
            sample_receipt(2, OCSF_CLASS_API_ACTIVITY),
            &seed,
            &session_key,
        )
        .expect("sign")
        .receipt;
        bad_schema.schema = "caplock.action_receipt/v99".to_string();
        assert!(verify_action_receipt(&bad_schema, &pk_bytes).is_err());

        let mut bad_class = sign_action_receipt(
            sample_receipt(3, OCSF_CLASS_API_ACTIVITY),
            &seed,
            &session_key,
        )
        .expect("sign")
        .receipt;
        bad_class.class_uid = 9999;
        assert!(verify_action_receipt(&bad_class, &pk_bytes).is_err());

        // HMAC receipt_ref binds receipt_id, ocsf_sha256, and lineage_hex
        let ref1 = compute_receipt_ref("r1", "sha256:aa", Some("00"), &session_key);
        let ref2 = compute_receipt_ref("r1", "sha256:ab", Some("00"), &session_key);
        let ref3 = compute_receipt_ref("r1", "sha256:aa", Some("01"), &session_key);
        assert_ne!(ref1, ref2);
        assert_ne!(ref1, ref3);
    }

    #[test]
    fn receipt_logger_8192_ring_wraparound_zero_cap_clamp_and_debug_redaction() {
        let seed = [0x77_u8; 32];
        let session_key = [0x88_u8; 16];
        let logger = ActionReceiptLogger::new(seed, session_key, None);
        assert!(logger.is_empty());

        // Debug representation MUST redact cryptographic keys!
        let dbg = format!("{logger:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains("119, 119"));
        assert!(!dbg.contains("136, 136"));

        // Exact DEFAULT_RECEIPT_RING_CAPACITY (8,192) wrap-around without panic or unbounded growth
        let total = DEFAULT_RECEIPT_RING_CAPACITY + 16;
        for i in 0..total {
            let _ = logger
                .record(sample_receipt(i as u64, OCSF_CLASS_API_ACTIVITY))
                .expect("record");
        }
        assert_eq!(logger.len(), DEFAULT_RECEIPT_RING_CAPACITY);
        let all = logger.all();
        assert_eq!(all.len(), DEFAULT_RECEIPT_RING_CAPACITY);
        assert_eq!(all[0].receipt.receipt_id, "rcpt-00000016");
        assert_eq!(
            all.last().map(|r| r.receipt.receipt_id.as_str()),
            Some("rcpt-00008207")
        );
        let recent = logger.recent(5);
        assert_eq!(recent.len(), 5);
        assert_eq!(recent[0].receipt.receipt_id, "rcpt-00008203");

        // Zero capacity clamps safely to 1 without panic
        let tiny = ActionReceiptLogger::with_capacity(seed, session_key, None, 0);
        let _ = tiny
            .record(sample_receipt(1, OCSF_CLASS_API_ACTIVITY))
            .expect("1");
        let _ = tiny
            .record(sample_receipt(2, OCSF_CLASS_API_ACTIVITY))
            .expect("2");
        assert_eq!(tiny.len(), 1);
        assert_eq!(tiny.all()[0].receipt.receipt_id, "rcpt-00000002");
    }

    #[test]
    fn receipt_logger_concurrent_ndjson_file_appends_have_zero_interleaving() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let sink = tmp.path().join("concurrent.ndjson");
        let seed = [0x91_u8; 32];
        let pk = ed25519_verifying_key_from_seed(&seed);
        let logger = Arc::new(ActionReceiptLogger::new(
            seed,
            [0x42; 16],
            Some(sink.clone()),
        ));

        let mut threads = Vec::new();
        for t in 0..8_u64 {
            let l = Arc::clone(&logger);
            threads.push(std::thread::spawn(move || {
                for j in 0..25_u64 {
                    let _ = l
                        .record(sample_receipt(t * 100 + j, OCSF_CLASS_API_ACTIVITY))
                        .expect("concurrent record");
                }
            }));
        }
        for th in threads {
            th.join().expect("thread join");
        }
        logger.flush();

        assert_eq!(logger.len(), 200);
        let raw = std::fs::read_to_string(&sink).expect("read sink");
        let lines: Vec<&str> = raw.lines().collect();
        assert_eq!(lines.len(), 200);
        for line in lines {
            let parsed: SignedActionReceipt =
                serde_json::from_str(line).expect("valid non-interleaved JSON line");
            assert!(verify_action_receipt(&parsed.receipt, &pk).is_ok());
        }
    }

    #[test]
    fn direct_receipt_jcs_matches_canonicalize_jcs_byte_for_byte_with_span_ids() {
        let mut r = sample_receipt(99, OCSF_CLASS_API_ACTIVITY);
        r.span_id = Some("0123456789abcdef".to_string());
        r.parent_span_id = Some("fedcba9876543210".to_string());
        r.agent_checksum = Some("blake3:deadbeef".to_string());
        r.tool_name = Some("mcp://repo/tool\"quoted\\line\n".to_string());
        r.spend_microusd = Some(123_456);

        let seed = [0x33_u8; 32];
        let signed = sign_action_receipt(r.clone(), &seed, &[0x11; 16]).expect("sign");

        // Compare signing JCS against serde_json::Value + canonicalize_jcs_value oracle.
        let mut val = serde_json::to_value(&signed.receipt).expect("to_value");
        val.as_object_mut().expect("obj").remove("sig");
        let oracle_signing = intentseal_verify::canonicalize_jcs_value(&val).expect("oracle");
        let fast_signing = action_receipt_signing_jcs(&signed.receipt).expect("fast");
        assert_eq!(fast_signing, oracle_signing);

        // Compare full DSSE payload bytes against canonicalize_jcs(&signed.receipt) oracle!
        let dsse_bytes = STANDARD
            .decode(&signed.dsse.payload)
            .expect("decode dsse payload");
        let dsse_str = String::from_utf8(dsse_bytes).expect("utf8");
        let oracle_full =
            intentseal_verify::canonicalize_jcs(&signed.receipt).expect("oracle full");
        assert_eq!(dsse_str, oracle_full);
    }
}
