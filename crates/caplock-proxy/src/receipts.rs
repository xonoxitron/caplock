//! Signed `in-toto` DSSE / OCSF `ActionReceipt/v1` forensic audit logger, tamper-evident BLAKE3
//! hash-chaining worker, and `O(N)` batch-verified forensic ledger verifier.
//!
//! Produces Ed25519-signed `ActionReceiptV1` records mapped to OCSF v1.3.0 Class `3002`
//! (Authentication / Control-Plane Revocation) and Class `6003` (API / MCP / LLM Activity)
//! with `OpenTelemetry` `trace_id`, `epoch_prefix`, `agent_checksum`, `(C,I)` taint masks,
//! monotonic `chain_seq` / `prev_receipt_digest` hash-chain links, and decision latency in
//! microseconds, plus HMAC-SHA256 `X-Caplock-Receipt-Ref` headers.

use std::collections::VecDeque;
use std::fmt::{self, Write as _};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Instant;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use caplock_token::{
    compute_keyid, dsse_pae, verify_ed25519_batch_strict, DsseEnvelope, DsseSignature,
    DSSE_IN_TOTO_PAYLOAD_TYPE,
};
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use hmac::{Hmac, Mac as _};
use intentseal_verify::{verify_detached_ed25519_str, write_jcs_string_into};
use parking_lot::Mutex;
use rand::RngCore as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::error::ProxyError;
use crate::trace::encode_hex_16;

/// Canonical schema identifier for `ActionReceipt/v1` audit events.
pub const ACTION_RECEIPT_SCHEMA_V1: &str = "caplock.action_receipt/v1";

/// NUL-terminated domain separator prepended to `ActionReceipt/v1` JCS signing bytes.
pub const ACTION_RECEIPT_DOMAIN_SEP: &[u8] = b"caplock.action_receipt/v1\0";

/// Canonical genesis digest linked by the first chained receipt (`chain_seq == 0`).
pub const GENESIS_RECEIPT_DIGEST: &str =
    "blake3:0000000000000000000000000000000000000000000000000000000000000000";

/// NUL-terminated domain separator prepended to canonical full signed receipt JCS bytes
/// when computing tamper-evident hash-chain links.
pub const RECEIPT_CHAIN_DOMAIN_SEP: &[u8] = b"caplock.receipt_chain.v1\0";

/// Hard upper bound (in bytes) for a single NDJSON line accepted by [`verify_receipt_chain`]
/// (`256 KiB`, anti-OOM protection).
pub const MAX_RECEIPT_NDJSON_LINE_BYTES: usize = 256 * 1024;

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

const RECEIPT_WORKER_QUEUE_CAPACITY: usize = 4_096;
const RECEIPT_VERIFY_BATCH_SIZE: usize = 64;

const HEX_DIGITS: [u8; 16] = *b"0123456789abcdef";

const HEX_PAIRS: [[u8; 2]; 256] = {
    let mut table = [[0_u8; 2]; 256];
    let mut i = 0_usize;
    while i < 256 {
        table[i] = [HEX_DIGITS[i >> 4], HEX_DIGITS[i & 0x0F]];
        i += 1;
    }
    table
};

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
    /// Optional monotonic 0-based audit chain sequence number (additive in v0.3.0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_seq: Option<u64>,
    /// Optional `"blake3:<64-lowercase-hex>"` chain link over previous signed receipt canonical JCS
    /// (additive in v0.3.0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_receipt_digest: Option<String>,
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

/// Computes the canonical `"blake3:<64-lowercase-hex>"` hash-chain digest over a signed
/// [`ActionReceiptV1`] (including its `"sig"` field) prefixed with [`RECEIPT_CHAIN_DOMAIN_SEP`].
///
/// # Errors
/// Returns [`ProxyError::Crypto`] if `receipt.sig` is empty.
pub fn compute_signed_receipt_digest(receipt: &ActionReceiptV1) -> Result<String, ProxyError> {
    if receipt.sig.is_empty() {
        return Err(ProxyError::Crypto(
            "cannot compute receipt chain digest for unsigned ActionReceiptV1".to_string(),
        ));
    }
    let (signing_jcs, sig_insert_offset) = serialize_receipt_jcs_split(receipt);
    let full_jcs = splice_sig_into_jcs(&signing_jcs, sig_insert_offset, &receipt.sig);
    Ok(compute_digest_from_full_jcs(full_jcs.as_bytes()))
}

#[inline]
fn splice_sig_into_jcs(signing_jcs: &str, sig_insert_offset: usize, sig: &str) -> String {
    let mut full_jcs = String::with_capacity(signing_jcs.len() + sig.len() + 10);
    full_jcs.push_str(&signing_jcs[..sig_insert_offset]);
    full_jcs.push_str(",\"sig\":");
    write_jcs_string_into(sig, &mut full_jcs);
    full_jcs.push_str(&signing_jcs[sig_insert_offset..]);
    full_jcs
}

#[inline]
fn compute_digest_from_full_jcs(full_jcs_bytes: &[u8]) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(RECEIPT_CHAIN_DOMAIN_SEP);
    hasher.update(full_jcs_bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(7 + 64);
    out.push_str("blake3:");
    push_lower_hex(digest.as_bytes(), &mut out);
    out
}

#[inline]
fn push_lower_hex(bytes: &[u8], out: &mut String) {
    let mut buf = [0_u8; 64];
    if bytes.len() == 32 {
        let mut i = 0;
        while i < 32 {
            let pair = HEX_PAIRS[usize::from(bytes[i])];
            buf[i * 2] = pair[0];
            buf[i * 2 + 1] = pair[1];
            i += 1;
        }
        if let Ok(s) = core::str::from_utf8(&buf) {
            out.push_str(s);
            return;
        }
    }
    out.push_str(&hex::encode(bytes));
}

/// Serializes `receipt` directly into canonical RFC 8785 JCS without `"sig"`, returning
/// `(signing_jcs, sig_insert_offset)` where `sig_insert_offset` is the exact byte index right
/// after `"schema":"..."` where `,"sig":"..."` belongs in canonical UTF-16 key order.
#[allow(clippy::too_many_lines)]
fn serialize_receipt_jcs_split(r: &ActionReceiptV1) -> (String, usize) {
    let mut out = String::with_capacity(640);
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

    // Strict RFC 8785 UTF-16 / ASCII key order across all 28 fields of ActionReceiptV1:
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
    if let Some(seq) = r.chain_seq {
        push_u64(&mut out, &mut first, "chain_seq", seq);
    }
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
    push_opt_str(
        &mut out,
        &mut first,
        "prev_receipt_digest",
        r.prev_receipt_digest.as_deref(),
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

fn sign_action_receipt_with_cached_key_and_digest(
    mut receipt: ActionReceiptV1,
    signing_key: &SigningKey,
    keyid: &str,
    session_key: &[u8; 16],
    precomputed_ref: Option<String>,
) -> (SignedActionReceipt, String) {
    let (signing_jcs, sig_insert_offset) = serialize_receipt_jcs_split(&receipt);
    let sha_bytes = Sha256::digest(signing_jcs.as_bytes());
    let mut ocsf_sha256 = String::with_capacity(7 + 64);
    ocsf_sha256.push_str("sha256:");
    push_lower_hex(&sha_bytes, &mut ocsf_sha256);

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
    let full_jcs = splice_sig_into_jcs(&signing_jcs, sig_insert_offset, &receipt.sig);
    let chain_digest = compute_digest_from_full_jcs(full_jcs.as_bytes());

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

    let receipt_ref = precomputed_ref.unwrap_or_else(|| {
        compute_receipt_ref(
            &receipt.receipt_id,
            &ocsf_sha256,
            receipt.lineage_hex.as_deref(),
            session_key,
        )
    });

    (
        SignedActionReceipt {
            receipt,
            dsse,
            ocsf_sha256,
            receipt_ref,
        },
        chain_digest,
    )
}

/// Fast inline SHA-256 over immutable pre-chain receipt fields used by the zero-Ed25519
/// `enqueue_with_ref` fast path.
#[inline]
fn compute_pre_chain_sha256(r: &ActionReceiptV1) -> String {
    let mut h = Sha256::new();
    h.update(b"caplock.pre_chain_ref.v1\0");
    h.update(r.receipt_id.as_bytes());
    h.update([0]);
    h.update(r.trace_id.as_bytes());
    h.update([0]);
    h.update(r.timestamp_ms.to_be_bytes());
    h.update(r.epoch_prefix.as_bytes());
    h.update([0]);
    h.update(r.route_kind.as_bytes());
    h.update([0]);
    h.update(r.method.as_bytes());
    h.update([0]);
    h.update(r.target_uri.as_bytes());
    h.update([0]);
    h.update(r.reason_code.as_bytes());
    h.update([0]);
    h.update(r.http_status.to_be_bytes());
    let digest = h.finalize();
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256:");
    push_lower_hex(&digest, &mut out);
    out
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
    let mut out = String::with_capacity(4 + receipt_id.len() + 64);
    out.push_str("v1:");
    out.push_str(receipt_id);
    out.push(':');
    if let Ok(mut mac) = HmacSha256::new_from_slice(session_key) {
        mac.update(b"caplock.receipt_ref.v1\0");
        mac.update(receipt_id.as_bytes());
        mac.update(b"\0");
        mac.update(ocsf_sha256.as_bytes());
        mac.update(b"\0");
        if let Some(lineage) = lineage_hex {
            mac.update(lineage.as_bytes());
        }
        push_lower_hex(&mac.finalize().into_bytes(), &mut out);
    } else {
        let digest = Sha256::digest(receipt_id.as_bytes());
        push_lower_hex(&digest, &mut out);
    }
    out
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
    let (signed, _) =
        sign_action_receipt_with_cached_key_and_digest(receipt, &sk, &keyid, session_key, None);
    Ok(signed)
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

    let digest = Sha256::digest(jcs.as_bytes());
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256:");
    push_lower_hex(&digest, &mut out);
    Ok(out)
}

/// Generates a non-zero 32-character lowercase hex `OpenTelemetry` `trace_id` (`128` bits)
/// using the thread-local CSPRNG and a 512-byte LUT (zero `getrandom()` syscalls per request).
#[must_use]
pub fn generate_trace_id() -> String {
    let mut raw = [0_u8; 16];
    rand::thread_rng().fill_bytes(&mut raw);
    if raw == [0_u8; 16] {
        raw[15] = 1;
    }
    encode_hex_16(&raw)
}

enum ReceiptWorkerCmd {
    SignAsync {
        receipt: ActionReceiptV1,
        precomputed_ref: String,
    },
    SignSync {
        receipt: ActionReceiptV1,
        precomputed_ref: Option<String>,
        require_durable_flush: bool,
        reply: SyncSender<Result<SignedActionReceipt, ProxyError>>,
    },
    Flush(SyncSender<()>),
    LastDigest(SyncSender<String>),
    Shutdown(SyncSender<()>),
}

struct ReceiptWorkerState {
    signing_key: SigningKey,
    keyid: String,
    session_key: Zeroizing<[u8; 16]>,
    next_chain_seq: Option<u64>,
    prev_receipt_digest: String,
    needs_leading_newline: bool,
    max_entries: usize,
    ring: Arc<Mutex<VecDeque<SignedActionReceipt>>>,
    sink_path: Option<PathBuf>,
    writer: Option<BufWriter<File>>,
    write_errors_total: Arc<AtomicU64>,
    last_write_error: Arc<Mutex<Option<String>>>,
}

impl ReceiptWorkerState {
    fn record_write_error(&self, err_msg: &str) {
        let count = self.write_errors_total.fetch_add(1, Ordering::AcqRel) + 1;
        *self.last_write_error.lock() = Some(err_msg.to_string());
        if count <= 10 || count.is_power_of_two() || count % 64 == 0 {
            tracing::error!(
                receipt_write_errors_total = count,
                error = %err_msg,
                "CAPLOCK audit receipt persistence failed"
            );
        }
    }

    fn ensure_writer(&mut self) -> Result<(), String> {
        if self.writer.is_some() {
            return Ok(());
        }
        let Some(ref path) = self.sink_path else {
            return Ok(());
        };
        match open_regular_file_append(path) {
            Ok(file) => {
                let mut buf = BufWriter::new(file);
                if self.needs_leading_newline {
                    if let Err(err) = buf.write_all(b"\n") {
                        let msg = format!(
                            "failed writing leading newline to receipt log `{}`: {err}",
                            path.display()
                        );
                        self.record_write_error(&msg);
                        return Err(msg);
                    }
                    self.needs_leading_newline = false;
                }
                self.writer = Some(buf);
                Ok(())
            }
            Err(err) => {
                let msg = format!("failed opening receipt log `{}`: {err}", path.display());
                self.record_write_error(&msg);
                Err(msg)
            }
        }
    }

    fn flush_writer(&mut self) -> Result<(), String> {
        if let Some(ref mut w) = self.writer {
            if let Err(err) = w.flush() {
                self.writer = None;
                let msg = format!("failed flushing receipt log: {err}");
                self.record_write_error(&msg);
                return Err(msg);
            }
        }
        Ok(())
    }

    fn persist_signed_receipt(
        &mut self,
        signed: &SignedActionReceipt,
        durable_flush: bool,
    ) -> Result<(), String> {
        if self.sink_path.is_none() {
            return Ok(());
        }
        self.ensure_writer()?;
        let mut line = serde_json::to_string(signed)
            .map_err(|e| format!("failed serializing signed receipt to NDJSON: {e}"))?;
        line.push('\n');
        let write_res = if let Some(ref mut w) = self.writer {
            w.write_all(line.as_bytes())
        } else {
            Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "receipt writer unavailable",
            ))
        };
        if let Err(err) = write_res {
            self.writer = None;
            let msg = format!("failed writing audit receipt record: {err}");
            self.record_write_error(&msg);
            return Err(msg);
        }
        if durable_flush {
            self.flush_writer()?;
        }
        Ok(())
    }

    fn process_sign(
        &mut self,
        mut receipt: ActionReceiptV1,
        precomputed_ref: Option<String>,
        durable_flush: bool,
    ) -> (SignedActionReceipt, Result<(), String>) {
        if let Some(seq) = self.next_chain_seq {
            receipt.chain_seq = Some(seq);
            receipt.prev_receipt_digest = Some(self.prev_receipt_digest.clone());
            self.next_chain_seq = seq.checked_add(1);
        } else {
            receipt.chain_seq = None;
            receipt.prev_receipt_digest = None;
        }

        let (signed, next_digest) = sign_action_receipt_with_cached_key_and_digest(
            receipt,
            &self.signing_key,
            &self.keyid,
            &self.session_key,
            precomputed_ref,
        );

        self.prev_receipt_digest = next_digest;
        let persist_res = self.persist_signed_receipt(&signed, durable_flush);

        {
            let mut guard = self.ring.lock();
            if guard.len() >= self.max_entries {
                let _ = guard.pop_front();
            }
            guard.push_back(signed.clone());
        }

        (signed, persist_res)
    }
}

/// Opens `path` read-only ONLY if `lstat` confirms it is a regular file (never following symlinks
/// or blocking on Unix FIFOs/named pipes) and verifies the opened file descriptor matches.
fn open_regular_file_readonly(path: &Path) -> Result<File, std::io::Error> {
    let lstat = std::fs::symlink_metadata(path)?;
    if !lstat.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "receipt log path must be a regular file (symlinks and special files rejected)",
        ));
    }
    let file = File::open(path)?;
    let fd_meta = file.metadata()?;
    if !fd_meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "opened receipt log descriptor is not a regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if lstat.dev() != fd_meta.dev() || lstat.ino() != fd_meta.ino() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "receipt log path changed concurrently during open (TOCTOU rejected)",
            ));
        }
    }
    Ok(file)
}

/// Opens `path` for append ONLY if it is a regular file or does not yet exist (creating atomically
/// with `create_new` so symlinks, FIFOs, sockets, directories, and devices are never opened).
fn open_regular_file_append(path: &Path) -> Result<File, std::io::Error> {
    match std::fs::symlink_metadata(path) {
        Ok(lstat) => {
            if !lstat.file_type().is_file() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "receipt log path must be a regular file (symlinks and special files rejected)",
                ));
            }
            let file = OpenOptions::new().append(true).open(path)?;
            let fd_meta = file.metadata()?;
            if !fd_meta.is_file() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "opened receipt log descriptor is not a regular file",
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt as _;
                if lstat.dev() != fd_meta.dev() || lstat.ino() != fd_meta.ino() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "receipt log path changed concurrently during open (TOCTOU rejected)",
                    ));
                }
            }
            Ok(file)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let file = OpenOptions::new()
                .create_new(true)
                .append(true)
                .open(path)?;
            let fd_meta = file.metadata()?;
            if !fd_meta.is_file() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "newly created receipt log descriptor is not a regular file",
                ));
            }
            Ok(file)
        }
        Err(err) => Err(err),
    }
}

struct ResumeChainState {
    next_seq: Option<u64>,
    prev_digest: String,
    needs_leading_newline: bool,
}

/// Resumes `(next_chain_seq, prev_receipt_digest, needs_leading_newline)` from the last valid
/// non-empty line of an existing regular NDJSON audit log so proxy restarts continue the hash
/// chain seamlessly without forking, hanging on FIFOs, following symlinks, or gluing records onto
/// crash-truncated unterminated trailing lines.
fn resume_chain_state_from_sink(path: &Path) -> ResumeChainState {
    let default_state = || ResumeChainState {
        next_seq: Some(0),
        prev_digest: GENESIS_RECEIPT_DIGEST.to_string(),
        needs_leading_newline: false,
    };

    let Ok(mut file) = open_regular_file_readonly(path) else {
        return default_state();
    };
    let Ok(meta) = file.metadata() else {
        return default_state();
    };
    let len = meta.len();
    if len == 0 {
        return default_state();
    }

    // Bounded tail read: inspect at most the last `MAX_RECEIPT_NDJSON_LINE_BYTES + 64` bytes.
    let window = u64::try_from(MAX_RECEIPT_NDJSON_LINE_BYTES.saturating_add(64)).unwrap_or(262_208);
    let skipped_head = len > window;
    if skipped_head && file.seek(SeekFrom::Start(len - window)).is_err() {
        return default_state();
    }

    let cap = usize::try_from(len.min(window)).unwrap_or(MAX_RECEIPT_NDJSON_LINE_BYTES);
    let mut buf = Vec::with_capacity(cap);
    if file.take(window).read_to_end(&mut buf).is_err() {
        return default_state();
    }
    let needs_leading_newline = !buf.is_empty() && !buf.ends_with(b"\n");

    let slice = if skipped_head {
        // Discard any partial leading line created by seeking into the middle of a line.
        match buf.iter().position(|&b| b == b'\n') {
            Some(pos) => &buf[pos + 1..],
            None => {
                return ResumeChainState {
                    needs_leading_newline,
                    ..default_state()
                };
            }
        }
    } else {
        buf.as_slice()
    };

    let Ok(text) = core::str::from_utf8(slice) else {
        return ResumeChainState {
            needs_leading_newline,
            ..default_state()
        };
    };

    // Walk backwards to locate the last valid chained receipt so a crash-truncated trailing line
    // does not silently reset the chain back to genesis.
    for candidate in text.lines().rev() {
        if candidate.trim().is_empty() {
            continue;
        }
        let receipt_opt = if let Ok(signed) = serde_json::from_str::<SignedActionReceipt>(candidate)
        {
            Some(signed.receipt)
        } else {
            serde_json::from_str::<ActionReceiptV1>(candidate).ok()
        };
        if let Some(last_receipt) = receipt_opt {
            if let Some(last_seq) = last_receipt.chain_seq {
                if let Ok(digest) = compute_signed_receipt_digest(&last_receipt) {
                    return ResumeChainState {
                        next_seq: last_seq.checked_add(1),
                        prev_digest: digest,
                        needs_leading_newline,
                    };
                }
            }
        }
    }

    ResumeChainState {
        needs_leading_newline,
        ..default_state()
    }
}

/// Thread-safe signed & hash-chained `ActionReceipt/v1` logger backed by a single-owner
/// background signing/chaining/NDJSON thread (`caplock-receipt-signer`) and bounded ring buffer.
///
/// Offloads both Ed25519 signatures, DSSE enveloping, BLAKE3 hash chaining, and NDJSON disk I/O
/// off the Tokio L7 hot path while maintaining strict FIFO linear chain ordering across both
/// [`Self::enqueue_with_ref`] (async fast path) and [`Self::record`] (synchronous barrier path).
pub struct ActionReceiptLogger {
    keyid: String,
    session_key: Zeroizing<[u8; 16]>,
    max_entries: usize,
    sink_path: Option<PathBuf>,
    fail_closed_backpressure: bool,
    fail_closed_on_write_error: Arc<AtomicBool>,
    write_errors_total: Arc<AtomicU64>,
    last_write_error: Arc<Mutex<Option<String>>>,
    tx: SyncSender<ReceiptWorkerCmd>,
    ring: Arc<Mutex<VecDeque<SignedActionReceipt>>>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl fmt::Debug for ActionReceiptLogger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActionReceiptLogger")
            .field("signing_seed", &"<redacted>")
            .field("session_key", &"<redacted>")
            .field("keyid", &self.keyid)
            .field("max_entries", &self.max_entries)
            .field("sink_path", &self.sink_path)
            .field("fail_closed_backpressure", &self.fail_closed_backpressure)
            .field(
                "fail_closed_on_write_error",
                &self.fail_closed_on_write_error.load(Ordering::Acquire),
            )
            .field(
                "write_errors_total",
                &self.write_errors_total.load(Ordering::Acquire),
            )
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
    ///
    /// If `sink_path` already exists and ends with a valid chained receipt, the background worker
    /// automatically resumes `(chain_seq + 1, prev_receipt_digest)` so restarts never fork the log.
    #[must_use]
    pub fn with_capacity(
        signing_seed: [u8; 32],
        session_key: [u8; 16],
        sink_path: Option<PathBuf>,
        max_entries: usize,
    ) -> Self {
        let signing_key = SigningKey::from_bytes(&signing_seed);
        let keyid = compute_keyid(&signing_key.verifying_key().to_bytes());
        let clamped_max = max_entries.max(1);
        let ring = Arc::new(Mutex::new(VecDeque::new()));

        let resumed = sink_path.as_deref().map_or_else(
            || ResumeChainState {
                next_seq: Some(0),
                prev_digest: GENESIS_RECEIPT_DIGEST.to_string(),
                needs_leading_newline: false,
            },
            resume_chain_state_from_sink,
        );

        let (tx, rx) = mpsc::sync_channel::<ReceiptWorkerCmd>(RECEIPT_WORKER_QUEUE_CAPACITY);
        let write_errors_total = Arc::new(AtomicU64::new(0));
        let last_write_error = Arc::new(Mutex::new(None));
        let fail_closed_on_write_error = Arc::new(AtomicBool::new(false));
        let state = ReceiptWorkerState {
            signing_key,
            keyid: keyid.clone(),
            session_key: Zeroizing::new(session_key),
            next_chain_seq: resumed.next_seq,
            prev_receipt_digest: resumed.prev_digest,
            needs_leading_newline: resumed.needs_leading_newline,
            max_entries: clamped_max,
            ring: Arc::clone(&ring),
            sink_path: sink_path.clone(),
            writer: None,
            write_errors_total: Arc::clone(&write_errors_total),
            last_write_error: Arc::clone(&last_write_error),
        };

        let worker = std::thread::Builder::new()
            .name("caplock-receipt-signer".to_string())
            .spawn(move || run_receipt_worker(state, &rx))
            .ok();

        Self {
            keyid,
            session_key: Zeroizing::new(session_key),
            max_entries: clamped_max,
            sink_path,
            fail_closed_backpressure: false,
            fail_closed_on_write_error,
            write_errors_total,
            last_write_error,
            tx,
            ring,
            worker: Mutex::new(worker),
        }
    }

    /// Configures whether failed NDJSON audit journal writes fail closed on request enforcement.
    pub fn set_fail_closed_on_write_error(&self, enabled: bool) {
        self.fail_closed_on_write_error
            .store(enabled, Ordering::Release);
    }

    /// Returns `true` when fail-closed audit persistence enforcement is enabled.
    #[must_use]
    pub fn is_fail_closed_on_write_error(&self) -> bool {
        self.fail_closed_on_write_error.load(Ordering::Acquire)
    }

    /// Returns the total cumulative count of failed audit receipt persistence attempts
    /// (open, write, flush, or symlink/TOCTOU rejections).
    #[must_use]
    pub fn write_error_count(&self) -> u64 {
        self.write_errors_total.load(Ordering::Acquire)
    }

    /// Returns the shared atomic write-error counter for lock-free Prometheus exposition.
    #[must_use]
    pub fn write_error_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.write_errors_total)
    }

    /// Returns the most recent audit persistence error diagnostic, if any.
    #[must_use]
    pub fn last_write_error(&self) -> Option<String> {
        self.last_write_error.lock().clone()
    }

    /// Configures backpressure handling on [`Self::enqueue_with_ref`].
    ///
    /// - `false` (default): falls back to blocking channel `send` when the 4,096-entry queue is
    ///   full so zero receipts are ever dropped.
    /// - `true`: fails closed immediately with [`ProxyError::Io`] when the queue is full.
    #[must_use]
    pub const fn with_fail_closed_backpressure(mut self, enabled: bool) -> Self {
        self.fail_closed_backpressure = enabled;
        self
    }

    /// Zero-Ed25519 `ALLOW` fast path: computes the authenticated `X-Caplock-Receipt-Ref` HMAC
    /// inline (~1-2 µs) and enqueues `receipt` onto the single-owner signing + hash-chaining
    /// background worker.
    ///
    /// When fail-closed audit persistence is enabled (`set_fail_closed_on_write_error(true)`)
    /// and a file sink is configured, this path synchronously verifies disk write + flush so
    /// zero requests are permitted when the audit journal cannot persist.
    ///
    /// # Errors
    /// Returns [`ProxyError::AuditPersistenceFailure`] if fail-closed audit persistence is active
    /// and writing/flushing to disk fails, or [`ProxyError::Io`] if backpressure/worker fails.
    pub fn enqueue_with_ref(&self, receipt: ActionReceiptV1) -> Result<String, ProxyError> {
        let pre_sha = compute_pre_chain_sha256(&receipt);
        let receipt_ref = compute_receipt_ref(
            &receipt.receipt_id,
            &pre_sha,
            receipt.lineage_hex.as_deref(),
            &self.session_key,
        );
        if self.sink_path.is_some() && self.is_fail_closed_on_write_error() {
            let (reply_tx, reply_rx) = mpsc::sync_channel(1);
            self.tx
                .send(ReceiptWorkerCmd::SignSync {
                    receipt,
                    precomputed_ref: Some(receipt_ref.clone()),
                    require_durable_flush: true,
                    reply: reply_tx,
                })
                .map_err(|_| {
                    ProxyError::AuditPersistenceFailure(
                        "receipt signing worker disconnected".to_string(),
                    )
                })?;
            let _signed = reply_rx.recv().map_err(|_| {
                ProxyError::AuditPersistenceFailure(
                    "receipt signing worker dropped reply".to_string(),
                )
            })??;
            return Ok(receipt_ref);
        }
        let cmd = ReceiptWorkerCmd::SignAsync {
            receipt,
            precomputed_ref: receipt_ref.clone(),
        };
        match self.tx.try_send(cmd) {
            Ok(()) => Ok(receipt_ref),
            Err(mpsc::TrySendError::Full(cmd)) => {
                if self.fail_closed_backpressure {
                    Err(ProxyError::Io(
                        "receipt signing queue full (fail-closed)".to_string(),
                    ))
                } else {
                    self.tx.send(cmd).map_err(|_| {
                        ProxyError::Io("receipt signing worker disconnected".to_string())
                    })?;
                    Ok(receipt_ref)
                }
            }
            Err(mpsc::TrySendError::Disconnected(_)) => Err(ProxyError::Io(
                "receipt signing worker disconnected".to_string(),
            )),
        }
    }

    /// Synchronous barrier path: sends `receipt` through the same FIFO signing + hash-chaining
    /// worker channel, awaits its signed & chained [`SignedActionReceipt`], and returns it.
    ///
    /// Interleaving `record()` and `enqueue_with_ref()` strictly preserves linear
    /// `chain_seq = 0, 1, 2, ...` and `prev_receipt_digest` continuity.
    ///
    /// # Errors
    /// Returns [`ProxyError::AuditPersistenceFailure`] when fail-closed persistence is active and
    /// disk persistence fails, or [`ProxyError::Io`] if the background signing worker terminated.
    pub fn record(&self, receipt: ActionReceiptV1) -> Result<SignedActionReceipt, ProxyError> {
        let durable = self.sink_path.is_some() && self.is_fail_closed_on_write_error();
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.tx
            .send(ReceiptWorkerCmd::SignSync {
                receipt,
                precomputed_ref: None,
                require_durable_flush: durable,
                reply: reply_tx,
            })
            .map_err(|_| ProxyError::Io("receipt signing worker disconnected".to_string()))?;
        reply_rx
            .recv()
            .map_err(|_| ProxyError::Io("receipt signing worker dropped reply".to_string()))?
    }

    /// Synchronously drains all queued signing work and flushes the background NDJSON file sink.
    pub fn flush(&self) {
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        if self.tx.send(ReceiptWorkerCmd::Flush(ack_tx)).is_ok() {
            let _ = ack_rx.recv();
        }
    }

    /// Returns the latest BLAKE3 hash-chain tail digest after draining all queued receipts
    /// (returns [`GENESIS_RECEIPT_DIGEST`] if zero receipts have been signed yet).
    #[must_use]
    pub fn last_chain_digest(&self) -> String {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        if self.tx.send(ReceiptWorkerCmd::LastDigest(reply_tx)).is_ok() {
            if let Ok(digest) = reply_rx.recv() {
                return digest;
            }
        }
        GENESIS_RECEIPT_DIGEST.to_string()
    }

    /// Returns the total number of receipts currently stored in the ring buffer (after draining).
    #[must_use]
    pub fn len(&self) -> usize {
        self.flush();
        self.ring.lock().len()
    }

    /// Returns `true` if no receipts have been recorded yet (after draining).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.flush();
        self.ring.lock().is_empty()
    }

    /// Returns all buffered receipts in chronological order (after draining).
    #[must_use]
    pub fn all(&self) -> Vec<SignedActionReceipt> {
        self.flush();
        self.ring.lock().iter().cloned().collect()
    }

    /// Returns up to the most recent `limit` receipts, newest last (after draining).
    #[must_use]
    pub fn recent(&self, limit: usize) -> Vec<SignedActionReceipt> {
        self.flush();
        let guard = self.ring.lock();
        let skip = guard.len().saturating_sub(limit);
        guard.iter().skip(skip).cloned().collect()
    }

    /// Exports all buffered receipts as newline-delimited JSON (`NDJSON`) after draining.
    ///
    /// # Errors
    /// Returns [`ProxyError::Canonicalization`] if JSON serialization fails.
    pub fn export_ndjson(&self) -> Result<String, ProxyError> {
        self.flush();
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

impl Drop for ActionReceiptLogger {
    fn drop(&mut self) {
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        if self.tx.send(ReceiptWorkerCmd::Shutdown(ack_tx)).is_ok() {
            let _ = ack_rx.recv();
        }
        if let Some(handle) = self.worker.lock().take() {
            let _ = handle.join();
        }
    }
}

fn run_receipt_worker(mut state: ReceiptWorkerState, rx: &mpsc::Receiver<ReceiptWorkerCmd>) {
    while let Ok(cmd) = rx.recv() {
        let mut should_shutdown = false;
        let mut dirty_writer = false;

        match cmd {
            ReceiptWorkerCmd::SignAsync {
                receipt,
                precomputed_ref,
            } => {
                let _ = state.process_sign(receipt, Some(precomputed_ref), false);
                dirty_writer = true;
            }
            ReceiptWorkerCmd::SignSync {
                receipt,
                precomputed_ref,
                require_durable_flush,
                reply,
            } => {
                let (signed, persist_res) =
                    state.process_sign(receipt, precomputed_ref, require_durable_flush);
                let out = if require_durable_flush {
                    persist_res
                        .map(|()| signed)
                        .map_err(ProxyError::AuditPersistenceFailure)
                } else {
                    Ok(signed)
                };
                let _ = reply.send(out);
                dirty_writer = !require_durable_flush;
            }
            ReceiptWorkerCmd::Flush(ack) => {
                let _ = state.flush_writer();
                let _ = ack.send(());
            }
            ReceiptWorkerCmd::LastDigest(reply) => {
                let _ = state.flush_writer();
                let _ = reply.send(state.prev_receipt_digest.clone());
            }
            ReceiptWorkerCmd::Shutdown(ack) => {
                let _ = state.flush_writer();
                let _ = ack.send(());
                break;
            }
        }

        // Drain any immediately queued commands to amortize NDJSON flush syscalls.
        while let Ok(next) = rx.try_recv() {
            match next {
                ReceiptWorkerCmd::SignAsync {
                    receipt,
                    precomputed_ref,
                } => {
                    let _ = state.process_sign(receipt, Some(precomputed_ref), false);
                    dirty_writer = true;
                }
                ReceiptWorkerCmd::SignSync {
                    receipt,
                    precomputed_ref,
                    require_durable_flush,
                    reply,
                } => {
                    let (signed, persist_res) =
                        state.process_sign(receipt, precomputed_ref, require_durable_flush);
                    let out = if require_durable_flush {
                        persist_res
                            .map(|()| signed)
                            .map_err(ProxyError::AuditPersistenceFailure)
                    } else {
                        Ok(signed)
                    };
                    let _ = reply.send(out);
                    dirty_writer = !require_durable_flush;
                }
                ReceiptWorkerCmd::Flush(ack) => {
                    let _ = state.flush_writer();
                    dirty_writer = false;
                    let _ = ack.send(());
                }
                ReceiptWorkerCmd::LastDigest(reply) => {
                    let _ = state.flush_writer();
                    dirty_writer = false;
                    let _ = reply.send(state.prev_receipt_digest.clone());
                }
                ReceiptWorkerCmd::Shutdown(ack) => {
                    let _ = state.flush_writer();
                    dirty_writer = false;
                    let _ = ack.send(());
                    should_shutdown = true;
                    break;
                }
            }
        }

        if dirty_writer {
            let _ = state.flush_writer();
        }
        if should_shutdown {
            break;
        }
    }
}

// ============================================================================
// O(N) Batch-Verified Forensic Receipt Hash-Chain Verifier
// ============================================================================

/// Configuration options controlling [`verify_receipt_chain`] and [`verify_receipt_chain_file`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptChainVerifyOptions {
    /// Expected `chain_seq` of the first chained record (defaults to `0` if `None`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_start_seq: Option<u64>,
    /// Expected `prev_receipt_digest` of the first chained record (defaults to
    /// [`GENESIS_RECEIPT_DIGEST`] when `expected_start_seq` is `None` or `Some(0)`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_start_prev_digest: Option<String>,
    /// Optional expected final tail digest (detects silent tail truncation when supplied).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_tail_digest: Option<String>,
    /// When `true`, allows legacy v0.1/v0.2 unchained receipts (`chain_seq: None`,
    /// `prev_receipt_digest: None`) before any chained sequence begins, while still strictly
    /// verifying Ed25519 signatures and schemas on every line.
    #[serde(default)]
    pub allow_unchained: bool,
    /// When `true`, additionally verifies each [`SignedActionReceipt`]'s `in-toto` DSSE v1.0
    /// payload bytes, `ocsf_sha256`, and DSSE Ed25519 signature in the batch verifier.
    #[serde(default)]
    pub verify_dsse: bool,
}

/// Machine-readable tamper or structural failure classification for [`verify_receipt_chain`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReceiptChainFailureKind {
    /// Line was malformed UTF-8 or could not be decoded as `SignedActionReceipt` or `ActionReceiptV1`.
    InvalidJson,
    /// Single NDJSON line exceeded [`MAX_RECEIPT_NDJSON_LINE_BYTES`] (`256 KiB`).
    LineTooLarge,
    /// Receipt `schema` or OCSF `class_uid` did not match `ActionReceipt/v1`.
    InvalidSchema,
    /// `chain_seq` or `prev_receipt_digest` was missing or half-present when chaining is required.
    MissingChainFields,
    /// Observed `chain_seq` did not equal the expected monotonic sequence number.
    SequenceGap {
        /// Expected monotonic sequence number.
        expected: u64,
        /// Observed `chain_seq`.
        actual: u64,
    },
    /// Observed `prev_receipt_digest` did not equal the computed BLAKE3 digest of the previous record.
    PrevDigestMismatch {
        /// Expected `"blake3:<64-hex>"` chain link digest.
        expected: String,
        /// Observed `prev_receipt_digest` string.
        actual: String,
    },
    /// Detached Ed25519 signature failed strict cryptographic verification.
    InvalidSignature,
    /// `in-toto` DSSE v1.0 envelope payload, `ocsf_sha256`, or DSSE signature failed verification.
    DsseMismatch,
    /// Final chain tail digest did not equal `expected_tail_digest` (tail truncation or divergence).
    TailDigestMismatch {
        /// Expected tail digest.
        expected: String,
        /// Actual computed tail digest.
        actual: String,
    },
    /// Input NDJSON stream contained zero receipt records.
    EmptyLog,
}

/// Exact location and forensic detail of the first verification failure in a receipt log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptChainFailure {
    /// 1-indexed NDJSON line number where the failure occurred (`0` for stream-level errors).
    pub line_number: usize,
    /// `receipt_id` of the failing record, if parsed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_id: Option<String>,
    /// `chain_seq` of the failing record, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_seq: Option<u64>,
    /// Structured failure category.
    pub kind: ReceiptChainFailureKind,
    /// Human-readable forensic diagnostic message.
    pub detail: String,
}

/// Complete forensic audit summary returned by [`verify_receipt_chain`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReceiptChainReport {
    /// `true` iff every record, Ed25519 signature, hash-chain link, and optional tail digest passed.
    pub valid: bool,
    /// Total number of receipt records processed.
    pub total_records: usize,
    /// Number of hash-chained records verified.
    pub chained_records: usize,
    /// `chain_seq` of the first chained record, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_seq: Option<u64>,
    /// `chain_seq` of the last chained record, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seq: Option<u64>,
    /// Computed `"blake3:<64-hex>"` digest of the final signed receipt, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tail_digest: Option<String>,
    /// Total wall-clock verification time in milliseconds.
    pub elapsed_ms: f64,
    /// Exact first failure when `valid == false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<ReceiptChainFailure>,
}

struct PendingSigCheck {
    line_number: usize,
    receipt_id: String,
    chain_seq: Option<u64>,
    is_dsse: bool,
    message: Vec<u8>,
    signature: Signature,
}

enum BoundedReadOutcome {
    Eof,
    Line,
    TooLarge,
}

/// Reads at most [`MAX_RECEIPT_NDJSON_LINE_BYTES`] into `out` using `BufRead::fill_buf`/`consume`
/// (strictly bounded, anti-OOM - never calls unbounded `BufRead::read_line`).
fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    out: &mut Vec<u8>,
) -> std::io::Result<BoundedReadOutcome> {
    out.clear();
    let mut read_any = false;

    loop {
        let chunk = reader.fill_buf()?;
        if chunk.is_empty() {
            return Ok(if read_any {
                BoundedReadOutcome::Line
            } else {
                BoundedReadOutcome::Eof
            });
        }
        read_any = true;

        if let Some(nl_pos) = chunk.iter().position(|&b| b == b'\n') {
            if out.len().saturating_add(nl_pos) > MAX_RECEIPT_NDJSON_LINE_BYTES {
                reader.consume(nl_pos + 1);
                return Ok(BoundedReadOutcome::TooLarge);
            }
            out.extend_from_slice(&chunk[..nl_pos]);
            reader.consume(nl_pos + 1);
            if out.last() == Some(&b'\r') {
                let _ = out.pop();
            }
            return Ok(BoundedReadOutcome::Line);
        }

        let chunk_len = chunk.len();
        if out.len().saturating_add(chunk_len) > MAX_RECEIPT_NDJSON_LINE_BYTES {
            reader.consume(chunk_len);
            return Ok(BoundedReadOutcome::TooLarge);
        }
        out.extend_from_slice(chunk);
        reader.consume(chunk_len);
    }
}

fn decode_detached_ed25519_sig(sig_field: &str) -> Option<Signature> {
    let b64 = sig_field.strip_prefix("ed25519:base64url:")?;
    if b64.len() != 86 {
        return None;
    }
    let mut raw = [0_u8; 64];
    let n = URL_SAFE_NO_PAD.decode_slice(b64, &mut raw).ok()?;
    if n != 64 {
        return None;
    }
    Some(Signature::from_bytes(&raw))
}

fn is_valid_blake3_digest_str(s: &str) -> bool {
    let Some(hex_part) = s.strip_prefix("blake3:") else {
        return false;
    };
    hex_part.len() == 64
        && hex_part
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn flush_sig_batch(
    batch: &mut Vec<PendingSigCheck>,
    vk: &VerifyingKey,
) -> Option<ReceiptChainFailure> {
    if batch.is_empty() {
        return None;
    }
    let messages: Vec<&[u8]> = batch.iter().map(|item| item.message.as_slice()).collect();
    let signatures: Vec<Signature> = batch.iter().map(|item| item.signature).collect();
    let keys: Vec<VerifyingKey> = vec![*vk; batch.len()];

    let res = verify_ed25519_batch_strict(&messages, &signatures, &keys);
    match res {
        Ok(()) => {
            batch.clear();
            None
        }
        Err(bad_idx) => {
            let bad = &batch[bad_idx];
            let (kind, detail) = if bad.is_dsse {
                (
                    ReceiptChainFailureKind::DsseMismatch,
                    format!(
                        "in-toto DSSE Ed25519 signature verification failed at line {}",
                        bad.line_number
                    ),
                )
            } else {
                (
                    ReceiptChainFailureKind::InvalidSignature,
                    format!(
                        "ActionReceipt/v1 Ed25519 signature verification failed at line {}",
                        bad.line_number
                    ),
                )
            };
            let failure = ReceiptChainFailure {
                line_number: bad.line_number,
                receipt_id: Some(bad.receipt_id.clone()),
                chain_seq: bad.chain_seq,
                kind,
                detail,
            };
            batch.clear();
            Some(failure)
        }
    }
}

#[derive(Clone, Copy)]
enum NextChainSeq {
    First,
    Expect(u64),
    Exhausted,
}

/// Streams and forensically verifies an NDJSON `ActionReceipt/v1` ledger in `O(N)` time using
/// bounded line reads (`256 KiB` cap) and 64-record strict batch Ed25519 verification via
/// [`caplock_token::verify_ed25519_batch_strict`].
///
/// Accepts both [`SignedActionReceipt`] and bare [`ActionReceiptV1`] NDJSON lines and reports
/// the exact earliest failing 1-indexed line number and [`ReceiptChainFailureKind`] upon any
/// record deletion, head/tail truncation, reordering, duplication, field mutation, forged
/// signature, or DSSE mismatch.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn verify_receipt_chain<R: BufRead>(
    mut reader: R,
    verifying_key: &[u8; 32],
    opts: &ReceiptChainVerifyOptions,
) -> ReceiptChainReport {
    let started = Instant::now();

    let make_fail = |total_records: usize,
                     chained_records: usize,
                     first_seq: Option<u64>,
                     last_seq: Option<u64>,
                     tail_digest: Option<String>,
                     failure: ReceiptChainFailure| {
        ReceiptChainReport {
            valid: false,
            total_records,
            chained_records,
            first_seq,
            last_seq,
            tail_digest,
            elapsed_ms: started.elapsed().as_secs_f64() * 1_000.0,
            failure: Some(failure),
        }
    };

    if !caplock_token::is_canonical_non_small_order_ed25519_key(verifying_key) {
        return make_fail(
            0,
            0,
            None,
            None,
            None,
            ReceiptChainFailure {
                line_number: 0,
                receipt_id: None,
                chain_seq: None,
                kind: ReceiptChainFailureKind::InvalidSignature,
                detail: "non-canonical or small-order Ed25519 verifying key".to_string(),
            },
        );
    }

    let vk = match VerifyingKey::from_bytes(verifying_key) {
        Ok(k) if !k.is_weak() => k,
        _ => {
            return make_fail(
                0,
                0,
                None,
                None,
                None,
                ReceiptChainFailure {
                    line_number: 0,
                    receipt_id: None,
                    chain_seq: None,
                    kind: ReceiptChainFailureKind::InvalidSignature,
                    detail: "invalid or small-order Ed25519 verifying key".to_string(),
                },
            );
        }
    };

    let mut line_buf = Vec::with_capacity(4_096);
    let mut batch: Vec<PendingSigCheck> = Vec::with_capacity(RECEIPT_VERIFY_BATCH_SIZE + 2);

    let mut line_number: usize = 0;
    let mut last_record_line: usize = 0;
    let mut total_records: usize = 0;
    let mut chained_records: usize = 0;
    let mut first_seq: Option<u64> = None;
    let mut last_seq: Option<u64> = None;
    let mut expected_next_seq = NextChainSeq::First;
    let mut expected_prev_digest: Option<String> = None;
    let mut tail_digest: Option<String> = None;

    loop {
        let outcome = match read_bounded_line(&mut reader, &mut line_buf) {
            Ok(o) => o,
            Err(e) => {
                if let Some(sig_fail) = flush_sig_batch(&mut batch, &vk) {
                    return make_fail(
                        total_records,
                        chained_records,
                        first_seq,
                        last_seq,
                        tail_digest,
                        sig_fail,
                    );
                }
                return make_fail(
                    total_records,
                    chained_records,
                    first_seq,
                    last_seq,
                    tail_digest,
                    ReceiptChainFailure {
                        line_number: line_number.saturating_add(1),
                        receipt_id: None,
                        chain_seq: None,
                        kind: ReceiptChainFailureKind::InvalidJson,
                        detail: format!("I/O error reading NDJSON stream: {e}"),
                    },
                );
            }
        };

        match outcome {
            BoundedReadOutcome::Eof => break,
            BoundedReadOutcome::TooLarge => {
                line_number = line_number.saturating_add(1);
                if let Some(sig_fail) = flush_sig_batch(&mut batch, &vk) {
                    return make_fail(
                        total_records,
                        chained_records,
                        first_seq,
                        last_seq,
                        tail_digest,
                        sig_fail,
                    );
                }
                return make_fail(
                    total_records,
                    chained_records,
                    first_seq,
                    last_seq,
                    tail_digest,
                    ReceiptChainFailure {
                        line_number,
                        receipt_id: None,
                        chain_seq: None,
                        kind: ReceiptChainFailureKind::LineTooLarge,
                        detail: format!(
                            "NDJSON line {line_number} exceeded maximum {MAX_RECEIPT_NDJSON_LINE_BYTES} bytes"
                        ),
                    },
                );
            }
            BoundedReadOutcome::Line => {
                line_number = line_number.saturating_add(1);
            }
        }

        let line_str = match core::str::from_utf8(&line_buf) {
            Ok(s) => s.trim(),
            Err(e) => {
                if let Some(sig_fail) = flush_sig_batch(&mut batch, &vk) {
                    return make_fail(
                        total_records,
                        chained_records,
                        first_seq,
                        last_seq,
                        tail_digest,
                        sig_fail,
                    );
                }
                return make_fail(
                    total_records,
                    chained_records,
                    first_seq,
                    last_seq,
                    tail_digest,
                    ReceiptChainFailure {
                        line_number,
                        receipt_id: None,
                        chain_seq: None,
                        kind: ReceiptChainFailureKind::InvalidJson,
                        detail: format!("line {line_number} is not valid UTF-8: {e}"),
                    },
                );
            }
        };

        if line_str.is_empty() {
            continue;
        }

        // Accept both SignedActionReceipt envelopes and bare ActionReceiptV1 records.
        let (receipt, dsse_opt, ocsf_sha_opt) = if let Ok(signed) =
            serde_json::from_str::<SignedActionReceipt>(line_str)
        {
            (signed.receipt, Some(signed.dsse), Some(signed.ocsf_sha256))
        } else if let Ok(bare) = serde_json::from_str::<ActionReceiptV1>(line_str) {
            (bare, None, None)
        } else {
            if let Some(sig_fail) = flush_sig_batch(&mut batch, &vk) {
                return make_fail(
                    total_records,
                    chained_records,
                    first_seq,
                    last_seq,
                    tail_digest,
                    sig_fail,
                );
            }
            return make_fail(
                    total_records,
                    chained_records,
                    first_seq,
                    last_seq,
                    tail_digest,
                    ReceiptChainFailure {
                        line_number,
                        receipt_id: None,
                        chain_seq: None,
                        kind: ReceiptChainFailureKind::InvalidJson,
                        detail: format!(
                            "line {line_number} could not be parsed as SignedActionReceipt or ActionReceiptV1"
                        ),
                    },
                );
        };

        total_records = total_records.saturating_add(1);
        last_record_line = line_number;

        // 1. Validate schema & OCSF class UID.
        if receipt.schema != ACTION_RECEIPT_SCHEMA_V1
            || (receipt.class_uid != OCSF_CLASS_AUTHENTICATION
                && receipt.class_uid != OCSF_CLASS_API_ACTIVITY)
        {
            if let Some(sig_fail) = flush_sig_batch(&mut batch, &vk) {
                return make_fail(
                    total_records,
                    chained_records,
                    first_seq,
                    last_seq,
                    tail_digest,
                    sig_fail,
                );
            }
            return make_fail(
                total_records,
                chained_records,
                first_seq,
                last_seq,
                tail_digest,
                ReceiptChainFailure {
                    line_number,
                    receipt_id: Some(receipt.receipt_id),
                    chain_seq: receipt.chain_seq,
                    kind: ReceiptChainFailureKind::InvalidSchema,
                    detail: format!(
                        "invalid schema `{}` or OCSF class_uid {} at line {line_number}",
                        receipt.schema, receipt.class_uid
                    ),
                },
            );
        }

        // 2. Validate hash-chain sequence and prev_receipt_digest links.
        match (receipt.chain_seq, receipt.prev_receipt_digest.as_deref()) {
            (Some(seq), Some(prev_digest)) => {
                if chained_records == 0 {
                    let exp_start = opts.expected_start_seq.unwrap_or(0);
                    if seq != exp_start {
                        if let Some(sig_fail) = flush_sig_batch(&mut batch, &vk) {
                            return make_fail(
                                total_records,
                                chained_records,
                                first_seq,
                                last_seq,
                                tail_digest,
                                sig_fail,
                            );
                        }
                        return make_fail(
                            total_records,
                            chained_records,
                            first_seq,
                            last_seq,
                            tail_digest,
                            ReceiptChainFailure {
                                line_number,
                                receipt_id: Some(receipt.receipt_id),
                                chain_seq: Some(seq),
                                kind: ReceiptChainFailureKind::SequenceGap {
                                    expected: exp_start,
                                    actual: seq,
                                },
                                detail: format!(
                                    "chain start sequence mismatch at line {line_number}: expected {exp_start}, got {seq}"
                                ),
                            },
                        );
                    }

                    let required_start_prev: Option<&str> =
                        if let Some(ref exp_prev) = opts.expected_start_prev_digest {
                            Some(exp_prev.as_str())
                        } else if exp_start == 0 {
                            Some(GENESIS_RECEIPT_DIGEST)
                        } else {
                            None
                        };

                    if let Some(expected_prev) = required_start_prev {
                        if prev_digest != expected_prev {
                            if let Some(sig_fail) = flush_sig_batch(&mut batch, &vk) {
                                return make_fail(
                                    total_records,
                                    chained_records,
                                    first_seq,
                                    last_seq,
                                    tail_digest,
                                    sig_fail,
                                );
                            }
                            return make_fail(
                                total_records,
                                chained_records,
                                first_seq,
                                last_seq,
                                tail_digest,
                                ReceiptChainFailure {
                                    line_number,
                                    receipt_id: Some(receipt.receipt_id),
                                    chain_seq: Some(seq),
                                    kind: ReceiptChainFailureKind::PrevDigestMismatch {
                                        expected: expected_prev.to_string(),
                                        actual: prev_digest.to_string(),
                                    },
                                    detail: format!(
                                        "chain start prev_receipt_digest mismatch at line {line_number}"
                                    ),
                                },
                            );
                        }
                    } else if !is_valid_blake3_digest_str(prev_digest) {
                        if let Some(sig_fail) = flush_sig_batch(&mut batch, &vk) {
                            return make_fail(
                                total_records,
                                chained_records,
                                first_seq,
                                last_seq,
                                tail_digest,
                                sig_fail,
                            );
                        }
                        return make_fail(
                            total_records,
                            chained_records,
                            first_seq,
                            last_seq,
                            tail_digest,
                            ReceiptChainFailure {
                                line_number,
                                receipt_id: Some(receipt.receipt_id),
                                chain_seq: Some(seq),
                                kind: ReceiptChainFailureKind::PrevDigestMismatch {
                                    expected: "blake3:<64-lowercase-hex>".to_string(),
                                    actual: prev_digest.to_string(),
                                },
                                detail: format!(
                                    "malformed prev_receipt_digest format at line {line_number}"
                                ),
                            },
                        );
                    }

                    first_seq = Some(seq);
                } else {
                    let exp_seq = match expected_next_seq {
                        NextChainSeq::Expect(expected) => expected,
                        NextChainSeq::Exhausted => {
                            if let Some(sig_fail) = flush_sig_batch(&mut batch, &vk) {
                                return make_fail(
                                    total_records,
                                    chained_records,
                                    first_seq,
                                    last_seq,
                                    tail_digest,
                                    sig_fail,
                                );
                            }
                            return make_fail(
                                total_records,
                                chained_records,
                                first_seq,
                                last_seq,
                                tail_digest,
                                ReceiptChainFailure {
                                    line_number,
                                    receipt_id: Some(receipt.receipt_id),
                                    chain_seq: Some(seq),
                                    kind: ReceiptChainFailureKind::SequenceGap {
                                        expected: u64::MAX,
                                        actual: seq,
                                    },
                                    detail: format!(
                                        "chain_seq overflow past u64::MAX at line {line_number}"
                                    ),
                                },
                            );
                        }
                        NextChainSeq::First => 0,
                    };
                    if seq != exp_seq {
                        if let Some(sig_fail) = flush_sig_batch(&mut batch, &vk) {
                            return make_fail(
                                total_records,
                                chained_records,
                                first_seq,
                                last_seq,
                                tail_digest,
                                sig_fail,
                            );
                        }
                        return make_fail(
                            total_records,
                            chained_records,
                            first_seq,
                            last_seq,
                            tail_digest,
                            ReceiptChainFailure {
                                line_number,
                                receipt_id: Some(receipt.receipt_id),
                                chain_seq: Some(seq),
                                kind: ReceiptChainFailureKind::SequenceGap {
                                    expected: exp_seq,
                                    actual: seq,
                                },
                                detail: format!(
                                    "chain_seq gap/disorder at line {line_number}: expected {exp_seq}, got {seq}"
                                ),
                            },
                        );
                    }

                    if let Some(ref exp_prev) = expected_prev_digest {
                        if prev_digest != exp_prev.as_str() {
                            if let Some(sig_fail) = flush_sig_batch(&mut batch, &vk) {
                                return make_fail(
                                    total_records,
                                    chained_records,
                                    first_seq,
                                    last_seq,
                                    tail_digest,
                                    sig_fail,
                                );
                            }
                            return make_fail(
                                total_records,
                                chained_records,
                                first_seq,
                                last_seq,
                                tail_digest,
                                ReceiptChainFailure {
                                    line_number,
                                    receipt_id: Some(receipt.receipt_id),
                                    chain_seq: Some(seq),
                                    kind: ReceiptChainFailureKind::PrevDigestMismatch {
                                        expected: exp_prev.clone(),
                                        actual: prev_digest.to_string(),
                                    },
                                    detail: format!(
                                        "prev_receipt_digest mismatch at line {line_number}"
                                    ),
                                },
                            );
                        }
                    }
                }

                chained_records = chained_records.saturating_add(1);
                last_seq = Some(seq);
                expected_next_seq = seq
                    .checked_add(1)
                    .map_or(NextChainSeq::Exhausted, NextChainSeq::Expect);
            }
            (None, None) => {
                if !opts.allow_unchained
                    || chained_records > 0
                    || opts.expected_start_seq.is_some()
                    || opts.expected_start_prev_digest.is_some()
                {
                    if let Some(sig_fail) = flush_sig_batch(&mut batch, &vk) {
                        return make_fail(
                            total_records,
                            chained_records,
                            first_seq,
                            last_seq,
                            tail_digest,
                            sig_fail,
                        );
                    }
                    return make_fail(
                        total_records,
                        chained_records,
                        first_seq,
                        last_seq,
                        tail_digest,
                        ReceiptChainFailure {
                            line_number,
                            receipt_id: Some(receipt.receipt_id),
                            chain_seq: None,
                            kind: ReceiptChainFailureKind::MissingChainFields,
                            detail: format!(
                                "unchained receipt at line {line_number} rejected (chain_seq and prev_receipt_digest required)"
                            ),
                        },
                    );
                }
            }
            _ => {
                if let Some(sig_fail) = flush_sig_batch(&mut batch, &vk) {
                    return make_fail(
                        total_records,
                        chained_records,
                        first_seq,
                        last_seq,
                        tail_digest,
                        sig_fail,
                    );
                }
                return make_fail(
                    total_records,
                    chained_records,
                    first_seq,
                    last_seq,
                    tail_digest,
                    ReceiptChainFailure {
                        line_number,
                        receipt_id: Some(receipt.receipt_id),
                        chain_seq: receipt.chain_seq,
                        kind: ReceiptChainFailureKind::MissingChainFields,
                        detail: format!(
                            "partially populated chain fields at line {line_number}: both chain_seq and prev_receipt_digest must be present together"
                        ),
                    },
                );
            }
        }

        // 3. Decode detached receipt Ed25519 signature & build canonical JCS + full chain digest.
        let Some(receipt_sig) = decode_detached_ed25519_sig(&receipt.sig) else {
            if let Some(sig_fail) = flush_sig_batch(&mut batch, &vk) {
                return make_fail(
                    total_records,
                    chained_records,
                    first_seq,
                    last_seq,
                    tail_digest,
                    sig_fail,
                );
            }
            return make_fail(
                total_records,
                chained_records,
                first_seq,
                last_seq,
                tail_digest,
                ReceiptChainFailure {
                    line_number,
                    receipt_id: Some(receipt.receipt_id),
                    chain_seq: receipt.chain_seq,
                    kind: ReceiptChainFailureKind::InvalidSignature,
                    detail: format!("malformed Ed25519 signature field at line {line_number}"),
                },
            );
        };

        let (signing_jcs, sig_insert_offset) = serialize_receipt_jcs_split(&receipt);
        let full_jcs = splice_sig_into_jcs(&signing_jcs, sig_insert_offset, &receipt.sig);
        let current_digest = compute_digest_from_full_jcs(full_jcs.as_bytes());
        tail_digest = Some(current_digest.clone());
        if receipt.chain_seq.is_some() {
            expected_prev_digest = Some(current_digest);
        }

        let mut sign_msg = Vec::with_capacity(ACTION_RECEIPT_DOMAIN_SEP.len() + signing_jcs.len());
        sign_msg.extend_from_slice(ACTION_RECEIPT_DOMAIN_SEP);
        sign_msg.extend_from_slice(signing_jcs.as_bytes());

        batch.push(PendingSigCheck {
            line_number,
            receipt_id: receipt.receipt_id.clone(),
            chain_seq: receipt.chain_seq,
            is_dsse: false,
            message: sign_msg,
            signature: receipt_sig,
        });

        // 4. Optional in-toto DSSE v1.0 verification.
        if opts.verify_dsse {
            let dsse_err = |msg: String| ReceiptChainFailure {
                line_number,
                receipt_id: Some(receipt.receipt_id.clone()),
                chain_seq: receipt.chain_seq,
                kind: ReceiptChainFailureKind::DsseMismatch,
                detail: msg,
            };

            let Some(dsse) = dsse_opt else {
                if let Some(sig_fail) = flush_sig_batch(&mut batch, &vk) {
                    return make_fail(
                        total_records,
                        chained_records,
                        first_seq,
                        last_seq,
                        tail_digest,
                        sig_fail,
                    );
                }
                return make_fail(
                    total_records,
                    chained_records,
                    first_seq,
                    last_seq,
                    tail_digest,
                    dsse_err(format!(
                        "line {line_number} is a bare ActionReceiptV1 without DSSE envelope"
                    )),
                );
            };

            if let Some(ref ocsf_sha) = ocsf_sha_opt {
                let sha_bytes = Sha256::digest(signing_jcs.as_bytes());
                let mut expected_sha = String::with_capacity(7 + 64);
                expected_sha.push_str("sha256:");
                push_lower_hex(&sha_bytes, &mut expected_sha);
                if ocsf_sha != &expected_sha {
                    if let Some(sig_fail) = flush_sig_batch(&mut batch, &vk) {
                        return make_fail(
                            total_records,
                            chained_records,
                            first_seq,
                            last_seq,
                            tail_digest,
                            sig_fail,
                        );
                    }
                    return make_fail(
                        total_records,
                        chained_records,
                        first_seq,
                        last_seq,
                        tail_digest,
                        dsse_err(format!(
                            "ocsf_sha256 mismatch at line {line_number}: expected `{expected_sha}`, got `{ocsf_sha}`"
                        )),
                    );
                }
            }

            if dsse.payload_type != DSSE_IN_TOTO_PAYLOAD_TYPE {
                if let Some(sig_fail) = flush_sig_batch(&mut batch, &vk) {
                    return make_fail(
                        total_records,
                        chained_records,
                        first_seq,
                        last_seq,
                        tail_digest,
                        sig_fail,
                    );
                }
                return make_fail(
                    total_records,
                    chained_records,
                    first_seq,
                    last_seq,
                    tail_digest,
                    dsse_err(format!(
                        "unexpected DSSE payloadType `{}` at line {line_number}",
                        dsse.payload_type
                    )),
                );
            }

            let Ok(payload_bytes) = STANDARD.decode(&dsse.payload) else {
                if let Some(sig_fail) = flush_sig_batch(&mut batch, &vk) {
                    return make_fail(
                        total_records,
                        chained_records,
                        first_seq,
                        last_seq,
                        tail_digest,
                        sig_fail,
                    );
                }
                return make_fail(
                    total_records,
                    chained_records,
                    first_seq,
                    last_seq,
                    tail_digest,
                    dsse_err(format!("invalid base64 DSSE payload at line {line_number}")),
                );
            };

            if payload_bytes.as_slice() != full_jcs.as_bytes() {
                if let Some(sig_fail) = flush_sig_batch(&mut batch, &vk) {
                    return make_fail(
                        total_records,
                        chained_records,
                        first_seq,
                        last_seq,
                        tail_digest,
                        sig_fail,
                    );
                }
                return make_fail(
                    total_records,
                    chained_records,
                    first_seq,
                    last_seq,
                    tail_digest,
                    dsse_err(format!(
                        "DSSE payload bytes do not match canonical ActionReceiptV1 JCS at line {line_number}"
                    )),
                );
            }

            let dsse_sig_opt = dsse.signatures.first().and_then(|s| {
                let raw = STANDARD.decode(&s.sig).ok()?;
                Signature::from_slice(&raw).ok()
            });
            let Some(dsse_sig) = dsse_sig_opt else {
                if let Some(sig_fail) = flush_sig_batch(&mut batch, &vk) {
                    return make_fail(
                        total_records,
                        chained_records,
                        first_seq,
                        last_seq,
                        tail_digest,
                        sig_fail,
                    );
                }
                return make_fail(
                    total_records,
                    chained_records,
                    first_seq,
                    last_seq,
                    tail_digest,
                    dsse_err(format!(
                        "missing or malformed DSSE signature at line {line_number}"
                    )),
                );
            };

            let pae = dsse_pae(&dsse.payload_type, &payload_bytes);
            batch.push(PendingSigCheck {
                line_number,
                receipt_id: receipt.receipt_id,
                chain_seq: receipt.chain_seq,
                is_dsse: true,
                message: pae,
                signature: dsse_sig,
            });
        }

        if batch.len() >= RECEIPT_VERIFY_BATCH_SIZE {
            if let Some(sig_fail) = flush_sig_batch(&mut batch, &vk) {
                return make_fail(
                    total_records,
                    chained_records,
                    first_seq,
                    last_seq,
                    tail_digest,
                    sig_fail,
                );
            }
        }
    }

    // Flush remaining Ed25519 signature batch before EOF assertions.
    if let Some(sig_fail) = flush_sig_batch(&mut batch, &vk) {
        return make_fail(
            total_records,
            chained_records,
            first_seq,
            last_seq,
            tail_digest,
            sig_fail,
        );
    }

    if total_records == 0 {
        return make_fail(
            0,
            0,
            None,
            None,
            None,
            ReceiptChainFailure {
                line_number: 0,
                receipt_id: None,
                chain_seq: None,
                kind: ReceiptChainFailureKind::EmptyLog,
                detail: "receipt NDJSON log contained zero records".to_string(),
            },
        );
    }

    if let Some(ref expected_tail) = opts.expected_tail_digest {
        let actual_tail = tail_digest.as_deref().unwrap_or_default();
        if actual_tail != expected_tail.as_str() {
            return make_fail(
                total_records,
                chained_records,
                first_seq,
                last_seq,
                tail_digest.clone(),
                ReceiptChainFailure {
                    line_number: last_record_line,
                    receipt_id: None,
                    chain_seq: last_seq,
                    kind: ReceiptChainFailureKind::TailDigestMismatch {
                        expected: expected_tail.clone(),
                        actual: actual_tail.to_string(),
                    },
                    detail: format!(
                        "final tail digest mismatch (possible tail truncation): expected `{expected_tail}`, got `{actual_tail}`"
                    ),
                },
            );
        }
    }

    ReceiptChainReport {
        valid: true,
        total_records,
        chained_records,
        first_seq,
        last_seq,
        tail_digest,
        elapsed_ms: started.elapsed().as_secs_f64() * 1_000.0,
        failure: None,
    }
}

/// Convenience file-path wrapper around [`verify_receipt_chain`] using a 64 KiB buffered reader.
///
/// # Errors
/// Returns [`ProxyError::Io`] if `path` cannot be opened.
pub fn verify_receipt_chain_file(
    path: &Path,
    verifying_key: &[u8; 32],
    opts: &ReceiptChainVerifyOptions,
) -> Result<ReceiptChainReport, ProxyError> {
    let file = open_regular_file_readonly(path).map_err(|e| {
        ProxyError::Io(format!(
            "failed opening receipt log `{}`: {e}",
            path.display()
        ))
    })?;
    let reader = BufReader::with_capacity(64 * 1024, file);
    Ok(verify_receipt_chain(reader, verifying_key, opts))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signature, VerifyingKey};
    use intentseal_verify::ed25519_verifying_key_from_seed;
    use proptest::prelude::*;
    use std::io::Cursor;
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
            chain_seq: None,
            prev_receipt_digest: None,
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
                .enqueue_with_ref(sample_receipt(i as u64, OCSF_CLASS_API_ACTIVITY))
                .expect("enqueue");
        }
        assert_eq!(logger.len(), DEFAULT_RECEIPT_RING_CAPACITY);
        let all = logger.all();
        assert_eq!(all.len(), DEFAULT_RECEIPT_RING_CAPACITY);
        assert_eq!(all[0].receipt.receipt_id, "rcpt-00000016");
        assert_eq!(all[0].receipt.chain_seq, Some(16));
        assert_eq!(
            all.last().map(|r| r.receipt.receipt_id.as_str()),
            Some("rcpt-00008207")
        );
        assert_eq!(
            all.last().and_then(|r| r.receipt.chain_seq),
            Some((total - 1) as u64)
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
        let report = verify_receipt_chain_file(
            &sink,
            &pk,
            &ReceiptChainVerifyOptions {
                verify_dsse: true,
                ..ReceiptChainVerifyOptions::default()
            },
        )
        .expect("verify file");
        assert!(report.valid, "failure: {:?}", report.failure);
        assert_eq!(report.total_records, 200);
        assert_eq!(report.chained_records, 200);
        assert_eq!(report.first_seq, Some(0));
        assert_eq!(report.last_seq, Some(199));
        assert_eq!(
            report.tail_digest.as_deref(),
            Some(logger.last_chain_digest().as_str())
        );
    }

    #[test]
    fn direct_receipt_jcs_matches_canonicalize_jcs_byte_for_byte_with_span_ids_and_chain_fields() {
        let seed = [0x33_u8; 32];

        // Case 1: v0.1/v0.2 compatibility (`chain_seq: None`, `prev_receipt_digest: None`)
        let mut r_unchained = sample_receipt(99, OCSF_CLASS_API_ACTIVITY);
        r_unchained.span_id = Some("0123456789abcdef".to_string());
        r_unchained.parent_span_id = Some("fedcba9876543210".to_string());
        r_unchained.agent_checksum = Some("blake3:deadbeef".to_string());
        r_unchained.tool_name = Some("mcp://repo/tool\"quoted\\line\n".to_string());
        r_unchained.spend_microusd = Some(123_456);

        let signed_unchained =
            sign_action_receipt(r_unchained.clone(), &seed, &[0x11; 16]).expect("sign unchained");
        let fast_unchained =
            action_receipt_signing_jcs(&signed_unchained.receipt).expect("fast unchained");
        assert!(!fast_unchained.contains("chain_seq"));
        assert!(!fast_unchained.contains("prev_receipt_digest"));
        let mut val_unchained = serde_json::to_value(&signed_unchained.receipt).expect("to_value");
        val_unchained.as_object_mut().expect("obj").remove("sig");
        let oracle_unchained =
            intentseal_verify::canonicalize_jcs_value(&val_unchained).expect("oracle unchained");
        assert_eq!(fast_unchained, oracle_unchained);

        // Case 2: v0.3.0 hash-chained (`chain_seq: Some(...)`, `prev_receipt_digest: Some(...)`)
        let mut r_chained = r_unchained;
        r_chained.chain_seq = Some(42);
        r_chained.prev_receipt_digest = Some(GENESIS_RECEIPT_DIGEST.to_string());
        let signed_chained =
            sign_action_receipt(r_chained, &seed, &[0x11; 16]).expect("sign chained");

        let mut val = serde_json::to_value(&signed_chained.receipt).expect("to_value");
        val.as_object_mut().expect("obj").remove("sig");
        let oracle_signing = intentseal_verify::canonicalize_jcs_value(&val).expect("oracle");
        let fast_signing = action_receipt_signing_jcs(&signed_chained.receipt).expect("fast");
        assert_eq!(fast_signing, oracle_signing);

        // Compare full DSSE payload bytes against canonicalize_jcs(&signed.receipt) oracle!
        let dsse_bytes = STANDARD
            .decode(&signed_chained.dsse.payload)
            .expect("decode dsse payload");
        let dsse_str = String::from_utf8(dsse_bytes).expect("utf8");
        let oracle_full =
            intentseal_verify::canonicalize_jcs(&signed_chained.receipt).expect("oracle full");
        assert_eq!(dsse_str, oracle_full);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn mixed_async_and_sync_64_tasks_preserve_strict_linear_chain_and_exact_receipt_refs() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let sink = tmp.path().join("mixed_64.ndjson");
        let seed = [0x61_u8; 32];
        let pk = ed25519_verifying_key_from_seed(&seed);
        let logger = Arc::new(ActionReceiptLogger::new(
            seed,
            [0x24; 16],
            Some(sink.clone()),
        ));

        let mut handles = Vec::with_capacity(64);
        for task_id in 0..64_u64 {
            let l = Arc::clone(&logger);
            handles.push(tokio::spawn(async move {
                let mut expected_refs = Vec::new();
                for j in 0..4_u64 {
                    let seq_id = task_id * 10 + j;
                    if (task_id + j) % 2 == 0 {
                        let rref = l
                            .enqueue_with_ref(sample_receipt(seq_id, OCSF_CLASS_API_ACTIVITY))
                            .expect("enqueue_with_ref");
                        expected_refs.push((format!("rcpt-{seq_id:08}"), rref));
                    } else {
                        let signed = l
                            .record(sample_receipt(seq_id, OCSF_CLASS_AUTHENTICATION))
                            .expect("record");
                        expected_refs.push((signed.receipt.receipt_id, signed.receipt_ref));
                    }
                }
                expected_refs
            }));
        }

        let mut ref_map = std::collections::HashMap::new();
        for h in handles {
            for (rid, rref) in h.await.expect("join") {
                ref_map.insert(rid, rref);
            }
        }

        let all = logger.all();
        assert_eq!(all.len(), 256);
        for (idx, item) in all.iter().enumerate() {
            assert_eq!(item.receipt.chain_seq, Some(idx as u64));
            assert_eq!(
                ref_map.get(&item.receipt.receipt_id).map(String::as_str),
                Some(item.receipt_ref.as_str()),
                "precomputed HTTP X-Caplock-Receipt-Ref must match persisted SignedActionReceipt.receipt_ref byte-for-byte"
            );
        }

        let report = verify_receipt_chain_file(
            &sink,
            &pk,
            &ReceiptChainVerifyOptions {
                expected_tail_digest: Some(logger.last_chain_digest()),
                verify_dsse: true,
                ..ReceiptChainVerifyOptions::default()
            },
        )
        .expect("verify file");
        assert!(report.valid, "failure: {:?}", report.failure);
        assert_eq!(report.total_records, 256);
        assert_eq!(report.chained_records, 256);
        assert_eq!(report.first_seq, Some(0));
        assert_eq!(report.last_seq, Some(255));
    }

    #[test]
    fn ndjson_restart_resume_continues_chain_seamlessly_across_logger_restarts() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let sink = tmp.path().join("restart.ndjson");
        let seed = [0x5B_u8; 32];
        let pk = ed25519_verifying_key_from_seed(&seed);

        let first_tail = {
            let logger1 = ActionReceiptLogger::new(seed, [0x11; 16], Some(sink.clone()));
            for i in 0..10_u64 {
                let _ = logger1
                    .enqueue_with_ref(sample_receipt(i, OCSF_CLASS_API_ACTIVITY))
                    .expect("enqueue batch 1");
            }
            logger1.last_chain_digest()
            // Drop deterministically drains and flushes all 10 records!
        };

        let second_tail = {
            let logger2 = ActionReceiptLogger::new(seed, [0x11; 16], Some(sink.clone()));
            assert_eq!(logger2.last_chain_digest(), first_tail);
            for i in 10..20_u64 {
                let signed = logger2
                    .record(sample_receipt(i, OCSF_CLASS_API_ACTIVITY))
                    .expect("record batch 2");
                assert_eq!(signed.receipt.chain_seq, Some(i));
                if i == 10 {
                    assert_eq!(
                        signed.receipt.prev_receipt_digest.as_deref(),
                        Some(first_tail.as_str())
                    );
                }
            }
            logger2.last_chain_digest()
        };

        let report = verify_receipt_chain_file(
            &sink,
            &pk,
            &ReceiptChainVerifyOptions {
                expected_tail_digest: Some(second_tail),
                verify_dsse: true,
                ..ReceiptChainVerifyOptions::default()
            },
        )
        .expect("verify restarted log");
        assert!(report.valid, "failure: {:?}", report.failure);
        assert_eq!(report.total_records, 20);
        assert_eq!(report.chained_records, 20);
        assert_eq!(report.first_seq, Some(0));
        assert_eq!(report.last_seq, Some(19));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn receipt_chain_verifier_catches_all_tamper_vectors_bare_records_oversized_and_legacy_unchained(
    ) {
        let seed = [0xC3_u8; 32];
        let pk = ed25519_verifying_key_from_seed(&seed);
        let logger = ActionReceiptLogger::new(seed, [0x99; 16], None);
        for i in 0..5_u64 {
            let _ = logger
                .record(sample_receipt(i, OCSF_CLASS_API_ACTIVITY))
                .expect("record");
        }
        let tail = logger.last_chain_digest();
        let records = logger.all();
        let ndjson_lines: Vec<String> = records
            .iter()
            .map(|r| serde_json::to_string(r).expect("json"))
            .collect();

        // 0. Bare ActionReceiptV1 NDJSON verifies cleanly!
        let bare_ndjson = records
            .iter()
            .map(|r| serde_json::to_string(&r.receipt).expect("bare json"))
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        let bare_rep = verify_receipt_chain(
            Cursor::new(bare_ndjson.as_bytes()),
            &pk,
            &ReceiptChainVerifyOptions {
                expected_tail_digest: Some(tail.clone()),
                ..ReceiptChainVerifyOptions::default()
            },
        );
        assert!(bare_rep.valid, "bare failed: {:?}", bare_rep.failure);

        // 1. Delete interior record (line 3 removed -> line 3 now has seq 3 != 2)
        let deleted = format!(
            "{}\n{}\n{}\n{}\n",
            ndjson_lines[0], ndjson_lines[1], ndjson_lines[3], ndjson_lines[4]
        );
        let rep = verify_receipt_chain(
            Cursor::new(deleted.as_bytes()),
            &pk,
            &ReceiptChainVerifyOptions::default(),
        );
        assert!(!rep.valid);
        let fail = rep.failure.expect("failure");
        assert_eq!(fail.line_number, 3);
        assert_eq!(
            fail.kind,
            ReceiptChainFailureKind::SequenceGap {
                expected: 2,
                actual: 3
            }
        );

        // 2. Head truncation (record 0 dropped -> line 1 has seq 1 != 0)
        let head_trunc = ndjson_lines[1..].join("\n") + "\n";
        let rep = verify_receipt_chain(
            Cursor::new(head_trunc.as_bytes()),
            &pk,
            &ReceiptChainVerifyOptions::default(),
        );
        assert!(!rep.valid);
        let fail = rep.failure.expect("head trunc failure");
        assert_eq!(fail.line_number, 1);
        assert_eq!(
            fail.kind,
            ReceiptChainFailureKind::SequenceGap {
                expected: 0,
                actual: 1
            }
        );

        // 3. Tail truncation detected by expected_tail_digest
        let tail_trunc = ndjson_lines[..4].join("\n") + "\n";
        let rep = verify_receipt_chain(
            Cursor::new(tail_trunc.as_bytes()),
            &pk,
            &ReceiptChainVerifyOptions {
                expected_tail_digest: Some(tail.clone()),
                ..ReceiptChainVerifyOptions::default()
            },
        );
        assert!(!rep.valid);
        assert!(matches!(
            rep.failure.as_ref().map(|f| &f.kind),
            Some(ReceiptChainFailureKind::TailDigestMismatch { .. })
        ));

        // 4. Reordered records (swap lines 2 and 3)
        let reordered = format!(
            "{}\n{}\n{}\n{}\n{}\n",
            ndjson_lines[0], ndjson_lines[2], ndjson_lines[1], ndjson_lines[3], ndjson_lines[4]
        );
        let rep = verify_receipt_chain(
            Cursor::new(reordered.as_bytes()),
            &pk,
            &ReceiptChainVerifyOptions::default(),
        );
        assert!(!rep.valid);
        assert_eq!(rep.failure.as_ref().map(|f| f.line_number), Some(2));
        assert!(matches!(
            rep.failure.as_ref().map(|f| &f.kind),
            Some(ReceiptChainFailureKind::SequenceGap {
                expected: 1,
                actual: 2
            })
        ));

        // 5. Duplicated record
        let duplicated = format!(
            "{}\n{}\n{}\n",
            ndjson_lines[0], ndjson_lines[1], ndjson_lines[1]
        );
        let rep = verify_receipt_chain(
            Cursor::new(duplicated.as_bytes()),
            &pk,
            &ReceiptChainVerifyOptions::default(),
        );
        assert!(!rep.valid);
        assert_eq!(rep.failure.as_ref().map(|f| f.line_number), Some(3));
        assert!(matches!(
            rep.failure.as_ref().map(|f| &f.kind),
            Some(ReceiptChainFailureKind::SequenceGap {
                expected: 2,
                actual: 1
            })
        ));

        // 6. Forged signature on line 2 (even with valid JSON & chain)
        let mut forged = records[1].clone();
        forged.receipt.sig = format!(
            "ed25519:base64url:{}",
            URL_SAFE_NO_PAD.encode([0xAA_u8; 64])
        );
        let forged_log = format!(
            "{}\n{}\n",
            ndjson_lines[0],
            serde_json::to_string(&forged).expect("json")
        );
        let rep = verify_receipt_chain(
            Cursor::new(forged_log.as_bytes()),
            &pk,
            &ReceiptChainVerifyOptions::default(),
        );
        assert!(!rep.valid);
        assert_eq!(rep.failure.as_ref().map(|f| f.line_number), Some(2));
        assert_eq!(
            rep.failure.as_ref().map(|f| &f.kind),
            Some(&ReceiptChainFailureKind::InvalidSignature)
        );

        // 7. DSSE payload tamper caught when verify_dsse = true
        let mut bad_dsse = records[2].clone();
        bad_dsse.dsse.payload = STANDARD.encode(b"{\"tampered\":true}");
        let bad_dsse_log = format!(
            "{}\n{}\n{}\n",
            ndjson_lines[0],
            ndjson_lines[1],
            serde_json::to_string(&bad_dsse).expect("json")
        );
        let rep = verify_receipt_chain(
            Cursor::new(bad_dsse_log.as_bytes()),
            &pk,
            &ReceiptChainVerifyOptions {
                verify_dsse: true,
                ..ReceiptChainVerifyOptions::default()
            },
        );
        assert!(!rep.valid);
        assert_eq!(rep.failure.as_ref().map(|f| f.line_number), Some(3));
        assert_eq!(
            rep.failure.as_ref().map(|f| &f.kind),
            Some(&ReceiptChainFailureKind::DsseMismatch)
        );

        // 8. >256 KiB NDJSON line rejected with LineTooLarge (anti-OOM)
        let huge_line = format!("{}\n", "x".repeat(MAX_RECEIPT_NDJSON_LINE_BYTES + 128));
        let rep = verify_receipt_chain(
            Cursor::new(huge_line.as_bytes()),
            &pk,
            &ReceiptChainVerifyOptions::default(),
        );
        assert!(!rep.valid);
        assert_eq!(rep.failure.as_ref().map(|f| f.line_number), Some(1));
        assert_eq!(
            rep.failure.as_ref().map(|f| &f.kind),
            Some(&ReceiptChainFailureKind::LineTooLarge)
        );

        // 9. Empty log rejected with EmptyLog
        let rep = verify_receipt_chain(
            Cursor::new(b"\n   \n".as_slice()),
            &pk,
            &ReceiptChainVerifyOptions::default(),
        );
        assert!(!rep.valid);
        assert_eq!(
            rep.failure.as_ref().map(|f| &f.kind),
            Some(&ReceiptChainFailureKind::EmptyLog)
        );

        // 10. Legacy v0.2 unchained log rejected by default, accepted with allow_unchained=true
        let legacy1 = sign_action_receipt(
            sample_receipt(1, OCSF_CLASS_API_ACTIVITY),
            &seed,
            &[0x11; 16],
        )
        .expect("sign legacy 1");
        let legacy2 = sign_action_receipt(
            sample_receipt(2, OCSF_CLASS_API_ACTIVITY),
            &seed,
            &[0x11; 16],
        )
        .expect("sign legacy 2");
        let legacy_log = format!(
            "{}\n{}\n",
            serde_json::to_string(&legacy1).expect("j1"),
            serde_json::to_string(&legacy2).expect("j2"),
        );
        let rejected = verify_receipt_chain(
            Cursor::new(legacy_log.as_bytes()),
            &pk,
            &ReceiptChainVerifyOptions::default(),
        );
        assert!(!rejected.valid);
        assert_eq!(
            rejected.failure.as_ref().map(|f| &f.kind),
            Some(&ReceiptChainFailureKind::MissingChainFields)
        );

        let accepted = verify_receipt_chain(
            Cursor::new(legacy_log.as_bytes()),
            &pk,
            &ReceiptChainVerifyOptions {
                allow_unchained: true,
                verify_dsse: true,
                ..ReceiptChainVerifyOptions::default()
            },
        );
        assert!(accepted.valid, "legacy failure: {:?}", accepted.failure);
        assert_eq!(accepted.total_records, 2);
        assert_eq!(accepted.chained_records, 0);
    }

    #[test]
    fn receipt_chain_multi_batch_over_64_mid_log_slice_and_fail_closed_backpressure_builder() {
        let seed = [0x29_u8; 32];
        let pk = ed25519_verifying_key_from_seed(&seed);
        let logger =
            ActionReceiptLogger::new(seed, [0x73; 16], None).with_fail_closed_backpressure(true);

        // Emit 150 records (spanning 3 x 64-record Ed25519 verification batches!)
        for i in 0..150_u64 {
            let rref = logger
                .enqueue_with_ref(sample_receipt(i, OCSF_CLASS_API_ACTIVITY))
                .expect("enqueue_with_ref");
            assert!(rref.starts_with(&format!("v1:rcpt-{i:08}:")));
        }

        let tail = logger.last_chain_digest();
        let all = logger.all();
        assert_eq!(all.len(), 150);

        // Full 150-record batch verify with DSSE enabled
        let full_ndjson = logger.export_ndjson().expect("export");
        let full_rep = verify_receipt_chain(
            Cursor::new(full_ndjson.as_bytes()),
            &pk,
            &ReceiptChainVerifyOptions {
                expected_tail_digest: Some(tail.clone()),
                verify_dsse: true,
                ..ReceiptChainVerifyOptions::default()
            },
        );
        assert!(full_rep.valid, "full 150 failed: {:?}", full_rep.failure);
        assert_eq!(full_rep.total_records, 150);
        assert_eq!(full_rep.first_seq, Some(0));
        assert_eq!(full_rep.last_seq, Some(149));

        // Mid-log rotated slice [70..150] verified with expected_start_seq + expected_start_prev_digest
        let prev_69_digest =
            compute_signed_receipt_digest(&all[69].receipt).expect("digest of record 69");
        let slice_ndjson = all[70..]
            .iter()
            .map(|r| serde_json::to_string(r).expect("json"))
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        let slice_rep = verify_receipt_chain(
            Cursor::new(slice_ndjson.as_bytes()),
            &pk,
            &ReceiptChainVerifyOptions {
                expected_start_seq: Some(70),
                expected_start_prev_digest: Some(prev_69_digest),
                expected_tail_digest: Some(tail),
                verify_dsse: true,
                allow_unchained: false,
            },
        );
        assert!(
            slice_rep.valid,
            "mid-log slice failed: {:?}",
            slice_rep.failure
        );
        assert_eq!(slice_rep.total_records, 80);
        assert_eq!(slice_rep.first_seq, Some(70));
        assert_eq!(slice_rep.last_seq, Some(149));

        // Forging signature on record #130 (3rd batch!) reports exact line_number = 131
        let mut forged = all;
        forged[130].receipt.sig = format!(
            "ed25519:base64url:{}",
            URL_SAFE_NO_PAD.encode([0x55_u8; 64])
        );
        let forged_ndjson = forged
            .iter()
            .map(|r| serde_json::to_string(r).expect("json"))
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        let forged_rep = verify_receipt_chain(
            Cursor::new(forged_ndjson.as_bytes()),
            &pk,
            &ReceiptChainVerifyOptions::default(),
        );
        assert!(!forged_rep.valid);
        let fail = forged_rep.failure.expect("forged failure");
        assert_eq!(fail.line_number, 131);
        assert_eq!(fail.chain_seq, Some(130));
        assert_eq!(fail.kind, ReceiptChainFailureKind::InvalidSignature);
    }

    #[test]
    fn receipt_chain_rejects_u64_max_seq_saturation_and_non_canonical_pubkey() {
        let seed = [0x41_u8; 32];
        let pk = ed25519_verifying_key_from_seed(&seed);
        let session_key = [0x11_u8; 16];

        // 1. Two consecutive records with chain_seq == u64::MAX MUST fail with SequenceGap!
        let mut r1 = sample_receipt(1, OCSF_CLASS_API_ACTIVITY);
        r1.chain_seq = Some(u64::MAX);
        r1.prev_receipt_digest = Some(GENESIS_RECEIPT_DIGEST.to_string());
        let s1 = sign_action_receipt(r1, &seed, &session_key).expect("sign r1");
        let d1 = compute_signed_receipt_digest(&s1.receipt).expect("d1");

        let mut r2 = sample_receipt(2, OCSF_CLASS_API_ACTIVITY);
        r2.chain_seq = Some(u64::MAX);
        r2.prev_receipt_digest = Some(d1);
        let s2 = sign_action_receipt(r2, &seed, &session_key).expect("sign r2");

        let ndjson = format!(
            "{}\n{}\n",
            serde_json::to_string(&s1).expect("s1 json"),
            serde_json::to_string(&s2).expect("s2 json"),
        );
        let opts = ReceiptChainVerifyOptions {
            expected_start_seq: Some(u64::MAX),
            expected_start_prev_digest: Some(GENESIS_RECEIPT_DIGEST.to_string()),
            ..ReceiptChainVerifyOptions::default()
        };
        let rep = verify_receipt_chain(Cursor::new(ndjson.as_bytes()), &pk, &opts);
        assert!(!rep.valid, "duplicate u64::MAX chain_seq must be rejected");
        let fail = rep.failure.expect("failure");
        assert_eq!(fail.line_number, 2);
        assert_eq!(
            fail.kind,
            ReceiptChainFailureKind::SequenceGap {
                expected: u64::MAX,
                actual: u64::MAX,
            }
        );

        // 2. Non-canonical y = p + 3 verifying key (valid non-weak curve point) MUST fail closed!
        let mut non_canon_pk = [0xFF_u8; 32];
        non_canon_pk[0] = 0xF0;
        non_canon_pk[31] = 0x7F;
        let single_line = format!("{}\n", serde_json::to_string(&s1).expect("s1 json"));
        let rep_nc =
            verify_receipt_chain(Cursor::new(single_line.as_bytes()), &non_canon_pk, &opts);
        assert!(!rep_nc.valid);
        assert_eq!(
            rep_nc.failure.expect("fail").kind,
            ReceiptChainFailureKind::InvalidSignature
        );
    }

    #[test]
    fn receipt_sink_unterminated_trailing_line_inserts_newline_and_resumes_chain() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let sink = tmp.path().join("crash_truncated.ndjson");
        let seed = [0x63_u8; 32];
        let pk = ed25519_verifying_key_from_seed(&seed);

        {
            let logger1 = ActionReceiptLogger::new(seed, [0x22; 16], Some(sink.clone()));
            let _ = logger1
                .record(sample_receipt(0, OCSF_CLASS_API_ACTIVITY))
                .expect("r0");
            logger1.flush();
        }

        // Simulate a crash leaving a partial unterminated JSON line with no trailing '\n'.
        {
            let mut f = OpenOptions::new().append(true).open(&sink).expect("open");
            f.write_all(b"{\"partial_crash_line\": true")
                .expect("write partial");
        }

        // Restarting logger MUST insert '\n' before appending AND resume chain_seq = 1 (not 0!).
        {
            let logger2 = ActionReceiptLogger::new(seed, [0x22; 16], Some(sink.clone()));
            let signed_next = logger2
                .record(sample_receipt(1, OCSF_CLASS_API_ACTIVITY))
                .expect("r1");
            assert_eq!(signed_next.receipt.chain_seq, Some(1));
            logger2.flush();
        }

        let raw = std::fs::read_to_string(&sink).expect("read sink");
        let lines: Vec<&str> = raw.lines().collect();
        assert_eq!(
            lines.len(),
            3,
            "new record must start on its own line after partial crash line"
        );
        let r0: SignedActionReceipt = serde_json::from_str(lines[0]).expect("line 0");
        let r1: SignedActionReceipt = serde_json::from_str(lines[2]).expect("line 2 valid JSON");
        assert_eq!(r0.receipt.chain_seq, Some(0));
        assert_eq!(r1.receipt.chain_seq, Some(1));
        assert_eq!(
            r1.receipt.prev_receipt_digest.as_deref(),
            Some(
                compute_signed_receipt_digest(&r0.receipt)
                    .expect("d0")
                    .as_str()
            )
        );
        assert!(verify_action_receipt(&r1.receipt, &pk).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn receipt_sink_and_verify_file_reject_symlinks_and_fifos_without_blocking() {
        use std::os::unix::fs::symlink;
        use std::process::Command;

        let tmp = tempfile::tempdir().expect("tempdir");
        let seed = [0x74_u8; 32];
        let pk = ed25519_verifying_key_from_seed(&seed);

        // 1. Symlink target MUST NEVER be followed on resume, append, or verify_receipt_chain_file!
        let target_file = tmp.path().join("protected_target.txt");
        std::fs::write(&target_file, "DO_NOT_MODIFY\n").expect("write target");
        let link_path = tmp.path().join("receipt_symlink.ndjson");
        symlink(&target_file, &link_path).expect("create symlink");

        let logger = ActionReceiptLogger::new(seed, [0x33; 16], Some(link_path.clone()));
        let _ = logger
            .record(sample_receipt(1, OCSF_CLASS_API_ACTIVITY))
            .expect("in-memory record still works");
        logger.flush();
        assert_eq!(
            std::fs::read_to_string(&target_file).expect("read target"),
            "DO_NOT_MODIFY\n",
            "symlink target must remain untouched"
        );
        assert!(
            verify_receipt_chain_file(&link_path, &pk, &ReceiptChainVerifyOptions::default())
                .is_err(),
            "verify_receipt_chain_file must reject symlinks"
        );

        // 2. Unix FIFO (named pipe) MUST fail closed instantly without blocking!
        let fifo_path = tmp.path().join("hang_trap.fifo");
        let status = Command::new("mkfifo")
            .arg(&fifo_path)
            .status()
            .expect("run mkfifo");
        assert!(status.success(), "mkfifo must succeed");

        let fifo_logger = ActionReceiptLogger::new(seed, [0x33; 16], Some(fifo_path.clone()));
        let _ = fifo_logger
            .record(sample_receipt(2, OCSF_CLASS_API_ACTIVITY))
            .expect("fifo sink fails closed without blocking");
        fifo_logger.flush();
        assert!(
            verify_receipt_chain_file(&fifo_path, &pk, &ReceiptChainVerifyOptions::default())
                .is_err(),
            "verify_receipt_chain_file must reject FIFO without blocking"
        );
    }

    proptest! {
        #[test]
        fn proptest_receipt_hash_chain_detects_any_mutation_or_structural_tamper(
            count in 3_usize..=12,
            target_raw in 0_usize..100,
            attack_kind in 0_u8..=5,
        ) {
            let seed = [0x4D_u8; 32];
            let pk = ed25519_verifying_key_from_seed(&seed);
            let logger = ActionReceiptLogger::new(seed, [0x12; 16], None);
            for i in 0..count {
                let _ = logger
                    .record(sample_receipt(i as u64, OCSF_CLASS_API_ACTIVITY))
                    .expect("record");
            }
            let tail = logger.last_chain_digest();
            let mut records = logger.all();
            let target = target_raw % count;

            // Untampered chain MUST verify cleanly with expected_tail_digest
            let valid_ndjson = records
                .iter()
                .map(|r| serde_json::to_string(r).expect("json"))
                .collect::<Vec<_>>()
                .join("\n")
                + "\n";
            let ok_rep = verify_receipt_chain(
                Cursor::new(valid_ndjson.as_bytes()),
                &pk,
                &ReceiptChainVerifyOptions {
                    expected_tail_digest: Some(tail.clone()),
                    verify_dsse: true,
                    ..ReceiptChainVerifyOptions::default()
                },
            );
            prop_assert!(ok_rep.valid, "untampered chain must pass: {:?}", ok_rep.failure);

            match attack_kind {
                0 => {
                    // Mutate a field on `target` (breaks signature + subsequent prev_receipt_digest)
                    records[target].receipt.http_status = 418;
                }
                1 => {
                    // Delete `target` (head truncate, interior delete, or tail truncate!)
                    records.remove(target);
                }
                2 => {
                    // Duplicate `target`
                    let dup = records[target].clone();
                    records.insert(target, dup);
                }
                3 => {
                    // Reorder two distinct records
                    let other = (target + 1) % count;
                    records.swap(target, other);
                }
                4 => {
                    // Re-sign `target` with wrong key (forged sig)
                    let wrong_seed = [0xEE_u8; 32];
                    let forged = sign_action_receipt(records[target].receipt.clone(), &wrong_seed, &[0x12; 16])
                        .expect("forged sign");
                    records[target] = forged;
                }
                _ => {
                    // Corrupt `prev_receipt_digest` on `target`
                    records[target].receipt.prev_receipt_digest = Some(
                        "blake3:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
                            .to_string(),
                    );
                }
            }

            let tampered_ndjson = records
                .iter()
                .map(|r| serde_json::to_string(r).expect("json"))
                .collect::<Vec<_>>()
                .join("\n")
                + "\n";
            let fail_rep = verify_receipt_chain(
                Cursor::new(tampered_ndjson.as_bytes()),
                &pk,
                &ReceiptChainVerifyOptions {
                    expected_tail_digest: Some(tail),
                    verify_dsse: true,
                    ..ReceiptChainVerifyOptions::default()
                },
            );
            prop_assert!(
                !fail_rep.valid,
                "tampered chain (attack_kind={attack_kind}, target={target}, count={count}) MUST fail!"
            );
        }
    }
}
