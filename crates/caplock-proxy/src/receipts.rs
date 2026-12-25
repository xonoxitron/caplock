//! Signed `in-toto` DSSE / OCSF `ActionReceipt/v1` forensic audit logger.
//!
//! Produces Ed25519-signed `ActionReceiptV1` records mapped to OCSF v1.3.0 Class `3002`
//! (Authentication / Control-Plane Revocation) and Class `6003` (API / MCP / LLM Activity)
//! with `OpenTelemetry` `trace_id`, `epoch_prefix`, `agent_checksum`, `(C,I)` taint masks,
//! and decision latency in microseconds, plus HMAC-SHA256 `X-Caplock-Receipt-Ref` headers.

use std::collections::VecDeque;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::PathBuf;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use caplock_token::{
    compute_keyid, dsse_pae, DsseEnvelope, DsseSignature, DSSE_IN_TOTO_PAYLOAD_TYPE,
};
use ed25519_dalek::{Signer as _, SigningKey};
use hmac::{Hmac, Mac as _};
use intentseal_verify::{
    canonicalize_jcs_value, sign_detached_ed25519_str, verify_detached_ed25519_str,
};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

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

/// Computes the canonical RFC 8785 JCS string signed by [`ActionReceiptV1`] (`"sig"` excluded).
///
/// # Errors
/// Returns [`ProxyError::Canonicalization`] if JSON serialization or JCS canonicalization fails.
pub fn action_receipt_signing_jcs(receipt: &ActionReceiptV1) -> Result<String, ProxyError> {
    let mut val = serde_json::to_value(receipt)
        .map_err(|e| ProxyError::Canonicalization(format!("receipt serialize error: {e}")))?;
    let Value::Object(ref mut map) = val else {
        return Err(ProxyError::Canonicalization(
            "ActionReceiptV1 did not serialize to a JSON object".to_string(),
        ));
    };
    map.remove("sig");
    canonicalize_jcs_value(&val).map_err(ProxyError::from)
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
    mut receipt: ActionReceiptV1,
    signing_seed: &[u8; 32],
    session_key: &[u8; 16],
) -> Result<SignedActionReceipt, ProxyError> {
    let signing_jcs = action_receipt_signing_jcs(&receipt)?;
    let ocsf_sha256 = format!(
        "sha256:{}",
        hex::encode(Sha256::digest(signing_jcs.as_bytes()))
    );
    receipt.sig = sign_detached_ed25519_str(
        ACTION_RECEIPT_DOMAIN_SEP,
        signing_jcs.as_bytes(),
        signing_seed,
    );

    let full_jcs = intentseal_verify::canonicalize_jcs(&receipt)?;
    let pae = dsse_pae(DSSE_IN_TOTO_PAYLOAD_TYPE, full_jcs.as_bytes());
    let sk = SigningKey::from_bytes(signing_seed);
    let keyid = compute_keyid(&sk.verifying_key().to_bytes());
    let dsse_sig = sk.sign(&pae);
    let dsse = DsseEnvelope {
        payload_type: DSSE_IN_TOTO_PAYLOAD_TYPE.to_string(),
        payload: STANDARD.encode(full_jcs.as_bytes()),
        signatures: vec![DsseSignature {
            keyid,
            sig: STANDARD.encode(dsse_sig.to_bytes()),
        }],
    };

    let receipt_ref = compute_receipt_ref(
        &receipt.receipt_id,
        &ocsf_sha256,
        receipt.lineage_hex.as_deref(),
        session_key,
    );

    Ok(SignedActionReceipt {
        receipt,
        dsse,
        ocsf_sha256,
        receipt_ref,
    })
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

/// Thread-safe signed `ActionReceipt/v1` logger backed by a bounded in-memory ring buffer
/// and an optional append-only NDJSON audit log file.
#[derive(Debug)]
pub struct ActionReceiptLogger {
    signing_seed: [u8; 32],
    session_key: [u8; 16],
    max_entries: usize,
    sink_path: Option<PathBuf>,
    ring: Mutex<VecDeque<SignedActionReceipt>>,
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
        Self {
            signing_seed,
            session_key,
            max_entries: max_entries.max(1),
            sink_path,
            ring: Mutex::new(VecDeque::new()),
        }
    }

    /// Signs `receipt`, appends it to the ring buffer (and optional NDJSON sink file), and
    /// returns the complete [`SignedActionReceipt`].
    ///
    /// # Errors
    /// Returns [`ProxyError::Canonicalization`] if JCS encoding fails.
    pub fn record(&self, receipt: ActionReceiptV1) -> Result<SignedActionReceipt, ProxyError> {
        let signed = sign_action_receipt(receipt, &self.signing_seed, &self.session_key)?;

        if let Some(ref path) = self.sink_path {
            if let Ok(line) = serde_json::to_string(&signed) {
                if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
                    let _ = writeln!(file, "{line}");
                }
            }
        }

        let mut guard = self.ring.lock();
        if guard.len() >= self.max_entries {
            let _ = guard.pop_front();
        }
        guard.push_back(signed.clone());
        Ok(signed)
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
