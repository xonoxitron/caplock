//! Single-use Execution-Bound Delegation Permits (`EBDP/v1`) and thread-safe anti-replay cache.
//!
//! Binds every Tier-2/3 mutating or egress invocation to a canonical RFC 8785 JCS SHA-256
//! `call_digest` over `(target_uri, tool_name, canonical_args, agent_checksum, nonce, exp)`,
//! signed with Ed25519 and consumed atomically in [`EbdpReplayGuard`].

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use caplock_taint::TaintLabel;
use dashmap::DashMap;
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use intentseal_verify::{
    canonicalize_jcs, canonicalize_jcs_value, ED25519_B64URL_LEN, MIN_NONCE_BYTES,
};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;

use crate::error::TokenError;

/// Canonical wire schema identifier for Execution-Bound Dynamic Permits (`EBDP/v1`).
pub const EBDP_SCHEMA_V1: &str = "caplock.ebdp/v1";

/// NUL-terminated domain separator prepended to `EBDP/v1` JCS signing bytes.
pub const EBDP_DOMAIN_SEP: &[u8] = b"caplock.ebdp/v1\0";

/// Default maximum entries retained simultaneously in [`EbdpReplayGuard`].
pub const DEFAULT_REPLAY_CACHE_CAPACITY: usize = 100_000;

/// Taint state snapshot recorded inside an [`EbdpPermit`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbdpTaintState {
    /// Hex-formatted 32-bit confidentiality bitmask (e.g., `"0x00000000"`).
    pub confidentiality_mask: String,
    /// Canonical integrity label (e.g., `"I_ROOT"`, `"I_SIGNED"`, `"I_INTERNAL_DB"`).
    pub integrity_level: String,
    /// Whether Hard `C=SECRET`/`I=UNTRUSTED` Context Split was verified by the PDP.
    pub context_segregation_verified: bool,
    /// Optional registered declassifier ID authorized for this invocation.
    #[serde(default)]
    pub declassifier_id: Option<String>,
}

impl EbdpTaintState {
    /// Constructs an [`EbdpTaintState`] directly from a `caplock_taint::TaintLabel`.
    #[must_use]
    pub fn from_taint_label(label: TaintLabel, declassifier_id: Option<String>) -> Self {
        Self {
            confidentiality_mask: format!("0x{:08x}", label.taint_c),
            integrity_level: label.effective_integrity().as_wire_str().to_string(),
            context_segregation_verified: !label.violates_context_split() && !label.is_violation(),
            declassifier_id,
        }
    }
}

/// Epoch-tree revocation watermark embedded in an [`EbdpPermit`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochWatermark {
    /// Monotonic tenant epoch counter observed by the PDP when minting this permit.
    pub tenant_epoch: u32,
    /// Exact 16-character lowercase hex `epoch_prefix` (`u64` big-endian).
    pub branch_prefix: String,
}

/// Complete single-use Execution-Bound Delegation Permit (`EBDP/v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbdpPermit {
    /// Wire schema; MUST equal `"caplock.ebdp/v1"`.
    pub schema: String,
    /// Unique permit identifier (`UUIDv7` recommended).
    pub permit_id: String,
    /// BLAKE3 digest of the governing `CapToken` (`"blake3:<64-hex>"`).
    pub ibct_digest: String,
    /// Pinned workload `agent_checksum` (`"blake3:<64-hex>"`).
    pub agent_checksum: String,
    /// Canonical SHA-256 call-hash (`"sha256:<64-hex>"`) over [`EbdpCallBinding`].
    pub call_digest: String,
    /// Pinned BLAKE3 digest of the invoked MCP tool manifest.
    pub tool_manifest_hash: String,
    /// Snapshot of verified `(C,I)` taint state at mint time.
    pub taint_state: EbdpTaintState,
    /// Monotonic step sequence number within the agent session.
    pub step_seq: u64,
    /// Tenant epoch and lineage branch watermark.
    pub epoch_watermark: EpochWatermark,
    /// Unpadded base64url CSPRNG single-use nonce (`"base64url:<>=16B>"`).
    pub nonce: String,
    /// Short-lived expiration Unix timestamp in seconds (typically 5–30 seconds).
    pub exp: u64,
    /// BLAKE3 digest of the FROST-signed PDP policy active when minting.
    pub pdp_quorum_policy_hash: String,
    /// Ed25519 signature over `b"caplock.ebdp/v1\0" || JCS(permit without "sig")`.
    pub sig: String,
}

/// Canonical call binding hashed into `EbdpPermit::call_digest`.
///
/// Binds `target_uri`, `tool_name`, `canonical_args`, `agent_checksum`, `nonce`, and `exp`
/// via RFC 8785 JCS + SHA-256 so any confused-deputy or parameter-substitution mutation
/// cryptographically invalidates the permit.
#[derive(Debug, Clone, Serialize)]
pub struct EbdpCallBinding<'a> {
    /// Target resource/endpoint URI.
    pub target_uri: &'a str,
    /// Invoked tool or operation name.
    pub tool_name: &'a str,
    /// Structured JSON arguments (canonicalized via RFC 8785 JCS).
    pub canonical_args: &'a Value,
    /// Active workload `agent_checksum`.
    pub agent_checksum: &'a str,
    /// Single-use permit nonce (`"base64url:..."`).
    pub nonce: &'a str,
    /// Permit expiration timestamp in seconds.
    pub exp: u64,
}

/// Verified summary returned after [`verify_ebdp_permit`] succeeds and consumes the single-use nonce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedEbdp {
    /// Consumed permit ID.
    pub permit_id: String,
    /// Verified `call_digest`.
    pub call_digest: String,
    /// Verified `agent_checksum`.
    pub agent_checksum: String,
    /// Verified `epoch_watermark`.
    pub epoch_watermark: EpochWatermark,
    /// Step sequence number.
    pub step_seq: u64,
}

/// Computes the canonical `sha256:<64-hex>` call digest over RFC 8785 JCS of [`EbdpCallBinding`].
///
/// # Errors
/// Returns [`TokenError::Canonicalization`] if JCS encoding fails (e.g., non-finite floats).
pub fn compute_ebdp_call_digest(binding: &EbdpCallBinding<'_>) -> Result<String, TokenError> {
    let jcs = canonicalize_jcs(binding)?;
    let hash = Sha256::digest(jcs.as_bytes());
    Ok(format!("sha256:{}", hex::encode(hash)))
}

/// Computes the exact byte payload signed/verified by `EBDP/v1`:
/// `b"caplock.ebdp/v1\0" || JCS(permit without "sig")`.
///
/// # Errors
/// Returns [`TokenError::Canonicalization`] or [`TokenError::InvalidEbdp`].
pub fn ebdp_signing_payload(permit: &EbdpPermit) -> Result<Vec<u8>, TokenError> {
    let mut val = serde_json::to_value(permit)
        .map_err(|e| TokenError::Canonicalization(format!("EBDP serialize error: {e}")))?;
    let Value::Object(ref mut map) = val else {
        return Err(TokenError::InvalidEbdp(
            "EBDP serialization did not produce a JSON object".to_string(),
        ));
    };
    map.remove("sig");
    let jcs = canonicalize_jcs_value(&val)?;
    let mut out = Vec::with_capacity(EBDP_DOMAIN_SEP.len() + jcs.len());
    out.extend_from_slice(EBDP_DOMAIN_SEP);
    out.extend_from_slice(jcs.as_bytes());
    Ok(out)
}

/// Signs an [`EbdpPermit`] with the PDP's Ed25519 key, setting `permit.sig` to
/// `"ed25519-hsm:base64url:<86-char>"`.
///
/// # Errors
/// Returns [`TokenError`] if canonicalization fails.
pub fn sign_ebdp_permit(
    permit: &mut EbdpPermit,
    pdp_signing_seed: &[u8; 32],
) -> Result<(), TokenError> {
    let payload = ebdp_signing_payload(permit)?;
    let sk = SigningKey::from_bytes(pdp_signing_seed);
    let sig = sk.sign(&payload);
    permit.sig = format!(
        "ed25519-hsm:base64url:{}",
        URL_SAFE_NO_PAD.encode(sig.to_bytes())
    );
    Ok(())
}

/// Thread-safe, bounded single-use anti-replay cache tracking consumed `EBDP/v1` permit IDs & nonces.
///
/// Uses atomic coordination across both `permit_id` and `nonce` so concurrent threads racing the
/// exact same permit can NEVER bypass single-use enforcement (zero TOCTOU).
#[derive(Debug)]
pub struct EbdpReplayGuard {
    max_entries: usize,
    consumed_permits: DashMap<String, u64>,
    consumed_nonces: DashMap<String, u64>,
    insert_gate: Mutex<()>,
}

impl Default for EbdpReplayGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl EbdpReplayGuard {
    /// Creates an [`EbdpReplayGuard`] with default capacity (`100,000` active entries).
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_REPLAY_CACHE_CAPACITY)
    }

    /// Creates an [`EbdpReplayGuard`] with an explicit maximum entry capacity.
    #[must_use]
    pub fn with_capacity(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            consumed_permits: DashMap::new(),
            consumed_nonces: DashMap::new(),
            insert_gate: Mutex::new(()),
        }
    }

    /// Atomically verifies that neither `permit_id` nor `nonce` has been consumed and records both.
    ///
    /// Lazily purges expired entries (`stored_exp < now_unix_sec`) whenever capacity is reached.
    ///
    /// # Errors
    /// Returns [`TokenError::EbdpReplayDetected`] if either `permit_id` or `nonce` was already seen,
    /// or [`TokenError::ReplayCacheExhausted`] if capacity remains full after purging expired keys.
    pub fn check_and_consume(
        &self,
        permit_id: &str,
        nonce: &str,
        exp: u64,
        now_unix_sec: u64,
    ) -> Result<(), TokenError> {
        // Fast-path lock-free replay rejection for already-consumed entries.
        if self.consumed_permits.contains_key(permit_id) || self.consumed_nonces.contains_key(nonce)
        {
            return Err(TokenError::EbdpReplayDetected {
                permit_id: permit_id.to_string(),
            });
        }

        // Atomic dual-key check + insert under short critical section (eliminates TOCTOU races).
        let _guard = self.insert_gate.lock();
        if self.consumed_permits.contains_key(permit_id) || self.consumed_nonces.contains_key(nonce)
        {
            return Err(TokenError::EbdpReplayDetected {
                permit_id: permit_id.to_string(),
            });
        }

        if self.consumed_permits.len() >= self.max_entries
            || self.consumed_nonces.len() >= self.max_entries
        {
            self.purge_expired_locked(now_unix_sec);
            if self.consumed_permits.len() >= self.max_entries
                || self.consumed_nonces.len() >= self.max_entries
            {
                return Err(TokenError::ReplayCacheExhausted {
                    capacity: self.max_entries,
                });
            }
        }

        self.consumed_permits.insert(permit_id.to_string(), exp);
        self.consumed_nonces.insert(nonce.to_string(), exp);
        Ok(())
    }

    /// Evicts all consumed entries whose expiration timestamp is strictly earlier than `now_unix_sec`.
    pub fn purge_expired(&self, now_unix_sec: u64) {
        let _guard = self.insert_gate.lock();
        self.purge_expired_locked(now_unix_sec);
    }

    /// Returns the number of currently tracked active permit IDs.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.consumed_permits.len()
    }

    fn purge_expired_locked(&self, now_unix_sec: u64) {
        self.consumed_permits
            .retain(|_, &mut exp| exp >= now_unix_sec);
        self.consumed_nonces
            .retain(|_, &mut exp| exp >= now_unix_sec);
    }
}

/// Strictly verifies a single-use [`EbdpPermit`] against the live [`EbdpCallBinding`],
/// pinned MCP `tool_manifest_hash`, PDP Ed25519 verifying key, wall-clock expiry, and
/// [`EbdpReplayGuard`].
///
/// The single-use nonce is consumed ONLY AFTER cryptographic signature and call-hash
/// verification succeed, preventing unauthenticated forged-permit cache-flooding attacks.
///
/// # Errors
/// Returns [`TokenError::InvalidEbdp`], [`TokenError::EbdpExpired`],
/// [`TokenError::AgentChecksumMismatch`], [`TokenError::ManifestDrift`],
/// [`TokenError::EbdpParameterSubstitution`], or [`TokenError::EbdpReplayDetected`].
pub fn verify_ebdp_permit(
    permit: &EbdpPermit,
    expected_call: &EbdpCallBinding<'_>,
    expected_manifest_hash: &str,
    pdp_verifying_key: &[u8; 32],
    now_unix_sec: u64,
    replay_guard: &EbdpReplayGuard,
) -> Result<VerifiedEbdp, TokenError> {
    if permit.schema != EBDP_SCHEMA_V1 {
        return Err(TokenError::InvalidEbdp(format!(
            "unexpected EBDP schema `{}`; expected `{EBDP_SCHEMA_V1}`",
            permit.schema
        )));
    }
    if permit.permit_id.is_empty() {
        return Err(TokenError::InvalidEbdp(
            "permit_id must not be empty".to_string(),
        ));
    }
    if permit.agent_checksum.is_empty() {
        return Err(TokenError::InvalidEbdp(
            "agent_checksum must not be empty".to_string(),
        ));
    }
    validate_branch_prefix(&permit.epoch_watermark.branch_prefix)?;
    if now_unix_sec > permit.exp {
        return Err(TokenError::EbdpExpired {
            now: now_unix_sec,
            exp: permit.exp,
        });
    }
    if !permit.taint_state.context_segregation_verified {
        return Err(TokenError::InvalidEbdp(
            "EBDP permit reports context_segregation_verified == false".to_string(),
        ));
    }
    if permit.agent_checksum != expected_call.agent_checksum {
        return Err(TokenError::AgentChecksumMismatch {
            expected: permit.agent_checksum.clone(),
            observed: expected_call.agent_checksum.to_string(),
        });
    }
    if permit.tool_manifest_hash != expected_manifest_hash {
        return Err(TokenError::ManifestDrift {
            server_uri: expected_call.target_uri.to_string(),
            expected: expected_manifest_hash.to_string(),
            observed: permit.tool_manifest_hash.clone(),
        });
    }

    validate_ebdp_nonce(&permit.nonce)?;
    if permit.nonce != expected_call.nonce || permit.exp != expected_call.exp {
        return Err(TokenError::EbdpParameterSubstitution);
    }

    // Constant-time comparison of canonical JCS SHA-256 call_digest (defeats parameter substitution).
    let expected_call_digest = compute_ebdp_call_digest(expected_call)?;
    let digest_matches: bool = permit
        .call_digest
        .as_bytes()
        .ct_eq(expected_call_digest.as_bytes())
        .into();
    if !digest_matches {
        return Err(TokenError::EbdpParameterSubstitution);
    }

    // Strict Ed25519 signature verification over `b"caplock.ebdp/v1\0" || JCS(without "sig")`.
    let sig_b64 = permit
        .sig
        .strip_prefix("ed25519-hsm:base64url:")
        .or_else(|| permit.sig.strip_prefix("ed25519:base64url:"))
        .ok_or_else(|| {
            TokenError::InvalidEbdp(
                "EBDP sig must start with `ed25519-hsm:base64url:` or `ed25519:base64url:`"
                    .to_string(),
            )
        })?;
    if sig_b64.len() != ED25519_B64URL_LEN || sig_b64.contains(['=', '+', '/']) {
        return Err(TokenError::InvalidEbdp(
            "malformed EBDP base64url signature".to_string(),
        ));
    }
    let sig_raw = URL_SAFE_NO_PAD
        .decode(sig_b64.as_bytes())
        .map_err(|_| TokenError::InvalidEbdp("invalid EBDP signature base64url".to_string()))?;
    let sig_arr: [u8; 64] = sig_raw
        .try_into()
        .map_err(|_| TokenError::InvalidEbdp("EBDP signature was not 64 bytes".to_string()))?;

    let payload = ebdp_signing_payload(permit)?;
    let vk = VerifyingKey::from_bytes(pdp_verifying_key)
        .map_err(|_| TokenError::InvalidEbdp("invalid PDP Ed25519 verifying key".to_string()))?;
    vk.verify_strict(&payload, &Signature::from_bytes(&sig_arr))
        .map_err(|_| TokenError::InvalidEbdp("EBDP signature verify_strict failed".to_string()))?;

    // Consume single-use (permit_id, nonce) atomically AFTER signature verification succeeds.
    replay_guard.check_and_consume(&permit.permit_id, &permit.nonce, permit.exp, now_unix_sec)?;

    Ok(VerifiedEbdp {
        permit_id: permit.permit_id.clone(),
        call_digest: expected_call_digest,
        agent_checksum: permit.agent_checksum.clone(),
        epoch_watermark: permit.epoch_watermark.clone(),
        step_seq: permit.step_seq,
    })
}

fn validate_branch_prefix(branch_prefix: &str) -> Result<(), TokenError> {
    if branch_prefix.len() != 16
        || !branch_prefix
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(TokenError::InvalidEbdp(format!(
            "epoch_watermark.branch_prefix must be exact 16 lowercase hex chars, got `{branch_prefix}`"
        )));
    }
    Ok(())
}

fn validate_ebdp_nonce(nonce: &str) -> Result<(), TokenError> {
    let b64 = nonce.strip_prefix("base64url:").ok_or_else(|| {
        TokenError::InvalidEbdp("EBDP nonce must start with `base64url:`".to_string())
    })?;
    if b64.contains(['=', '+', '/']) {
        return Err(TokenError::InvalidEbdp(
            "EBDP nonce must be unpadded base64url".to_string(),
        ));
    }
    let raw = URL_SAFE_NO_PAD
        .decode(b64.as_bytes())
        .map_err(|_| TokenError::InvalidEbdp("invalid EBDP nonce base64url".to_string()))?;
    if raw.len() < MIN_NONCE_BYTES {
        return Err(TokenError::InvalidEbdp(format!(
            "EBDP nonce must decode to at least {MIN_NONCE_BYTES} bytes"
        )));
    }
    Ok(())
}
