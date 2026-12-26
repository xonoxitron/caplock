//! Core `#![no_std]` + `alloc` cryptographic verification logic for `IntentSeal/v1`.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::Value;

use crate::error::IntentSealError;
use crate::guards::validate_oob_attestation;
use crate::jcs::{canonicalize_jcs, canonicalize_jcs_value, to_jcs_value};
use crate::types::{
    ActionTier, Constraints, IntentSealV1, QuorumScheme, VerifiedSeal, INTENTSEAL_DOMAIN_SEP,
    INTENTSEAL_SCHEMA_V1,
};

/// Default allowed clock skew (in seconds) when verifying `iat` against `now_unix_sec`.
pub const DEFAULT_MAX_CLOCK_SKEW_SECS: u64 = 30;

/// Minimum decoded byte length of the CSPRNG nonce in `IntentSealV1`.
pub const MIN_NONCE_BYTES: usize = 16;

/// Exact ASCII character length of an unpadded RFC 4648 §5 Base64URL-encoded 64-byte Ed25519 sig.
pub const ED25519_B64URL_LEN: usize = 86;

/// Trait resolving Ed25519 verifying keys for individual signers and FROST threshold groups.
pub trait KeyResolver {
    /// Resolve an individual 32-byte Ed25519 verifying key for a signer DID.
    fn resolve_signer_key(&self, signer_did: &str) -> Option<[u8; 32]>;

    /// Resolve a 32-byte FROST group verifying key for a quorum envelope.
    fn resolve_frost_group_key(&self, seal: &IntentSealV1) -> Option<[u8; 32]>;
}

/// Deterministic in-memory [`KeyResolver`] backed by `alloc::collections::BTreeMap`.
#[derive(Debug, Clone, Default)]
pub struct StaticKeyResolver {
    signer_keys: BTreeMap<String, [u8; 32]>,
    default_frost_group_key: Option<[u8; 32]>,
    frost_keys_by_resource: BTreeMap<String, [u8; 32]>,
}

impl StaticKeyResolver {
    /// Creates an empty `StaticKeyResolver`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an individual signer DID and its 32-byte compressed Ed25519 public key.
    pub fn insert_signer(&mut self, signer_did: impl Into<String>, verifying_key: [u8; 32]) {
        self.signer_keys.insert(signer_did.into(), verifying_key);
    }

    /// Sets a default 32-byte FROST group verifying key used when no resource-specific key exists.
    pub fn set_default_frost_group_key(&mut self, group_verifying_key: [u8; 32]) {
        self.default_frost_group_key = Some(group_verifying_key);
    }

    /// Registers a FROST group verifying key scoped to a specific `target.resource_uri`.
    pub fn insert_frost_group_key_for_resource(
        &mut self,
        resource_uri: impl Into<String>,
        group_verifying_key: [u8; 32],
    ) {
        self.frost_keys_by_resource
            .insert(resource_uri.into(), group_verifying_key);
    }
}

impl KeyResolver for StaticKeyResolver {
    fn resolve_signer_key(&self, signer_did: &str) -> Option<[u8; 32]> {
        self.signer_keys.get(signer_did).copied()
    }

    fn resolve_frost_group_key(&self, seal: &IntentSealV1) -> Option<[u8; 32]> {
        self.frost_keys_by_resource
            .get(&seal.target.resource_uri)
            .copied()
            .or(self.default_frost_group_key)
    }
}

/// Verification options controlling clock checks and expected relying party origin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifyOptions {
    /// Current Unix timestamp in seconds (`None` skips wall-clock `iat`/`exp` checks).
    pub now_unix_sec: Option<u64>,
    /// Maximum tolerated backward clock skew on `iat` (defaults to `30` seconds).
    pub max_clock_skew_sec: u64,
    /// Optional expected relying party origin (exact string match).
    pub expected_relying_party_origin: Option<&'static str>,
}

impl Default for VerifyOptions {
    fn default() -> Self {
        Self {
            now_unix_sec: None,
            max_clock_skew_sec: DEFAULT_MAX_CLOCK_SKEW_SECS,
            expected_relying_party_origin: None,
        }
    }
}

/// Computes the canonical `blake3:<64-hex>` digest of RFC 8785 JCS [`Constraints`].
///
/// # Errors
/// Returns [`IntentSealError::Jcs`] if JCS canonicalization fails.
pub fn compute_constraint_digest(constraints: &Constraints) -> Result<String, IntentSealError> {
    let jcs = canonicalize_jcs(constraints)?;
    let hash = blake3::hash(jcs.as_bytes());
    Ok(format!("blake3:{}", hex::encode(hash.as_bytes())))
}

/// Computes the canonical RFC 8785 JCS JSON string signed by `IntentSealV1`
/// (with top-level `"sig"` and `"rekor_log_index"` strictly excluded).
///
/// # Errors
/// Returns [`IntentSealError::Jcs`] or [`IntentSealError::MalformedEnvelopeObject`] on failure.
pub fn signing_jcs(seal: &IntentSealV1) -> Result<String, IntentSealError> {
    let mut val = to_jcs_value(seal)?;
    let Value::Object(ref mut map) = val else {
        return Err(IntentSealError::MalformedEnvelopeObject);
    };
    map.remove("sig");
    map.remove("rekor_log_index");
    Ok(canonicalize_jcs_value(&val)?)
}

/// Constructs the exact byte payload signed/verified by `IntentSeal/v1`:
/// `b"intentseal/v1\0" || JCS(seal without "sig" and "rekor_log_index")`.
///
/// # Errors
/// Returns [`IntentSealError`] if JCS construction fails.
pub fn signing_payload(seal: &IntentSealV1) -> Result<Vec<u8>, IntentSealError> {
    let jcs = signing_jcs(seal)?;
    let mut out = Vec::with_capacity(INTENTSEAL_DOMAIN_SEP.len() + jcs.len());
    out.extend_from_slice(INTENTSEAL_DOMAIN_SEP);
    out.extend_from_slice(jcs.as_bytes());
    Ok(out)
}

/// Verifies an [`IntentSealV1`] envelope against all protocol invariants and strict Ed25519 crypto.
///
/// Supports `ED25519_SINGLE`, `ED25519_THRESHOLD_MULTISIG`, and RFC 9591 `FROST_ED25519_SHA512`
/// using `ed25519-dalek` `verify_strict`.
///
/// # Errors
/// Returns [`IntentSealError`] describing the first failed pre-crypto invariant or signature check.
pub fn verify_intent_seal(
    seal: &IntentSealV1,
    resolver: &dyn KeyResolver,
    opts: &VerifyOptions,
) -> Result<VerifiedSeal, IntentSealError> {
    verify_intent_seal_with_origin(
        seal,
        resolver,
        opts.now_unix_sec,
        opts.max_clock_skew_sec,
        opts.expected_relying_party_origin,
    )
}

/// Variant of [`verify_intent_seal`] accepting a runtime `&str` expected relying party origin.
///
/// # Errors
/// Returns [`IntentSealError`] describing any invariant, policy, or cryptographic failure.
pub fn verify_intent_seal_with_origin(
    seal: &IntentSealV1,
    resolver: &dyn KeyResolver,
    now_unix_sec: Option<u64>,
    max_clock_skew_sec: u64,
    expected_relying_party_origin: Option<&str>,
) -> Result<VerifiedSeal, IntentSealError> {
    let expected_constraint_digest = validate_pre_crypto_invariants(
        seal,
        now_unix_sec,
        max_clock_skew_sec,
        expected_relying_party_origin,
    )?;

    let payload = signing_payload(seal)?;
    verify_quorum_signature(seal, resolver, &payload)?;

    let signing_input_blake3 = hex::encode(blake3::hash(&payload).as_bytes());
    Ok(VerifiedSeal {
        seal_id: seal.seal_id.clone(),
        action_tier: seal.action_tier,
        action_type: seal.action_type,
        scheme: seal.quorum.scheme,
        signers: seal.quorum.signers.clone(),
        constraint_digest: expected_constraint_digest,
        signing_input_blake3,
        rekor_log_index: seal.rekor_log_index,
    })
}

fn validate_pre_crypto_invariants(
    seal: &IntentSealV1,
    now_unix_sec: Option<u64>,
    max_clock_skew_sec: u64,
    expected_relying_party_origin: Option<&str>,
) -> Result<String, IntentSealError> {
    if seal.schema != INTENTSEAL_SCHEMA_V1 {
        return Err(IntentSealError::InvalidSchema(seal.schema.clone()));
    }

    if seal.exp <= seal.iat {
        return Err(IntentSealError::InvalidTimeWindow {
            iat: seal.iat,
            exp: seal.exp,
        });
    }
    if let Some(now) = now_unix_sec {
        if now < seal.iat.saturating_sub(max_clock_skew_sec) {
            return Err(IntentSealError::NotYetValid {
                now,
                iat: seal.iat,
                max_skew: max_clock_skew_sec,
            });
        }
        if now > seal.exp {
            return Err(IntentSealError::Expired { now, exp: seal.exp });
        }
    }

    if let Some(expected_origin) = expected_relying_party_origin {
        if seal.target.relying_party_origin != expected_origin {
            return Err(IntentSealError::RelyingPartyOriginMismatch {
                expected: expected_origin.to_string(),
                actual: seal.target.relying_party_origin.clone(),
            });
        }
    }

    validate_nonce(&seal.nonce)?;

    if !seal.constraints.max_spend_usd.is_finite() || seal.constraints.max_spend_usd < 0.0 {
        return Err(IntentSealError::InvalidSpendCap);
    }
    let expected_constraint_digest = compute_constraint_digest(&seal.constraints)?;
    if seal.target.constraint_digest != expected_constraint_digest {
        return Err(IntentSealError::ConstraintDigestMismatch {
            expected: expected_constraint_digest,
            actual: seal.target.constraint_digest.clone(),
        });
    }

    validate_quorum_and_tier(seal)?;
    Ok(expected_constraint_digest)
}

fn validate_quorum_and_tier(seal: &IntentSealV1) -> Result<(), IntentSealError> {
    let threshold = usize::from(seal.quorum.threshold_m);
    let participants = usize::from(seal.quorum.participants_n);
    if threshold < 1 || threshold > participants {
        return Err(IntentSealError::InvalidQuorum(format!(
            "threshold_m ({threshold}) must be in 1..={participants}"
        )));
    }
    if seal.quorum.signers.len() < threshold || seal.quorum.signers.len() > participants {
        return Err(IntentSealError::InvalidQuorum(format!(
            "signer count ({}) must be in {threshold}..={participants}",
            seal.quorum.signers.len()
        )));
    }
    let mut unique_signers = BTreeSet::new();
    for signer in &seal.quorum.signers {
        if signer.is_empty() {
            return Err(IntentSealError::InvalidQuorum(
                "signer DID must not be empty".to_string(),
            ));
        }
        if !unique_signers.insert(signer.as_str()) {
            return Err(IntentSealError::DuplicateSigner(signer.clone()));
        }
    }

    match seal.action_tier {
        ActionTier::Tier0Quorum => {
            if !seal.quorum.oob_verified {
                return Err(IntentSealError::TierPolicyViolation(
                    "TIER_0_QUORUM requires oob_verified == true".to_string(),
                ));
            }
            if seal.quorum.threshold_m < 2 {
                return Err(IntentSealError::TierPolicyViolation(
                    "TIER_0_QUORUM requires threshold_m >= 2".to_string(),
                ));
            }
            if seal.quorum.scheme == QuorumScheme::Ed25519Single {
                return Err(IntentSealError::TierPolicyViolation(
                    "TIER_0_QUORUM forbids ED25519_SINGLE scheme".to_string(),
                ));
            }
        }
        ActionTier::Tier0SingleOob => {
            if !seal.quorum.oob_verified {
                return Err(IntentSealError::TierPolicyViolation(
                    "TIER_0_SINGLE_OOB requires oob_verified == true".to_string(),
                ));
            }
        }
        ActionTier::Tier1Standard => {}
    }
    if seal.quorum.oob_verified {
        validate_oob_attestation(&seal.requester.device_attestation)?;
    }
    Ok(())
}

fn verify_quorum_signature(
    seal: &IntentSealV1,
    resolver: &dyn KeyResolver,
    payload: &[u8],
) -> Result<(), IntentSealError> {
    match seal.quorum.scheme {
        QuorumScheme::Ed25519Single => {
            let [signer] = seal.quorum.signers.as_slice() else {
                return Err(IntentSealError::InvalidQuorum(
                    "ED25519_SINGLE requires threshold_m == 1 and exactly 1 signer".to_string(),
                ));
            };
            if seal.quorum.threshold_m != 1 {
                return Err(IntentSealError::InvalidQuorum(
                    "ED25519_SINGLE requires threshold_m == 1 and exactly 1 signer".to_string(),
                ));
            }
            let b64 = seal.sig.strip_prefix("ed25519:base64url:").ok_or_else(|| {
                IntentSealError::MalformedSignature(
                    "ED25519_SINGLE sig must start with `ed25519:base64url:`".to_string(),
                )
            })?;
            let sig = decode_ed25519_b64url(b64)?;
            let pk_bytes = resolver
                .resolve_signer_key(signer)
                .ok_or_else(|| IntentSealError::KeyNotFound(signer.clone()))?;
            verify_strict_ed25519(&pk_bytes, payload, &sig, signer)
        }
        QuorumScheme::FrostEd25519Sha512 => {
            if seal.quorum.threshold_m < 2 {
                return Err(IntentSealError::InvalidQuorum(
                    "FROST_ED25519_SHA512 requires threshold_m >= 2".to_string(),
                ));
            }
            let b64 = seal
                .sig
                .strip_prefix("frost-ed25519:base64url:")
                .ok_or_else(|| {
                    IntentSealError::MalformedSignature(
                        "FROST_ED25519_SHA512 sig must start with `frost-ed25519:base64url:`"
                            .to_string(),
                    )
                })?;
            let sig = decode_ed25519_b64url(b64)?;
            let group_pk = resolver
                .resolve_frost_group_key(seal)
                .ok_or_else(|| IntentSealError::KeyNotFound(seal.target.resource_uri.clone()))?;
            verify_strict_ed25519(&group_pk, payload, &sig, "frost-group")
        }
        QuorumScheme::Ed25519ThresholdMultisig => {
            let rest = seal.sig.strip_prefix("ed25519-multisig:").ok_or_else(|| {
                IntentSealError::MalformedSignature(
                    "ED25519_THRESHOLD_MULTISIG sig must start with `ed25519-multisig:`"
                        .to_string(),
                )
            })?;
            let parts: Vec<&str> = rest.split(',').collect();
            if parts.len() != seal.quorum.signers.len() {
                return Err(IntentSealError::MalformedSignature(format!(
                    "expected {} multisig entries matching quorum.signers, got {}",
                    seal.quorum.signers.len(),
                    parts.len()
                )));
            }
            let mut seen_pubkeys: BTreeSet<[u8; 32]> = BTreeSet::new();
            for (signer, entry) in seal.quorum.signers.iter().zip(parts.iter()) {
                let b64 = entry.strip_prefix("base64url:").ok_or_else(|| {
                    IntentSealError::MalformedSignature(
                        "each multisig entry must start with `base64url:`".to_string(),
                    )
                })?;
                let sig = decode_ed25519_b64url(b64)?;
                let pk_bytes = resolver
                    .resolve_signer_key(signer)
                    .ok_or_else(|| IntentSealError::KeyNotFound(signer.clone()))?;
                if !seen_pubkeys.insert(pk_bytes) {
                    return Err(IntentSealError::DuplicateSigner(signer.clone()));
                }
                verify_strict_ed25519(&pk_bytes, payload, &sig, signer)?;
            }
            Ok(())
        }
    }
}

pub(crate) fn decode_ed25519_b64url(b64: &str) -> Result<Signature, IntentSealError> {
    if b64.len() != ED25519_B64URL_LEN || b64.contains(['=', '+', '/']) {
        return Err(IntentSealError::MalformedSignature(format!(
            "Ed25519 base64url signature must be exactly {ED25519_B64URL_LEN} unpadded URL-safe chars"
        )));
    }
    // `base64::Engine::decode_slice` requires `decoded_len_estimate(86) == 66` bytes of scratch space.
    let mut buf = [0_u8; 68];
    let written = URL_SAFE_NO_PAD
        .decode_slice(b64.as_bytes(), &mut buf)
        .map_err(|_| IntentSealError::MalformedSignature("invalid base64url bytes".to_string()))?;
    let sig_bytes: [u8; 64] = buf
        .get(..written)
        .and_then(|slice| slice.try_into().ok())
        .ok_or_else(|| {
            IntentSealError::MalformedSignature("signature did not decode to 64 bytes".to_string())
        })?;
    Ok(Signature::from_bytes(&sig_bytes))
}

pub(crate) fn verify_strict_ed25519(
    pk_bytes: &[u8; 32],
    message: &[u8],
    sig: &Signature,
    label: &str,
) -> Result<(), IntentSealError> {
    let vk = VerifyingKey::from_bytes(pk_bytes)
        .map_err(|_| IntentSealError::InvalidVerifyingKey(label.to_string()))?;
    vk.verify_strict(message, sig)
        .map_err(|_| IntentSealError::SignatureVerificationFailed(label.to_string()))
}

fn validate_nonce(nonce: &str) -> Result<(), IntentSealError> {
    let b64 = nonce.strip_prefix("base64url:").ok_or_else(|| {
        IntentSealError::InvalidNonce("nonce must start with `base64url:`".to_string())
    })?;
    if b64.contains(['=', '+', '/']) {
        return Err(IntentSealError::InvalidNonce(
            "nonce must use unpadded RFC 4648 §5 base64url".to_string(),
        ));
    }
    let raw = URL_SAFE_NO_PAD
        .decode(b64.as_bytes())
        .map_err(|_| IntentSealError::InvalidNonce("invalid base64url encoding".to_string()))?;
    if raw.len() < MIN_NONCE_BYTES {
        return Err(IntentSealError::InvalidNonce(format!(
            "nonce must decode to at least {MIN_NONCE_BYTES} bytes, got {}",
            raw.len()
        )));
    }
    Ok(())
}
