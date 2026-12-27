//! `CAISSON` C7 zero-import WASI declassifier manifest (`CaissonDeclassifierManifest/v1`)
//! schema, strict Ed25519 + RFC 8785 JCS verifier, and [`DeclassifierRule`] converter.
//!
//! Matches `CAISSON` `v0.1.0` and `suite_harmonization_spec.md` §2.4 byte-for-byte:
//! - Schema: `"caisson.declassifier.manifest/v1"`
//! - Domain separator: `b"caisson.declassifier.manifest/v1\0"`
//! - Canonical signing input: `b"caisson.declassifier.manifest/v1\0" || JCS(manifest without "sig")`
//! - Signature encoding: `"ed25519:base64url:<86-char>"` verified with
//!   [`caplock_token::is_canonical_non_small_order_ed25519_key`] +
//!   [`ed25519_dalek::VerifyingKey::verify_strict`] (rejecting non-canonical `y >= 2^255 - 19`,
//!   all 8 small-order torsion points `E[8]`, and malleable signature `R` points).

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use caplock_taint::{is_canonical_blake3_digest, DeclassifierRule, TAINT_C_CLEAN};
use caplock_token::{caisson_declassifier_pin_uri, is_canonical_non_small_order_ed25519_key};
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use intentseal_verify::{
    canonicalize_jcs, canonicalize_jcs_value, encode_ed25519_sig, ED25519_B64URL_LEN,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::ProxyError;

/// Canonical wire schema identifier for `CAISSON` C7 WASI declassifier manifests.
pub const CAISSON_DECLASSIFIER_MANIFEST_SCHEMA_V1: &str = "caisson.declassifier.manifest/v1";

/// NUL-terminated domain separator prepended to `CaissonDeclassifierManifest/v1` JCS signing bytes.
pub const CAISSON_DECLASSIFIER_MANIFEST_DOMAIN_SEP: &[u8] = b"caisson.declassifier.manifest/v1\0";

/// Hard upper bound on linear memory bytes permitted for a `CAISSON` C7 WASI declassifier (`1 MiB`).
pub const CAISSON_MAX_DECLASSIFIER_MEMORY_BYTES: u64 = 1_048_576;

/// Hard upper bound on deterministic Wasm fuel permitted per invocation (`50,000`).
pub const CAISSON_MAX_DECLASSIFIER_FUEL: u64 = 50_000;

/// Hard upper bound on declassifier output payload bytes (`1 MiB`).
pub const CAISSON_MAX_DECLASSIFIER_OUTPUT_BYTES: u64 = 1_048_576;

/// Signed `CaissonDeclassifierManifest/v1` wire envelope emitted by `caisson forge-declassifier`.
///
/// Certifies that a compiled zero-import Wasm MVP C7 declassifier passed dual-lineage parity
/// (jailed FTLC + outer Clang-WASI), `--facts` static resource bounds (`<= 1 MiB` memory,
/// `<= 50,000` fuel, `0` WASI imports), and human `IntentSeal/v1` approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaissonDeclassifierManifestV1 {
    /// Wire schema; MUST equal [`CAISSON_DECLASSIFIER_MANIFEST_SCHEMA_V1`].
    pub schema: String,
    /// Unique declassifier identifier (`[a-zA-Z0-9._-]+`, `1..=128` bytes, no `".."`).
    pub declassifier_id: String,
    /// Canonical `BuildTrustBundle/v1` pin URI (`"caisson://declassifier/<declassifier_id>"`).
    pub pin_uri: String,
    /// Canonical `"blake3:<64-lowercase-hex>"` digest of the compiled zero-import `.wasm` binary.
    pub wasm_blake3: String,
    /// Canonical `"blake3:<64-lowercase-hex>"` digest of the strict output JCS schema.
    pub output_schema_blake3: String,
    /// Confidentiality compartment bitmask accepted as input (`0` = zero-secret C7 default).
    pub allowed_input_c_mask: u32,
    /// Residual confidentiality compartment bitmask emitted on output (`0` = clean output).
    pub output_c_mask: u32,
    /// Whether this declassifier endorses `I_UNTRUSTED` inputs into `I_SIGNED`.
    pub endorses_untrusted_integrity: bool,
    /// Maximum output payload size in bytes (`1..=max_memory_bytes`).
    pub max_output_bytes: u64,
    /// Maximum linear memory ceiling in bytes (`1..=1_048_576`).
    pub max_memory_bytes: u64,
    /// Deterministic per-invocation Wasm fuel ceiling (`1..=50_000`).
    pub max_fuel: u64,
    /// Number of WASI/host imports declared by the `.wasm` module (MUST equal `0` for C7).
    pub wasi_import_count: u32,
    /// Whether jailed FTLC and outer Clang-WASI achieved 0-bit differential parity (MUST be `true`).
    pub dual_lineage_parity: bool,
    /// Canonical `"blake3:<64-lowercase-hex>"` digest of the `--facts` static resource certificate.
    pub facts_digest: String,
    /// Governing human `IntentSeal/v1` `seal_id` authorizing this declassifier.
    pub intent_seal_id: String,
    /// Manifest issuance timestamp in Unix seconds (`> 0`).
    pub issued_at: u64,
    /// Optional manifest expiration timestamp in Unix seconds (`> issued_at` when present).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    /// Optional publisher key identifier / DID (matching `CAISSON` `v0.1.0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher_id: Option<String>,
    /// Detached Ed25519 signature (`"ed25519:base64url:<86-char>"`) over
    /// `b"caisson.declassifier.manifest/v1\0" || JCS(without "sig")`.
    pub sig: String,
}

/// Verified [`CaissonDeclassifierManifestV1`] paired with its canonical BLAKE3 manifest digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCaissonDeclassifierManifest {
    /// Verified manifest payload.
    pub manifest: CaissonDeclassifierManifestV1,
    /// Canonical `"blake3:<64-lowercase-hex>"` digest over RFC 8785 JCS of the full signed manifest.
    pub manifest_digest: String,
}

impl VerifiedCaissonDeclassifierManifest {
    /// Converts this verified manifest into a pinned [`DeclassifierRule`] ready for registration
    /// in [`caplock_taint::TaintPdp`] or [`crate::ProxyState::register_declassifier`].
    ///
    /// # Errors
    /// Returns [`ProxyError::BadRequest`] if `max_output_bytes` exceeds platform `usize::MAX`.
    pub fn to_declassifier_rule(
        &self,
        max_calls_per_session: u32,
        requires_intent_seal: bool,
    ) -> Result<DeclassifierRule, ProxyError> {
        let max_output_bytes = usize::try_from(self.manifest.max_output_bytes).map_err(|_| {
            ProxyError::BadRequest("manifest max_output_bytes exceeds platform usize".to_string())
        })?;
        Ok(DeclassifierRule {
            id: self.manifest.declassifier_id.clone(),
            allowed_input_c_mask: self.manifest.allowed_input_c_mask,
            output_c_mask: self.manifest.output_c_mask,
            endorses_untrusted_integrity: self.manifest.endorses_untrusted_integrity,
            max_calls_per_session,
            max_output_bytes,
            requires_intent_seal,
            wasm_blake3: Some(self.manifest.wasm_blake3.clone()),
            caisson_manifest_digest: Some(self.manifest_digest.clone()),
            max_fuel: Some(self.manifest.max_fuel),
        })
    }
}

/// Computes the canonical RFC 8785 JCS JSON string signed by [`CaissonDeclassifierManifestV1`]
/// (strictly excluding the top-level `"sig"` field).
///
/// # Errors
/// Returns [`ProxyError::Canonicalization`] if JSON serialization or JCS canonicalization fails.
pub fn caisson_manifest_signing_jcs(
    manifest: &CaissonDeclassifierManifestV1,
) -> Result<String, ProxyError> {
    let mut val = serde_json::to_value(manifest).map_err(|e| {
        ProxyError::Canonicalization(format!(
            "failed serializing CaissonDeclassifierManifestV1: {e}"
        ))
    })?;
    let Value::Object(ref mut map) = val else {
        return Err(ProxyError::Canonicalization(
            "CaissonDeclassifierManifestV1 did not serialize to a JSON object".to_string(),
        ));
    };
    map.remove("sig");
    Ok(canonicalize_jcs_value(&val)?)
}

/// Computes the canonical `"blake3:<64-lowercase-hex>"` digest over RFC 8785 JCS of the full
/// [`CaissonDeclassifierManifestV1`] (including `"sig"`).
///
/// # Errors
/// Returns [`ProxyError::Canonicalization`] if JCS canonicalization fails.
pub fn compute_caisson_manifest_digest(
    manifest: &CaissonDeclassifierManifestV1,
) -> Result<String, ProxyError> {
    let jcs = canonicalize_jcs(manifest)?;
    Ok(format!(
        "blake3:{}",
        hex::encode(blake3::hash(jcs.as_bytes()).as_bytes())
    ))
}

fn require_non_whitespace_id(field: &str, value: &str, max_len: usize) -> Result<(), ProxyError> {
    if value.is_empty()
        || value.len() > max_len
        || value
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(ProxyError::BadRequest(format!(
            "CaissonDeclassifierManifestV1 {field} must be 1..={max_len} non-whitespace bytes"
        )));
    }
    Ok(())
}

fn require_canonical_blake3_field(field: &str, value: &str) -> Result<(), ProxyError> {
    if !is_canonical_blake3_digest(value) {
        return Err(ProxyError::BadRequest(format!(
            "invalid {field} `{value}`; expected canonical `blake3:<64-lowercase-hex>`"
        )));
    }
    Ok(())
}

/// Validates all structural, C7 Hard Context Split, and resource-bound invariants of
/// [`CaissonDeclassifierManifestV1`] fail-closed (excluding signature verification).
///
/// # Errors
/// Returns [`ProxyError::BadRequest`] if any schema, digest, C7 zero-import, memory/fuel ceiling,
/// dual-lineage parity, or confidentiality invariant is violated.
pub fn validate_caisson_declassifier_manifest_fields(
    manifest: &CaissonDeclassifierManifestV1,
) -> Result<(), ProxyError> {
    if manifest.schema != CAISSON_DECLASSIFIER_MANIFEST_SCHEMA_V1 {
        return Err(ProxyError::BadRequest(format!(
            "invalid CaissonDeclassifierManifestV1 schema `{}`; expected `{CAISSON_DECLASSIFIER_MANIFEST_SCHEMA_V1}`",
            manifest.schema
        )));
    }

    let expected_pin_uri =
        caisson_declassifier_pin_uri(&manifest.declassifier_id).map_err(|_| {
            ProxyError::BadRequest(format!(
                "invalid CaissonDeclassifierManifestV1 declassifier_id `{}`",
                manifest.declassifier_id
            ))
        })?;
    if manifest.pin_uri != expected_pin_uri {
        return Err(ProxyError::BadRequest(format!(
            "CaissonDeclassifierManifestV1 pin_uri `{}` does not match expected `{expected_pin_uri}`",
            manifest.pin_uri
        )));
    }

    require_canonical_blake3_field("wasm_blake3", &manifest.wasm_blake3)?;
    require_canonical_blake3_field("output_schema_blake3", &manifest.output_schema_blake3)?;
    require_canonical_blake3_field("facts_digest", &manifest.facts_digest)?;

    if manifest.wasi_import_count != 0 {
        return Err(ProxyError::BadRequest(format!(
            "CAISSON C7 declassifier requires wasi_import_count == 0, got {}",
            manifest.wasi_import_count
        )));
    }
    if !manifest.dual_lineage_parity {
        return Err(ProxyError::BadRequest(
            "CAISSON C7 declassifier requires dual_lineage_parity == true".to_string(),
        ));
    }
    if manifest.max_memory_bytes == 0
        || manifest.max_memory_bytes > CAISSON_MAX_DECLASSIFIER_MEMORY_BYTES
    {
        return Err(ProxyError::BadRequest(format!(
            "CAISSON C7 max_memory_bytes must be in 1..={CAISSON_MAX_DECLASSIFIER_MEMORY_BYTES}, got {}",
            manifest.max_memory_bytes
        )));
    }
    if manifest.max_fuel == 0 || manifest.max_fuel > CAISSON_MAX_DECLASSIFIER_FUEL {
        return Err(ProxyError::BadRequest(format!(
            "CAISSON C7 max_fuel must be in 1..={CAISSON_MAX_DECLASSIFIER_FUEL}, got {}",
            manifest.max_fuel
        )));
    }
    if manifest.max_output_bytes == 0
        || manifest.max_output_bytes > CAISSON_MAX_DECLASSIFIER_OUTPUT_BYTES
        || manifest.max_output_bytes > manifest.max_memory_bytes
    {
        return Err(ProxyError::BadRequest(format!(
            "CAISSON C7 max_output_bytes must be in 1..={} (<= max_memory_bytes), got {}",
            manifest
                .max_memory_bytes
                .min(CAISSON_MAX_DECLASSIFIER_OUTPUT_BYTES),
            manifest.max_output_bytes
        )));
    }

    // Confidentiality monotonicity & C7 Hard Context Split zero-secret enforcement:
    if (manifest.output_c_mask & !manifest.allowed_input_c_mask) != 0 {
        return Err(ProxyError::BadRequest(
            "CAISSON declassifier output_c_mask may not widen allowed_input_c_mask".to_string(),
        ));
    }
    if manifest.endorses_untrusted_integrity
        && (manifest.allowed_input_c_mask != TAINT_C_CLEAN
            || manifest.output_c_mask != TAINT_C_CLEAN)
    {
        return Err(ProxyError::BadRequest(
            "CAISSON C7 declassifier endorsing untrusted integrity MUST enforce zero-secret masks (allowed_input_c_mask == 0 && output_c_mask == 0)".to_string(),
        ));
    }

    require_non_whitespace_id("intent_seal_id", &manifest.intent_seal_id, 128)?;
    if manifest.issued_at == 0 {
        return Err(ProxyError::BadRequest(
            "CaissonDeclassifierManifestV1 issued_at must be > 0".to_string(),
        ));
    }
    if let Some(exp) = manifest.expires_at {
        if exp <= manifest.issued_at {
            return Err(ProxyError::BadRequest(format!(
                "CaissonDeclassifierManifestV1 expires_at ({exp}) must be > issued_at ({})",
                manifest.issued_at
            )));
        }
    }
    if let Some(ref pub_id) = manifest.publisher_id {
        require_non_whitespace_id("publisher_id", pub_id, 256)?;
    }

    Ok(())
}

/// Validates and signs a [`CaissonDeclassifierManifestV1`] using Ed25519 over
/// `b"caisson.declassifier.manifest/v1\0" || JCS(without "sig")`, populating `manifest.sig`
/// and returning its canonical `"blake3:<64-lowercase-hex>"` manifest digest.
///
/// # Errors
/// Returns [`ProxyError::BadRequest`] if manifest invariants fail, or
/// [`ProxyError::Canonicalization`] if JCS canonicalization fails.
pub fn sign_caisson_declassifier_manifest(
    manifest: &mut CaissonDeclassifierManifestV1,
    signing_seed: &[u8; 32],
) -> Result<String, ProxyError> {
    validate_caisson_declassifier_manifest_fields(manifest)?;
    let jcs = caisson_manifest_signing_jcs(manifest)?;
    let mut payload =
        Vec::with_capacity(CAISSON_DECLASSIFIER_MANIFEST_DOMAIN_SEP.len() + jcs.len());
    payload.extend_from_slice(CAISSON_DECLASSIFIER_MANIFEST_DOMAIN_SEP);
    payload.extend_from_slice(jcs.as_bytes());

    let sk = SigningKey::from_bytes(signing_seed);
    let sig = sk.sign(&payload);
    manifest.sig = encode_ed25519_sig(&sig.to_bytes());
    compute_caisson_manifest_digest(manifest)
}

/// Strictly verifies a signed [`CaissonDeclassifierManifestV1`] against a 32-byte Ed25519
/// verifying key using RFC 8785 JCS, [`is_canonical_non_small_order_ed25519_key`], and
/// [`VerifyingKey::verify_strict`] over `b"caisson.declassifier.manifest/v1\0" || JCS(without "sig")`.
///
/// Rejects:
/// - Any structural, schema, digest, `wasi_import_count != 0`, `max_memory_bytes > 1_048_576`,
///   `max_fuel > 50_000`, `dual_lineage_parity == false`, or Hard Context Split violation;
/// - Non-canonical (`y >= 2^255 - 19`) or small-order (`E[8]`) Ed25519 verifying keys;
/// - Non-canonical / padded / malformed `"ed25519:base64url:<86-char>"` signatures or small-order `R`;
/// - Any bit-level tamper to any manifest field or signature.
///
/// # Errors
/// Returns [`ProxyError::BadRequest`] on schema/policy violations, [`ProxyError::Crypto`] on
/// cryptographic key or signature verification failure, or [`ProxyError::Canonicalization`] on JCS failure.
pub fn verify_caisson_declassifier_manifest(
    manifest: &CaissonDeclassifierManifestV1,
    verifying_key: &[u8; 32],
) -> Result<VerifiedCaissonDeclassifierManifest, ProxyError> {
    validate_caisson_declassifier_manifest_fields(manifest)?;

    if !is_canonical_non_small_order_ed25519_key(verifying_key) {
        return Err(ProxyError::Crypto(
            "non-canonical or small-order Ed25519 verifying key rejected for CaissonDeclassifierManifestV1"
                .to_string(),
        ));
    }
    let vk = VerifyingKey::from_bytes(verifying_key).map_err(|e| {
        ProxyError::Crypto(format!(
            "invalid Ed25519 verifying key for CaissonDeclassifierManifestV1: {e}"
        ))
    })?;
    if vk.is_weak() {
        return Err(ProxyError::Crypto(
            "weak/small-order Ed25519 verifying key rejected for CaissonDeclassifierManifestV1"
                .to_string(),
        ));
    }

    let sig = parse_strict_ed25519_sig(&manifest.sig)?;
    if !is_canonical_non_small_order_ed25519_key(sig.r_bytes()) {
        return Err(ProxyError::Crypto(
            "non-canonical or small-order Ed25519 signature R point rejected".to_string(),
        ));
    }

    let jcs = caisson_manifest_signing_jcs(manifest)?;
    let mut payload =
        Vec::with_capacity(CAISSON_DECLASSIFIER_MANIFEST_DOMAIN_SEP.len() + jcs.len());
    payload.extend_from_slice(CAISSON_DECLASSIFIER_MANIFEST_DOMAIN_SEP);
    payload.extend_from_slice(jcs.as_bytes());

    vk.verify_strict(&payload, &sig).map_err(|_| {
        ProxyError::Crypto(
            "CaissonDeclassifierManifestV1 Ed25519 verify_strict signature verification failed"
                .to_string(),
        )
    })?;

    let manifest_digest = compute_caisson_manifest_digest(manifest)?;
    Ok(VerifiedCaissonDeclassifierManifest {
        manifest: manifest.clone(),
        manifest_digest,
    })
}

fn parse_strict_ed25519_sig(sig_field: &str) -> Result<Signature, ProxyError> {
    let b64 = sig_field
        .strip_prefix("ed25519:base64url:")
        .ok_or_else(|| {
            ProxyError::Crypto(
                "CaissonDeclassifierManifestV1 sig must start with `ed25519:base64url:`"
                    .to_string(),
            )
        })?;
    if b64.len() != ED25519_B64URL_LEN || b64.contains(['=', '+', '/']) {
        return Err(ProxyError::Crypto(format!(
            "CaissonDeclassifierManifestV1 sig must be exact {ED25519_B64URL_LEN}-char unpadded base64url"
        )));
    }
    let raw = URL_SAFE_NO_PAD
        .decode(b64.as_bytes())
        .map_err(|_| ProxyError::Crypto("invalid base64url in manifest sig".to_string()))?;
    let sig_arr: [u8; 64] = raw
        .try_into()
        .map_err(|_| ProxyError::Crypto("decoded Ed25519 sig must be 64 bytes".to_string()))?;
    Ok(Signature::from_bytes(&sig_arr))
}

#[cfg(test)]
mod tests {
    use super::*;
    use caplock_taint::TAINT_C_PII;
    use intentseal_verify::ed25519_verifying_key_from_seed;

    const CAISSON_SEED: [u8; 32] = [0xC7; 32];
    const VALID_WASM_DIGEST: &str =
        "blake3:1111111111111111111111111111111111111111111111111111111111111111";
    const VALID_SCHEMA_DIGEST: &str =
        "blake3:2222222222222222222222222222222222222222222222222222222222222222";
    const VALID_FACTS_DIGEST: &str =
        "blake3:3333333333333333333333333333333333333333333333333333333333333333";

    fn sample_manifest() -> CaissonDeclassifierManifestV1 {
        CaissonDeclassifierManifestV1 {
            schema: CAISSON_DECLASSIFIER_MANIFEST_SCHEMA_V1.to_string(),
            declassifier_id: "caisson-c7-jcs-enum-v1".to_string(),
            pin_uri: "caisson://declassifier/caisson-c7-jcs-enum-v1".to_string(),
            wasm_blake3: VALID_WASM_DIGEST.to_string(),
            output_schema_blake3: VALID_SCHEMA_DIGEST.to_string(),
            allowed_input_c_mask: TAINT_C_CLEAN,
            output_c_mask: TAINT_C_CLEAN,
            endorses_untrusted_integrity: true,
            max_output_bytes: 256,
            max_memory_bytes: CAISSON_MAX_DECLASSIFIER_MEMORY_BYTES,
            max_fuel: CAISSON_MAX_DECLASSIFIER_FUEL,
            wasi_import_count: 0,
            dual_lineage_parity: true,
            facts_digest: VALID_FACTS_DIGEST.to_string(),
            intent_seal_id: "0194b8f2-7c41-7e20-9a11-4d3e8f2a901b".to_string(),
            issued_at: 1_798_234_800,
            expires_at: None,
            publisher_id: None,
            sig: String::new(),
        }
    }

    #[test]
    fn caisson_manifest_sign_verify_and_to_declassifier_rule_roundtrip() {
        let pk = ed25519_verifying_key_from_seed(&CAISSON_SEED);
        let mut manifest = sample_manifest();
        let digest =
            sign_caisson_declassifier_manifest(&mut manifest, &CAISSON_SEED).expect("sign");
        assert!(is_canonical_blake3_digest(&digest));
        assert!(manifest.sig.starts_with("ed25519:base64url:"));

        let verified = verify_caisson_declassifier_manifest(&manifest, &pk).expect("verify");
        assert_eq!(verified.manifest_digest, digest);
        assert_eq!(verified.manifest, manifest);

        let rule = verified
            .to_declassifier_rule(10, false)
            .expect("convert rule");
        assert_eq!(rule.id, "caisson-c7-jcs-enum-v1");
        assert_eq!(rule.wasm_blake3.as_deref(), Some(VALID_WASM_DIGEST));
        assert_eq!(
            rule.caisson_manifest_digest.as_deref(),
            Some(digest.as_str())
        );
        assert_eq!(rule.max_fuel, Some(CAISSON_MAX_DECLASSIFIER_FUEL));
        assert_eq!(rule.max_output_bytes, 256);
        rule.validate_caisson_pins().expect("valid rule pins");

        // JSON round-trip preserves exact JCS verification (both minimal 17-field & optional expires_at/publisher_id)
        let serialized = serde_json::to_string(&manifest).expect("json");
        assert!(!serialized.contains("expires_at"));
        assert!(!serialized.contains("publisher_id"));
        let parsed: CaissonDeclassifierManifestV1 =
            serde_json::from_str(&serialized).expect("parse");
        let verified_rt = verify_caisson_declassifier_manifest(&parsed, &pk).expect("verify rt");
        assert_eq!(verified_rt.manifest_digest, digest);

        let mut with_opt = sample_manifest();
        with_opt.expires_at = Some(1_798_238_400);
        with_opt.publisher_id = Some("did:caisson:acme:foundry-1".to_string());
        let opt_digest =
            sign_caisson_declassifier_manifest(&mut with_opt, &CAISSON_SEED).expect("sign opt");
        let verified_opt =
            verify_caisson_declassifier_manifest(&with_opt, &pk).expect("verify opt");
        assert_eq!(verified_opt.manifest_digest, opt_digest);
    }

    #[test]
    fn caisson_manifest_rejects_tampering_wrong_key_and_non_canonical_or_weak_keys() {
        let pk = ed25519_verifying_key_from_seed(&CAISSON_SEED);
        let wrong_pk = ed25519_verifying_key_from_seed(&[0x44; 32]);
        let mut manifest = sample_manifest();
        let _ = sign_caisson_declassifier_manifest(&mut manifest, &CAISSON_SEED).expect("sign");

        // Wrong signer key rejected
        assert!(matches!(
            verify_caisson_declassifier_manifest(&manifest, &wrong_pk),
            Err(ProxyError::Crypto(_))
        ));

        // Weak/small-order E[8] key (all-zero) rejected
        assert!(matches!(
            verify_caisson_declassifier_manifest(&manifest, &[0_u8; 32]),
            Err(ProxyError::Crypto(_))
        ));

        // Non-canonical y = p + 3 (valid non-weak curve point, y >= 2^255 - 19) rejected
        let mut non_canon_pk = [0xFF_u8; 32];
        non_canon_pk[0] = 0xF0;
        non_canon_pk[31] = 0x7F;
        assert!(matches!(
            verify_caisson_declassifier_manifest(&manifest, &non_canon_pk),
            Err(ProxyError::Crypto(_))
        ));

        // Tampered wasm_blake3 rejected
        let mut tampered_wasm = manifest.clone();
        tampered_wasm.wasm_blake3 =
            "blake3:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".to_string();
        assert!(matches!(
            verify_caisson_declassifier_manifest(&tampered_wasm, &pk),
            Err(ProxyError::Crypto(_))
        ));

        // Tampered max_fuel rejected
        let mut tampered_fuel = manifest.clone();
        tampered_fuel.max_fuel = 49_999;
        assert!(matches!(
            verify_caisson_declassifier_manifest(&tampered_fuel, &pk),
            Err(ProxyError::Crypto(_))
        ));

        // Tampered signature byte rejected
        let mut tampered_sig = manifest.clone();
        let last_ch = if tampered_sig.sig.ends_with('A') {
            'B'
        } else {
            'A'
        };
        tampered_sig.sig.pop();
        tampered_sig.sig.push(last_ch);
        assert!(matches!(
            verify_caisson_declassifier_manifest(&tampered_sig, &pk),
            Err(ProxyError::Crypto(_))
        ));

        // Domain separator separation check: signature over raw JCS without domain sep MUST fail
        let jcs = caisson_manifest_signing_jcs(&manifest).expect("jcs");
        let raw_sig = SigningKey::from_bytes(&CAISSON_SEED).sign(jcs.as_bytes());
        let mut wrong_domain = manifest;
        wrong_domain.sig = encode_ed25519_sig(&raw_sig.to_bytes());
        assert!(matches!(
            verify_caisson_declassifier_manifest(&wrong_domain, &pk),
            Err(ProxyError::Crypto(_))
        ));
    }

    #[test]
    fn caisson_manifest_enforces_c7_zero_import_resource_and_hard_context_split_invariants() {
        let mut bad_wasi = sample_manifest();
        bad_wasi.wasi_import_count = 1;
        assert!(validate_caisson_declassifier_manifest_fields(&bad_wasi).is_err());

        let mut bad_parity = sample_manifest();
        bad_parity.dual_lineage_parity = false;
        assert!(validate_caisson_declassifier_manifest_fields(&bad_parity).is_err());

        let mut bad_mem = sample_manifest();
        bad_mem.max_memory_bytes = CAISSON_MAX_DECLASSIFIER_MEMORY_BYTES + 1;
        assert!(validate_caisson_declassifier_manifest_fields(&bad_mem).is_err());

        let mut bad_fuel = sample_manifest();
        bad_fuel.max_fuel = CAISSON_MAX_DECLASSIFIER_FUEL + 1;
        assert!(validate_caisson_declassifier_manifest_fields(&bad_fuel).is_err());

        let mut zero_fuel = sample_manifest();
        zero_fuel.max_fuel = 0;
        assert!(validate_caisson_declassifier_manifest_fields(&zero_fuel).is_err());

        let mut bad_split = sample_manifest();
        bad_split.allowed_input_c_mask = TAINT_C_PII;
        bad_split.endorses_untrusted_integrity = true;
        assert!(validate_caisson_declassifier_manifest_fields(&bad_split).is_err());

        let mut bad_pin_uri = sample_manifest();
        bad_pin_uri.pin_uri = "caisson://declassifier/other-id".to_string();
        assert!(validate_caisson_declassifier_manifest_fields(&bad_pin_uri).is_err());

        let mut bad_schema = sample_manifest();
        bad_schema.schema = "caisson.declassifier.manifest/v2".to_string();
        assert!(validate_caisson_declassifier_manifest_fields(&bad_schema).is_err());

        let mut bad_id = sample_manifest();
        bad_id.declassifier_id = "../escape".to_string();
        bad_id.pin_uri = "caisson://declassifier/../escape".to_string();
        assert!(validate_caisson_declassifier_manifest_fields(&bad_id).is_err());

        let mut bad_digest = sample_manifest();
        bad_digest.wasm_blake3 =
            "1111111111111111111111111111111111111111111111111111111111111111".to_string();
        assert!(validate_caisson_declassifier_manifest_fields(&bad_digest).is_err());
    }
}
