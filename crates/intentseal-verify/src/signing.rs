//! Signing helpers for `IntentSeal/v1` (`ED25519_SINGLE`, `ED25519_THRESHOLD_MULTISIG`,
//! and RFC 9591 `FROST_ED25519_SHA512`) plus reusable detached Ed25519 JCS helpers.

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ed25519_dalek::{Signer as _, SigningKey};

use crate::error::IntentSealError;
use crate::types::{IntentSealV1, QuorumScheme};
use crate::verify::{decode_ed25519_b64url, signing_payload, verify_strict_ed25519};

/// Derives the 32-byte compressed Ed25519 verifying key from a 32-byte secret seed.
#[must_use]
pub fn ed25519_verifying_key_from_seed(seed: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

/// Encodes a raw 64-byte Ed25519 signature into the canonical `"ed25519:base64url:<86-char>"` wire form.
#[must_use]
pub fn encode_ed25519_sig(sig_bytes: &[u8; 64]) -> String {
    format!("ed25519:base64url:{}", URL_SAFE_NO_PAD.encode(sig_bytes))
}

/// Signs `domain_sep || jcs_bytes` with Ed25519 and returns `"ed25519:base64url:<86-char>"`.
#[must_use]
pub fn sign_detached_ed25519_str(domain_sep: &[u8], jcs_bytes: &[u8], seed: &[u8; 32]) -> String {
    let mut msg = Vec::with_capacity(domain_sep.len() + jcs_bytes.len());
    msg.extend_from_slice(domain_sep);
    msg.extend_from_slice(jcs_bytes);
    let sk = SigningKey::from_bytes(seed);
    let sig = sk.sign(&msg);
    encode_ed25519_sig(&sig.to_bytes())
}

/// Verifies an `"ed25519:base64url:<86-char>"` signature over `domain_sep || jcs_bytes` using `verify_strict`.
///
/// # Errors
/// Returns [`IntentSealError::MalformedSignature`], [`IntentSealError::InvalidVerifyingKey`],
/// or [`IntentSealError::SignatureVerificationFailed`].
pub fn verify_detached_ed25519_str(
    domain_sep: &[u8],
    jcs_bytes: &[u8],
    sig_field: &str,
    verifying_key: &[u8; 32],
) -> Result<(), IntentSealError> {
    let b64 = sig_field
        .strip_prefix("ed25519:base64url:")
        .ok_or_else(|| {
            IntentSealError::MalformedSignature(
                "detached signature must start with `ed25519:base64url:`".to_string(),
            )
        })?;
    let sig = decode_ed25519_b64url(b64)?;
    let mut msg = Vec::with_capacity(domain_sep.len() + jcs_bytes.len());
    msg.extend_from_slice(domain_sep);
    msg.extend_from_slice(jcs_bytes);
    verify_strict_ed25519(verifying_key, &msg, &sig, "detached-ed25519")
}

/// Signs an [`IntentSealV1`] using `ED25519_SINGLE`, populating `seal.sig`.
///
/// # Errors
/// Returns [`IntentSealError::InvalidQuorum`] if the seal scheme is not `Ed25519Single`,
/// or [`IntentSealError::Jcs`] if canonicalization fails.
pub fn sign_ed25519_single(
    seal: &mut IntentSealV1,
    signing_seed: &[u8; 32],
) -> Result<(), IntentSealError> {
    if seal.quorum.scheme != QuorumScheme::Ed25519Single {
        return Err(IntentSealError::InvalidQuorum(
            "sign_ed25519_single requires QuorumScheme::Ed25519Single".to_string(),
        ));
    }
    if seal.quorum.threshold_m != 1 || seal.quorum.signers.len() != 1 {
        return Err(IntentSealError::InvalidQuorum(
            "sign_ed25519_single requires threshold_m == 1 and exactly 1 signer".to_string(),
        ));
    }
    let payload = signing_payload(seal)?;
    let sk = SigningKey::from_bytes(signing_seed);
    let sig = sk.sign(&payload);
    seal.sig = encode_ed25519_sig(&sig.to_bytes());
    Ok(())
}

/// Signs an [`IntentSealV1`] using `ED25519_THRESHOLD_MULTISIG`, populating `seal.sig`.
///
/// `signer_seeds` MUST be provided in the exact same order as `seal.quorum.signers`.
///
/// # Errors
/// Returns [`IntentSealError::InvalidQuorum`] if the scheme or seed count mismatches,
/// or [`IntentSealError::Jcs`] if canonicalization fails.
pub fn sign_ed25519_multisig(
    seal: &mut IntentSealV1,
    signer_seeds: &[[u8; 32]],
) -> Result<(), IntentSealError> {
    if seal.quorum.scheme != QuorumScheme::Ed25519ThresholdMultisig {
        return Err(IntentSealError::InvalidQuorum(
            "sign_ed25519_multisig requires QuorumScheme::Ed25519ThresholdMultisig".to_string(),
        ));
    }
    if signer_seeds.is_empty() || signer_seeds.len() != seal.quorum.signers.len() {
        return Err(IntentSealError::InvalidQuorum(format!(
            "expected {} non-empty signer seeds matching quorum.signers, got {}",
            seal.quorum.signers.len(),
            signer_seeds.len()
        )));
    }
    let payload = signing_payload(seal)?;
    let mut seen_pubkeys = BTreeSet::new();
    let mut entries = Vec::with_capacity(signer_seeds.len());
    for (signer, seed) in seal.quorum.signers.iter().zip(signer_seeds.iter()) {
        let sk = SigningKey::from_bytes(seed);
        let pk = sk.verifying_key().to_bytes();
        if !seen_pubkeys.insert(pk) {
            return Err(IntentSealError::DuplicateSigner(signer.clone()));
        }
        let sig = sk.sign(&payload);
        entries.push(format!(
            "base64url:{}",
            URL_SAFE_NO_PAD.encode(sig.to_bytes())
        ));
    }
    seal.sig = format!("ed25519-multisig:{}", entries.join(","));
    Ok(())
}

#[cfg(feature = "signing")]
mod frost_support {
    use alloc::collections::{BTreeMap, BTreeSet};
    use alloc::format;
    use alloc::string::ToString;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
    use frost_ed25519 as frost;

    use crate::error::IntentSealError;
    use crate::types::{IntentSealV1, QuorumScheme};
    use crate::verify::signing_payload;

    /// Dealer-generated RFC 9591 FROST Ed25519-SHA512 quorum keyset.
    #[derive(Debug, Clone)]
    pub struct FrostKeyset {
        /// Public key package containing group verifying key and participant shares.
        pub pub_key_package: frost::keys::PublicKeyPackage,
        /// Per-participant secret key packages indexed by 1-based participant index (`1..=N`).
        pub key_packages: BTreeMap<u16, frost::keys::KeyPackage>,
        /// Raw 32-byte compressed Ed25519 group verifying key (RFC 8032 compatible).
        pub group_verifying_key: [u8; 32],
    }

    /// Generates an `M`-of-`N` RFC 9591 FROST Ed25519-SHA512 threshold keyset via trusted dealer.
    ///
    /// # Errors
    /// Returns [`IntentSealError::FrostError`] if key generation or serialization fails.
    pub fn generate_frost_quorum_keys<R: rand::CryptoRng + rand::RngCore>(
        max_signers: u16,
        min_signers: u16,
        rng: &mut R,
    ) -> Result<FrostKeyset, IntentSealError> {
        let (shares, pub_key_package) = frost::keys::generate_with_dealer(
            max_signers,
            min_signers,
            frost::keys::IdentifierList::Default,
            rng,
        )
        .map_err(|e| IntentSealError::FrostError(format!("dealer keygen failed: {e}")))?;

        let mut key_packages = BTreeMap::new();
        for idx in 1..=max_signers {
            let ident = frost::Identifier::try_from(idx).map_err(|e| {
                IntentSealError::FrostError(format!("invalid identifier {idx}: {e}"))
            })?;
            let secret_share = shares
                .get(&ident)
                .ok_or_else(|| IntentSealError::FrostError(format!("missing share for {idx}")))?;
            let kp = frost::keys::KeyPackage::try_from(secret_share.clone())
                .map_err(|e| IntentSealError::FrostError(format!("key package error: {e}")))?;
            key_packages.insert(idx, kp);
        }

        let vk_vec = pub_key_package
            .verifying_key()
            .serialize()
            .map_err(|e| IntentSealError::FrostError(format!("vk serialize error: {e}")))?;
        let group_verifying_key: [u8; 32] = vk_vec.try_into().map_err(|_| {
            IntentSealError::FrostError("FROST group verifying key was not 32 bytes".to_string())
        })?;

        Ok(FrostKeyset {
            pub_key_package,
            key_packages,
            group_verifying_key,
        })
    }

    /// Runs full 2-round RFC 9591 FROST threshold signing (`round1::commit` -> `round2::sign` ->
    /// `aggregate`) over `seal` for `participant_indices` and writes `"frost-ed25519:base64url:..."`
    /// into `seal.sig`.
    ///
    /// # Errors
    /// Returns [`IntentSealError::InvalidQuorum`] or [`IntentSealError::FrostError`] on failure.
    pub fn sign_frost_quorum<R: rand::CryptoRng + rand::RngCore>(
        seal: &mut IntentSealV1,
        keyset: &FrostKeyset,
        participant_indices: &[u16],
        rng: &mut R,
    ) -> Result<(), IntentSealError> {
        if seal.quorum.scheme != QuorumScheme::FrostEd25519Sha512 {
            return Err(IntentSealError::InvalidQuorum(
                "sign_frost_quorum requires QuorumScheme::FrostEd25519Sha512".to_string(),
            ));
        }
        if seal.quorum.threshold_m < 2 || seal.quorum.threshold_m > seal.quorum.participants_n {
            return Err(IntentSealError::InvalidQuorum(format!(
                "FROST threshold_m ({}) must be in 2..={}",
                seal.quorum.threshold_m, seal.quorum.participants_n
            )));
        }
        if participant_indices.len() < usize::from(seal.quorum.threshold_m)
            || participant_indices.len() > usize::from(seal.quorum.participants_n)
        {
            return Err(IntentSealError::InvalidQuorum(format!(
                "participant count ({}) must be in {}..={}",
                participant_indices.len(),
                seal.quorum.threshold_m,
                seal.quorum.participants_n
            )));
        }
        let mut unique_participants = BTreeSet::new();
        for &idx in participant_indices {
            if !unique_participants.insert(idx) {
                return Err(IntentSealError::InvalidQuorum(format!(
                    "duplicate FROST participant index {idx}"
                )));
            }
        }

        let payload = signing_payload(seal)?;
        let mut nonces_map = BTreeMap::new();
        let mut commitments_map = BTreeMap::new();

        for &idx in participant_indices {
            let ident = frost::Identifier::try_from(idx).map_err(|e| {
                IntentSealError::FrostError(format!("invalid participant {idx}: {e}"))
            })?;
            let kp = keyset.key_packages.get(&idx).ok_or_else(|| {
                IntentSealError::FrostError(format!("missing key package for participant {idx}"))
            })?;
            let (nonces, commitments) = frost::round1::commit(kp.signing_share(), rng);
            nonces_map.insert(ident, nonces);
            commitments_map.insert(ident, commitments);
        }

        let signing_package = frost::SigningPackage::new(commitments_map, &payload);
        let mut sig_shares = BTreeMap::new();
        for &idx in participant_indices {
            let ident = frost::Identifier::try_from(idx).map_err(|e| {
                IntentSealError::FrostError(format!("invalid participant {idx}: {e}"))
            })?;
            let kp = keyset.key_packages.get(&idx).ok_or_else(|| {
                IntentSealError::FrostError(format!("missing key package for participant {idx}"))
            })?;
            let nonces = nonces_map.get(&ident).ok_or_else(|| {
                IntentSealError::FrostError(format!("missing round1 nonces for participant {idx}"))
            })?;
            let share = frost::round2::sign(&signing_package, nonces, kp)
                .map_err(|e| IntentSealError::FrostError(format!("round2 sign failed: {e}")))?;
            sig_shares.insert(ident, share);
        }

        let group_sig = frost::aggregate(&signing_package, &sig_shares, &keyset.pub_key_package)
            .map_err(|e| IntentSealError::FrostError(format!("aggregate failed: {e}")))?;
        let sig_vec = group_sig
            .serialize()
            .map_err(|e| IntentSealError::FrostError(format!("sig serialize failed: {e}")))?;
        let sig_bytes: [u8; 64] = sig_vec.try_into().map_err(|_| {
            IntentSealError::FrostError("FROST aggregated signature was not 64 bytes".to_string())
        })?;
        seal.sig = format!(
            "frost-ed25519:base64url:{}",
            URL_SAFE_NO_PAD.encode(sig_bytes)
        );
        Ok(())
    }
}

#[cfg(feature = "signing")]
pub use frost_support::{generate_frost_quorum_keys, sign_frost_quorum, FrostKeyset};
