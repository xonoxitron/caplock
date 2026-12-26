//! Strict cofactorless batch Ed25519 signature verification (`verify_ed25519_batch_strict`).
//!
//! Wraps [`ed25519_dalek::verify_batch`] with mandatory pre-verification malleability and
//! small-order guards equivalent to [`ed25519_dalek::VerifyingKey::verify_strict`]:
//! - Rejects weak/small-order public keys (`vk.is_weak()`) and non-canonical `y >= 2^255 - 19`.
//! - Rejects small-order signature `R` points (all 8 points of `E[8]`, including negative-zero
//!   sign encodings of `(0, ±1)`) and non-canonical `R` encodings with `y >= 2^255 - 19`.
//! - Relies on `ed25519_dalek::verify_batch`'s cofactorless multiscalar equation and canonical
//!   `s < L` scalar validation.
//! - Falls back to deterministic per-item [`ed25519_dalek::VerifyingKey::verify_strict`] on any
//!   batch error to report the exact first failing index `Err(index)`.

use ed25519_dalek::{Signature, VerifyingKey};

/// Canonical little-endian `y`-coordinates (with bit 255 cleared) of all 8 small-order points
/// `E[8]` on twisted Edwards25519 (`-x^2 + y^2 = 1 + d*x^2*y^2 mod (2^255 - 19)`):
/// - `y = 0`: order-4 `(±sqrt(-1), 0)`
/// - `y = 1`: order-1 identity `(0, 1)` (both sign bits; `x = 0` only occurs at `y = ±1`)
/// - `y = y_8`, `y = p - y_8`: four order-8 points `(±x_8, ±y_8)`
/// - `y = p - 1`: order-2 `(0, -1)` (both sign bits)
const EIGHT_TORSION_Y_LE: [[u8; 32]; 5] = [
    // y = 0
    [0x00; 32],
    // y = 1
    [
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ],
    // y = y_8 (order 8)
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x05,
    ],
    // y = p - y_8 (order 8)
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0x7a,
    ],
    // y = p - 1 = 2^255 - 20 (order 2)
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
];

/// Returns `true` iff `compressed` encodes a canonical `y < 2^255 - 19` (after masking sign bit
/// 255) that is NOT one of the 8 small-order torsion points `E[8]`.
///
/// Note: On Edwards25519, `x == 0` occurs exclusively at `y ∈ {1, p - 1}` (both inside `E[8]`),
/// so rejecting `y >= p` and all 5 `E[8]` `y`-coordinates eliminates 100% of non-canonical point
/// encodings (including negative zero `x = -0`) and 100% of small-order `R` points in O(1) time.
#[inline]
#[must_use]
pub fn is_canonical_non_small_order_ed25519_key(compressed: &[u8; 32]) -> bool {
    is_canonical_non_small_order_point(compressed)
}

#[inline]
#[must_use]
pub(crate) fn is_canonical_non_small_order_point(compressed: &[u8; 32]) -> bool {
    let mut y = *compressed;
    y[31] &= 0x7F;

    // Reject non-canonical y >= p = 2^255 - 19:
    // p in LE is [0xED, 0xFF, ..., 0xFF, 0x7F].
    if y[31] == 0x7F && y[0] >= 0xED {
        let mut middle_all_ff = true;
        let mut idx = 1_usize;
        while idx < 31 {
            if y[idx] != 0xFF {
                middle_all_ff = false;
                break;
            }
            idx += 1;
        }
        if middle_all_ff {
            return false;
        }
    }

    // Reject all 8 small-order points E[8] (regardless of sign bit).
    for torsion_y in &EIGHT_TORSION_Y_LE {
        if &y == torsion_y {
            return false;
        }
    }

    true
}

/// Strictly verifies a batch of `(message, signature, verifying_key)` tuples with strict
/// cofactorless Ed25519 semantics equivalent to calling [`VerifyingKey::verify_strict`] on every
/// entry.
///
/// - Empty batch returns `Ok(())`.
/// - Mismatched slice lengths return `Err(0)`.
/// - Single-item batch invokes [`VerifyingKey::verify_strict`] directly (zero batch allocation).
/// - Multi-item batches enforce `!vk.is_weak()`, canonical `y < 2^255 - 19` on both `vk` and `R`,
///   and small-order `R` rejection before calling [`ed25519_dalek::verify_batch`].
/// - On batch verification failure, deterministically falls back to per-item
///   [`VerifyingKey::verify_strict`] to identify the exact first failing index.
///
/// # Errors
/// Returns `Err(first_failing_index)` if slice lengths mismatch or any tuple fails strict Ed25519
/// verification.
pub fn verify_ed25519_batch_strict(
    messages: &[&[u8]],
    signatures: &[Signature],
    verifying_keys: &[VerifyingKey],
) -> Result<(), usize> {
    let n = messages.len();
    if signatures.len() != n || verifying_keys.len() != n {
        return Err(0);
    }
    if n == 0 {
        return Ok(());
    }
    if n == 1 {
        let vk = &verifying_keys[0];
        if !is_canonical_non_small_order_point(vk.as_bytes())
            || vk.is_weak()
            || !is_canonical_non_small_order_point(signatures[0].r_bytes())
        {
            return Err(0);
        }
        return vk.verify_strict(messages[0], &signatures[0]).map_err(|_| 0);
    }

    // Pre-verify strict public-key and signature-R malleability/small-order invariants
    // BEFORE invoking cofactorless multiscalar batch verification.
    for idx in 0..n {
        let vk = &verifying_keys[idx];
        if !is_canonical_non_small_order_point(vk.as_bytes())
            || vk.is_weak()
            || !is_canonical_non_small_order_point(signatures[idx].r_bytes())
        {
            for prev in 0..idx {
                if verifying_keys[prev]
                    .verify_strict(messages[prev], &signatures[prev])
                    .is_err()
                {
                    return Err(prev);
                }
            }
            return Err(idx);
        }
    }

    if ed25519_dalek::verify_batch(messages, signatures, verifying_keys).is_ok() {
        return Ok(());
    }

    // Deterministic per-item strict fallback identifies the exact first invalid entry.
    for idx in 0..n {
        if verifying_keys[idx]
            .verify_strict(messages[idx], &signatures[idx])
            .is_err()
        {
            return Err(idx);
        }
    }

    // Defense-in-depth: never return Ok if verify_batch itself rejected the batch.
    Err(0)
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signer as _, SigningKey};

    use super::*;

    #[test]
    fn eight_torsion_table_matches_dalek_is_weak_for_both_sign_bits() {
        for base_y in &EIGHT_TORSION_Y_LE {
            for sign_bit in [0x00_u8, 0x80_u8] {
                let mut encoded = *base_y;
                encoded[31] |= sign_bit;
                assert!(
                    !is_canonical_non_small_order_point(&encoded),
                    "E[8] point must be rejected"
                );
                let vk = VerifyingKey::from_bytes(&encoded).expect("valid torsion point encoding");
                assert!(
                    vk.is_weak(),
                    "every E[8] entry must satisfy dalek VerifyingKey::is_weak()"
                );
            }
        }
    }

    #[test]
    fn non_canonical_y_at_or_above_prime_rejected_and_valid_batch_accepted() {
        // y = 2^255 - 19 (exact p) .. 2^255 - 1 (both sign bits) MUST be rejected.
        for low_byte in 0xED_u8..=0xFF_u8 {
            for sign_bit in [0x00_u8, 0x80_u8] {
                let mut bad_y = [0xFF_u8; 32];
                bad_y[0] = low_byte;
                bad_y[31] = 0x7F | sign_bit;
                assert!(!is_canonical_non_small_order_point(&bad_y));
            }
        }

        // Valid multi-key batch verifies cleanly.
        let keys: Vec<SigningKey> = (1_u8..=8)
            .map(|seed| SigningKey::from_bytes(&[seed; 32]))
            .collect();
        let payloads: Vec<Vec<u8>> = (0..8)
            .map(|i| format!("caplock-batch-msg-{i}").into_bytes())
            .collect();
        let msgs: Vec<&[u8]> = payloads.iter().map(Vec::as_slice).collect();
        let sigs: Vec<Signature> = keys
            .iter()
            .zip(msgs.iter())
            .map(|(sk, m)| sk.sign(m))
            .collect();
        let vks: Vec<VerifyingKey> = keys.iter().map(SigningKey::verifying_key).collect();

        assert_eq!(verify_ed25519_batch_strict(&msgs, &sigs, &vks), Ok(()));

        // Flip 1 bit in signature #5 -> deterministic Err(5).
        let mut bad_sigs = sigs.clone();
        let mut raw = bad_sigs[5].to_bytes();
        raw[63] ^= 0x01;
        bad_sigs[5] = Signature::from_bytes(&raw);
        assert_eq!(verify_ed25519_batch_strict(&msgs, &bad_sigs, &vks), Err(5));

        // Inject small-order R into signature #3 -> rejected at index 3.
        let mut weak_r_sigs = sigs;
        let mut raw_r = [0u8; 64];
        raw_r[..32].copy_from_slice(&EIGHT_TORSION_Y_LE[1]);
        weak_r_sigs[3] = Signature::from_bytes(&raw_r);
        assert_eq!(
            verify_ed25519_batch_strict(&msgs, &weak_r_sigs, &vks),
            Err(3)
        );

        // n == 1 fast path MUST also reject non-canonical y >= 2^255 - 19 keys
        // (y = p + 3 decompresses to a valid non-weak curve point in dalek, so only
        // explicit canonical-y enforcement rejects it consistently for both n=1 and n>=2!).
        let mut non_canon_bytes = [0xFF_u8; 32];
        non_canon_bytes[0] = 0xF0;
        non_canon_bytes[31] = 0x7F;
        let non_canon_vk =
            VerifyingKey::from_bytes(&non_canon_bytes).expect("valid non-canon point");
        assert!(!non_canon_vk.is_weak());
        let dummy_sig = keys[0].sign(b"msg");
        assert_eq!(
            verify_ed25519_batch_strict(&[b"msg"], &[dummy_sig], &[non_canon_vk]),
            Err(0)
        );
        assert_eq!(
            verify_ed25519_batch_strict(
                &[b"msg", b"msg"],
                &[dummy_sig, dummy_sig],
                &[vks[0], non_canon_vk]
            ),
            Err(1)
        );
    }
}
