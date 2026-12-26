//! Property-based (`proptest`) fuzzing and high-concurrency stress/regression tests for
//! `caplock-epoch` v0.2.0 (`ArcSwap` `EpochTree`, lock-free `CapLeaseEnforcer`, and L1-bitset
//! `CHeaT` tripwire + SSE streaming cross-chunk overlap scanner).

use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;
use std::sync::Arc;
use std::time::Instant;

use caplock_epoch::{
    derive_child_epoch_prefix, format_epoch_prefix, mask_epoch_prefix, parse_epoch_prefix_hex,
    prefix_bitmask, prefix_contains, CanaryKind, CanarySurface, CapLeaseEnforcer, CapLeasePolicy,
    CheatTripwire, EpochError, EpochRevocationFrameV1, EpochTree, LeaseGrant, LeaseSnapshot,
    LeaseTier, RevocationReasonCode, RevocationRecord, EPOCH_REVOCATION_FRAME_BYTES,
};
use intentseal_verify::ed25519_verifying_key_from_seed;
use proptest::prelude::*;

const TEST_SIGNING_SEED: [u8; 32] = [0x5A; 32];

fn kind_from_idx(idx: u8) -> CanaryKind {
    match idx % 4 {
        0 => CanaryKind::AwsAccessKey,
        1 => CanaryKind::BearerApiToken,
        2 => CanaryKind::McpDormantParam,
        _ => CanaryKind::DbRecordCanary,
    }
}

fn reason_from_wire(code: u8) -> RevocationReasonCode {
    match (code % 7) + 1 {
        1 => RevocationReasonCode::AirlockMincut,
        2 => RevocationReasonCode::JitLlmExec,
        3 => RevocationReasonCode::CheatCanary,
        4 => RevocationReasonCode::TaintViolation,
        5 => RevocationReasonCode::EbdpSubstitution,
        6 => RevocationReasonCode::ManifestDrift,
        _ => RevocationReasonCode::ManualOperator,
    }
}

fn tier_from_idx(idx: u8) -> LeaseTier {
    match idx % 3 {
        0 => LeaseTier::Tier0,
        1 => LeaseTier::Tier1,
        _ => LeaseTier::Tier2,
    }
}

fn apply_case_mask(input: &[u8], mask: u64) -> Vec<u8> {
    input
        .iter()
        .enumerate()
        .map(|(i, &b)| {
            if ((mask >> (i % 64)) & 1) == 1 {
                b.to_ascii_uppercase()
            } else {
                b.to_ascii_lowercase()
            }
        })
        .collect()
}

fn url_encode_all(input: &[u8], uppercase: bool) -> Vec<u8> {
    let mut out = String::with_capacity(input.len() * 3);
    for &b in input {
        if uppercase {
            let _ = write!(out, "%{b:02X}");
        } else {
            let _ = write!(out, "%{b:02x}");
        }
    }
    out.into_bytes()
}

fn b64_encode(input: &[u8], url_safe: bool, pad: bool) -> Vec<u8> {
    const STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let table = if url_safe { URL } else { STD };
    let mut out = Vec::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i + 3 <= input.len() {
        let (b0, b1, b2) = (input[i], input[i + 1], input[i + 2]);
        out.push(table[usize::from(b0 >> 2)]);
        out.push(table[usize::from(((b0 & 0x03) << 4) | (b1 >> 4))]);
        out.push(table[usize::from(((b1 & 0x0F) << 2) | (b2 >> 6))]);
        out.push(table[usize::from(b2 & 0x3F)]);
        i += 3;
    }
    match input.len() - i {
        1 => {
            let b0 = input[i];
            out.push(table[usize::from(b0 >> 2)]);
            out.push(table[usize::from((b0 & 0x03) << 4)]);
            if pad {
                out.extend_from_slice(b"==");
            }
        }
        2 => {
            let (b0, b1) = (input[i], input[i + 1]);
            out.push(table[usize::from(b0 >> 2)]);
            out.push(table[usize::from(((b0 & 0x03) << 4) | (b1 >> 4))]);
            out.push(table[usize::from((b1 & 0x0F) << 2)]);
            if pad {
                out.push(b'=');
            }
        }
        _ => {}
    }
    out
}

#[derive(Debug, Clone)]
enum EpochOp {
    RevokePrefix {
        prefix: u64,
        bitlen: u8,
        reason: u8,
        ts: u64,
    },
    RevokeTenant {
        tenant_id: u16,
        tenant_epoch: u32,
        reason: u8,
        ts: u64,
    },
}

fn arb_epoch_op() -> impl Strategy<Value = EpochOp> {
    prop_oneof![
        4 => (any::<u64>(), 1_u8..=64, 1_u8..=7, any::<u64>()).prop_map(
            |(prefix, bitlen, reason, ts)| EpochOp::RevokePrefix {
                prefix,
                bitlen,
                reason,
                ts,
            }
        ),
        1 => (any::<u16>(), any::<u32>(), 1_u8..=7, any::<u64>()).prop_map(
            |(tenant_id, tenant_epoch, reason, ts)| EpochOp::RevokeTenant {
                tenant_id,
                tenant_epoch,
                reason,
                ts,
            }
        ),
    ]
}

#[derive(Default)]
struct LinearEpochOracle {
    records: Vec<RevocationRecord>,
    revoked_tenants: HashSet<u16>,
}

impl LinearEpochOracle {
    fn revoke_prefix(
        &mut self,
        prefix: u64,
        bitlen: u8,
        reason: RevocationReasonCode,
        ts: u64,
    ) -> bool {
        let masked = mask_epoch_prefix(prefix, bitlen).expect("valid bitlen");
        if self
            .records
            .iter()
            .any(|r| r.prefix_bit_len == bitlen && r.masked_prefix == masked)
        {
            return false;
        }
        self.records.push(RevocationRecord {
            masked_prefix: masked,
            prefix_bit_len: bitlen,
            reason_code: reason,
            revoked_at_ms: ts,
        });
        true
    }

    fn revoke_tenant(&mut self, tenant_id: u16, reason: RevocationReasonCode, ts: u64) -> bool {
        let newly = self.revoked_tenants.insert(tenant_id);
        let _ = self.revoke_prefix(u64::from(tenant_id) << 48, 16, reason, ts);
        newly
    }

    fn is_revoked(&self, candidate: u64) -> bool {
        self.records
            .iter()
            .any(|r| prefix_contains(r.masked_prefix, r.prefix_bit_len, candidate).unwrap_or(false))
    }

    fn is_revoked_for_tenant(&self, tenant_id: u16, candidate: u64) -> bool {
        self.is_revoked(candidate) || self.revoked_tenants.contains(&tenant_id)
    }

    fn broadest_match(&self, candidate: u64) -> Option<RevocationRecord> {
        self.records
            .iter()
            .filter(|r| {
                prefix_contains(r.masked_prefix, r.prefix_bit_len, candidate).unwrap_or(false)
            })
            .min_by_key(|r| r.prefix_bit_len)
            .copied()
    }
}

#[derive(Debug, Clone)]
enum LeaseOp {
    RecordHb(u64),
    RecordFrame {
        hb_ts: u64,
        epoch: u32,
        now_ms: u64,
        max_skew: u64,
    },
    SetPolicy {
        t0: u64,
        t1: u64,
        t2: u64,
    },
    Check {
        tier_idx: u8,
        now_ms: u64,
    },
    Age(u64),
    Snapshot,
}

fn arb_lease_policy_tuple() -> impl Strategy<Value = (u64, u64, u64)> {
    (1_u64..=2_000).prop_flat_map(|t0| {
        (t0..=10_000).prop_flat_map(move |t1| (t1..=60_000).prop_map(move |t2| (t0, t1, t2)))
    })
}

fn arb_lease_op() -> impl Strategy<Value = LeaseOp> {
    prop_oneof![
        (0_u64..=100_000).prop_map(LeaseOp::RecordHb),
        (
            0_u64..=100_000,
            any::<u32>(),
            0_u64..=100_000,
            0_u64..=10_000
        )
            .prop_map(|(hb_ts, epoch, now_ms, max_skew)| LeaseOp::RecordFrame {
                hb_ts,
                epoch,
                now_ms,
                max_skew,
            }),
        arb_lease_policy_tuple().prop_map(|(t0, t1, t2)| LeaseOp::SetPolicy { t0, t1, t2 }),
        (0_u8..3, 0_u64..=200_000)
            .prop_map(|(tier_idx, now_ms)| LeaseOp::Check { tier_idx, now_ms }),
        (0_u64..=200_000).prop_map(LeaseOp::Age),
        Just(LeaseOp::Snapshot),
    ]
}

struct OracleLeaseState {
    policy: CapLeasePolicy,
    last_hb: Option<u64>,
    last_epoch: u32,
    accepted: u64,
}

impl OracleLeaseState {
    fn new(policy: CapLeasePolicy) -> Self {
        Self {
            policy,
            last_hb: None,
            last_epoch: 0,
            accepted: 0,
        }
    }

    fn record_hb(&mut self, ts: u64) {
        if self.last_hb.is_none_or(|prev| ts >= prev) {
            self.last_hb = Some(ts);
            self.accepted = self.accepted.saturating_add(1);
        }
    }

    fn record_frame(
        &mut self,
        hb_ts: u64,
        epoch: u32,
        now_ms: u64,
        max_skew: u64,
    ) -> Result<LeaseSnapshot, EpochError> {
        if hb_ts > now_ms.saturating_add(max_skew) {
            return Err(EpochError::FutureHeartbeatTimestamp {
                heartbeat_ms: hb_ts,
                now_ms,
            });
        }
        let eff = hb_ts.min(now_ms);
        if self.last_hb.is_none_or(|prev| eff >= prev) {
            self.last_hb = Some(eff);
            self.accepted = self.accepted.saturating_add(1);
        }
        if epoch > self.last_epoch {
            self.last_epoch = epoch;
        }
        Ok(self.snapshot())
    }

    fn check(&self, tier: LeaseTier, now_ms: u64) -> Result<LeaseGrant, EpochError> {
        let Some(last_hb) = self.last_hb else {
            return Err(EpochError::NoHeartbeatReceived { tier });
        };
        let max_stale_ms = self.policy.max_stale_ms(tier);
        let Some(age_ms) = now_ms.checked_sub(last_hb) else {
            return Err(EpochError::LeaseExpired {
                tier,
                age_ms: u64::MAX,
                max_stale_ms,
            });
        };
        if age_ms > max_stale_ms {
            return Err(EpochError::LeaseExpired {
                tier,
                age_ms,
                max_stale_ms,
            });
        }
        Ok(LeaseGrant {
            tier,
            last_heartbeat_ms: last_hb,
            heartbeat_age_ms: age_ms,
            max_stale_ms,
            remaining_ms: max_stale_ms.saturating_sub(age_ms),
            partition_degraded: age_ms > self.policy.tier0_max_stale_ms,
        })
    }

    fn age(&self, now_ms: u64) -> Option<u64> {
        self.last_hb
            .map(|hb| now_ms.checked_sub(hb).unwrap_or(u64::MAX))
    }

    fn snapshot(&self) -> LeaseSnapshot {
        LeaseSnapshot {
            last_heartbeat_ms: self.last_hb,
            last_tenant_epoch: self.last_epoch,
            heartbeats_accepted: self.accepted,
            policy: self.policy,
        }
    }
}

// ============================================================================
// 1-6. Proptest Fuzzing Suite (`failure_persistence: None`)
// ============================================================================

proptest! {
    #![proptest_config(ProptestConfig {
        failure_persistence: None,
        cases: 256,
        .. ProptestConfig::default()
    })]

    #[test]
    fn prop_epoch_tree_bit_prefix_algebra_and_containment_monotonicity(
        prefix in any::<u64>(),
        b1 in 1_u8..=64,
        b2 in 1_u8..=64,
        candidate in any::<u64>(),
        suffix in any::<u64>(),
    ) {
        let mask1 = prefix_bitmask(b1).expect("valid bitlen");
        prop_assert_eq!(mask1.count_ones(), u32::from(b1));
        prop_assert_eq!(mask1.leading_ones(), u32::from(b1));

        // Mask idempotence & reflexivity
        let masked = mask_epoch_prefix(prefix, b1).expect("mask");
        prop_assert_eq!(mask_epoch_prefix(masked, b1).expect("idempotent"), masked);
        prop_assert_eq!(prefix_contains(prefix, b1, prefix), Ok(true));

        // Containment monotonicity: narrower prefix match implies broader ancestor match
        let broad = b1.min(b2);
        let narrow = b1.max(b2);
        if prefix_contains(prefix, narrow, candidate).expect("narrow") {
            prop_assert_eq!(prefix_contains(prefix, broad, candidate), Ok(true));
        }

        // Exact sibling isolation at bit boundary `64 - b1`
        let sibling = prefix ^ (1_u64 << (64 - b1));
        prop_assert_eq!(prefix_contains(prefix, b1, sibling), Ok(false));
        if b1 > 1 {
            prop_assert_eq!(prefix_contains(prefix, b1 - 1, sibling), Ok(true));
        }

        // Child derivation always falls under parent subtree
        if b1 < 64 {
            let child = derive_child_epoch_prefix(prefix, b1, suffix).expect("child");
            prop_assert_eq!(prefix_contains(prefix, b1, child), Ok(true));
        }

        // Hex format <-> parse bijection
        let formatted = format_epoch_prefix(prefix);
        prop_assert_eq!(parse_epoch_prefix_hex(&formatted), Ok(prefix));
    }

    #[test]
    fn prop_arcswap_epoch_tree_matches_linear_oracle(
        ops in prop::collection::vec(arb_epoch_op(), 1..=24),
        probes in prop::collection::vec((any::<u16>(), any::<u64>()), 4..=16),
    ) {
        let tree = EpochTree::new();
        let mut oracle = LinearEpochOracle::default();

        for op in &ops {
            match *op {
                EpochOp::RevokePrefix {
                    prefix,
                    bitlen,
                    reason,
                    ts,
                } => {
                    let r = reason_from_wire(reason);
                    let got = tree.revoke_prefix(prefix, bitlen, r, ts).expect("revoke");
                    let exp = oracle.revoke_prefix(prefix, bitlen, r, ts);
                    prop_assert_eq!(got, exp);
                }
                EpochOp::RevokeTenant {
                    tenant_id,
                    tenant_epoch,
                    reason,
                    ts,
                } => {
                    let r = reason_from_wire(reason);
                    let got = tree.revoke_tenant(tenant_id, tenant_epoch, r, ts);
                    let exp = oracle.revoke_tenant(tenant_id, r, ts);
                    prop_assert_eq!(got, exp);
                }
            }

            prop_assert_eq!(tree.revoked_prefix_count(), oracle.records.len());

            for &(tid, probe) in &probes {
                prop_assert_eq!(tree.is_revoked(probe), oracle.is_revoked(probe));
                prop_assert_eq!(
                    tree.is_revoked_for_tenant(tid, probe),
                    oracle.is_revoked_for_tenant(tid, probe)
                );
                prop_assert_eq!(
                    tree.is_tenant_revoked(tid),
                    oracle.revoked_tenants.contains(&tid)
                );
                prop_assert_eq!(tree.revocation_match(probe), oracle.broadest_match(probe));
            }
        }

        // Merkle root is order-independent: reverse insertion produces identical root
        let rev_tree = EpochTree::new();
        for op in ops.iter().rev() {
            match *op {
                EpochOp::RevokePrefix {
                    prefix,
                    bitlen,
                    reason,
                    ts,
                } => {
                    let _ = rev_tree
                        .revoke_prefix(prefix, bitlen, reason_from_wire(reason), ts)
                        .expect("rev");
                }
                EpochOp::RevokeTenant {
                    tenant_id,
                    tenant_epoch,
                    reason,
                    ts,
                } => {
                    let _ = rev_tree.revoke_tenant(
                        tenant_id,
                        tenant_epoch,
                        reason_from_wire(reason),
                        ts,
                    );
                }
            }
        }
        prop_assert_eq!(tree.merkle_root(), rev_tree.merkle_root());
    }

    #[test]
    fn prop_atomic_cap_lease_enforcer_matches_state_machine_oracle(
        (init_t0, init_t1, init_t2) in arb_lease_policy_tuple(),
        ops in prop::collection::vec(arb_lease_op(), 1..=32),
    ) {
        let init_policy = CapLeasePolicy::new(init_t0, init_t1, init_t2).expect("valid policy");
        let enforcer = CapLeaseEnforcer::with_policy(init_policy);
        let mut oracle = OracleLeaseState::new(init_policy);

        for op in ops {
            match op {
                LeaseOp::RecordHb(ts) => {
                    enforcer.record_heartbeat_ms(ts);
                    oracle.record_hb(ts);
                }
                LeaseOp::RecordFrame {
                    hb_ts,
                    epoch,
                    now_ms,
                    max_skew,
                } => {
                    let got = enforcer.record_verified_frame_timestamp(hb_ts, epoch, now_ms, max_skew);
                    let exp = oracle.record_frame(hb_ts, epoch, now_ms, max_skew);
                    prop_assert_eq!(got, exp);
                }
                LeaseOp::SetPolicy { t0, t1, t2 } => {
                    let next_policy = CapLeasePolicy::new(t0, t1, t2).expect("valid next");
                    enforcer.set_policy(next_policy);
                    oracle.policy = next_policy;
                    prop_assert_eq!(enforcer.policy(), oracle.policy);
                }
                LeaseOp::Check { tier_idx, now_ms } => {
                    let tier = tier_from_idx(tier_idx);
                    prop_assert_eq!(enforcer.check_lease(tier, now_ms), oracle.check(tier, now_ms));
                }
                LeaseOp::Age(now_ms) => {
                    prop_assert_eq!(enforcer.heartbeat_age_ms(now_ms), oracle.age(now_ms));
                }
                LeaseOp::Snapshot => {
                    prop_assert_eq!(enforcer.snapshot(), oracle.snapshot());
                    prop_assert_eq!(enforcer.last_heartbeat_ms(), oracle.last_hb);
                }
            }
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        failure_persistence: None,
        cases: 64,
        .. ProptestConfig::default()
    })]

    #[test]
    fn prop_epoch_revocation_frame_92b_roundtrip_and_single_bit_tamper_rejection(
        cmd_idx in 0_u8..3,
        reason_code in 1_u8..=7,
        tenant_id in any::<u16>(),
        tenant_epoch in any::<u32>(),
        epoch_prefix in any::<u64>(),
        prefix_bit_len in 1_u8..=64,
        flags in any::<u8>(),
        timestamp_ms in any::<u64>(),
        flip_byte in 0_usize..EPOCH_REVOCATION_FRAME_BYTES,
        flip_bit in 0_u8..8,
    ) {
        let pk = ed25519_verifying_key_from_seed(&TEST_SIGNING_SEED);
        let mut frame = match cmd_idx {
            0 => EpochRevocationFrameV1::new_revoke_prefix(
                reason_from_wire(reason_code),
                tenant_id,
                tenant_epoch,
                epoch_prefix,
                prefix_bit_len,
                flags,
                timestamp_ms,
            )
            .expect("revoke prefix frame"),
            1 => EpochRevocationFrameV1::new_lease_heartbeat(tenant_id, tenant_epoch, timestamp_ms),
            _ => EpochRevocationFrameV1::new_revoke_tenant(
                reason_from_wire(reason_code),
                tenant_id,
                tenant_epoch,
                flags,
                timestamp_ms,
            )
            .expect("revoke tenant frame"),
        };

        let wire = frame.sign_and_encode(&TEST_SIGNING_SEED).expect("sign");
        prop_assert_eq!(wire.len(), EPOCH_REVOCATION_FRAME_BYTES);
        let decoded = EpochRevocationFrameV1::decode_and_verify(&wire, &pk).expect("verify");
        prop_assert_eq!(decoded, frame);

        // Single-bit flip anywhere in the 92B frame MUST be rejected
        let mut tampered = wire;
        tampered[flip_byte] ^= 1_u8 << flip_bit;
        prop_assert!(EpochRevocationFrameV1::decode_and_verify(&tampered, &pk).is_err());
    }

    #[test]
    fn prop_cheat_l1_bitset_zero_false_negatives_across_all_encodings(
        seed in any::<[u8; 32]>(),
        kind_idx in 0_u8..4,
        label_num in any::<u32>(),
        lead_pad in prop::collection::vec(any::<u8>(), 0..16),
        trail_pad in prop::collection::vec(any::<u8>(), 0..16),
        case_mask in any::<u64>(),
        url_upper in any::<bool>(),
        b64_url_safe in any::<bool>(),
        b64_pad in any::<bool>(),
    ) {
        let tripwire = CheatTripwire::new(seed);
        let canary = tripwire
            .plant_canary(
                42,
                0x002a_1234_5678_0000,
                48,
                kind_from_idx(kind_idx),
                format!("fuzz-{label_num}"),
            )
            .expect("plant");
        let tok_bytes = canary.token.as_bytes();

        let wrap = |mid: &[u8]| -> Vec<u8> {
            let mut buf = Vec::with_capacity(lead_pad.len() + mid.len() + trail_pad.len());
            buf.extend_from_slice(&lead_pad);
            buf.extend_from_slice(mid);
            buf.extend_from_slice(&trail_pad);
            buf
        };

        // 1. Literal
        let lit_hit = tripwire.scan_bytes(&wrap(tok_bytes), CanarySurface::ToolArgs);
        prop_assert_eq!(lit_hit.map(|h| h.canary.canary_id), Some(canary.canary_id.clone()));

        // 2. Arbitrary random per-character ASCII case folding (proves | 0x2020_2020 bitset soundness)
        let mixed_case = apply_case_mask(tok_bytes, case_mask);
        let ci_hit = tripwire.scan_bytes(&wrap(&mixed_case), CanarySurface::PromptContext);
        prop_assert_eq!(ci_hit.map(|h| h.canary.canary_id), Some(canary.canary_id.clone()));

        // 3. Hex-encoded (with arbitrary case folding on hex digits)
        let hex_mixed = apply_case_mask(hex::encode(tok_bytes).as_bytes(), case_mask);
        let hex_hit = tripwire.scan_bytes(&wrap(&hex_mixed), CanarySurface::ToolArgs);
        prop_assert_eq!(hex_hit.map(|h| h.canary.canary_id), Some(canary.canary_id.clone()));

        // 4. Single URL-encoded
        let url_once = url_encode_all(tok_bytes, url_upper);
        let url1_hit = tripwire.scan_bytes(&wrap(&url_once), CanarySurface::HttpHeader);
        prop_assert_eq!(url1_hit.map(|h| h.canary.canary_id), Some(canary.canary_id.clone()));

        // 5. Double URL-encoded
        let url_twice = url_encode_all(&url_once, !url_upper);
        let url2_hit = tripwire.scan_bytes(&wrap(&url_twice), CanarySurface::HttpHeader);
        prop_assert_eq!(url2_hit.map(|h| h.canary.canary_id), Some(canary.canary_id.clone()));

        // 6. Shifted Base64 (lead_pad creates arbitrary 0/1/2 alignment shifts!)
        let b64_payload = b64_encode(&wrap(tok_bytes), b64_url_safe, b64_pad);
        let b64_hit = tripwire.scan_bytes(&b64_payload, CanarySurface::McpResponse);
        prop_assert_eq!(b64_hit.map(|h| h.canary.canary_id), Some(canary.canary_id));
    }

    #[test]
    fn prop_cheat_streaming_chunk_split_detection(
        seed in any::<[u8; 32]>(),
        kind_idx in 0_u8..4,
        enc_idx in 0_u8..6,
        lead_pad in prop::collection::vec(b'a'..=b'z', 0..24),
        trail_pad in prop::collection::vec(b'a'..=b'z', 0..24),
        case_mask in any::<u64>(),
        chunk_sizes in prop::collection::vec(1_usize..=20, 1..=32),
    ) {
        let tripwire = CheatTripwire::new(seed);
        let canary = tripwire
            .plant_canary(7, 0x0007_aaaa_bbbb_0000, 48, kind_from_idx(kind_idx), "stream")
            .expect("plant");
        let tok = canary.token.as_bytes();

        let encoded: Vec<u8> = match enc_idx {
            0 => tok.to_vec(),
            1 => apply_case_mask(tok, case_mask),
            2 => apply_case_mask(hex::encode(tok).as_bytes(), case_mask),
            3 => url_encode_all(tok, true),
            4 => url_encode_all(&url_encode_all(tok, false), true),
            _ => {
                let mut raw = Vec::with_capacity(lead_pad.len() + tok.len() + trail_pad.len());
                raw.extend_from_slice(&lead_pad);
                raw.extend_from_slice(tok);
                raw.extend_from_slice(&trail_pad);
                b64_encode(&raw, (case_mask & 1) == 1, (case_mask & 2) == 2)
            }
        };

        let full = if enc_idx == 5 {
            encoded
        } else {
            let mut buf = Vec::with_capacity(lead_pad.len() + encoded.len() + trail_pad.len());
            buf.extend_from_slice(&lead_pad);
            buf.extend_from_slice(&encoded);
            buf.extend_from_slice(&trail_pad);
            buf
        };

        let mut tail = Vec::new();
        let mut cursor = 0_usize;
        let mut detected = None;

        for &sz in &chunk_sizes {
            if cursor >= full.len() {
                break;
            }
            let end = (cursor + sz).min(full.len());
            if let Some(hit) =
                tripwire.scan_chunk_with_overlap(&mut tail, &full[cursor..end], CanarySurface::McpResponse)
            {
                detected = Some(hit);
                break;
            }
            prop_assert!(tail.len() <= 512, "tail exceeded bounded cap: {}", tail.len());
            cursor = end;
        }
        if detected.is_none() && cursor < full.len() {
            detected = tripwire.scan_chunk_with_overlap(
                &mut tail,
                &full[cursor..],
                CanarySurface::McpResponse,
            );
        }

        prop_assert_eq!(detected.map(|h| h.canary.canary_id), Some(canary.canary_id));
        prop_assert!(tail.len() <= 512, "post-hit tail exceeded bounded cap: {}", tail.len());
    }
}

// ============================================================================
// 7-12. Concurrency Stress, Latency Sanity, & New v0.2.0 API Unit Tests
// ============================================================================

#[test]
fn stress_epoch_tree_10k_prefixes_64_threads_concurrent() {
    let tree = Arc::new(EpochTree::new());

    // Pre-seed 10,000 distinct prefixes across bitlens 16, 32, 48, and 64
    let mut seeded: Vec<(u64, u8)> = Vec::with_capacity(10_000);
    for i in 0_u64..2_500 {
        // /16 prefixes: tenant IDs 0x0100..0x0AC3
        let p16 = (0x0100 + i) << 48;
        assert!(tree
            .revoke_prefix(p16, 16, RevocationReasonCode::ManualOperator, 1_000 + i)
            .expect("seed /16"));
        seeded.push((p16 | 0x0000_cafe_babe_1234, 16));

        // /32 prefixes under tenant 0x1000
        let p32 = 0x1000_0000_0000_0000 | ((0x0001 + i) << 32);
        assert!(tree
            .revoke_prefix(p32, 32, RevocationReasonCode::AirlockMincut, 2_000 + i)
            .expect("seed /32"));
        seeded.push((p32 | 0x0000_0000_dead_beef, 32));

        // /48 prefixes under tenant 0x2000
        let p48 = 0x2000_0000_0000_0000 | ((0x0001 + i) << 16);
        assert!(tree
            .revoke_prefix(p48, 48, RevocationReasonCode::CheatCanary, 3_000 + i)
            .expect("seed /48"));
        seeded.push((p48 | 0x0000_0000_0000_beef, 48));

        // /64 leaf prefixes under tenant 0x3000
        let p64 = 0x3000_0000_0000_0000 | (i + 1);
        assert!(tree
            .revoke_prefix(p64, 64, RevocationReasonCode::TaintViolation, 4_000 + i)
            .expect("seed /64"));
        seeded.push((p64, 64));
    }
    assert_eq!(tree.revoked_prefix_count(), 10_000);
    assert_eq!(tree.active_bitlen_count(), 4);

    // Explicitly revoke tenant 0x4000 via RevokeTenant (adds 1 more /16 prefix)
    assert!(tree.revoke_tenant(0x4000, 1, RevocationReasonCode::ManualOperator, 9_999));
    assert_eq!(tree.revoked_prefix_count(), 10_001);

    let seeded = Arc::new(seeded);
    let started = Instant::now();

    std::thread::scope(|s| {
        // 60 concurrent wait-free reader threads
        for tid in 0_usize..60 {
            let t = Arc::clone(&tree);
            let s_vec = Arc::clone(&seeded);
            s.spawn(move || {
                for step in 0_usize..1_000 {
                    let (revoked_probe, _) = s_vec[(tid * 131 + step * 17) % s_vec.len()];
                    assert!(t.is_revoked(revoked_probe));
                    assert!(t.is_revoked_for_tenant(0x9999, revoked_probe));
                    assert!(t.is_revoked_for_tenant(0x4000, 0x9999_0000_0000_0001));
                    // Clean sibling under unrevoked tenant 0x9999
                    let clean_probe = 0x9999_0000_0000_0000 | u64::try_from(step).unwrap_or(0);
                    assert!(!t.is_revoked(clean_probe));
                    assert!(!t.is_revoked_for_tenant(0x9999, clean_probe));
                }
            });
        }

        // 4 concurrent writer threads adding 50 more /48 prefixes each under tenant 0x5000
        for w in 0_u64..4 {
            let t = Arc::clone(&tree);
            s.spawn(move || {
                for j in 0_u64..50 {
                    let p = 0x5000_0000_0000_0000 | ((w * 100 + j + 1) << 16);
                    assert!(t
                        .revoke_prefix(p, 48, RevocationReasonCode::JitLlmExec, 10_000 + j)
                        .expect("concurrent writer"));
                }
                let _ = t.merkle_root();
            });
        }
    });

    let elapsed_ms = started.elapsed().as_secs_f64() * 1_000.0;
    let max_ms = if cfg!(debug_assertions) {
        15_000.0
    } else {
        2_000.0
    };
    assert!(
        elapsed_ms < max_ms,
        "64-thread 10k-prefix stress took {elapsed_ms:.1} ms (limit {max_ms} ms)"
    );
    assert_eq!(tree.revoked_prefix_count(), 10_201);
    for w in 0_u64..4 {
        for j in 0_u64..50 {
            let child = 0x5000_0000_0000_0000 | ((w * 100 + j + 1) << 16) | 0x42;
            assert!(tree.is_revoked(child));
        }
    }
}

#[test]
fn stress_cap_lease_concurrent_heartbeat_check_age_and_set_policy() {
    let enforcer = Arc::new(CapLeaseEnforcer::new());
    let base_ts = 1_798_234_800_000_u64;
    assert_eq!(enforcer.heartbeat_age_ms(base_ts), None);
    enforcer.record_heartbeat_ms(base_ts);
    assert_eq!(enforcer.heartbeat_age_ms(base_ts + 250), Some(250));

    let tight_policy = CapLeasePolicy::new(500, 2_000, 5_000).expect("tight");
    let wide_policy = CapLeasePolicy::new(2_000, 10_000, 60_000).expect("wide");

    std::thread::scope(|s| {
        // 16 wait-free reader threads checking lease, age, policy, and snapshot
        for _ in 0..16 {
            let e = Arc::clone(&enforcer);
            s.spawn(move || {
                let mut prev_hb = 0_u64;
                for _ in 0..2_000 {
                    let hb = e.last_heartbeat_ms().expect("bootstrapped");
                    assert!(hb >= prev_hb, "heartbeat regressed: {hb} < {prev_hb}");
                    prev_hb = hb;

                    let pol = e.policy();
                    assert!(pol.tier0_max_stale_ms <= pol.tier1_max_stale_ms);
                    assert!(pol.tier1_max_stale_ms <= pol.tier2_max_stale_ms);

                    // `hb + 100` is within BOTH tight (500ms) and wide (2000ms) Tier0 windows
                    let grant = e.check_lease(LeaseTier::Tier0, hb + 100);
                    if let Ok(g) = grant {
                        assert!(g.heartbeat_age_ms <= g.max_stale_ms);
                    }
                    let age = e.heartbeat_age_ms(hb + 100);
                    assert!(age.is_some());
                    let snap = e.snapshot();
                    assert!(snap.heartbeats_accepted >= 1);
                }
            });
        }

        // 2 heartbeat writer threads advancing monotonically
        for w in 0_u64..2 {
            let e = Arc::clone(&enforcer);
            s.spawn(move || {
                for step in 1_u64..=500 {
                    let ts = base_ts + step * 10 + w;
                    if step % 2 == 0 {
                        e.record_heartbeat_ms(ts);
                    } else {
                        let epoch = u32::try_from(step).unwrap_or(1);
                        let _ = e
                            .record_verified_frame_timestamp(ts, epoch, ts + 5, 5_000)
                            .expect("valid frame ts");
                    }
                }
            });
        }

        // 2 hot-reload policy writer threads toggling between valid policies via ArcSwap
        for r in 0..2 {
            let e = Arc::clone(&enforcer);
            s.spawn(move || {
                for i in 0..500 {
                    e.set_policy(if (i + r) % 2 == 0 {
                        tight_policy
                    } else {
                        wide_policy
                    });
                }
            });
        }
    });

    enforcer.set_policy(tight_policy);
    assert_eq!(enforcer.policy(), tight_policy);
    let final_hb = enforcer.last_heartbeat_ms().expect("final hb");
    assert_eq!(final_hb, base_ts + 5_001);
    assert_eq!(enforcer.heartbeat_age_ms(final_hb + 500), Some(500));
    assert!(enforcer
        .check_lease(LeaseTier::Tier0, final_hb + 500)
        .is_ok());
    assert!(matches!(
        enforcer.check_lease(LeaseTier::Tier0, final_hb + 501),
        Err(EpochError::LeaseExpired {
            tier: LeaseTier::Tier0,
            age_ms: 501,
            max_stale_ms: 500,
        })
    ));
}

#[test]
fn cheat_1000_canaries_8kib_scan_correctness_and_speed_sanity() {
    let tripwire = CheatTripwire::new([0x2B; 32]);
    assert_eq!(tripwire.canary_count(), 0);
    assert_eq!(tripwire.max_needle_len(), 0);

    let mut samples = Vec::new();
    for i in 0_u64..1_000 {
        let kind = kind_from_idx(u8::try_from(i % 4).unwrap_or(0));
        let c = tripwire
            .plant_canary(
                42,
                0x002a_0000_0000_0000 | (i << 16),
                48,
                kind,
                format!("bench-c-{i}"),
            )
            .expect("plant");
        if i >= 996 {
            samples.push(c);
        }
    }
    assert_eq!(tripwire.canary_count(), 1_000);
    // DbRecordCanary is 44 chars -> hex needle is 88 bytes
    assert_eq!(tripwire.max_needle_len(), 88);

    // 8 KiB realistic JSON benign payload
    let mut benign_8k = String::with_capacity(8_400);
    benign_8k.push_str(r#"{"records":["#);
    while benign_8k.len() < 8_192 {
        benign_8k.push_str(r#"{"id":"ticket-4821","owner":"alice","summary":"Resolve invoice retry backoff without exposing secrets."},"#);
    }
    benign_8k.push_str(r#"{"end":true}]}"#);
    let benign_bytes = benign_8k.as_bytes();

    // Warmup + 100 timed scans
    assert!(tripwire
        .scan_bytes(benign_bytes, CanarySurface::McpResponse)
        .is_none());
    let iters = 100_u32;
    let started = Instant::now();
    for _ in 0..iters {
        assert!(tripwire
            .scan_bytes(benign_bytes, CanarySurface::McpResponse)
            .is_none());
    }
    let avg_us = started.elapsed().as_secs_f64() * 1_000_000.0 / f64::from(iters);
    let max_us = if cfg!(debug_assertions) {
        2_000.0
    } else {
        50.0
    };
    assert!(
        avg_us < max_us,
        "CHeaT 8 KiB scan vs 1,000 canaries averaged {avg_us:.2} us (limit < {max_us} us)"
    );

    // Verify all 4 sampled kinds hit at the tail of an 8 KiB payload across literal/hex/B64
    for sample in &samples {
        let mut with_lit = benign_bytes.to_vec();
        with_lit.extend_from_slice(sample.token.as_bytes());
        let h1 = tripwire
            .scan_bytes(&with_lit, CanarySurface::McpResponse)
            .expect("tail literal hit");
        assert_eq!(h1.canary.canary_id, sample.canary_id);

        let mut with_hex = benign_bytes.to_vec();
        with_hex.extend_from_slice(hex::encode(sample.token.as_bytes()).as_bytes());
        let h2 = tripwire
            .scan_bytes(&with_hex, CanarySurface::McpResponse)
            .expect("tail hex hit");
        assert_eq!(h2.canary.canary_id, sample.canary_id);

        let mut with_b64 = benign_bytes.to_vec();
        with_b64.extend_from_slice(&b64_encode(
            format!("z{}", sample.token).as_bytes(),
            true,
            false,
        ));
        let h3 = tripwire
            .scan_bytes(&with_b64, CanarySurface::McpResponse)
            .expect("tail shifted-b64 hit");
        assert_eq!(h3.canary.canary_id, sample.canary_id);
    }
}

#[test]
fn cheat_scan_headers_iter_zero_alloc_and_empty_fast_exit() {
    let tripwire = CheatTripwire::new([0x88; 32]);

    // Empty fast-exit does not even iterate when canary_count == 0
    let mut visited = 0_usize;
    let empty_res = tripwire.scan_headers_iter(
        [("Host", "api.internal"), ("X-Key", "secret")]
            .into_iter()
            .inspect(|_| visited += 1),
    );
    assert!(empty_res.is_none());
    assert_eq!(visited, 0, "empty fast-exit must skip header iteration");

    let bearer = tripwire
        .plant_canary(
            1,
            0x0001_aaaa_bbbb_0000,
            48,
            CanaryKind::BearerApiToken,
            "h1",
        )
        .expect("bearer");
    let aws = tripwire
        .plant_canary(1, 0x0001_aaaa_bbbb_0000, 48, CanaryKind::AwsAccessKey, "h2")
        .expect("aws");

    // Non-slice iterator backed by BTreeMap (zero intermediate Vec allocation)
    let mut headers = BTreeMap::new();
    headers.insert("accept".to_string(), "application/json".to_string());
    headers.insert(
        "x-forwarded-auth".to_string(),
        String::from_utf8(url_encode_all(bearer.token.as_bytes(), true)).expect("utf8"),
    );
    let val_hit = tripwire
        .scan_headers_iter(headers.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .expect("URL-encoded header value hit");
    assert_eq!(val_hit.canary.canary_id, bearer.canary_id);
    assert_eq!(val_hit.surface, CanarySurface::HttpHeader);
    assert_eq!(val_hit.location.as_deref(), Some("x-forwarded-auth"));

    // Canary smuggled inside a header NAME is also detected
    let bad_name = format!("x-leak-{}", aws.token.to_ascii_lowercase());
    let name_hit = tripwire
        .scan_headers_iter(std::iter::once((bad_name.as_str(), "benign")))
        .expect("header name hit");
    assert_eq!(name_hit.canary.canary_id, aws.canary_id);
    assert_eq!(name_hit.location.as_deref(), Some(bad_name.as_str()));
}

#[test]
fn cheat_scan_chunk_with_overlap_split_at_every_byte_offset() {
    let tripwire = CheatTripwire::new([0xD4; 32]);
    let canaries = [
        tripwire
            .plant_canary(1, 0x1000, 48, CanaryKind::AwsAccessKey, "s-aws")
            .expect("aws"),
        tripwire
            .plant_canary(1, 0x2000, 48, CanaryKind::BearerApiToken, "s-bearer")
            .expect("bearer"),
        tripwire
            .plant_canary(1, 0x3000, 48, CanaryKind::McpDormantParam, "s-mcp")
            .expect("mcp"),
        tripwire
            .plant_canary(1, 0x4000, 48, CanaryKind::DbRecordCanary, "s-db")
            .expect("db"),
    ];

    for canary in &canaries {
        let tok = canary.token.as_bytes();
        let variants: Vec<Vec<u8>> = vec![
            format!("data: {{\"delta\":\"{}\"}}\n\n", canary.token).into_bytes(),
            format!("data: {{\"hex\":\"{}\"}}\n\n", hex::encode(tok)).into_bytes(),
            b64_encode(format!("xy{}\"end", canary.token).as_bytes(), false, true),
            url_encode_all(tok, true),
        ];

        for payload in &variants {
            // 1. Two-chunk split at EVERY single byte offset `1..payload.len()`
            for split in 1..payload.len() {
                let mut tail = Vec::new();
                let h1 = tripwire.scan_chunk_with_overlap(
                    &mut tail,
                    &payload[..split],
                    CanarySurface::McpResponse,
                );
                let h2 = if h1.is_some() {
                    h1
                } else {
                    tripwire.scan_chunk_with_overlap(
                        &mut tail,
                        &payload[split..],
                        CanarySurface::McpResponse,
                    )
                };
                let hit = h2.expect("2-chunk split MUST detect canary at every byte offset");
                assert_eq!(hit.canary.canary_id, canary.canary_id);
                assert_eq!(hit.surface, CanarySurface::McpResponse);
            }

            // 2. Single-byte streaming (`chunk.len() == 1`)
            let mut tail = Vec::new();
            let mut found = None;
            for byte in payload {
                if let Some(hit) = tripwire.scan_chunk_with_overlap(
                    &mut tail,
                    std::slice::from_ref(byte),
                    CanarySurface::McpResponse,
                ) {
                    found = Some(hit);
                    break;
                }
            }
            assert_eq!(
                found.map(|h| h.canary.canary_id),
                Some(canary.canary_id.clone())
            );
        }
    }

    // 3. Large-chunk zero-copy bridge path: 4 KiB benign + half-canary | half-canary + 4 KiB benign
    let db = &canaries[3];
    let split = db.token.len() / 2;
    let mut chunk1 = vec![b'x'; 4_096];
    chunk1.extend_from_slice(&db.token.as_bytes()[..split]);
    let mut chunk2 = db.token.as_bytes()[split..].to_vec();
    chunk2.extend_from_slice(&vec![b'y'; 4_096]);

    let mut tail = Vec::new();
    assert!(tripwire
        .scan_chunk_with_overlap(&mut tail, &chunk1, CanarySurface::McpResponse)
        .is_none());
    assert_eq!(tail.len(), tripwire.max_needle_len() - 1);

    let bridge_hit = tripwire
        .scan_chunk_with_overlap(&mut tail, &chunk2, CanarySurface::McpResponse)
        .expect("large-chunk bridge MUST detect boundary-straddling canary");
    assert_eq!(bridge_hit.canary.canary_id, db.canary_id);
    assert_eq!(tail.len(), tripwire.max_needle_len() - 1);
}

#[test]
fn cheat_replace_all_from_and_clear_hot_reload_concurrency() {
    let live = Arc::new(CheatTripwire::new([0x11; 32]));
    let old_c = live
        .plant_canary(
            1,
            0x0001_0000_0000_0000,
            48,
            CanaryKind::AwsAccessKey,
            "old",
        )
        .expect("old");
    assert_eq!(live.canary_count(), 1);
    assert_eq!(live.max_needle_len(), 40);

    // Self-replacement is a safe no-op (zero deadlock)
    live.replace_all_from(&live);
    assert_eq!(live.canary_count(), 1);
    assert!(live
        .scan_str(&old_c.token, CanarySurface::ToolArgs)
        .is_some());

    // Build replacement snapshot out-of-band and atomically swap in
    let staged = CheatTripwire::new([0x22; 32]);
    let new_c = staged
        .plant_canary(
            2,
            0x0002_0000_0000_0000,
            48,
            CanaryKind::DbRecordCanary,
            "new",
        )
        .expect("new");
    live.replace_all_from(&staged);
    assert_eq!(live.canary_count(), 1);
    assert_eq!(live.max_needle_len(), 88);
    assert!(live
        .scan_str(&old_c.token, CanarySurface::ToolArgs)
        .is_none());
    assert_eq!(
        live.scan_str(&new_c.token, CanarySurface::ToolArgs)
            .expect("new hit")
            .canary
            .canary_id,
        new_c.canary_id
    );

    // Concurrent readers scanning while writer alternates replace_all_from and clear
    let staged_arc = Arc::new(staged);
    let new_tok = Arc::new(new_c.token.clone());
    std::thread::scope(|s| {
        for _ in 0..8 {
            let l = Arc::clone(&live);
            let tok = Arc::clone(&new_tok);
            s.spawn(move || {
                for _ in 0..2_000 {
                    let _ = l.scan_str(&tok, CanarySurface::PromptContext);
                    let _ = l.canary_count();
                    let _ = l.max_needle_len();
                }
            });
        }
        let l = Arc::clone(&live);
        let st = Arc::clone(&staged_arc);
        s.spawn(move || {
            for i in 0..200 {
                if i % 2 == 0 {
                    l.clear();
                } else {
                    l.replace_all_from(&st);
                }
            }
        });
    });

    live.clear();
    assert_eq!(live.canary_count(), 0);
    assert_eq!(live.max_needle_len(), 0);
    assert!(live
        .scan_str(&new_c.token, CanarySurface::ToolArgs)
        .is_none());
}
