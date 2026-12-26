//! Property-based (`proptest`) fuzzing and high-concurrency stress/regression tests for
//! `caplock-epoch` v0.2.0 (`ArcSwap` `EpochTree`, lock-free `CapLeaseEnforcer`, and L1-bitset
//! `CHeaT` tripwire + SSE streaming cross-chunk overlap scanner).

use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;

use caplock_epoch::{
    derive_child_epoch_prefix, format_epoch_prefix, format_epoch_prefix_stack, mask_epoch_prefix,
    parse_epoch_prefix_hex, prefix_bitmask, prefix_contains, verify_and_apply_sync_batch,
    CanaryKind, CanarySurface, CapLeaseEnforcer, CapLeasePolicy, CheatTripwire, EpochError,
    EpochGossipHub, EpochPrefixHex, EpochRevocationFrameV1, EpochSyncBatchOutcome, EpochSyncLog,
    EpochTree, LeaseGrant, LeaseSnapshot, LeaseTier, RevocationReasonCode, RevocationRecord,
    DEFAULT_EPOCH_SYNC_LOG_CAPACITY, DEFAULT_HEARTBEAT_FUTURE_SKEW_MS,
    EPOCH_REVOCATION_FRAME_BYTES, EPOCH_ROOT_SCHEMA_V1, EPOCH_SYNC_SCHEMA_V1,
    FRAME_FLAG_TIER0_FAIL_CLOSED, MAX_EPOCH_SYNC_BATCH,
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

// ============================================================================
// 13-30. v0.3.0 Adaptive Stride-16/8/4/1 Bloom CHeaT, Compact EpochTree +
//        8 KiB /16 Bitset + 2 KiB Bloom, EpochPrefixHex, & Multi-Sidecar Sync
// ============================================================================

#[derive(Debug, Clone)]
enum SyncFrameSpec {
    RevokePrefix {
        signer_idx: usize,
        prefix: u64,
        bitlen: u8,
        reason: u8,
        tenant_id: u16,
        tenant_epoch: u32,
        flags: u8,
        ts_offset: u64,
    },
    RevokeTenant {
        signer_idx: usize,
        tenant_id: u16,
        tenant_epoch: u32,
        reason: u8,
        flags: u8,
        ts_offset: u64,
    },
    Heartbeat {
        signer_idx: usize,
        tenant_id: u16,
        tenant_epoch: u32,
        ts_offset: u64,
    },
    ForgedRogue {
        prefix: u64,
        bitlen: u8,
        ts_offset: u64,
    },
    BitFlipped {
        signer_idx: usize,
        prefix: u64,
        flip_byte: usize,
    },
    FutureSkewed {
        signer_idx: usize,
        prefix: u64,
        extra_future_ms: u64,
    },
}

fn arb_sync_frame_spec() -> impl Strategy<Value = SyncFrameSpec> {
    prop_oneof![
        4 => (
            0_usize..4,
            any::<u64>(),
            1_u8..=64,
            1_u8..=7,
            any::<u16>(),
            1_u32..=10_000,
            prop_oneof![Just(0_u8), Just(FRAME_FLAG_TIER0_FAIL_CLOSED)],
            0_u64..=1_000,
        )
            .prop_map(
                |(signer_idx, prefix, bitlen, reason, tenant_id, tenant_epoch, flags, ts_offset)| {
                    SyncFrameSpec::RevokePrefix {
                        signer_idx,
                        prefix,
                        bitlen,
                        reason,
                        tenant_id,
                        tenant_epoch,
                        flags,
                        ts_offset,
                    }
                }
            ),
        2 => (
            0_usize..4,
            any::<u16>(),
            1_u32..=10_000,
            1_u8..=7,
            prop_oneof![Just(0_u8), Just(FRAME_FLAG_TIER0_FAIL_CLOSED)],
            0_u64..=1_000,
        )
            .prop_map(
                |(signer_idx, tenant_id, tenant_epoch, reason, flags, ts_offset)| {
                    SyncFrameSpec::RevokeTenant {
                        signer_idx,
                        tenant_id,
                        tenant_epoch,
                        reason,
                        flags,
                        ts_offset,
                    }
                }
            ),
        1 => (0_usize..4, any::<u16>(), 1_u32..=10_000, 0_u64..=1_000).prop_map(
            |(signer_idx, tenant_id, tenant_epoch, ts_offset)| SyncFrameSpec::Heartbeat {
                signer_idx,
                tenant_id,
                tenant_epoch,
                ts_offset,
            }
        ),
        1 => (any::<u64>(), 1_u8..=64, 0_u64..=1_000).prop_map(|(prefix, bitlen, ts_offset)| {
            SyncFrameSpec::ForgedRogue {
                prefix,
                bitlen,
                ts_offset,
            }
        }),
        1 => (0_usize..4, any::<u64>(), 0_usize..EPOCH_REVOCATION_FRAME_BYTES).prop_map(
            |(signer_idx, prefix, flip_byte)| SyncFrameSpec::BitFlipped {
                signer_idx,
                prefix,
                flip_byte,
            }
        ),
        1 => (0_usize..4, any::<u64>(), 1_u64..=60_000).prop_map(
            |(signer_idx, prefix, extra_future_ms)| SyncFrameSpec::FutureSkewed {
                signer_idx,
                prefix,
                extra_future_ms,
            }
        ),
    ]
}

fn arb_mixed_level_epoch_op() -> impl Strategy<Value = EpochOp> {
    prop_oneof![
        // Heavy /16 bias to reliably cross the >4 lazy prefix16_bitset threshold
        4 => (any::<u64>(), Just(16_u8), 1_u8..=7, any::<u64>()).prop_map(
            |(prefix, bitlen, reason, ts)| EpochOp::RevokePrefix {
                prefix,
                bitlen,
                reason,
                ts,
            }
        ),
        // Broad ancestors (< 16) to test broadest-ancestor priority ahead of prefix16_bitset
        2 => (any::<u64>(), 1_u8..=15, 1_u8..=7, any::<u64>()).prop_map(
            |(prefix, bitlen, reason, ts)| EpochOp::RevokePrefix {
                prefix,
                bitlen,
                reason,
                ts,
            }
        ),
        // Deep levels (> 16) to populate active_levels + 2 KiB per-level Bloom filters
        4 => (any::<u64>(), 17_u8..=64, 1_u8..=7, any::<u64>()).prop_map(
            |(prefix, bitlen, reason, ts)| EpochOp::RevokePrefix {
                prefix,
                bitlen,
                reason,
                ts,
            }
        ),
        2 => (any::<u16>(), any::<u32>(), 1_u8..=7, any::<u64>()).prop_map(
            |(tenant_id, tenant_epoch, reason, ts)| EpochOp::RevokeTenant {
                tenant_id,
                tenant_epoch,
                reason,
                ts,
            }
        ),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig {
        failure_persistence: None,
        cases: 256,
        .. ProptestConfig::default()
    })]

    #[test]
    fn prop_epoch_prefix_hex_stack_matches_format_and_parse_bijection(prefix in any::<u64>()) {
        let stack_hex: EpochPrefixHex = format_epoch_prefix_stack(prefix);
        let heap_hex = format_epoch_prefix(prefix);

        prop_assert_eq!(stack_hex.as_str(), heap_hex.as_str());
        prop_assert_eq!(&*stack_hex, heap_hex.as_str());
        let as_ref_str: &str = stack_hex.as_ref();
        prop_assert_eq!(as_ref_str, heap_hex.as_str());
        let as_ref_bytes: &[u8] = stack_hex.as_ref();
        prop_assert_eq!(as_ref_bytes, heap_hex.as_bytes());
        prop_assert_eq!(stack_hex.as_bytes().as_slice(), heap_hex.as_bytes());
        prop_assert_eq!(format!("{stack_hex}"), heap_hex);
        prop_assert_eq!(stack_hex.len(), 16);
        prop_assert!(stack_hex.as_bytes().iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        prop_assert_eq!(parse_epoch_prefix_hex(&stack_hex), Ok(prefix));
    }

    #[test]
    fn prop_compact_epoch_tree_bitset16_and_bloom_matches_linear_oracle(
        ops in prop::collection::vec(arb_mixed_level_epoch_op(), 16..=64),
        probes in prop::collection::vec((any::<u16>(), any::<u64>()), 8..=24),
    ) {
        let tree = EpochTree::new();
        let mut oracle = LinearEpochOracle::default();
        let mut derived_probes: Vec<(u16, u64)> = probes;

        for op in &ops {
            match *op {
                EpochOp::RevokePrefix {
                    prefix,
                    bitlen,
                    reason,
                    ts,
                } => {
                    let r = reason_from_wire(reason);
                    prop_assert_eq!(
                        tree.revoke_prefix(prefix, bitlen, r, ts).expect("revoke"),
                        oracle.revoke_prefix(prefix, bitlen, r, ts)
                    );
                    // Also probe the exact revoked prefix and its bit-boundary sibling!
                    derived_probes.push((u16::try_from(prefix >> 48).unwrap_or(0), prefix));
                    let sibling = prefix ^ (1_u64 << (64 - bitlen));
                    derived_probes.push((u16::try_from(sibling >> 48).unwrap_or(0), sibling));
                }
                EpochOp::RevokeTenant {
                    tenant_id,
                    tenant_epoch,
                    reason,
                    ts,
                } => {
                    let r = reason_from_wire(reason);
                    prop_assert_eq!(
                        tree.revoke_tenant(tenant_id, tenant_epoch, r, ts),
                        oracle.revoke_tenant(tenant_id, r, ts)
                    );
                    derived_probes.push((tenant_id, (u64::from(tenant_id) << 48) | 0x1234));
                }
            }
        }

        prop_assert_eq!(tree.revoked_prefix_count(), oracle.records.len());
        for &(tid, probe) in &derived_probes {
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
}

proptest! {
    #![proptest_config(ProptestConfig {
        failure_persistence: None,
        cases: 64,
        .. ProptestConfig::default()
    })]

    #[test]
    fn prop_cheat_stride16_zero_fn_arbitrary_padding_0_to_64_all_kinds(
        seed in any::<[u8; 32]>(),
        kind_idx in 0_u8..4,
        lead_pad in prop::collection::vec(any::<u8>(), 0..=64),
        trail_pad in prop::collection::vec(any::<u8>(), 0..=64),
        case_mask in any::<u64>(),
        url_upper in any::<bool>(),
        b64_url_safe in any::<bool>(),
        b64_pad in any::<bool>(),
    ) {
        let tripwire = CheatTripwire::new(seed);
        let canary = tripwire
            .plant_canary(
                9,
                0x0009_1111_2222_0000,
                48,
                kind_from_idx(kind_idx),
                "stride16-pad",
            )
            .expect("plant");
        let tok = canary.token.as_bytes();

        let wrap = |mid: &[u8]| -> Vec<u8> {
            let mut buf = Vec::with_capacity(lead_pad.len() + mid.len() + trail_pad.len());
            buf.extend_from_slice(&lead_pad);
            buf.extend_from_slice(mid);
            buf.extend_from_slice(&trail_pad);
            buf
        };

        // 1. Literal with 0..=64B arbitrary lead/trail padding
        prop_assert_eq!(
            tripwire
                .scan_bytes(&wrap(tok), CanarySurface::ToolArgs)
                .map(|h| h.canary.canary_id),
            Some(canary.canary_id.clone())
        );

        // 2. Arbitrary per-byte case-folding
        let mixed = apply_case_mask(tok, case_mask);
        prop_assert_eq!(
            tripwire
                .scan_bytes(&wrap(&mixed), CanarySurface::PromptContext)
                .map(|h| h.canary.canary_id),
            Some(canary.canary_id.clone())
        );

        // 3. Mixed-case hex encoding
        let hex_mixed = apply_case_mask(hex::encode(tok).as_bytes(), case_mask);
        prop_assert_eq!(
            tripwire
                .scan_bytes(&wrap(&hex_mixed), CanarySurface::ToolArgs)
                .map(|h| h.canary.canary_id),
            Some(canary.canary_id.clone())
        );

        // 4. Single & double URL percent-encoding
        let url1 = url_encode_all(tok, url_upper);
        prop_assert_eq!(
            tripwire
                .scan_bytes(&wrap(&url1), CanarySurface::HttpHeader)
                .map(|h| h.canary.canary_id),
            Some(canary.canary_id.clone())
        );
        let url2 = url_encode_all(&url1, !url_upper);
        prop_assert_eq!(
            tripwire
                .scan_bytes(&wrap(&url2), CanarySurface::HttpHeader)
                .map(|h| h.canary.canary_id),
            Some(canary.canary_id.clone())
        );

        // 5. Shifted Base64 (standard & URL-safe, padded & unpadded) across 0..=64B lead padding
        let b64_payload = b64_encode(&wrap(tok), b64_url_safe, b64_pad);
        prop_assert_eq!(
            tripwire
                .scan_bytes(&b64_payload, CanarySurface::McpResponse)
                .map(|h| h.canary.canary_id),
            Some(canary.canary_id)
        );
    }

    #[test]
    fn prop_cheat_stride16_exact_tail_boundary_offsets(
        seed in any::<[u8; 32]>(),
        kind_idx in 0_u8..4,
        lead_len in 0_usize..=129,
        tail_len in 0_usize..=19,
        enc_idx in 0_u8..5,
        case_mask in any::<u64>(),
    ) {
        let tripwire = CheatTripwire::new(seed);
        let canary = tripwire
            .plant_canary(
                11,
                0x000b_abcd_ef00_0000,
                48,
                kind_from_idx(kind_idx),
                "tail-edge",
            )
            .expect("plant");
        let tok = canary.token.as_bytes();

        let needle = match enc_idx {
            0 => tok.to_vec(),
            1 => apply_case_mask(tok, case_mask),
            2 => apply_case_mask(hex::encode(tok).as_bytes(), case_mask),
            3 => url_encode_all(tok, (case_mask & 1) == 1),
            _ => b64_encode(
                &[&vec![b'x'; lead_len % 3][..], tok].concat(),
                (case_mask & 2) == 2,
                (case_mask & 4) == 4,
            ),
        };

        let mut buf = vec![b' '; lead_len + needle.len() + tail_len];
        buf[lead_len..lead_len + needle.len()].copy_from_slice(&needle);

        let hit = tripwire.scan_bytes(&buf, CanarySurface::McpResponse);
        prop_assert_eq!(hit.map(|h| h.canary.canary_id), Some(canary.canary_id));
    }

    #[test]
    fn prop_cheat_streaming_chunk_splits_1_to_1024_bytes(
        seed in any::<[u8; 32]>(),
        kind_idx in 0_u8..4,
        enc_idx in 0_u8..6,
        lead_len in 0_usize..=192,
        trail_len in 0_usize..=192,
        case_mask in any::<u64>(),
        chunk_sizes in prop::collection::vec(1_usize..=1_024, 1..=24),
    ) {
        let tripwire = CheatTripwire::new(seed);
        let canary = tripwire
            .plant_canary(
                13,
                0x000d_4444_5555_0000,
                48,
                kind_from_idx(kind_idx),
                "stream-1024",
            )
            .expect("plant");
        let tok = canary.token.as_bytes();
        let lead = vec![b'a'; lead_len];
        let trail = vec![b'z'; trail_len];

        let full: Vec<u8> = match enc_idx {
            0 => [&lead[..], tok, &trail[..]].concat(),
            1 => [&lead[..], &apply_case_mask(tok, case_mask)[..], &trail[..]].concat(),
            2 => [
                &lead[..],
                &apply_case_mask(hex::encode(tok).as_bytes(), case_mask)[..],
                &trail[..],
            ]
            .concat(),
            3 => [&lead[..], &url_encode_all(tok, true)[..], &trail[..]].concat(),
            4 => [
                &lead[..],
                &url_encode_all(&url_encode_all(tok, false), true)[..],
                &trail[..],
            ]
            .concat(),
            _ => b64_encode(
                &[&lead[..], tok, &trail[..]].concat(),
                (case_mask & 1) == 1,
                (case_mask & 2) == 2,
            ),
        };

        let mut tail = Vec::new();
        let mut cursor = 0_usize;
        let mut detected = None;
        for &sz in &chunk_sizes {
            if cursor >= full.len() {
                break;
            }
            let end = (cursor + sz).min(full.len());
            if let Some(hit) = tripwire.scan_chunk_with_overlap(
                &mut tail,
                &full[cursor..end],
                CanarySurface::McpResponse,
            ) {
                detected = Some(hit);
                break;
            }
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
    }

    #[test]
    fn prop_four_sidecar_epoch_sync_random_order_duplicate_forged_convergence(
        specs in prop::collection::vec(arb_sync_frame_spec(), 4..=24),
        perm_seed in any::<u64>(),
    ) {
        let seeds: [[u8; 32]; 4] = [[0x11; 32], [0x22; 32], [0x33; 32], [0x44; 32]];
        let rogue_seed: [u8; 32] = [0xEE; 32];
        let pubkeys: [[u8; 32]; 4] = [
            ed25519_verifying_key_from_seed(&seeds[0]),
            ed25519_verifying_key_from_seed(&seeds[1]),
            ed25519_verifying_key_from_seed(&seeds[2]),
            ed25519_verifying_key_from_seed(&seeds[3]),
        ];
        let now_ms = 1_800_000_000_000_u64;

        let mut all_wires: Vec<([u8; EPOCH_REVOCATION_FRAME_BYTES], bool)> = Vec::new();
        let mut expected_valid_wires: Vec<[u8; EPOCH_REVOCATION_FRAME_BYTES]> = Vec::new();

        for spec in &specs {
            match *spec {
                SyncFrameSpec::RevokePrefix {
                    signer_idx,
                    prefix,
                    bitlen,
                    reason,
                    tenant_id,
                    tenant_epoch,
                    flags,
                    ts_offset,
                } => {
                    let mut f = EpochRevocationFrameV1::new_revoke_prefix(
                        reason_from_wire(reason),
                        tenant_id,
                        tenant_epoch,
                        prefix,
                        bitlen,
                        flags,
                        now_ms - ts_offset,
                    )
                    .expect("revoke prefix");
                    let w = f.sign_and_encode(&seeds[signer_idx]).expect("sign");
                    all_wires.push((w, true));
                    expected_valid_wires.push(w);
                }
                SyncFrameSpec::RevokeTenant {
                    signer_idx,
                    tenant_id,
                    tenant_epoch,
                    reason,
                    flags,
                    ts_offset,
                } => {
                    let mut f = EpochRevocationFrameV1::new_revoke_tenant(
                        reason_from_wire(reason),
                        tenant_id,
                        tenant_epoch,
                        flags,
                        now_ms - ts_offset,
                    )
                    .expect("revoke tenant");
                    let w = f.sign_and_encode(&seeds[signer_idx]).expect("sign");
                    all_wires.push((w, true));
                    expected_valid_wires.push(w);
                }
                SyncFrameSpec::Heartbeat {
                    signer_idx,
                    tenant_id,
                    tenant_epoch,
                    ts_offset,
                } => {
                    let mut f = EpochRevocationFrameV1::new_lease_heartbeat(
                        tenant_id,
                        tenant_epoch,
                        now_ms - ts_offset,
                    );
                    let w = f.sign_and_encode(&seeds[signer_idx]).expect("sign");
                    all_wires.push((w, true));
                    expected_valid_wires.push(w);
                }
                SyncFrameSpec::ForgedRogue {
                    prefix,
                    bitlen,
                    ts_offset,
                } => {
                    let mut f = EpochRevocationFrameV1::new_revoke_prefix(
                        RevocationReasonCode::ManualOperator,
                        1,
                        1,
                        prefix,
                        bitlen,
                        0,
                        now_ms - ts_offset,
                    )
                    .expect("forged");
                    let w = f.sign_and_encode(&rogue_seed).expect("sign rogue");
                    all_wires.push((w, false));
                }
                SyncFrameSpec::BitFlipped {
                    signer_idx,
                    prefix,
                    flip_byte,
                } => {
                    let mut f = EpochRevocationFrameV1::new_revoke_prefix(
                        RevocationReasonCode::CheatCanary,
                        2,
                        2,
                        prefix,
                        48,
                        0,
                        now_ms,
                    )
                    .expect("flip");
                    let mut w = f.sign_and_encode(&seeds[signer_idx]).expect("sign");
                    w[flip_byte] ^= 0x01;
                    all_wires.push((w, false));
                }
                SyncFrameSpec::FutureSkewed {
                    signer_idx,
                    prefix,
                    extra_future_ms,
                } => {
                    let mut f = EpochRevocationFrameV1::new_revoke_prefix(
                        RevocationReasonCode::AirlockMincut,
                        3,
                        3,
                        prefix,
                        48,
                        FRAME_FLAG_TIER0_FAIL_CLOSED,
                        now_ms + DEFAULT_HEARTBEAT_FUTURE_SKEW_MS + extra_future_ms,
                    )
                    .expect("future");
                    let w = f.sign_and_encode(&seeds[signer_idx]).expect("sign");
                    all_wires.push((w, false));
                }
            }
        }

        // Reference tree applying ONLY valid frames
        let ref_tree = EpochTree::new();
        for w in &expected_valid_wires {
            let f = EpochRevocationFrameV1::decode_unverified(w).expect("valid");
            let _ = ref_tree.apply_verified_frame(&f).expect("apply ref");
        }

        // 4 independent sidecars each initially ingest a disjoint shard + duplicates + forged frames
        let trees: [EpochTree; 4] = std::array::from_fn(|_| EpochTree::new());
        let leases: [CapLeaseEnforcer; 4] = std::array::from_fn(|_| CapLeaseEnforcer::new());
        let logs: [EpochSyncLog; 4] = std::array::from_fn(|_| EpochSyncLog::new());
        let hubs: [EpochGossipHub; 4] = std::array::from_fn(|_| EpochGossipHub::new(64));

        for (i, &(wire, is_valid)) in all_wires.iter().enumerate() {
            let owner = (i + usize::try_from(perm_seed & 3).unwrap_or(0)) % 4;
            // Submit frame twice in the same batch to exercise intra-batch deduplication
            let outcome = verify_and_apply_sync_batch(
                &[wire, wire],
                &pubkeys,
                &trees[owner],
                Some(&leases[owner]),
                &logs[owner],
                Some(&hubs[owner]),
                now_ms,
            )
            .expect("ingest batch");
            if is_valid {
                prop_assert!(outcome.applied_count + outcome.duplicate_count == 2);
                prop_assert_eq!(outcome.rejected_count, 0);
            } else {
                prop_assert_eq!(outcome.applied_count, 0);
                prop_assert_eq!(outcome.rejected_count, 2);
            }
        }

        // 2 rounds of ring gossip sync: sidecar s pushes `frames_since(0)` to (s + 1) % 4
        for _round in 0..2 {
            for src in 0..4 {
                let dst = (src + 1) % 4;
                let (mut delta, _) = logs[src].frames_since(0, MAX_EPOCH_SYNC_BATCH);
                // Deterministic shuffle of delta frames using perm_seed
                if delta.len() > 1 {
                    let rot = usize::try_from(perm_seed.wrapping_add(src as u64)).unwrap_or(0)
                        % delta.len();
                    delta.rotate_left(rot);
                }
                let res = verify_and_apply_sync_batch(
                    &delta,
                    &pubkeys,
                    &trees[dst],
                    Some(&leases[dst]),
                    &logs[dst],
                    Some(&hubs[dst]),
                    now_ms,
                )
                .expect("peer sync");
                prop_assert_eq!(res.rejected_count, 0);
            }
        }
        // Final wrap round guarantees full 4-node transitive closure (ring diameter = 3)
        for src in 0..4 {
            let dst = (src + 1) % 4;
            let (delta, _) = logs[src].frames_since(0, MAX_EPOCH_SYNC_BATCH);
            let res = verify_and_apply_sync_batch(
                &delta,
                &pubkeys,
                &trees[dst],
                Some(&leases[dst]),
                &logs[dst],
                Some(&hubs[dst]),
                now_ms,
            )
            .expect("peer sync final");
            prop_assert_eq!(res.rejected_count, 0);
        }

        // ALL 4 sidecars MUST converge to the EXACT same Merkle root and prefix count as ref_tree!
        let ref_root = ref_tree.merkle_root();
        let ref_count = ref_tree.revoked_prefix_count();
        for tree in &trees {
            prop_assert_eq!(tree.merkle_root(), ref_root);
            prop_assert_eq!(tree.revoked_prefix_count(), ref_count);
        }
    }
}

#[test]
fn cheat_stride16_exact_64b_line_and_tail_exhaustively_0_to_192_lead_pad() {
    let tripwire = CheatTripwire::new([0x4E; 32]);
    let canaries = [
        tripwire
            .plant_canary(1, 0x1000, 48, CanaryKind::AwsAccessKey, "ex-aws")
            .expect("aws"),
        tripwire
            .plant_canary(1, 0x2000, 48, CanaryKind::BearerApiToken, "ex-bearer")
            .expect("bearer"),
        tripwire
            .plant_canary(1, 0x3000, 48, CanaryKind::McpDormantParam, "ex-mcp")
            .expect("mcp"),
        tripwire
            .plant_canary(1, 0x4000, 48, CanaryKind::DbRecordCanary, "ex-db")
            .expect("db"),
    ];

    for canary in &canaries {
        let tok = canary.token.as_bytes();
        let hex_upper = hex::encode_upper(tok).into_bytes();
        let url_once = url_encode_all(tok, true);
        let b64_std = b64_encode(tok, false, false);

        for lead in 0_usize..=192 {
            // Literal & tail boundary (trail = 0 and trail = 1)
            for trail in [0_usize, 1] {
                let mut buf = vec![b'.'; lead + tok.len() + trail];
                buf[lead..lead + tok.len()].copy_from_slice(tok);
                let hit = tripwire
                    .scan_bytes(&buf, CanarySurface::PromptContext)
                    .expect("exhaustive literal hit");
                assert_eq!(hit.canary.canary_id, canary.canary_id);
            }
            // Uppercase hex
            let mut hbuf = vec![b' '; lead + hex_upper.len() + 3];
            hbuf[lead..lead + hex_upper.len()].copy_from_slice(&hex_upper);
            assert_eq!(
                tripwire
                    .scan_bytes(&hbuf, CanarySurface::ToolArgs)
                    .expect("hex hit")
                    .canary
                    .canary_id,
                canary.canary_id
            );
            // Unpadded Base64
            let mut bbuf = vec![b'-'; lead + b64_std.len() + 2];
            bbuf[lead..lead + b64_std.len()].copy_from_slice(&b64_std);
            assert_eq!(
                tripwire
                    .scan_bytes(&bbuf, CanarySurface::McpResponse)
                    .expect("b64 hit")
                    .canary
                    .canary_id,
                canary.canary_id
            );
        }

        // URL-encoded `%` placed across every byte position 0..=70 inside 64B line & tail
        for lead in 0_usize..=70 {
            let mut ubuf = vec![b'x'; lead + url_once.len() + 5];
            ubuf[lead..lead + url_once.len()].copy_from_slice(&url_once);
            assert_eq!(
                tripwire
                    .scan_bytes(&ubuf, CanarySurface::HttpHeader)
                    .expect("url hit across 64B & tail lanes")
                    .canary
                    .canary_id,
                canary.canary_id
            );
        }
    }
}

#[test]
fn cheat_1000_canaries_zero_fn_every_planted_canary_detected_at_arbitrary_stride_offset() {
    let tripwire = CheatTripwire::new([0x9B; 32]);
    let mut planted = Vec::with_capacity(1_000);
    for i in 0_usize..1_000 {
        let kind = kind_from_idx(u8::try_from(i % 4).unwrap_or(0));
        let c = tripwire
            .plant_canary(
                7,
                0x0007_0000_0000_0000 | ((i as u64) << 16),
                48,
                kind,
                format!("fn1k-{i}"),
            )
            .expect("plant");
        planted.push(c);
    }
    assert_eq!(tripwire.canary_count(), 1_000);

    // Every single one of all 1,000 canaries MUST be detected inside a 256-byte payload at
    // varying offsets crossing all 16 stride alignments and 64-byte cache-line boundaries!
    for (i, c) in planted.iter().enumerate() {
        let offset = (i * 19) % 180;
        let mut buf = vec![b' '; 256];
        let tok = c.token.as_bytes();
        buf[offset..offset + tok.len()].copy_from_slice(tok);
        let hit = tripwire
            .scan_bytes(&buf, CanarySurface::McpResponse)
            .expect("0% FN required for all 1,000 canaries");
        assert_eq!(hit.canary.canary_id, c.canary_id);
    }
}

#[test]
fn epoch_prefix_hex_edge_values_and_trait_impls() {
    let cases = [
        (0_u64, "0000000000000000"),
        (1_u64, "0000000000000001"),
        (0x0000_0000_ffff_ffff_u64, "00000000ffffffff"),
        (0x0194_b8f2_7c41_7e20_u64, "0194b8f27c417e20"),
        (0xfedc_ba98_7654_3210_u64, "fedcba9876543210"),
        (u64::MAX, "ffffffffffffffff"),
    ];
    let mut set = HashSet::new();
    for (val, expected) in cases {
        let h1 = format_epoch_prefix_stack(val);
        let h2 = h1; // Copy
        let h3 = h2; // Clone/Copy parity
        assert_eq!(h1, h3);
        assert_eq!(h1.as_str(), expected);
        assert_eq!(&*h1, expected);
        let sr: &str = h1.as_ref();
        assert_eq!(sr, expected);
        let br: &[u8] = h1.as_ref();
        assert_eq!(br, expected.as_bytes());
        assert_eq!(format!("{h1}"), expected);
        assert!(!format!("{h1:?}").is_empty());
        assert_eq!(format_epoch_prefix(val), expected);
        assert_eq!(parse_epoch_prefix_hex(&h1), Ok(val));
        assert!(set.insert(h1));
    }
    assert_eq!(set.len(), cases.len());
}

#[test]
fn epoch_tree_prefix16_lazy_bitset_transition_at_4_to_5_and_broadest_ancestor_order() {
    let tree = EpochTree::new();

    // Insert 1..=4 /16 prefixes (inline bucket) then 5..=100 (triggers lazy 8 KiB prefix16_bitset!)
    for tid in 1_u64..=100 {
        assert!(tree
            .revoke_prefix(
                tid << 48,
                16,
                RevocationReasonCode::ManualOperator,
                1_000 + tid
            )
            .expect("revoke /16"));
        // Verify all inserted so far are revoked, and tid+1 is not
        assert!(tree.is_revoked((tid << 48) | 0xdead_beef));
        assert!(!tree.is_revoked(((tid + 1) << 48) | 0xdead_beef));
    }

    // Add narrower /48 under tenant 50 and broader /8 covering tenant 50 (0x0032 -> top byte 0x00)
    let target = (50_u64 << 48) | 0x1234_5678_9abc;
    assert!(tree
        .revoke_prefix(target, 48, RevocationReasonCode::CheatCanary, 2_000)
        .expect("revoke /48"));
    // Before /8 is added, broadest match MUST be /16 (not /48!)
    let m16 = tree.revocation_match(target).expect("match /16");
    assert_eq!(m16.prefix_bit_len, 16);
    assert_eq!(m16.reason_code, RevocationReasonCode::ManualOperator);

    // Now install /8 covering top byte 0x00 -> broadest match MUST switch to /8!
    assert!(tree
        .revoke_prefix(
            0x0000_0000_0000_0000,
            8,
            RevocationReasonCode::AirlockMincut,
            3_000
        )
        .expect("revoke /8"));
    let m8 = tree.revocation_match(target).expect("match /8");
    assert_eq!(m8.prefix_bit_len, 8);
    assert_eq!(m8.reason_code, RevocationReasonCode::AirlockMincut);

    // Tenant 0x0101 (top byte 0x01) is unaffected by /8 = 0x00, unaffected by /16 = 1..=100
    assert!(!tree.is_revoked(0x0101_dead_beef_cafe));
    assert!(tree.revocation_match(0x0101_dead_beef_cafe).is_none());
}

#[test]
fn stress_compact_epoch_tree_bitset16_and_bloom_64_threads_multi_level() {
    let tree = Arc::new(EpochTree::new());
    // Seed 20 prefixes across /8, /24, /32, /48, /56, /64 (leaving /16 empty initially so writers
    // trigger the live 4 -> 5 lazy prefix16_bitset creation while 56 reader threads hammer lookups!)
    for i in 1_u64..=10 {
        let _ = tree
            .revoke_prefix(
                0x2000_0000_0000_0000 | (i << 32),
                32,
                RevocationReasonCode::AirlockMincut,
                100,
            )
            .expect("seed /32");
        let _ = tree
            .revoke_prefix(
                0x3000_0000_0000_0000 | (i << 16),
                48,
                RevocationReasonCode::CheatCanary,
                100,
            )
            .expect("seed /48");
    }

    std::thread::scope(|s| {
        // 56 concurrent wait-free readers
        for tid in 0_u64..56 {
            let t = Arc::clone(&tree);
            s.spawn(move || {
                for step in 0_u64..1_000 {
                    // Known revoked /32 & /48
                    let p32 = 0x2000_0000_0000_0000 | (((step % 10) + 1) << 32) | tid;
                    assert!(t.is_revoked(p32));
                    assert_eq!(t.revocation_match(p32).map(|r| r.prefix_bit_len), Some(32));
                    let p48 = 0x3000_0000_0000_0000 | (((step % 10) + 1) << 16) | tid;
                    assert!(t.is_revoked(p48));

                    // Clean unrevoked prefix under 0xFE00
                    let clean = 0xFE00_0000_0000_0000 | (tid << 16) | step;
                    assert!(!t.is_revoked(clean));
                    assert!(t.revocation_match(clean).is_none());
                }
            });
        }

        // 8 concurrent writers installing /16 (crossing lazy bitset creation!), /24, /56, /64 & RevokeTenant
        for w in 0_u64..8 {
            let t = Arc::clone(&tree);
            s.spawn(move || {
                for j in 0_u64..32 {
                    let tid16 = 0x4000 + w * 32 + j;
                    assert!(t
                        .revoke_prefix(
                            tid16 << 48,
                            16,
                            RevocationReasonCode::ManualOperator,
                            500 + j
                        )
                        .expect("writer /16"));
                    let p56 = 0x5000_0000_0000_0000 | ((w * 32 + j) << 8);
                    assert!(t
                        .revoke_prefix(p56, 56, RevocationReasonCode::TaintViolation, 600 + j)
                        .expect("writer /56"));
                }
                let _ = t.revoke_tenant(
                    u16::try_from(0x6000 + w).unwrap_or(0x6000),
                    1,
                    RevocationReasonCode::JitLlmExec,
                    900,
                );
            });
        }
    });

    // 20 seeded + 8*32 (/16) + 8*32 (/56) + 8 (RevokeTenant /16) = 540 distinct prefixes
    assert_eq!(tree.revoked_prefix_count(), 540);
    for w in 0_u64..8 {
        for j in 0_u64..32 {
            let tid16 = 0x4000 + w * 32 + j;
            assert!(tree.is_revoked((tid16 << 48) | 0xbeef));
            let p56 = 0x5000_0000_0000_0000 | ((w * 32 + j) << 8) | 0x77;
            assert!(tree.is_revoked(p56));
        }
        assert!(tree.is_tenant_revoked(u16::try_from(0x6000 + w).unwrap_or(0x6000)));
    }
    assert!(!tree.is_revoked(0xfe00_1234_5678_9abc));
}

#[test]
fn epoch_sync_log_cursor_monotonicity_dedup_and_bounded_eviction() {
    let log = EpochSyncLog::with_capacity(4);
    assert!(log.is_empty());
    assert_eq!(log.len(), 0);
    assert_eq!(log.cursor(), 0);

    let make_wire = |i: u64| -> [u8; EPOCH_REVOCATION_FRAME_BYTES] {
        let mut f = EpochRevocationFrameV1::new_revoke_prefix(
            RevocationReasonCode::ManualOperator,
            1,
            u32::try_from(i).unwrap_or(1),
            0x0001_0000_0000_0000 | (i << 16),
            48,
            0,
            1_798_234_800_000 + i,
        )
        .expect("frame");
        f.sign_and_encode(&TEST_SIGNING_SEED).expect("sign")
    };

    let w1 = make_wire(1);
    let w2 = make_wire(2);
    let w3 = make_wire(3);
    let w4 = make_wire(4);
    let w5 = make_wire(5);
    let w6 = make_wire(6);

    assert_eq!(log.record_frame(w1), Some(1));
    assert_eq!(log.record_frame(w1), None); // Duplicate returns None and does NOT advance cursor
    assert_eq!(log.cursor(), 1);
    assert_eq!(log.len(), 1);
    assert!(!log.is_empty());
    assert!(log.contains_frame(&w1));
    assert!(!log.contains_frame(&w2));

    assert_eq!(log.record_frame(w2), Some(2));
    assert_eq!(log.record_frame(w3), Some(3));
    assert_eq!(log.record_frame(w4), Some(4));
    assert_eq!(log.len(), 4);

    // Recording w5 and w6 evicts w1 and w2 while advancing cursor monotonically to 5, 6
    assert_eq!(log.record_frame(w5), Some(5));
    assert_eq!(log.record_frame(w6), Some(6));
    assert_eq!(log.cursor(), 6);
    assert_eq!(log.len(), 4);
    assert!(!log.contains_frame(&w1));
    assert!(!log.contains_frame(&w2));
    assert!(log.contains_frame(&w3));
    assert!(log.contains_frame(&w6));

    // frames_since pagination and boundary checks
    assert_eq!(log.frames_since(0, 0), (Vec::new(), 6));
    assert_eq!(log.frames_since(0, 10), (vec![w3, w4, w5, w6], 6));
    assert_eq!(log.frames_since(0, 2), (vec![w3, w4], 6));
    assert_eq!(log.frames_since(3, 10), (vec![w4, w5, w6], 6));
    assert_eq!(log.frames_since(5, 10), (vec![w6], 6));
    assert_eq!(log.frames_since(6, 10), (Vec::new(), 6));
    assert_eq!(log.frames_since(999, 10), (Vec::new(), 6));
}

#[test]
fn epoch_sync_batch_rejects_oversized_empty_invalid_and_weak_pubkeys() {
    let tree = EpochTree::new();
    let log = EpochSyncLog::new();
    let valid_pk = ed25519_verifying_key_from_seed(&TEST_SIGNING_SEED);
    let now_ms = 1_800_000_000_000_u64;

    // 1. Oversized batch (257 > MAX_EPOCH_SYNC_BATCH=256) rejected with SyncBatchTooLarge
    let oversized = vec![[0_u8; EPOCH_REVOCATION_FRAME_BYTES]; MAX_EPOCH_SYNC_BATCH + 1];
    assert_eq!(
        verify_and_apply_sync_batch(&oversized, &[valid_pk], &tree, None, &log, None, now_ms),
        Err(EpochError::SyncBatchTooLarge {
            size: MAX_EPOCH_SYNC_BATCH + 1,
            max: MAX_EPOCH_SYNC_BATCH,
        })
    );

    // Exact MAX_EPOCH_SYNC_BATCH (256) is accepted at the batch-size gate
    let exact_max = vec![[0_u8; EPOCH_REVOCATION_FRAME_BYTES]; MAX_EPOCH_SYNC_BATCH];
    let exact_res =
        verify_and_apply_sync_batch(&exact_max, &[valid_pk], &tree, None, &log, None, now_ms)
            .expect("256 frames allowed");
    assert_eq!(exact_res.applied_count, 0);
    assert_eq!(exact_res.rejected_count, MAX_EPOCH_SYNC_BATCH);

    // 2. Empty trusted_pubkeys rejected
    assert!(matches!(
        verify_and_apply_sync_batch(&[], &[], &tree, None, &log, None, now_ms),
        Err(EpochError::InvalidVerifyingKey(_))
    ));

    // 3. Non-canonical y >= 2^255 - 19 encodings rejected (`2^255 - 1` and exact `p = 2^255 - 19`)
    let non_canonical_max = [0xFF_u8; 32];
    assert!(matches!(
        verify_and_apply_sync_batch(&[], &[non_canonical_max], &tree, None, &log, None, now_ms),
        Err(EpochError::InvalidVerifyingKey(_))
    ));
    let mut non_canonical_p = [0xFF_u8; 32];
    non_canonical_p[0] = 0xED;
    non_canonical_p[31] = 0x7F;
    assert!(matches!(
        verify_and_apply_sync_batch(&[], &[non_canonical_p], &tree, None, &log, None, now_ms),
        Err(EpochError::InvalidVerifyingKey(_))
    ));

    // Off-curve canonical y (y = 2 has no square root for x^2 = 3 / (4d + 1) mod p) rejected
    let mut off_curve = [0_u8; 32];
    off_curve[0] = 2;
    assert!(matches!(
        verify_and_apply_sync_batch(&[], &[off_curve], &tree, None, &log, None, now_ms),
        Err(EpochError::InvalidVerifyingKey(_))
    ));

    // 4. Weak small-order 8-torsion identity point `[1, 0, ..., 0]` rejected!
    let mut identity_point = [0_u8; 32];
    identity_point[0] = 1;
    assert!(matches!(
        verify_and_apply_sync_batch(&[], &[identity_point], &tree, None, &log, None, now_ms),
        Err(EpochError::InvalidVerifyingKey(_))
    ));

    // Also reject the order-2 point `(0, -1)` = `[0xec, 0xff, ..., 0x7f]`
    let mut order2_point = [0xFF_u8; 32];
    order2_point[0] = 0xec;
    order2_point[31] = 0x7f;
    assert!(matches!(
        verify_and_apply_sync_batch(&[], &[order2_point], &tree, None, &log, None, now_ms),
        Err(EpochError::InvalidVerifyingKey(_))
    ));
}

#[test]
fn epoch_sync_batch_rejects_future_timestamps_forged_and_malformed_while_applying_valid() {
    let seed_a = [0x31_u8; 32];
    let seed_b = [0x32_u8; 32];
    let rogue_seed = [0x99_u8; 32];
    let pk_a = ed25519_verifying_key_from_seed(&seed_a);
    let pk_b = ed25519_verifying_key_from_seed(&seed_b);
    let now_ms = 1_800_000_000_000_u64;

    // 1. Valid RevokePrefix from key A
    let mut f_valid_prefix = EpochRevocationFrameV1::new_revoke_prefix(
        RevocationReasonCode::CheatCanary,
        10,
        5,
        0x000a_1111_2222_0000,
        48,
        FRAME_FLAG_TIER0_FAIL_CLOSED,
        now_ms - 100,
    )
    .expect("f1");
    let w_valid_prefix = f_valid_prefix.sign_and_encode(&seed_a).expect("sign");

    // 2. Valid RevokeTenant from key B at exact +DEFAULT_HEARTBEAT_FUTURE_SKEW_MS boundary (accepted!)
    let mut f_valid_boundary = EpochRevocationFrameV1::new_revoke_tenant(
        RevocationReasonCode::ManualOperator,
        0x000b,
        9,
        0,
        now_ms + DEFAULT_HEARTBEAT_FUTURE_SKEW_MS,
    )
    .expect("f2");
    let w_valid_boundary = f_valid_boundary.sign_and_encode(&seed_b).expect("sign");

    // 3. Future-skewed by +1 ms over bound (rejected!)
    let mut f_future = EpochRevocationFrameV1::new_revoke_prefix(
        RevocationReasonCode::AirlockMincut,
        12,
        1,
        0x000c_aaaa_bbbb_0000,
        48,
        FRAME_FLAG_TIER0_FAIL_CLOSED,
        now_ms + DEFAULT_HEARTBEAT_FUTURE_SKEW_MS + 1,
    )
    .expect("f3");
    let w_future = f_future.sign_and_encode(&seed_a).expect("sign");

    // 4. Signed by untrusted rogue key (rejected!)
    let mut f_rogue = EpochRevocationFrameV1::new_revoke_prefix(
        RevocationReasonCode::JitLlmExec,
        13,
        1,
        0x000d_aaaa_bbbb_0000,
        48,
        0,
        now_ms,
    )
    .expect("f4");
    let w_rogue = f_rogue.sign_and_encode(&rogue_seed).expect("sign");

    // 5. Malformed header (non-zero reserved bytes)
    let mut w_malformed = w_valid_prefix;
    w_malformed[18] = 0xFF;

    // 6. Bit-flipped signature
    let mut w_bad_sig = w_valid_prefix;
    w_bad_sig[91] ^= 0x80;

    let tree = EpochTree::new();
    let lease = CapLeaseEnforcer::new();
    let log = EpochSyncLog::new();

    // Include w_valid_prefix twice -> 2 applied, 1 duplicate, 4 rejected
    let batch = [
        w_valid_prefix,
        w_valid_boundary,
        w_valid_prefix, // intra-batch duplicate
        w_future,
        w_rogue,
        w_malformed,
        w_bad_sig,
    ];
    let outcome = verify_and_apply_sync_batch(
        &batch,
        &[pk_a, pk_b],
        &tree,
        Some(&lease),
        &log,
        None,
        now_ms,
    )
    .expect("batch");

    assert_eq!(
        outcome,
        EpochSyncBatchOutcome {
            applied_count: 2,
            duplicate_count: 1,
            rejected_count: 4,
            last_cursor: 2,
        }
    );
    assert!(tree.is_revoked(0x000a_1111_2222_9999));
    assert!(tree.is_tenant_revoked(0x000b));
    assert!(!tree.is_revoked(0x000c_aaaa_bbbb_0001));
    assert!(!tree.is_revoked(0x000d_aaaa_bbbb_0001));
    assert_eq!(lease.last_heartbeat_ms(), Some(now_ms - 100));
}

#[test]
fn epoch_sync_batch_advances_cap_lease_on_heartbeat_and_tier0_flag_only() {
    let pk = ed25519_verifying_key_from_seed(&TEST_SIGNING_SEED);
    let tree = EpochTree::new();
    let lease = CapLeaseEnforcer::new();
    let log = EpochSyncLog::new();
    let now_ms = 1_800_000_000_000_u64;

    // 1. RevokePrefix with flags == 0 does NOT advance lease
    let mut f_no_flag = EpochRevocationFrameV1::new_revoke_prefix(
        RevocationReasonCode::ManualOperator,
        1,
        1,
        0x0001_1111_2222_0000,
        48,
        0,
        now_ms - 500,
    )
    .expect("no flag");
    let w_no_flag = f_no_flag.sign_and_encode(&TEST_SIGNING_SEED).expect("sign");
    let out1 =
        verify_and_apply_sync_batch(&[w_no_flag], &[pk], &tree, Some(&lease), &log, None, now_ms)
            .expect("b1");
    assert_eq!(out1.applied_count, 1);
    assert_eq!(lease.last_heartbeat_ms(), None);

    // 2. RevokePrefix with FRAME_FLAG_TIER0_FAIL_CLOSED advances lease
    let mut f_t0 = EpochRevocationFrameV1::new_revoke_prefix(
        RevocationReasonCode::CheatCanary,
        1,
        2,
        0x0001_3333_4444_0000,
        48,
        FRAME_FLAG_TIER0_FAIL_CLOSED,
        now_ms - 250,
    )
    .expect("t0");
    let w_t0 = f_t0.sign_and_encode(&TEST_SIGNING_SEED).expect("sign");
    let out2 = verify_and_apply_sync_batch(&[w_t0], &[pk], &tree, Some(&lease), &log, None, now_ms)
        .expect("b2");
    assert_eq!(out2.applied_count, 1);
    assert_eq!(lease.last_heartbeat_ms(), Some(now_ms - 250));

    // 3. LeaseHeartbeat advances lease further (clamped to now_ms if slightly ahead within skew)
    let mut f_hb = EpochRevocationFrameV1::new_lease_heartbeat(1, 3, now_ms + 1_000);
    let w_hb = f_hb.sign_and_encode(&TEST_SIGNING_SEED).expect("sign");
    let out3 = verify_and_apply_sync_batch(&[w_hb], &[pk], &tree, Some(&lease), &log, None, now_ms)
        .expect("b3");
    assert_eq!(out3.applied_count, 1);
    assert_eq!(lease.last_heartbeat_ms(), Some(now_ms));
    assert!(lease.check_lease(LeaseTier::Tier0, now_ms + 1_500).is_ok());
}

#[tokio::test]
async fn epoch_sync_batch_publishes_only_newly_applied_frames_to_gossip_hub() {
    let pk = ed25519_verifying_key_from_seed(&TEST_SIGNING_SEED);
    let rogue_seed = [0xAB_u8; 32];
    let tree = EpochTree::new();
    let log = EpochSyncLog::new();
    let hub = EpochGossipHub::new(32);
    let mut sub = hub.subscribe();
    let now_ms = 1_800_000_000_000_u64;

    let mut f1 = EpochRevocationFrameV1::new_revoke_prefix(
        RevocationReasonCode::AirlockMincut,
        1,
        10,
        0x0001_aaaa_bbbb_0000,
        48,
        FRAME_FLAG_TIER0_FAIL_CLOSED,
        now_ms,
    )
    .expect("f1");
    let w1 = f1.sign_and_encode(&TEST_SIGNING_SEED).expect("sign");

    let mut f_rogue = EpochRevocationFrameV1::new_revoke_prefix(
        RevocationReasonCode::ManualOperator,
        1,
        11,
        0x0001_cccc_dddd_0000,
        48,
        0,
        now_ms,
    )
    .expect("rogue");
    let w_rogue = f_rogue.sign_and_encode(&rogue_seed).expect("sign");

    // Batch 1: valid + duplicate + forged -> publishes ONLY 1 frame to hub
    let r1 = verify_and_apply_sync_batch(
        &[w1, w1, w_rogue],
        &[pk],
        &tree,
        None,
        &log,
        Some(&hub),
        now_ms,
    )
    .expect("r1");
    assert_eq!(r1.applied_count, 1);
    assert_eq!(r1.duplicate_count, 1);
    assert_eq!(r1.rejected_count, 1);

    let got = sub.recv_verified(&pk).await.expect("recv w1");
    assert_eq!(got, f1);

    // Batch 2: replaying w1 -> 0 applied, 1 duplicate, NOTHING published
    let r2 = verify_and_apply_sync_batch(&[w1], &[pk], &tree, None, &log, Some(&hub), now_ms)
        .expect("r2");
    assert_eq!(r2.applied_count, 0);
    assert_eq!(r2.duplicate_count, 1);
    assert_eq!(r2.rejected_count, 0);
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(20), sub.recv_raw())
            .await
            .is_err(),
        "duplicate frame must not re-publish to gossip hub"
    );
}

#[test]
fn epoch_sync_constants_and_default_log_invariants() {
    assert_eq!(MAX_EPOCH_SYNC_BATCH, 256);
    assert_eq!(DEFAULT_EPOCH_SYNC_LOG_CAPACITY, 16_384);
    assert_eq!(EPOCH_ROOT_SCHEMA_V1, "caplock.epoch_root/v1");
    assert_eq!(EPOCH_SYNC_SCHEMA_V1, "caplock.epoch_sync/v1");

    let def_log = EpochSyncLog::default();
    assert!(def_log.is_empty());
    assert_eq!(def_log.len(), 0);
    assert_eq!(def_log.cursor(), 0);
    assert_eq!(def_log.frames_since(0, 100), (Vec::new(), 0));

    // with_capacity(0) clamps safely to 1 without panicking
    let min_log = EpochSyncLog::with_capacity(0);
    let mut f = EpochRevocationFrameV1::new_lease_heartbeat(1, 1, 1_000);
    let w = f.sign_and_encode(&TEST_SIGNING_SEED).expect("sign");
    assert_eq!(min_log.record_frame(w), Some(1));
    assert_eq!(min_log.len(), 1);
}

#[test]
fn stress_epoch_sync_concurrent_16_threads_overlapping_batches() {
    let pk = ed25519_verifying_key_from_seed(&TEST_SIGNING_SEED);
    let rogue_seed = [0xFE_u8; 32];
    let now_ms = 1_800_000_000_000_u64;

    let mut valid_wires = Vec::with_capacity(64);
    let ref_tree = EpochTree::new();
    for i in 0_u64..64 {
        let mut f = EpochRevocationFrameV1::new_revoke_prefix(
            RevocationReasonCode::CheatCanary,
            42,
            u32::try_from(i + 1).unwrap_or(1),
            0x002a_0000_0000_0000 | ((i + 1) << 16),
            48,
            FRAME_FLAG_TIER0_FAIL_CLOSED,
            now_ms - i,
        )
        .expect("frame");
        let w = f.sign_and_encode(&TEST_SIGNING_SEED).expect("sign");
        let _ = ref_tree.apply_verified_frame(&f).expect("ref apply");
        valid_wires.push(w);
    }

    let mut rogue = EpochRevocationFrameV1::new_revoke_prefix(
        RevocationReasonCode::ManualOperator,
        99,
        1,
        0x0063_0000_0000_0000,
        48,
        0,
        now_ms,
    )
    .expect("rogue");
    let rogue_wire = rogue.sign_and_encode(&rogue_seed).expect("sign rogue");

    let tree = Arc::new(EpochTree::new());
    let lease = Arc::new(CapLeaseEnforcer::new());
    let log = Arc::new(EpochSyncLog::new());
    let hub = Arc::new(EpochGossipHub::new(256));
    let valid_wires = Arc::new(valid_wires);
    let total_applied = Arc::new(AtomicUsize::new(0));
    let total_rejected = Arc::new(AtomicUsize::new(0));

    std::thread::scope(|s| {
        for tid in 0_usize..16 {
            let t = Arc::clone(&tree);
            let l = Arc::clone(&lease);
            let sl = Arc::clone(&log);
            let h = Arc::clone(&hub);
            let wires = Arc::clone(&valid_wires);
            let applied = Arc::clone(&total_applied);
            let rejected = Arc::clone(&total_rejected);
            s.spawn(move || {
                // Every thread submits all 64 valid frames (rotated by tid) + 1 forged frame
                let mut batch = (*wires).clone();
                let rot = (tid * 7) % batch.len();
                batch.rotate_left(rot);
                batch.push(rogue_wire);
                let out =
                    verify_and_apply_sync_batch(&batch, &[pk], &t, Some(&l), &sl, Some(&h), now_ms)
                        .expect("concurrent sync");
                applied.fetch_add(out.applied_count, Ordering::Relaxed);
                rejected.fetch_add(out.rejected_count, Ordering::Relaxed);
            });
        }
    });

    assert_eq!(total_applied.load(Ordering::Relaxed), 64);
    assert_eq!(total_rejected.load(Ordering::Relaxed), 16);
    assert_eq!(log.cursor(), 64);
    assert_eq!(log.len(), 64);
    assert_eq!(tree.merkle_root(), ref_tree.merkle_root());
    assert_eq!(tree.revoked_prefix_count(), 64);
    assert!(!tree.is_revoked(0x0063_0000_0000_0001));
    assert_eq!(lease.last_heartbeat_ms(), Some(now_ms));
}

#[test]
fn cheat_stride16_empty_short_and_pct_only_payload_edge_cases() {
    let tripwire = CheatTripwire::new([0x51; 32]);
    let canary = tripwire
        .plant_canary(1, 0x1000, 48, CanaryKind::AwsAccessKey, "edge")
        .expect("plant");

    // Short payloads (< 4, 4, 15, 16, 19, 63, 64, 65 bytes) without canary -> None
    for len in [0_usize, 1, 3, 4, 15, 16, 19, 20, 63, 64, 65, 127, 128, 129] {
        let benign = vec![b'A'; len];
        assert!(tripwire
            .scan_bytes(&benign, CanarySurface::PromptContext)
            .is_none());
        let pct_benign = vec![b'%'; len];
        assert!(tripwire
            .scan_bytes(&pct_benign, CanarySurface::PromptContext)
            .is_none());
    }

    // Exact 20-byte buffer containing ONLY the 20-byte AwsAccessKey -> MUST hit
    assert_eq!(
        tripwire
            .scan_bytes(canary.token.as_bytes(), CanarySurface::ToolArgs)
            .expect("exact 20B hit")
            .canary
            .canary_id,
        canary.canary_id
    );

    // 21-byte buffer with canary at offset 1 (m=16 is in the <16B remainder!) -> MUST hit
    let mut off1 = vec![b' '; 21];
    off1[1..21].copy_from_slice(canary.token.as_bytes());
    assert_eq!(
        tripwire
            .scan_bytes(&off1, CanarySurface::ToolArgs)
            .expect("offset-1 in 21B tail hit")
            .canary
            .canary_id,
        canary.canary_id
    );
}

#[test]
fn epoch_tree_compact_levels_all_64_bitlens_broadest_ancestor_and_bloom_zero_fn() {
    let tree = EpochTree::new();
    // Populate ALL 64 distinct prefix bit lengths (with 10 entries at /16 to force prefix16_bitset
    // AND entries across all other 63 bitlens to populate dense active_levels + 2 KiB Blooms!)
    for tid in 1_u64..=10 {
        assert!(tree
            .revoke_prefix(
                (0x8000 + tid) << 48,
                16,
                RevocationReasonCode::ManualOperator,
                1_000
            )
            .expect("/16"));
    }
    for bitlen in 1_u8..=64 {
        if bitlen == 16 {
            continue;
        }
        let pattern = 1_u64 << (64 - bitlen);
        assert!(tree
            .revoke_prefix(pattern, bitlen, RevocationReasonCode::AirlockMincut, 2_000)
            .expect("bitlen"));
    }
    assert_eq!(tree.active_bitlen_count(), 64);
    assert_eq!(tree.revoked_prefix_count(), 73);

    // Zero matches none of the 73 prefixes
    assert!(!tree.is_revoked(0));
    assert!(tree.revocation_match(0).is_none());

    // Every single bitlen pattern matches itself; bitlen 1 (0x8000_...) wins over /16 (0x8001_...)!
    let overlap = (0x8001_u64 << 48) | 0x42;
    assert!(tree.is_revoked(overlap));
    assert_eq!(
        tree.revocation_match(overlap).map(|r| r.prefix_bit_len),
        Some(1)
    );

    // Every non-MSB pattern (bitlen 2..=64 with top bit 0) matches its exact bitlen
    for bitlen in 2_u8..=64 {
        if bitlen == 16 {
            continue;
        }
        let pattern = 1_u64 << (64 - bitlen);
        assert!(tree.is_revoked(pattern), "bitlen {bitlen} must be revoked");
        assert_eq!(
            tree.revocation_match(pattern).map(|r| r.prefix_bit_len),
            Some(bitlen)
        );
    }
}

#[test]
fn epoch_sync_batch_multi_key_rotation_and_partial_overlap_dedup() {
    let old_seed = [0x61_u8; 32];
    let new_seed = [0x62_u8; 32];
    let old_pk = ed25519_verifying_key_from_seed(&old_seed);
    let new_pk = ed25519_verifying_key_from_seed(&new_seed);
    let now_ms = 1_800_000_000_000_u64;

    let mut f_old = EpochRevocationFrameV1::new_revoke_prefix(
        RevocationReasonCode::ManifestDrift,
        5,
        1,
        0x0005_1111_0000_0000,
        32,
        0,
        now_ms - 50,
    )
    .expect("old");
    let w_old = f_old.sign_and_encode(&old_seed).expect("sign old");

    let mut f_new = EpochRevocationFrameV1::new_revoke_prefix(
        RevocationReasonCode::EbdpSubstitution,
        5,
        2,
        0x0005_2222_0000_0000,
        32,
        0,
        now_ms,
    )
    .expect("new");
    let w_new = f_new.sign_and_encode(&new_seed).expect("sign new");

    let tree = EpochTree::new();
    let log = EpochSyncLog::new();

    // Dual-key rotation window accepts both old and new key signatures
    let out1 = verify_and_apply_sync_batch(
        &[w_old, w_new],
        &[old_pk, new_pk],
        &tree,
        None,
        &log,
        None,
        now_ms,
    )
    .expect("rotation");
    assert_eq!(out1.applied_count, 2);
    assert_eq!(out1.duplicate_count, 0);
    assert_eq!(out1.rejected_count, 0);
    assert!(tree.is_revoked(0x0005_1111_ffff_ffff));
    assert!(tree.is_revoked(0x0005_2222_ffff_ffff));

    // After rotating old_pk out of trusted set:
    // - already-seen w_old is deduplicated cleanly (0 crypto)
    // - brand-new frame signed by retired old_seed is REJECTED!
    let mut f_retired = EpochRevocationFrameV1::new_revoke_prefix(
        RevocationReasonCode::ManualOperator,
        5,
        3,
        0x0005_3333_0000_0000,
        32,
        0,
        now_ms,
    )
    .expect("retired");
    let w_retired = f_retired.sign_and_encode(&old_seed).expect("sign retired");

    let out2 = verify_and_apply_sync_batch(
        &[w_old, w_retired],
        &[new_pk],
        &tree,
        None,
        &log,
        None,
        now_ms,
    )
    .expect("post-rotation");
    assert_eq!(out2.applied_count, 0);
    assert_eq!(out2.duplicate_count, 1);
    assert_eq!(out2.rejected_count, 1);
    assert!(!tree.is_revoked(0x0005_3333_0000_0001));
}

#[test]
fn epoch_sync_log_evicted_frame_can_be_re_recorded_without_cursor_regression() {
    let log = EpochSyncLog::with_capacity(2);
    let make = |n: u32| -> [u8; EPOCH_REVOCATION_FRAME_BYTES] {
        let mut f = EpochRevocationFrameV1::new_lease_heartbeat(1, n, 1_000 + u64::from(n));
        f.sign_and_encode(&TEST_SIGNING_SEED).expect("sign")
    };
    let w1 = make(1);
    let w2 = make(2);
    let w3 = make(3);

    assert_eq!(log.record_frame(w1), Some(1));
    assert_eq!(log.record_frame(w2), Some(2));
    assert_eq!(log.record_frame(w3), Some(3)); // evicts w1
    assert!(!log.contains_frame(&w1));
    assert_eq!(log.cursor(), 3);

    // Re-recording evicted w1 advances cursor monotonically to 4 (never regresses!)
    assert_eq!(log.record_frame(w1), Some(4));
    assert_eq!(log.cursor(), 4);
    assert_eq!(log.len(), 2);
    assert_eq!(log.frames_since(2, 10), (vec![w3, w1], 4));
}

#[test]
fn cheat_stride16_high_cardinality_double_url_and_mixed_case_hex_1000_canaries() {
    let tripwire = CheatTripwire::new([0xA7; 32]);
    let mut tracked = Vec::new();
    for i in 0_usize..1_000 {
        let c = tripwire
            .plant_canary(
                3,
                0x0003_0000_0000_0000 | ((i as u64) << 16),
                48,
                kind_from_idx(u8::try_from(i % 4).unwrap_or(0)),
                format!("hc-{i}"),
            )
            .expect("plant");
        if i % 100 == 0 || i == 999 {
            tracked.push(c);
        }
    }

    for c in &tracked {
        let tok = c.token.as_bytes();
        // Double URL-encoded at non-aligned offset 67 (crossing 64B cache-line boundary)
        let double_url = url_encode_all(&url_encode_all(tok, false), true);
        let mut buf = vec![b'_'; 67 + double_url.len() + 13];
        buf[67..67 + double_url.len()].copy_from_slice(&double_url);
        let hit = tripwire
            .scan_bytes(&buf, CanarySurface::HttpHeader)
            .expect("double-URL hit at 1,000 canaries");
        assert_eq!(hit.canary.canary_id, c.canary_id);

        // Mixed-case hex at offset 79
        let mixed_hex = apply_case_mask(hex::encode(tok).as_bytes(), 0xAAAA_5555_AAAA_5555);
        let mut hbuf = vec![b'-'; 79 + mixed_hex.len() + 5];
        hbuf[79..79 + mixed_hex.len()].copy_from_slice(&mixed_hex);
        let hex_hit = tripwire
            .scan_bytes(&hbuf, CanarySurface::ToolArgs)
            .expect("mixed-case hex hit at 1,000 canaries");
        assert_eq!(hex_hit.canary.canary_id, c.canary_id);
    }
}

#[test]
fn epoch_sync_batch_empty_frames_succeeds_with_valid_key() {
    let pk = ed25519_verifying_key_from_seed(&TEST_SIGNING_SEED);
    let tree = EpochTree::new();
    let log = EpochSyncLog::new();
    let out = verify_and_apply_sync_batch(&[], &[pk], &tree, None, &log, None, 1_800_000_000_000)
        .expect("empty batch succeeds");
    assert_eq!(
        out,
        EpochSyncBatchOutcome {
            applied_count: 0,
            duplicate_count: 0,
            rejected_count: 0,
            last_cursor: 0,
        }
    );
}
