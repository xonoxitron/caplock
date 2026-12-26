//! Property-based (`proptest`) fuzzing and high-concurrency stress tests for `caplock-token`
//! v0.2.0 + v0.3.0 (`CompiledCapToken`, `CompiledStringSet`, 4-lane universal hash + wait-free
//! 16-slot `ArcSwapOption` L1 + two-generation `CapTokenVerifier`, `verify_ed25519_batch_strict`,
//! SPIFFE URI parser, zero-alloc `EBDP/v1` JCS + stack-buffered payloads, `verify_ebdp_batch`,
//! and 64-stripe `ReplayStripe` `EbdpReplayGuard`).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Barrier};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use caplock_taint::TaintLabel;
use caplock_token::{
    compute_ebdp_call_digest, compute_ebdp_call_digest_raw, ebdp_signing_payload, sign_ebdp_permit,
    verify_ebdp_batch, verify_ebdp_permit, verify_ed25519_batch_strict, AttenuationBlock,
    AuthorizationQuery, CapToken, CapTokenVerifier, Caveat, CompiledCapToken, ContextClass,
    EbdpCallBinding, EbdpPermit, EbdpReplayGuard, EbdpTaintState, EpochWatermark,
    MintAuthorityParams, SpiffeId, TokenError, CAPTOKEN_AUTHORITY_DOMAIN, CAPTOKEN_BLOCK_DOMAIN,
    EBDP_DOMAIN_SEP, EBDP_SCHEMA_V1, MAX_SPIFFE_URI_LEN, MAX_TRUST_DOMAIN_LEN,
};
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use intentseal_verify::{
    canonicalize_jcs, canonicalize_jcs_value, ed25519_verifying_key_from_seed,
};
use proptest::prelude::*;
use serde_json::{json, Map, Number, Value};
use sha2::{Digest as _, Sha256};

const ROOT_SEED_A: [u8; 32] = [0x11; 32];
const ROOT_SEED_B: [u8; 32] = [0x99; 32];
const HOP0_SEED: [u8; 32] = [0x22; 32];
const HOP1_SEED: [u8; 32] = [0x33; 32];
const HOP2_SEED: [u8; 32] = [0x44; 32];
const PDP_SEED: [u8; 32] = [0x55; 32];

fn spiffe(sa: &str) -> SpiffeId {
    SpiffeId::parse(&format!("spiffe://acme.prod/ns/agents/sa/{sa}")).expect("valid spiffe")
}

fn make_token_with_id(id: &str, root_seed: &[u8; 32], extra_caveats: Vec<Caveat>) -> CapToken {
    let hop0_pk = ed25519_verifying_key_from_seed(&HOP0_SEED);
    let mut caveats = vec![
        Caveat::AllowedTools(BTreeSet::from([
            "tool:read".to_string(),
            "tool:list".to_string(),
            "tool:search".to_string(),
        ])),
        Caveat::ForbiddenSinks(BTreeSet::from([
            "aws:iam:*".to_string(),
            "shell:exec".to_string(),
        ])),
        Caveat::MaxSpendMicroUsd(10_000_000),
        Caveat::MaxDelegationDepth(4),
        Caveat::ExpiresAt(1_700_003_000),
        Caveat::TargetPrefix("https://api.acme/".to_string()),
    ];
    caveats.extend(extra_caveats);
    CapToken::mint(
        MintAuthorityParams {
            token_id: id.to_string(),
            sub: "did:caplock:acme:alice".to_string(),
            root_seal_id: format!("seal-{id}"),
            epoch_prefix: 0x0194_b8f2_7c41_7e20,
            actor_spiffe_id: spiffe("orchestrator"),
            agent_checksum: "blake3:hop0checksum".to_string(),
            caveats,
            next_key: hop0_pk,
            iat: 1_700_000_000,
            exp: 1_700_003_600,
        },
        root_seed,
    )
    .expect("mint token")
}

fn make_signed_ebdp_with_nonce(
    permit_id: &str,
    nonce: &str,
    args: &Value,
    exp: u64,
    declassifier_id: Option<String>,
) -> EbdpPermit {
    let binding = EbdpCallBinding {
        target_uri: "https://payments.acme.internal/v2/refund",
        tool_name: "POST /v2/refund",
        canonical_args: args,
        agent_checksum: "blake3:agent01",
        nonce,
        exp,
    };
    let mut permit = EbdpPermit {
        schema: EBDP_SCHEMA_V1.to_string(),
        permit_id: permit_id.to_string(),
        ibct_digest: "blake3:ibct01".to_string(),
        agent_checksum: "blake3:agent01".to_string(),
        call_digest: compute_ebdp_call_digest(&binding).expect("call digest"),
        tool_manifest_hash: "blake3:manifest01".to_string(),
        taint_state: EbdpTaintState::from_taint_label(TaintLabel::clean_signed(), declassifier_id),
        step_seq: 7,
        epoch_watermark: EpochWatermark {
            tenant_epoch: 42,
            branch_prefix: "0194b8f27c417e20".to_string(),
        },
        nonce: nonce.to_string(),
        exp,
        pdp_quorum_policy_hash: "blake3:policy01".to_string(),
        sig: String::new(),
    };
    sign_ebdp_permit(&mut permit, &PDP_SEED).expect("sign ebdp");
    permit
}

fn hash_len_str(h: &mut blake3::Hasher, s: &str) {
    let len = u32::try_from(s.len()).expect("len fits u32");
    h.update(&len.to_be_bytes());
    h.update(s.as_bytes());
}

fn hash_caveats(h: &mut blake3::Hasher, caveats: &[Caveat]) {
    let count = u32::try_from(caveats.len()).expect("count fits u32");
    h.update(&count.to_be_bytes());
    for caveat in caveats {
        match caveat {
            Caveat::AllowedTools(set) => {
                h.update(&[0x01]);
                h.update(&u32::try_from(set.len()).expect("fits").to_be_bytes());
                for item in set {
                    hash_len_str(h, item);
                }
            }
            Caveat::ForbiddenSinks(set) => {
                h.update(&[0x02]);
                h.update(&u32::try_from(set.len()).expect("fits").to_be_bytes());
                for item in set {
                    hash_len_str(h, item);
                }
            }
            Caveat::MaxSpendMicroUsd(v) => {
                h.update(&[0x03]);
                h.update(&v.to_be_bytes());
            }
            Caveat::MaxDelegationDepth(v) => {
                h.update(&[0x04]);
                h.update(&v.to_be_bytes());
            }
            Caveat::ExpiresAt(v) => {
                h.update(&[0x05]);
                h.update(&v.to_be_bytes());
            }
            Caveat::TargetPrefix(p) => {
                h.update(&[0x06]);
                hash_len_str(h, p);
            }
            Caveat::RequireContextClass(c) => {
                h.update(&[
                    0x07,
                    match c {
                        ContextClass::PrivilegedPlannerCleanOnly => 1,
                        ContextClass::UntrustedWorkerZeroSecret => 2,
                    },
                ]);
            }
            Caveat::RequireAgentChecksum(c) => {
                h.update(&[0x08]);
                hash_len_str(h, c);
            }
        }
    }
}

fn forge_widening_hop1(parent: &CapToken, caveats: Vec<Caveat>) -> CapToken {
    let auth = &parent.authority;
    let mut h = blake3::Hasher::new();
    h.update(CAPTOKEN_AUTHORITY_DOMAIN);
    hash_len_str(&mut h, &auth.token_id);
    hash_len_str(&mut h, &auth.sub);
    hash_len_str(&mut h, &auth.root_seal_id);
    h.update(&auth.epoch_prefix.to_be_bytes());
    hash_len_str(&mut h, auth.actor_spiffe_id.as_str());
    hash_len_str(&mut h, &auth.agent_checksum);
    hash_caveats(&mut h, &auth.caveats);
    h.update(&auth.next_key);
    h.update(&auth.iat.to_be_bytes());
    h.update(&auth.exp.to_be_bytes());
    let auth_digest = *h.finalize().as_bytes();

    let mut link = blake3::Hasher::new();
    link.update(&auth_digest);
    link.update(&auth.sig);
    let prev_block_digest = *link.finalize().as_bytes();

    let mut blk = AttenuationBlock {
        hop_index: 1,
        prev_block_digest,
        actor_spiffe_id: spiffe("forged"),
        agent_checksum: "blake3:forged".to_string(),
        caveats,
        next_key: [0u8; 32],
        sig: [0u8; 64],
    };
    let mut bh = blake3::Hasher::new();
    bh.update(CAPTOKEN_BLOCK_DOMAIN);
    bh.update(&blk.hop_index.to_be_bytes());
    bh.update(&blk.prev_block_digest);
    hash_len_str(&mut bh, blk.actor_spiffe_id.as_str());
    hash_len_str(&mut bh, &blk.agent_checksum);
    hash_caveats(&mut bh, &blk.caveats);
    bh.update(&blk.next_key);
    let blk_digest = *bh.finalize().as_bytes();
    blk.sig = SigningKey::from_bytes(&HOP0_SEED)
        .sign(&blk_digest)
        .to_bytes();

    let mut out = parent.clone();
    out.blocks.push(blk);
    out
}

fn arb_context_class() -> impl Strategy<Value = ContextClass> {
    prop_oneof![
        Just(ContextClass::PrivilegedPlannerCleanOnly),
        Just(ContextClass::UntrustedWorkerZeroSecret),
    ]
}

fn arb_json_string() -> BoxedStrategy<String> {
    prop_oneof![
        "[a-zA-Z0-9_.:/-]{0,24}",
        Just(String::new()),
        Just("quote\"backslash\\ctrl\x00\x07\x08\x0c\n\r\t\x1f".to_string()),
        Just("unicode-café-日本語-🚀-\u{e000}-\u{ffff}".to_string()),
        "\\PC{0,32}",
    ]
    .boxed()
}

fn arb_jcs_value() -> BoxedStrategy<Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(|n| Value::Number(Number::from(n))),
        any::<u64>().prop_map(|n| Value::Number(Number::from(n))),
        prop_oneof![
            Just(0.0_f64),
            Just(-0.0_f64),
            Just(1.5_f64),
            Just(-42.125_f64),
            Just(1e20_f64),
            Just(1e-7_f64),
        ]
        .prop_filter_map("finite f64", |f| {
            let norm = if f == 0.0 { 0.0 } else { f };
            Number::from_f64(norm).map(Value::Number)
        }),
        arb_json_string().prop_map(Value::String),
    ]
    .boxed();
    leaf.prop_recursive(3, 24, 5, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..5).prop_map(Value::Array),
            prop::collection::btree_map(arb_json_string(), inner, 0..5).prop_map(|bm| {
                let mut m = Map::new();
                for (k, v) in bm {
                    m.insert(k, v);
                }
                Value::Object(m)
            }),
        ]
        .boxed()
    })
    .boxed()
}

fn arb_ebdp_permit_and_call() -> BoxedStrategy<(EbdpPermit, String, String, Value)> {
    let strings_a = (
        arb_json_string(),
        arb_json_string(),
        arb_json_string(),
        arb_json_string(),
        arb_json_string(),
        arb_json_string(),
    )
        .boxed();
    let taint_and_epoch = (
        arb_json_string(),
        arb_json_string(),
        any::<bool>(),
        prop::option::of(arb_json_string()),
        any::<u64>(),
        any::<u32>(),
        arb_json_string(),
    )
        .boxed();
    let tail = (
        arb_json_string(),
        any::<u64>(),
        arb_json_string(),
        arb_json_string(),
        arb_json_string(),
        arb_json_string(),
        arb_jcs_value(),
    )
        .boxed();

    (strings_a, taint_and_epoch, tail)
        .prop_map(
            |(
                (schema, permit_id, ibct_digest, agent_checksum, call_digest, tool_manifest_hash),
                (
                    confidentiality_mask,
                    integrity_level,
                    context_segregation_verified,
                    declassifier_id,
                    step_seq,
                    tenant_epoch,
                    branch_prefix,
                ),
                (nonce, exp, pdp_quorum_policy_hash, sig, target_uri, tool_name, canonical_args),
            )| {
                let permit = EbdpPermit {
                    schema,
                    permit_id,
                    ibct_digest,
                    agent_checksum,
                    call_digest,
                    tool_manifest_hash,
                    taint_state: EbdpTaintState {
                        confidentiality_mask,
                        integrity_level,
                        context_segregation_verified,
                        declassifier_id,
                    },
                    step_seq,
                    epoch_watermark: EpochWatermark {
                        tenant_epoch,
                        branch_prefix,
                    },
                    nonce,
                    exp,
                    pdp_quorum_policy_hash,
                    sig,
                };
                (permit, target_uri, tool_name, canonical_args)
            },
        )
        .boxed()
}

fn arb_valid_spiffe_parts() -> impl Strategy<Value = (String, Vec<String>)> {
    let td_label = "[a-z0-9][a-z0-9_-]{0,12}";
    let td = prop::collection::vec(td_label, 1..=4).prop_map(|parts| parts.join("."));
    let seg = "[a-zA-Z0-9_-][a-zA-Z0-9._-]{0,14}"
        .prop_filter("not dot seg", |s| !s.is_empty() && s != "." && s != "..");
    let segs = prop::collection::vec(seg, 0..=5);
    (td, segs)
}

#[derive(Debug, Clone)]
struct GuardOp {
    permit_id: String,
    nonce: String,
    exp: u64,
    now: u64,
    do_purge: bool,
}

fn arb_guard_ops() -> impl Strategy<Value = (usize, Vec<GuardOp>)> {
    let cap = 1_usize..=12;
    let op = (
        0_u8..16,
        0_u8..16,
        1_000_u64..1_015,
        1_000_u64..1_020,
        any::<bool>(),
    )
        .prop_map(|(p, n, exp, now, do_purge)| GuardOp {
            permit_id: format!("permit-{p}"),
            nonce: format!("nonce-{n}"),
            exp,
            now,
            do_purge,
        });
    (cap, prop::collection::vec(op, 1..60))
}

// =========================================================================
// 5 Property-Based Tests (`proptest` with `failure_persistence: None`)
// =========================================================================

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn proptest_captoken_monotonic_attenuation_all_8_caveats(
        tool_mask_root in 1_u8..16,
        tool_mask_hop1 in 0_u8..16,
        sink_mask_root in 0_u8..16,
        sink_mask_hop1 in 0_u8..16,
        root_spend in 100_u64..10_000_000,
        spend_delta in 0_u64..100,
        root_depth in 2_u32..8,
        hop1_depth_delta in 0_u32..2,
        root_ttl in 200_u64..10_000,
        exp_delta in 0_u64..150,
        root_class in arb_context_class(),
        pin_checksum in any::<bool>(),
        child_prefix_ext in "[a-z0-9]{1,8}",
    ) {
        let tool_universe = ["tool:a", "tool:b", "tool:c", "tool:d"];
        let sink_universe = ["aws:iam:*", "shell:*", "db:drop", "fs:etc:*"];

        let root_tools: BTreeSet<String> = tool_universe
            .iter()
            .enumerate()
            .filter(|(i, _)| (tool_mask_root & (1_u8 << i)) != 0)
            .map(|(_, s)| (*s).to_string())
            .collect();
        let hop1_tools: BTreeSet<String> = tool_universe
            .iter()
            .enumerate()
            .filter(|(i, _)| (tool_mask_root & tool_mask_hop1 & (1_u8 << i)) != 0)
            .map(|(_, s)| (*s).to_string())
            .collect();

        let root_sinks: BTreeSet<String> = sink_universe
            .iter()
            .enumerate()
            .filter(|(i, _)| (sink_mask_root & (1_u8 << i)) != 0)
            .map(|(_, s)| (*s).to_string())
            .collect();
        let hop1_sinks: BTreeSet<String> = sink_universe
            .iter()
            .enumerate()
            .filter(|(i, _)| (sink_mask_hop1 & (1_u8 << i)) != 0)
            .map(|(_, s)| (*s).to_string())
            .collect();

        let iat = 1_700_000_000_u64;
        let root_exp = iat + root_ttl;
        let hop1_exp = root_exp - exp_delta;
        let hop1_spend = root_spend.saturating_sub(spend_delta);
        let hop1_depth = root_depth.saturating_sub(hop1_depth_delta).max(1);
        let root_prefix = "https://api.acme/v1/".to_string();
        let hop1_prefix = format!("{root_prefix}{child_prefix_ext}/");
        let hop1_class = ContextClass::UntrustedWorkerZeroSecret;

        let mut root_caveats = vec![
            Caveat::AllowedTools(root_tools.clone()),
            Caveat::ForbiddenSinks(root_sinks.clone()),
            Caveat::MaxSpendMicroUsd(root_spend),
            Caveat::MaxDelegationDepth(root_depth),
            Caveat::ExpiresAt(root_exp),
            Caveat::TargetPrefix(root_prefix.clone()),
            Caveat::RequireContextClass(root_class),
        ];
        if pin_checksum {
            root_caveats.push(Caveat::RequireAgentChecksum("blake3:pinned".to_string()));
        }

        let root_pk = ed25519_verifying_key_from_seed(&ROOT_SEED_A);
        let hop0_pk = ed25519_verifying_key_from_seed(&HOP0_SEED);
        let hop1_pk = ed25519_verifying_key_from_seed(&HOP1_SEED);

        let root = CapToken::mint(
            MintAuthorityParams {
                token_id: "prop-root".to_string(),
                sub: "did:caplock:acme:prop".to_string(),
                root_seal_id: "seal-prop".to_string(),
                epoch_prefix: 0x1234_5678,
                actor_spiffe_id: spiffe("orch"),
                agent_checksum: "blake3:hop0".to_string(),
                caveats: root_caveats,
                next_key: hop0_pk,
                iat,
                exp: root_exp,
            },
            &ROOT_SEED_A,
        ).expect("mint");

        let mut hop1_caveats = vec![
            Caveat::AllowedTools(hop1_tools.clone()),
            Caveat::ForbiddenSinks(hop1_sinks.clone()),
            Caveat::MaxSpendMicroUsd(hop1_spend),
            Caveat::MaxDelegationDepth(hop1_depth),
            Caveat::ExpiresAt(hop1_exp),
            Caveat::TargetPrefix(hop1_prefix.clone()),
            Caveat::RequireContextClass(hop1_class),
        ];
        if pin_checksum {
            hop1_caveats.push(Caveat::RequireAgentChecksum("blake3:pinned".to_string()));
        }

        let hop1 = root
            .attenuate(
                &HOP0_SEED,
                spiffe("worker"),
                "blake3:hop1",
                hop1_caveats,
                hop1_pk,
            )
            .expect("valid monotonic hop1");

        let eff = hop1.verify_chain(&root_pk).expect("verify_chain");
        let compiled = hop1.verify_and_compile(&root_pk).expect("verify_and_compile");

        prop_assert_eq!(eff.allowed_tools.as_ref(), Some(&hop1_tools));
        let expected_sinks: BTreeSet<String> = root_sinks.union(&hop1_sinks).cloned().collect();
        prop_assert_eq!(&eff.forbidden_sinks, &expected_sinks);
        prop_assert_eq!(eff.max_spend_microusd, Some(hop1_spend));
        prop_assert_eq!(eff.max_delegation_depth, Some(hop1_depth));
        prop_assert_eq!(eff.effective_exp, hop1_exp);
        prop_assert_eq!(eff.target_prefix.as_deref(), Some(hop1_prefix.as_str()));
        prop_assert_eq!(eff.required_context_class, Some(hop1_class));
        prop_assert_eq!(eff.current_depth, 1);
        let expected_chk = if pin_checksum { "blake3:pinned" } else { "blake3:hop1" };
        prop_assert_eq!(eff.active_agent_checksum.as_str(), expected_chk);
        prop_assert_eq!(compiled.active_agent_checksum.as_ref(), expected_chk);
        prop_assert_eq!(compiled.ibct_digest.as_ref(), hop1.ibct_digest());

        // Every widening caveat MUST be rejected by `attenuate()`
        let widening_cases = vec![
            Caveat::AllowedTools(BTreeSet::from(["tool:never_in_root".to_string()])),
            Caveat::MaxSpendMicroUsd(root_spend + 1),
            Caveat::MaxDelegationDepth(root_depth + 1),
            Caveat::ExpiresAt(root_exp + 1),
            Caveat::TargetPrefix("https://api.acme/".to_string()),
        ];
        for bad in widening_cases {
            let res = root.attenuate(&HOP0_SEED, spiffe("bad"), "blake3:bad", vec![bad], [0u8; 32]);
            prop_assert!(matches!(res, Err(TokenError::NonMonotonicAttenuation(_))));
        }
        // Upgrading from Untrusted -> Privileged on hop1 MUST fail
        let upgrade = hop1.attenuate(
            &HOP1_SEED,
            spiffe("bad2"),
            "blake3:bad2",
            vec![Caveat::RequireContextClass(ContextClass::PrivilegedPlannerCleanOnly)],
            [0u8; 32],
        );
        prop_assert!(matches!(upgrade, Err(TokenError::NonMonotonicAttenuation(_))));
        // Overriding pinned agent_checksum MUST fail
        if pin_checksum {
            let override_chk = root.attenuate(
                &HOP0_SEED,
                spiffe("bad3"),
                "blake3:other",
                vec![Caveat::RequireAgentChecksum("blake3:other".to_string())],
                [0u8; 32],
            );
            prop_assert!(matches!(override_chk, Err(TokenError::NonMonotonicAttenuation(_))));
        }
    }

    #[test]
    fn proptest_compiled_raw_header_cache_matches_cold_verify(
        use_allowlist in any::<bool>(),
        tool_mask in 0_u8..8,
        sink_mask in 0_u8..16,
        has_spend in any::<bool>(),
        spend_cap in 0_u64..1000,
        has_prefix in any::<bool>(),
        req_class in prop::option::of(arb_context_class()),
        pin_chk in any::<bool>(),
        add_hop1 in any::<bool>(),
        q_tool_idx in 0_usize..5,
        q_target_idx in 0_usize..5,
        q_spend in 0_u64..1500,
        q_time_offset in -10_i64..120,
        q_chk_match in any::<bool>(),
        q_class in arb_context_class(),
    ) {
        let tools_pool = ["tool:a", "tool:b", "tool:c", "aws:iam:AssumeRole", "shell:exec"];
        let targets_pool = [
            "https://api.acme/v1/ok",
            "https://api.acme/v2/other",
            "aws:iam:role/Admin",
            "shell:exec",
            "db:drop",
        ];
        let sinks_pool = ["aws:iam:*", "shell:exec", "db:drop", "https://api.acme/v2/*"];

        let iat = 1_700_000_000_u64;
        let exp = iat + 100;
        let mut root_caveats = Vec::new();
        if use_allowlist {
            let set: BTreeSet<String> = tools_pool[..3]
                .iter()
                .enumerate()
                .filter(|(i, _)| (tool_mask & (1_u8 << i)) != 0)
                .map(|(_, s)| (*s).to_string())
                .collect();
            root_caveats.push(Caveat::AllowedTools(set));
        }
        let sinks: BTreeSet<String> = sinks_pool
            .iter()
            .enumerate()
            .filter(|(i, _)| (sink_mask & (1_u8 << i)) != 0)
            .map(|(_, s)| (*s).to_string())
            .collect();
        if !sinks.is_empty() {
            root_caveats.push(Caveat::ForbiddenSinks(sinks));
        }
        if has_spend {
            root_caveats.push(Caveat::MaxSpendMicroUsd(spend_cap));
        }
        if has_prefix {
            root_caveats.push(Caveat::TargetPrefix("https://api.acme/v1/".to_string()));
        }
        if let Some(c) = req_class {
            root_caveats.push(Caveat::RequireContextClass(c));
        }
        if pin_chk {
            root_caveats.push(Caveat::RequireAgentChecksum("blake3:pinned".to_string()));
        }

        let root_pk = ed25519_verifying_key_from_seed(&ROOT_SEED_A);
        let hop0_pk = ed25519_verifying_key_from_seed(&HOP0_SEED);
        let root = CapToken::mint(
            MintAuthorityParams {
                token_id: "eq-tok".to_string(),
                sub: "did:caplock:acme:eq".to_string(),
                root_seal_id: "seal-eq".to_string(),
                epoch_prefix: 0xAA55,
                actor_spiffe_id: spiffe("orch"),
                agent_checksum: "blake3:hop0".to_string(),
                caveats: root_caveats,
                next_key: hop0_pk,
                iat,
                exp,
            },
            &ROOT_SEED_A,
        ).expect("mint");

        let tok = if add_hop1 {
            root.attenuate(&HOP0_SEED, spiffe("hop1"), "blake3:hop1", vec![], [0u8; 32])
                .expect("hop1")
        } else {
            root
        };

        let expected_chk = if pin_chk {
            "blake3:pinned"
        } else if add_hop1 {
            "blake3:hop1"
        } else {
            "blake3:hop0"
        };
        let now_unix_sec = if q_time_offset < 0 {
            iat.saturating_sub(q_time_offset.unsigned_abs())
        } else {
            iat.saturating_add(q_time_offset.cast_unsigned())
        };
        let query = AuthorizationQuery {
            tool_name: tools_pool[q_tool_idx],
            target_uri: targets_pool[q_target_idx],
            requested_spend_microusd: q_spend,
            now_unix_sec,
            active_agent_checksum: if q_chk_match { expected_chk } else { "blake3:wrong" },
            active_context_class: q_class,
        };

        let raw = tok.encode_base64url().expect("encode");
        let verifier = CapTokenVerifier::new();

        let cold = tok.verify_and_authorize(&root_pk, &query);
        let c1 = verifier.verify_raw_header(&raw, &root_pk).expect("raw miss");
        let c2 = verifier.verify_raw_header(&raw, &root_pk).expect("raw hit");
        prop_assert!(Arc::ptr_eq(&c1, &c2));
        prop_assert_eq!(c1.ibct_digest.as_ref(), tok.ibct_digest());

        let compiled_res = c2.authorize(&query);
        let struct_miss = verifier.verify_and_authorize(&tok, &root_pk, &query);
        let struct_hit = verifier.verify_and_authorize(&tok, &root_pk, &query);

        match cold {
            Ok(d_cold) => {
                prop_assert_eq!(compiled_res.expect("compiled ok"), d_cold);
                prop_assert_eq!(struct_miss.expect("struct miss ok"), d_cold);
                prop_assert_eq!(struct_hit.expect("struct hit ok"), d_cold);
            }
            Err(TokenError::AgentChecksumMismatch { expected, observed }) => {
                let want = TokenError::AgentChecksumMismatch { expected, observed };
                prop_assert_eq!(compiled_res.unwrap_err(), want.clone());
                prop_assert_eq!(struct_miss.unwrap_err(), want.clone());
                prop_assert_eq!(struct_hit.unwrap_err(), want);
            }
            Err(TokenError::CaveatDenied(_)) => {
                prop_assert!(matches!(compiled_res, Err(TokenError::CaveatDenied(_))));
                prop_assert!(matches!(struct_miss, Err(TokenError::CaveatDenied(_))));
                prop_assert!(matches!(struct_hit, Err(TokenError::CaveatDenied(_))));
            }
            Err(other) => prop_assert!(false, "unexpected cold error: {other:?}"),
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 256,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn proptest_spiffe_uri_never_panics_and_rfc_roundtrips(
        fuzz_raw in "\\PC{0,160}",
        (td, segs) in arb_valid_spiffe_parts(),
    ) {
        // 1. Arbitrary hostile input must never panic and any accepted URI obeys all RFC invariants.
        if let Ok(parsed) = SpiffeId::parse(&fuzz_raw) {
            prop_assert_eq!(parsed.as_str(), fuzz_raw.as_str());
            prop_assert!(parsed.as_str().len() <= MAX_SPIFFE_URI_LEN);
            prop_assert_ne!(parsed.trust_domain(), "");
            prop_assert!(parsed.trust_domain().len() <= MAX_TRUST_DOMAIN_LEN);
            prop_assert_eq!(
                format!("spiffe://{}{}", parsed.trust_domain(), parsed.path()),
                parsed.as_str()
            );
            let json_str = serde_json::to_string(&parsed).expect("serialize spiffe");
            let back: SpiffeId = serde_json::from_str(&json_str).expect("deserialize spiffe");
            prop_assert_eq!(back, parsed);
        }

        // 2. Syntactically valid generated SPIFFE URIs round-trip cleanly.
        let path = if segs.is_empty() {
            String::new()
        } else {
            format!("/{}", segs.join("/"))
        };
        let uri = format!("spiffe://{td}{path}");
        if td.len() <= MAX_TRUST_DOMAIN_LEN && uri.len() <= MAX_SPIFFE_URI_LEN {
            let id = SpiffeId::parse(&uri).expect("valid generated spiffe");
            prop_assert_eq!(id.trust_domain(), td.as_str());
            prop_assert_eq!(id.path(), path.as_str());
            let parsed_segs: Vec<&str> = id.segments().collect();
            let expected_segs: Vec<&str> = segs.iter().map(String::as_str).collect();
            prop_assert_eq!(parsed_segs, expected_segs);
            prop_assert_eq!(id.to_string(), uri);
            let reparsed: SpiffeId = id.as_str().parse().expect("FromStr roundtrip");
            prop_assert_eq!(reparsed, id);
        }
    }

    #[test]
    fn proptest_ebdp_direct_jcs_byte_parity_with_canonicalize_jcs(
        (permit, target_uri, tool_name, canonical_args) in arb_ebdp_permit_and_call(),
    ) {
        // 1. Direct `ebdp_signing_payload` MUST be byte-for-byte identical to `canonicalize_jcs_value`.
        let direct_payload = ebdp_signing_payload(&permit).expect("direct signing payload");
        let mut val = serde_json::to_value(&permit).expect("serde_json::to_value");
        val.as_object_mut().expect("object").remove("sig");
        let ref_jcs = canonicalize_jcs_value(&val).expect("ref jcs");
        let mut expected_payload = Vec::with_capacity(EBDP_DOMAIN_SEP.len() + ref_jcs.len());
        expected_payload.extend_from_slice(EBDP_DOMAIN_SEP);
        expected_payload.extend_from_slice(ref_jcs.as_bytes());
        prop_assert_eq!(direct_payload, expected_payload);

        // 2. Direct `compute_ebdp_call_digest` MUST be identical to `canonicalize_jcs(binding)`.
        let binding = EbdpCallBinding {
            target_uri: &target_uri,
            tool_name: &tool_name,
            canonical_args: &canonical_args,
            agent_checksum: &permit.agent_checksum,
            nonce: &permit.nonce,
            exp: permit.exp,
        };
        let direct_digest = compute_ebdp_call_digest(&binding).expect("direct call digest");
        let ref_binding_jcs = canonicalize_jcs(&binding).expect("ref binding jcs");
        let expected_digest = format!(
            "sha256:{}",
            hex::encode(Sha256::digest(ref_binding_jcs.as_bytes()))
        );
        prop_assert_eq!(direct_digest, expected_digest);
    }

    #[test]
    fn proptest_striped_ebdp_replay_guard_dual_key_linearizability(
        (capacity, ops) in arb_guard_ops(),
    ) {
        let guard = EbdpReplayGuard::with_capacity(capacity);
        let mut oracle_permits: HashMap<String, u64> = HashMap::new();
        let mut oracle_nonces: HashMap<String, u64> = HashMap::new();

        for op in ops {
            if op.do_purge {
                guard.purge_expired(op.now);
                oracle_permits.retain(|_, &mut e| e >= op.now);
                oracle_nonces.retain(|_, &mut e| e >= op.now);
                prop_assert_eq!(guard.active_count(), oracle_permits.len());
            }

            let actual = guard.check_and_consume(&op.permit_id, &op.nonce, op.exp, op.now);
            let expected = if oracle_permits.contains_key(&op.permit_id)
                || oracle_nonces.contains_key(&op.nonce)
            {
                Err(TokenError::EbdpReplayDetected {
                    permit_id: op.permit_id.clone(),
                })
            } else {
                if oracle_permits.len() >= capacity || oracle_nonces.len() >= capacity {
                    oracle_permits.retain(|_, &mut e| e >= op.now);
                    oracle_nonces.retain(|_, &mut e| e >= op.now);
                }
                if oracle_permits.len() >= capacity || oracle_nonces.len() >= capacity {
                    Err(TokenError::ReplayCacheExhausted { capacity })
                } else {
                    oracle_permits.insert(op.permit_id.clone(), op.exp);
                    oracle_nonces.insert(op.nonce.clone(), op.exp);
                    Ok(())
                }
            };

            prop_assert_eq!(actual, expected);
            prop_assert_eq!(guard.active_count(), oracle_permits.len());
            prop_assert_eq!(oracle_permits.len(), oracle_nonces.len());
        }
    }
}

// =========================================================================
// 7 Targeted Unit & High-Concurrency Stress Tests
// =========================================================================

#[test]
fn two_gen_cache_rotation_zero_cliff_and_previous_to_current_promotion() {
    let root_pk = ed25519_verifying_key_from_seed(&ROOT_SEED_A);
    let verifier = CapTokenVerifier::with_capacity(8); // gen_limit = 4

    let headers: Vec<String> = (0..8)
        .map(|i| {
            make_token_with_id(&format!("rot-{i}"), &ROOT_SEED_A, vec![])
                .encode_base64url()
                .expect("encode")
        })
        .collect();

    // Fill current generation to gen_limit = 4: (current=4, previous=0)
    let first_four: Vec<Arc<CompiledCapToken>> = headers[..4]
        .iter()
        .map(|h| verifier.verify_raw_header(h, &root_pk).expect("verify"))
        .collect();
    assert_eq!(verifier.generation_counts(), (4, 0));
    assert_eq!(verifier.cached_chain_count(), 4);

    // 5th distinct header triggers rotation: old current (t0..t3) moves to previous, t4 goes into new current.
    let _t4 = verifier
        .verify_raw_header(&headers[4], &root_pk)
        .expect("t4 triggers rotation");
    assert_eq!(verifier.generation_counts(), (1, 4));
    assert_eq!(verifier.cached_chain_count(), 5);

    // ZERO EVICTION CLIFF: hot token t0 hits `previous` with exact same Arc pointer and promotes into `current`!
    let t0_promoted = verifier
        .verify_raw_header(&headers[0], &root_pk)
        .expect("t0 hit in previous");
    assert!(
        Arc::ptr_eq(&first_four[0], &t0_promoted),
        "t0 must serve directly from previous generation without re-compiling"
    );
    assert_eq!(verifier.generation_counts(), (2, 4));

    // Fill remaining 2 slots of current (t5, t6 -> current=4), then t7 triggers 2nd rotation!
    let _t5 = verifier
        .verify_raw_header(&headers[5], &root_pk)
        .expect("t5");
    let _t6 = verifier
        .verify_raw_header(&headers[6], &root_pk)
        .expect("t6");
    assert_eq!(verifier.generation_counts(), (4, 4));
    assert_eq!(verifier.cached_chain_count(), 8);

    let _t7 = verifier
        .verify_raw_header(&headers[7], &root_pk)
        .expect("t7 triggers 2nd rotation");
    assert_eq!(verifier.generation_counts(), (1, 4));

    // Hot t0 SURVIVED 2nd rotation (it was promoted to previous!) while cold t1 was evicted!
    let t0_after_rot2 = verifier
        .verify_raw_header(&headers[0], &root_pk)
        .expect("t0 still cached");
    assert!(
        Arc::ptr_eq(&first_four[0], &t0_after_rot2),
        "promoted hot token must survive second generation rotation"
    );

    let t1_recompiled = verifier
        .verify_raw_header(&headers[1], &root_pk)
        .expect("t1 re-verified");
    assert!(
        !Arc::ptr_eq(&first_four[1], &t1_recompiled),
        "unpromoted cold token must have been evicted on second rotation"
    );

    // Edge case: capacity = 1 stays strictly bounded at <= 1 without deadlocking.
    let tiny = CapTokenVerifier::with_capacity(1);
    let _ = tiny.verify_raw_header(&headers[0], &root_pk).expect("c0");
    assert_eq!(tiny.cached_chain_count(), 1);
    let _ = tiny.verify_raw_header(&headers[1], &root_pk).expect("c1");
    assert_eq!(tiny.cached_chain_count(), 1);
}

#[test]
fn verify_raw_header_cache_hit_tampered_rejection_and_root_key_isolation() {
    let root_pk_a = ed25519_verifying_key_from_seed(&ROOT_SEED_A);
    let root_pk_b = ed25519_verifying_key_from_seed(&ROOT_SEED_B);
    let verifier = CapTokenVerifier::new();

    let tok = make_token_with_id("raw-iso", &ROOT_SEED_A, vec![])
        .attenuate(
            &HOP0_SEED,
            spiffe("worker"),
            "blake3:hop1",
            vec![Caveat::MaxSpendMicroUsd(5_000_000)],
            [0u8; 32],
        )
        .expect("hop1");
    let raw = tok.encode_base64url().expect("encode");

    // 1. Cache miss then cache hit returns identical Arc pointer
    let c1 = verifier
        .verify_raw_header(&raw, &root_pk_a)
        .expect("cold raw verify");
    let c2 = verifier
        .verify_raw_header(&raw, &root_pk_a)
        .expect("hot raw verify");
    assert!(Arc::ptr_eq(&c1, &c2));
    assert_eq!(verifier.cached_chain_count(), 1);

    // 2. Wrong root verifying key MUST isolate cache key and fail Ed25519 verify_strict
    assert!(matches!(
        verifier.verify_raw_header(&raw, &root_pk_b),
        Err(TokenError::InvalidCapTokenChain(_))
    ));
    assert_eq!(verifier.cached_chain_count(), 1);

    // 3. 1-byte tampered header MUST miss cache and fail without polluting cache
    let mut tampered_bytes = raw.as_bytes().to_vec();
    let mid = tampered_bytes.len() / 2;
    tampered_bytes[mid] = if tampered_bytes[mid] == b'A' {
        b'B'
    } else {
        b'A'
    };
    let tampered = String::from_utf8(tampered_bytes).expect("ascii");
    assert!(matches!(
        verifier.verify_raw_header(&tampered, &root_pk_a),
        Err(TokenError::InvalidCapTokenChain(_))
    ));
    assert_eq!(verifier.cached_chain_count(), 1);

    // 4. Forged widening header (valid Ed25519 sigs, illegal caveat widening) rejected & never cached
    let parent = make_token_with_id("raw-forged", &ROOT_SEED_A, vec![]);
    let forged = forge_widening_hop1(&parent, vec![Caveat::MaxSpendMicroUsd(999_000_000)]);
    let forged_raw = forged.encode_base64url().expect("encode forged");
    assert!(matches!(
        verifier.verify_raw_header(&forged_raw, &root_pk_a),
        Err(TokenError::NonMonotonicAttenuation(_))
    ));
    assert_eq!(verifier.cached_chain_count(), 1);
}

#[test]
fn compiled_captoken_ibct_digest_and_field_parity_across_hops() {
    let root_pk = ed25519_verifying_key_from_seed(&ROOT_SEED_A);
    let hop1_pk = ed25519_verifying_key_from_seed(&HOP1_SEED);
    let hop2_pk = ed25519_verifying_key_from_seed(&HOP2_SEED);
    let verifier = CapTokenVerifier::new();

    let hop0 = make_token_with_id(
        "parity-tok",
        &ROOT_SEED_A,
        vec![Caveat::RequireAgentChecksum(
            "blake3:pinned-all".to_string(),
        )],
    );
    let hop1 = hop0
        .attenuate(
            &HOP0_SEED,
            spiffe("mid-1"),
            "blake3:mid-1",
            vec![
                Caveat::AllowedTools(BTreeSet::from([
                    "tool:read".to_string(),
                    "tool:list".to_string(),
                ])),
                Caveat::ForbiddenSinks(BTreeSet::from(["db:drop".to_string()])),
                Caveat::MaxSpendMicroUsd(4_000_000),
                Caveat::ExpiresAt(1_700_002_500),
                Caveat::TargetPrefix("https://api.acme/v1/".to_string()),
            ],
            hop1_pk,
        )
        .expect("hop1");
    let hop2 = hop1
        .attenuate(
            &HOP1_SEED,
            spiffe("leaf-2"),
            "blake3:leaf-2",
            vec![
                Caveat::AllowedTools(BTreeSet::from(["tool:read".to_string()])),
                Caveat::ForbiddenSinks(BTreeSet::from(["net:egress:*".to_string()])),
                Caveat::MaxSpendMicroUsd(1_000_000),
                Caveat::RequireContextClass(ContextClass::UntrustedWorkerZeroSecret),
            ],
            hop2_pk,
        )
        .expect("hop2");

    for tok in [&hop0, &hop1, &hop2] {
        let raw = tok.encode_base64url().expect("encode");
        let via_raw = verifier.verify_raw_header(&raw, &root_pk).expect("raw");
        let via_compile = tok.verify_and_compile(&root_pk).expect("compile");
        let eff = tok.verify_chain(&root_pk).expect("chain");

        assert_eq!(*via_raw, via_compile);
        assert_eq!(via_raw.ibct_digest.as_ref(), tok.ibct_digest());
        assert_eq!(via_raw.token_id.as_ref(), "parity-tok");
        assert_eq!(via_raw.sub.as_ref(), "did:caplock:acme:alice");
        assert_eq!(via_raw.root_seal_id.as_ref(), "seal-parity-tok");
        assert_eq!(via_raw.epoch_prefix, 0x0194_b8f2_7c41_7e20);
        assert_eq!(via_raw.active_spiffe_id, eff.active_spiffe_id);
        assert_eq!(
            via_raw.active_agent_checksum.as_ref(),
            eff.active_agent_checksum
        );
        assert_eq!(via_raw.effective_exp, eff.effective_exp);
        assert_eq!(via_raw.max_spend_microusd, eff.max_spend_microusd);
        assert_eq!(via_raw.max_delegation_depth, eff.max_delegation_depth);
        assert_eq!(via_raw.current_depth, eff.current_depth);
        assert_eq!(
            via_raw.target_prefix.as_deref(),
            eff.target_prefix.as_deref()
        );
        assert_eq!(via_raw.required_context_class, eff.required_context_class);
    }

    // Verify RequireAgentChecksum override parity through `CapTokenVerifier::verify_and_authorize`
    let q = AuthorizationQuery {
        tool_name: "tool:read",
        target_uri: "https://api.acme/v1/items",
        requested_spend_microusd: 500_000,
        now_unix_sec: 1_700_001_000,
        active_agent_checksum: "blake3:pinned-all",
        active_context_class: ContextClass::UntrustedWorkerZeroSecret,
    };
    let d_cold = hop2.verify_and_authorize(&root_pk, &q).expect("cold");
    let d_hot = verifier
        .verify_and_authorize(&hop2, &root_pk, &q)
        .expect("hot");
    assert_eq!(d_cold, d_hot);
    assert_eq!(d_hot.active_agent_checksum, "blake3:pinned-all");
}

fn run_64_thread_same_permit_race(
    guard: &Arc<EbdpReplayGuard>,
    permit: &Arc<EbdpPermit>,
    args: &Value,
    nonce: &str,
    pdp_pk: [u8; 32],
    exp: u64,
    now: u64,
) {
    let barrier = Arc::new(Barrier::new(64));
    let outcomes: Vec<Result<_, TokenError>> = std::thread::scope(|s| {
        (0..64)
            .map(|_| {
                let start_barrier = Arc::clone(&barrier);
                let replay_guard = Arc::clone(guard);
                let signed_permit = Arc::clone(permit);
                let call_args = args.clone();
                let call_nonce = nonce.to_string();
                s.spawn(move || {
                    start_barrier.wait();
                    let binding = EbdpCallBinding {
                        target_uri: "https://payments.acme.internal/v2/refund",
                        tool_name: "POST /v2/refund",
                        canonical_args: &call_args,
                        agent_checksum: "blake3:agent01",
                        nonce: &call_nonce,
                        exp,
                    };
                    verify_ebdp_permit(
                        &signed_permit,
                        &binding,
                        "blake3:manifest01",
                        &pdp_pk,
                        now,
                        &replay_guard,
                    )
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|h| h.join().expect("thread join"))
            .collect()
    });
    assert_eq!(outcomes.iter().filter(|r| r.is_ok()).count(), 1);
    assert_eq!(
        outcomes
            .iter()
            .filter(|r| matches!(r, Err(TokenError::EbdpReplayDetected { .. })))
            .count(),
        63
    );
}

#[test]
fn ebdp_replay_guard_64_thread_concurrent_replay_race_stress() {
    let pdp_pk = ed25519_verifying_key_from_seed(&PDP_SEED);
    let guard = Arc::new(EbdpReplayGuard::new());
    let exp = 1_700_000_060_u64;
    let now = 1_700_000_010_u64;
    let args = json!({"amount": 4200, "currency": "USD"});
    let nonce = format!("base64url:{}", URL_SAFE_NO_PAD.encode([0x7A_u8; 32]));
    let permit = Arc::new(make_signed_ebdp_with_nonce(
        "p-race-64",
        &nonce,
        &args,
        exp,
        None,
    ));

    // Phase 1: 64 threads race the exact same signed EBDP/v1 permit behind a barrier
    run_64_thread_same_permit_race(&guard, &permit, &args, &nonce, pdp_pk, exp, now);
    assert_eq!(guard.active_count(), 1);

    // Phase 2: 64 threads share the exact same nonce with 64 distinct permit_ids -> exactly 1 wins!
    let barrier2 = Arc::new(Barrier::new(64));
    let phase2: Vec<Result<(), TokenError>> = std::thread::scope(|s| {
        (0..64)
            .map(|tid| {
                let start_barrier = Arc::clone(&barrier2);
                let replay_guard = Arc::clone(&guard);
                s.spawn(move || {
                    start_barrier.wait();
                    replay_guard.check_and_consume(
                        &format!("shared-nonce-pid-{tid}"),
                        "shared-nonce-X",
                        exp,
                        now,
                    )
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|h| h.join().expect("thread join"))
            .collect()
    });
    assert_eq!(phase2.iter().filter(|r| r.is_ok()).count(), 1);
    assert_eq!(
        phase2
            .iter()
            .filter(|r| matches!(r, Err(TokenError::EbdpReplayDetected { .. })))
            .count(),
        63
    );
    assert_eq!(guard.active_count(), 2);

    // Phase 3: 64 threads share the exact same permit_id with 64 distinct nonces -> exactly 1 wins!
    let barrier3 = Arc::new(Barrier::new(64));
    let phase3: Vec<Result<(), TokenError>> = std::thread::scope(|s| {
        (0..64)
            .map(|tid| {
                let start_barrier = Arc::clone(&barrier3);
                let replay_guard = Arc::clone(&guard);
                s.spawn(move || {
                    start_barrier.wait();
                    replay_guard.check_and_consume(
                        "shared-pid-Y",
                        &format!("shared-pid-nonce-{tid}"),
                        exp,
                        now,
                    )
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|h| h.join().expect("thread join"))
            .collect()
    });
    assert_eq!(phase3.iter().filter(|r| r.is_ok()).count(), 1);
    assert_eq!(guard.active_count(), 3);

    // Phase 4: 64 threads concurrently consume 64 * 100 = 6,400 distinct entries + concurrent purges
    let barrier4 = Arc::new(Barrier::new(64));
    std::thread::scope(|s| {
        for tid in 0..64_usize {
            let start_barrier = Arc::clone(&barrier4);
            let replay_guard = Arc::clone(&guard);
            s.spawn(move || {
                start_barrier.wait();
                for j in 0..100_usize {
                    let pid = format!("t{tid}-p{j}");
                    let non = format!("t{tid}-n{j}");
                    replay_guard
                        .check_and_consume(&pid, &non, exp, now)
                        .expect("unique entry accepted");
                    assert!(matches!(
                        replay_guard.check_and_consume(&pid, &non, exp, now),
                        Err(TokenError::EbdpReplayDetected { .. })
                    ));
                    if j == 50 && tid % 16 == 0 {
                        replay_guard.purge_expired(now);
                    }
                }
            });
        }
    });
    assert_eq!(guard.active_count(), 3 + 6_400);
}

#[test]
fn ebdp_replay_guard_64_thread_capacity_exhaustion_and_purge_stress() {
    let guard = Arc::new(EbdpReplayGuard::with_capacity(32));
    let now = 1_700_000_000_u64;
    let exp_wave1 = now + 10;
    let barrier1 = Arc::new(Barrier::new(64));

    let wave1: Vec<Result<(), TokenError>> = std::thread::scope(|s| {
        (0..64_usize)
            .map(|tid| {
                let b = Arc::clone(&barrier1);
                let g = Arc::clone(&guard);
                s.spawn(move || {
                    b.wait();
                    g.check_and_consume(
                        &format!("w1-p-{tid}"),
                        &format!("w1-n-{tid}"),
                        exp_wave1,
                        now,
                    )
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|h| h.join().expect("join"))
            .collect()
    });
    assert_eq!(wave1.iter().filter(|r| r.is_ok()).count(), 32);
    assert_eq!(
        wave1
            .iter()
            .filter(|r| matches!(r, Err(TokenError::ReplayCacheExhausted { capacity: 32 })))
            .count(),
        32
    );
    assert_eq!(guard.active_count(), 32);

    // Advance time past wave-1 expiry: concurrent lazy purge reclaims all 32 slots cleanly.
    let now_wave2 = exp_wave1 + 1;
    let exp_wave2 = now_wave2 + 60;
    let barrier2 = Arc::new(Barrier::new(64));
    let wave2: Vec<Result<(), TokenError>> = std::thread::scope(|s| {
        (0..64_usize)
            .map(|tid| {
                let b = Arc::clone(&barrier2);
                let g = Arc::clone(&guard);
                s.spawn(move || {
                    b.wait();
                    g.check_and_consume(
                        &format!("w2-p-{tid}"),
                        &format!("w2-n-{tid}"),
                        exp_wave2,
                        now_wave2,
                    )
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|h| h.join().expect("join"))
            .collect()
    });
    assert_eq!(wave2.iter().filter(|r| r.is_ok()).count(), 32);
    assert_eq!(
        wave2
            .iter()
            .filter(|r| matches!(r, Err(TokenError::ReplayCacheExhausted { capacity: 32 })))
            .count(),
        32
    );
    assert_eq!(guard.active_count(), 32);
}

#[test]
fn ebdp_stack_sig_and_nonce_boundary_lengths() {
    let pdp_pk = ed25519_verifying_key_from_seed(&PDP_SEED);
    let guard = EbdpReplayGuard::new();
    let exp = 1_700_000_030_u64;
    let now = 1_700_000_010_u64;
    let args = json!({"k": "v", "nested": [1, 2, 3]});

    // Test 16B (min stack), 128B (exact stack boundary: b64 len == 171),
    // 129B (first heap fallback: b64 len == 172), and 256B (large heap fallback).
    for (idx, byte_len) in [16_usize, 128, 129, 256].into_iter().enumerate() {
        let raw_nonce = vec![u8::try_from(0x30 + idx).expect("u8"); byte_len];
        let nonce = format!("base64url:{}", URL_SAFE_NO_PAD.encode(&raw_nonce));
        let declassifier = if idx % 2 == 0 {
            None
        } else {
            Some("jcs-enum-classifier-v1".to_string())
        };
        let permit = make_signed_ebdp_with_nonce(
            &format!("p-len-{byte_len}"),
            &nonce,
            &args,
            exp,
            declassifier,
        );
        let binding = EbdpCallBinding {
            target_uri: "https://payments.acme.internal/v2/refund",
            tool_name: "POST /v2/refund",
            canonical_args: &args,
            agent_checksum: "blake3:agent01",
            nonce: &nonce,
            exp,
        };
        let verified =
            verify_ebdp_permit(&permit, &binding, "blake3:manifest01", &pdp_pk, now, &guard)
                .expect("valid nonce length");
        assert_eq!(verified.permit_id, format!("p-len-{byte_len}"));
    }

    // 15B nonce (< MIN_NONCE_BYTES) rejected cleanly on stack path
    let short_nonce = format!("base64url:{}", URL_SAFE_NO_PAD.encode([0x11_u8; 15]));
    let short_permit = make_signed_ebdp_with_nonce("p-short", &short_nonce, &args, exp, None);
    let short_binding = EbdpCallBinding {
        target_uri: "https://payments.acme.internal/v2/refund",
        tool_name: "POST /v2/refund",
        canonical_args: &args,
        agent_checksum: "blake3:agent01",
        nonce: &short_nonce,
        exp,
    };
    assert!(matches!(
        verify_ebdp_permit(
            &short_permit,
            &short_binding,
            "blake3:manifest01",
            &pdp_pk,
            now,
            &guard,
        ),
        Err(TokenError::InvalidEbdp(_))
    ));

    // Malformed 86-char signature (contains invalid base64url char '*') rejected cleanly on stack path
    let good_nonce = format!("base64url:{}", URL_SAFE_NO_PAD.encode([0x99_u8; 24]));
    let mut bad_sig_permit = make_signed_ebdp_with_nonce("p-badsig", &good_nonce, &args, exp, None);
    bad_sig_permit.sig = format!("ed25519-hsm:base64url:{}*", "A".repeat(85));
    let good_binding = EbdpCallBinding {
        target_uri: "https://payments.acme.internal/v2/refund",
        tool_name: "POST /v2/refund",
        canonical_args: &args,
        agent_checksum: "blake3:agent01",
        nonce: &good_nonce,
        exp,
    };
    assert!(matches!(
        verify_ebdp_permit(
            &bad_sig_permit,
            &good_binding,
            "blake3:manifest01",
            &pdp_pk,
            now,
            &guard,
        ),
        Err(TokenError::InvalidEbdp(_))
    ));
}

#[test]
fn captoken_verifier_concurrent_raw_header_and_rotation_stress() {
    let root_pk = ed25519_verifying_key_from_seed(&ROOT_SEED_A);
    let verifier = Arc::new(CapTokenVerifier::with_capacity(16)); // gen_limit = 8
    let tokens: Arc<Vec<(CapToken, String)>> = Arc::new(
        (0..40)
            .map(|i| {
                let tok = make_token_with_id(&format!("stress-{i}"), &ROOT_SEED_A, vec![]);
                let raw = tok.encode_base64url().expect("encode");
                (tok, raw)
            })
            .collect(),
    );

    let barrier = Arc::new(Barrier::new(16));
    std::thread::scope(|s| {
        for tid in 0..16_usize {
            let b = Arc::clone(&barrier);
            let v = Arc::clone(&verifier);
            let toks = Arc::clone(&tokens);
            s.spawn(move || {
                b.wait();
                let query = AuthorizationQuery {
                    tool_name: "tool:read",
                    target_uri: "https://api.acme/items",
                    requested_spend_microusd: 1_000,
                    now_unix_sec: 1_700_001_000,
                    active_agent_checksum: "blake3:hop0checksum",
                    active_context_class: ContextClass::PrivilegedPlannerCleanOnly,
                };
                for iter in 0..80_usize {
                    // Mix hot working set (0..4) with rotating cold set (4..40)
                    let idx = if iter % 2 == 0 {
                        (tid + iter) % 4
                    } else {
                        4 + ((tid * 7 + iter) % 36)
                    };
                    let (ref tok, ref raw) = toks[idx];
                    let compiled = v
                        .verify_raw_header(raw, &root_pk)
                        .expect("valid raw header");
                    let d1 = compiled.authorize(&query).expect("compiled authorize");
                    let d2 = v
                        .verify_and_authorize(tok, &root_pk, &query)
                        .expect("struct verify_and_authorize");
                    assert_eq!(d1, d2);
                    assert_eq!(compiled.ibct_digest.as_ref(), tok.ibct_digest());

                    if iter % 20 == 0 {
                        assert!(matches!(
                            v.verify_raw_header("!!!invalid-base64url!!!", &root_pk),
                            Err(TokenError::InvalidCapTokenChain(_))
                        ));
                    }
                }
            });
        }
    });

    // Two-generation cache remains bounded after intense concurrent rotations
    let (cur_len, prev_len) = verifier.generation_counts();
    assert!(
        cur_len <= 16 && prev_len <= 16,
        "generations should stay bounded after concurrent rotations: cur={cur_len}, prev={prev_len}"
    );
}

// =========================================================================
// v0.3.0 Additions: 17 Property-Based, Cryptographic, Batch & Stress Tests
// =========================================================================

/// All 5 canonical little-endian `y`-coordinates of the 8-torsion subgroup `E[8]` on Edwards25519.
const E8_TORSION_Y_LE: [[u8; 32]; 5] = [
    [0x00; 32],
    [
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ],
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x05,
    ],
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0x7a,
    ],
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
];

/// Ed25519 subgroup order `L = 2^252 + 27742317777372353535851937790883648493` in little-endian.
const ED25519_ORDER_L_LE: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

fn add_le_32(a: &[u8; 32], b: &[u8; 32]) -> Option<[u8; 32]> {
    let mut out = [0_u8; 32];
    let mut carry = 0_u16;
    for i in 0..32 {
        let sum = u16::from(a[i]) + u16::from(b[i]) + carry;
        out[i] = u8::try_from(sum & 0xFF).expect("low byte");
        carry = sum >> 8;
    }
    if carry == 0 {
        Some(out)
    } else {
        None
    }
}

fn mint_token_with_sets(
    id: &str,
    allowed: Option<BTreeSet<String>>,
    forbidden: BTreeSet<String>,
) -> CapToken {
    let hop0_pk = ed25519_verifying_key_from_seed(&HOP0_SEED);
    let mut caveats = Vec::new();
    if let Some(tools) = allowed {
        caveats.push(Caveat::AllowedTools(tools));
    }
    if !forbidden.is_empty() {
        caveats.push(Caveat::ForbiddenSinks(forbidden));
    }
    caveats.push(Caveat::MaxDelegationDepth(12));
    CapToken::mint(
        MintAuthorityParams {
            token_id: id.to_string(),
            sub: "did:caplock:acme:v03".to_string(),
            root_seal_id: format!("seal-{id}"),
            epoch_prefix: 0x0194_b8f2_7c41_7e20,
            actor_spiffe_id: spiffe("orchestrator"),
            agent_checksum: "blake3:hop0checksum".to_string(),
            caveats,
            next_key: hop0_pk,
            iat: 1_700_000_000,
            exp: 1_700_003_600,
        },
        &ROOT_SEED_A,
    )
    .expect("mint token")
}

fn make_batch_permit(idx: usize, exp: u64, args: &Value) -> (EbdpPermit, String) {
    let nonce_hash = blake3::hash(format!("v03-batch-nonce-{idx}").as_bytes());
    let nonce = format!(
        "base64url:{}",
        URL_SAFE_NO_PAD.encode(nonce_hash.as_bytes())
    );
    let permit = make_signed_ebdp_with_nonce(&format!("v03-pid-{idx}"), &nonce, args, exp, None);
    (permit, nonce)
}

#[derive(Debug, Clone)]
enum ReplayOracleAction {
    Single {
        pid_idx: u8,
        nonce_idx: u8,
        exp: u64,
        now: u64,
    },
    Batch {
        entries: Vec<(u8, u8, u64)>,
        now: u64,
    },
    Purge {
        now: u64,
    },
}

fn arb_replay_oracle_actions() -> impl Strategy<Value = (usize, Vec<ReplayOracleAction>)> {
    let cap = 1_usize..=14;
    let action = prop_oneof![
        (0_u8..18, 0_u8..18, 1_000_u64..1_016, 1_000_u64..1_020).prop_map(
            |(pid_idx, nonce_idx, exp, now)| ReplayOracleAction::Single {
                pid_idx,
                nonce_idx,
                exp,
                now,
            }
        ),
        (
            prop::collection::vec((0_u8..18, 0_u8..18, 1_000_u64..1_016), 0..=6),
            1_000_u64..1_020,
        )
            .prop_map(|(entries, now)| ReplayOracleAction::Batch { entries, now }),
        (1_000_u64..1_020).prop_map(|now| ReplayOracleAction::Purge { now }),
    ];
    (cap, prop::collection::vec(action, 1..40))
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn proptest_compiled_string_set_and_l1_cache_parity_across_boundaries(
        use_allow in any::<bool>(),
        allow_count in prop_oneof![Just(0_usize), Just(1), Just(2), Just(7), Just(8), Just(9), Just(16), Just(32)],
        forbid_exact_count in prop_oneof![Just(0_usize), Just(1), Just(7), Just(8), Just(9), Just(24)],
        forbid_prefix_count in 0_usize..=4,
        query_tool_idx in 0_usize..40,
        query_target_idx in 0_usize..40,
    ) {
        let root_pk = ed25519_verifying_key_from_seed(&ROOT_SEED_A);
        let allowed_set: Option<BTreeSet<String>> = if use_allow {
            Some((0..allow_count).map(|i| format!("tool:item:{i:02}")).collect())
        } else {
            None
        };
        let mut forbidden_set = BTreeSet::new();
        let mut oracle_exact = HashSet::new();
        let mut oracle_prefixes = Vec::new();
        for i in 0..forbid_exact_count {
            let s = format!("sink:exact:{i:02}");
            oracle_exact.insert(s.clone());
            forbidden_set.insert(s);
        }
        for i in 0..forbid_prefix_count {
            let p = format!("sink:pref:{i:02}:");
            oracle_prefixes.push(p.clone());
            forbidden_set.insert(format!("{p}*"));
        }

        let tok = mint_token_with_sets("css-prop", allowed_set.clone(), forbidden_set);
        let raw = tok.encode_base64url().expect("encode");
        let verifier = CapTokenVerifier::new();

        // Miss -> populate L1 -> hit L1
        let c1 = verifier.verify_raw_header(&raw, &root_pk).expect("cold");
        let c2 = verifier.verify_raw_header(&raw, &root_pk).expect("l1 hit");
        prop_assert!(Arc::ptr_eq(&c1, &c2));

        let tool_name = if query_tool_idx < 36 {
            format!("tool:item:{query_tool_idx:02}")
        } else {
            format!("sink:exact:{:02}", query_tool_idx - 36)
        };
        let target_uri = if query_target_idx < 30 {
            format!("sink:exact:{query_target_idx:02}")
        } else {
            format!("sink:pref:{:02}:sub/resource", (query_target_idx - 30) % 5)
        };

        let oracle_target_forbidden = oracle_exact.contains(target_uri.as_str())
            || oracle_prefixes.iter().any(|p| target_uri.starts_with(p.as_str()));
        prop_assert_eq!(c2.is_target_forbidden(&target_uri), oracle_target_forbidden);

        let query = AuthorizationQuery {
            tool_name: &tool_name,
            target_uri: &target_uri,
            requested_spend_microusd: 0,
            now_unix_sec: 1_700_001_000,
            active_agent_checksum: "blake3:hop0checksum",
            active_context_class: ContextClass::PrivilegedPlannerCleanOnly,
        };
        let oracle_allowed = allowed_set.as_ref().is_none_or(|s| s.contains(&tool_name));
        let oracle_tool_forbidden = oracle_exact.contains(tool_name.as_str())
            || oracle_prefixes.iter().any(|p| tool_name.starts_with(p.as_str()));
        let expected_ok = oracle_allowed && !oracle_tool_forbidden && !oracle_target_forbidden;
        prop_assert_eq!(c2.authorize(&query).is_ok(), expected_ok);
        prop_assert_eq!(
            tok.verify_and_authorize(&root_pk, &query).is_ok(),
            expected_ok
        );
    }

    #[test]
    fn proptest_four_lane_raw_header_hash_avalanche_and_l1_isolation(
        pad_len in 0_usize..128,
        flip_pos_pct in 0_usize..100,
    ) {
        let root_pk_a = ed25519_verifying_key_from_seed(&ROOT_SEED_A);
        let root_pk_b = ed25519_verifying_key_from_seed(&ROOT_SEED_B);
        let verifier_1 = CapTokenVerifier::new();
        let verifier_2 = CapTokenVerifier::new();

        // Vary token_id length to exercise every 32-byte and 8-byte remainder length (`0..31` mod 32).
        let id = format!("tok-{}", "x".repeat(pad_len));
        let tok = make_token_with_id(&id, &ROOT_SEED_A, vec![]);
        let raw = tok.encode_base64url().expect("encode");

        let a1 = verifier_1.verify_raw_header(&raw, &root_pk_a).expect("v1 cold");
        let a2 = verifier_1.verify_raw_header(&raw, &root_pk_a).expect("v1 l1");
        let b1 = verifier_2.verify_raw_header(&raw, &root_pk_a).expect("v2 cold");
        prop_assert!(Arc::ptr_eq(&a1, &a2));
        prop_assert_eq!(a1.as_ref(), b1.as_ref());

        // Wrong root_verifying_key MUST miss both L1 and DashMap and fail verification.
        prop_assert!(matches!(
            verifier_1.verify_raw_header(&raw, &root_pk_b),
            Err(TokenError::InvalidCapTokenChain(_))
        ));

        // 1-byte mutation at arbitrary position MUST miss L1 and fail verification.
        let mut mutated = raw.as_bytes().to_vec();
        let idx = (flip_pos_pct * mutated.len()) / 100;
        let idx = idx.min(mutated.len().saturating_sub(1));
        mutated[idx] = if mutated[idx] == b'A' { b'B' } else { b'A' };
        let mutated_str = String::from_utf8(mutated).expect("ascii");
        prop_assert!(matches!(
            verifier_1.verify_raw_header(&mutated_str, &root_pk_a),
            Err(TokenError::InvalidCapTokenChain(_))
        ));
    }

    #[test]
    fn proptest_multi_hop_captoken_batch_verify_parity_and_tamper_detection(
        hop_count in 0_usize..=10,
        tamper_hop in 0_usize..=10,
        flip_byte in 0_usize..64,
        flip_bit in 0_u8..8,
    ) {
        let root_pk = ed25519_verifying_key_from_seed(&ROOT_SEED_A);
        let mut tok = mint_token_with_sets(
            "multi-hop-prop",
            Some(BTreeSet::from(["tool:read".to_string()])),
            BTreeSet::new(),
        );
        let mut cur_seed = HOP0_SEED;
        for hop in 1..=hop_count {
            let mut next_seed = [0_u8; 32];
            next_seed[0] = u8::try_from(hop).expect("hop fits u8");
            next_seed[1] = 0x7E;
            let next_pk = ed25519_verifying_key_from_seed(&next_seed);
            tok = tok
                .attenuate(
                    &cur_seed,
                    spiffe(&format!("hop-{hop}")),
                    format!("blake3:hop-{hop}"),
                    vec![],
                    next_pk,
                )
                .expect("valid hop");
            cur_seed = next_seed;
        }

        let tip_chk = if hop_count == 0 {
            "blake3:hop0checksum".to_string()
        } else {
            format!("blake3:hop-{hop_count}")
        };
        let query = AuthorizationQuery {
            tool_name: "tool:read",
            target_uri: "https://api.acme/resource",
            requested_spend_microusd: 0,
            now_unix_sec: 1_700_001_000,
            active_agent_checksum: &tip_chk,
            active_context_class: ContextClass::PrivilegedPlannerCleanOnly,
        };

        let compiled = tok.verify_and_compile(&root_pk).expect("valid compile");
        let dec = tok.verify_and_authorize(&root_pk, &query).expect("valid auth");
        prop_assert_eq!(dec.current_depth, u32::try_from(hop_count).expect("fits"));
        prop_assert_eq!(compiled.ibct_digest.as_ref(), tok.ibct_digest());

        // Flip 1 random bit in a chosen block's signature -> MUST fail batch verification!
        let mut bad = tok.clone();
        let target = tamper_hop % (hop_count + 1);
        let mask = 1_u8 << flip_bit;
        if target == 0 {
            bad.authority.sig[flip_byte] ^= mask;
        } else {
            bad.blocks[target - 1].sig[flip_byte] ^= mask;
        }
        prop_assert!(matches!(
            bad.verify_chain(&root_pk),
            Err(TokenError::InvalidCapTokenChain(_))
        ));
        prop_assert!(matches!(
            bad.verify_and_compile(&root_pk),
            Err(TokenError::InvalidCapTokenChain(_))
        ));
    }

    #[test]
    fn proptest_verify_ed25519_batch_strict_valid_and_random_bit_flip(
        batch_len in 0_usize..=32,
        seed_base in 1_u8..200,
        flip_slot in 0_usize..32,
        flip_byte in 0_usize..64,
        flip_bit in 0_u8..8,
    ) {
        let mut keys = Vec::with_capacity(batch_len);
        let mut payloads = Vec::with_capacity(batch_len);
        for i in 0..batch_len {
            let mut seed = [seed_base; 32];
            seed[0] = seed[0].wrapping_add(u8::try_from(i).expect("i fits"));
            seed[31] = u8::try_from(i.wrapping_mul(17) & 0xFF).expect("byte");
            keys.push(SigningKey::from_bytes(&seed));
            payloads.push(format!("caplock-strict-batch-msg-{seed_base}-{i}").into_bytes());
        }
        let msgs: Vec<&[u8]> = payloads.iter().map(Vec::as_slice).collect();
        let sigs: Vec<Signature> = keys
            .iter()
            .zip(msgs.iter())
            .map(|(sk, m)| sk.sign(m))
            .collect();
        let vks: Vec<VerifyingKey> = keys.iter().map(SigningKey::verifying_key).collect();

        prop_assert_eq!(verify_ed25519_batch_strict(&msgs, &sigs, &vks), Ok(()));

        if batch_len > 0 {
            let bad_idx = flip_slot % batch_len;
            let mut bad_sigs = sigs.clone();
            let mut raw = bad_sigs[bad_idx].to_bytes();
            raw[flip_byte] ^= 1_u8 << flip_bit;
            bad_sigs[bad_idx] = Signature::from_bytes(&raw);
            prop_assert_eq!(
                verify_ed25519_batch_strict(&msgs, &bad_sigs, &vks),
                Err(bad_idx)
            );

            // If >= 2 entries, corrupting both index `i < j` must deterministically report `Err(i)`.
            if batch_len >= 2 {
                let second_idx = (bad_idx + 1) % batch_len;
                let mut raw2 = bad_sigs[second_idx].to_bytes();
                raw2[0] ^= 0x01;
                bad_sigs[second_idx] = Signature::from_bytes(&raw2);
                prop_assert_eq!(
                    verify_ed25519_batch_strict(&msgs, &bad_sigs, &vks),
                    Err(bad_idx.min(second_idx))
                );
            }
        }
    }

    #[test]
    fn proptest_ebdp_call_digest_raw_zero_alloc_and_stack_payload_overflow_parity(
        (mut permit, target_uri, tool_name, canonical_args) in arb_ebdp_permit_and_call(),
        force_heap_overflow in any::<bool>(),
    ) {
        if force_heap_overflow {
            // Force total payload > 1,024 bytes to exercise the `EbdpPayloadBuf` heap spill path!
            permit.taint_state.declassifier_id = Some("d".repeat(1_200));
        }
        let binding = EbdpCallBinding {
            target_uri: &target_uri,
            tool_name: &tool_name,
            canonical_args: &canonical_args,
            agent_checksum: &permit.agent_checksum,
            nonce: &permit.nonce,
            exp: permit.exp,
        };
        let raw_digest = compute_ebdp_call_digest_raw(&binding).expect("raw digest");
        let str_digest = compute_ebdp_call_digest(&binding).expect("str digest");
        prop_assert_eq!(format!("sha256:{}", hex::encode(raw_digest)), str_digest);

        // Verify `ebdp_signing_payload` matches `canonicalize_jcs_value` both <= 1024B and > 1024B.
        let payload = ebdp_signing_payload(&permit).expect("payload");
        let mut val = serde_json::to_value(&permit).expect("to_value");
        val.as_object_mut().expect("object").remove("sig");
        let ref_jcs = canonicalize_jcs_value(&val).expect("ref jcs");
        let mut expected = Vec::with_capacity(EBDP_DOMAIN_SEP.len() + ref_jcs.len());
        expected.extend_from_slice(EBDP_DOMAIN_SEP);
        expected.extend_from_slice(ref_jcs.as_bytes());
        prop_assert_eq!(payload, expected);
    }

    #[test]
    fn proptest_replay_stripe_batch_and_single_linearizability_oracle(
        (capacity, actions) in arb_replay_oracle_actions(),
    ) {
        let pdp_pk = ed25519_verifying_key_from_seed(&PDP_SEED);
        let guard = EbdpReplayGuard::with_capacity(capacity);
        let mut oracle_permits: HashMap<String, u64> = HashMap::new();
        let mut oracle_nonces: HashMap<String, u64> = HashMap::new();
        let args = json!({"op": "oracle"});

        for action in actions {
            match action {
                ReplayOracleAction::Purge { now } => {
                    guard.purge_expired(now);
                    oracle_permits.retain(|_, &mut e| e >= now);
                    oracle_nonces.retain(|_, &mut e| e >= now);
                    prop_assert_eq!(guard.active_count(), oracle_permits.len());
                }
                ReplayOracleAction::Single {
                    pid_idx,
                    nonce_idx,
                    exp,
                    now,
                } => {
                    let pid = format!("or-p-{pid_idx}");
                    let nonce = format!(
                        "base64url:{}",
                        URL_SAFE_NO_PAD.encode(blake3::hash(&[nonce_idx; 8]).as_bytes())
                    );
                    let actual = guard.check_and_consume(&pid, &nonce, exp, now);
                    let expected = if oracle_permits.contains_key(&pid)
                        || oracle_nonces.contains_key(&nonce)
                    {
                        Err(TokenError::EbdpReplayDetected { permit_id: pid })
                    } else {
                        if oracle_permits.len() >= capacity {
                            oracle_permits.retain(|_, &mut e| e >= now);
                            oracle_nonces.retain(|_, &mut e| e >= now);
                        }
                        if oracle_permits.len() >= capacity {
                            Err(TokenError::ReplayCacheExhausted { capacity })
                        } else {
                            oracle_permits.insert(pid, exp);
                            oracle_nonces.insert(nonce, exp);
                            Ok(())
                        }
                    };
                    prop_assert_eq!(actual, expected);
                    prop_assert_eq!(guard.active_count(), oracle_permits.len());
                }
                ReplayOracleAction::Batch { entries, now } => {
                    // Build valid unexpired permits for the batch (`exp >= now`).
                    let mut owned: Vec<(EbdpPermit, String, u64)> = Vec::with_capacity(entries.len());
                    for (pid_idx, nonce_idx, raw_exp) in entries {
                        let exp = raw_exp.max(now);
                        let pid = format!("or-p-{pid_idx}");
                        let nonce = format!(
                            "base64url:{}",
                            URL_SAFE_NO_PAD.encode(blake3::hash(&[nonce_idx; 8]).as_bytes())
                        );
                        let p = make_signed_ebdp_with_nonce(&pid, &nonce, &args, exp, None);
                        owned.push((p, nonce, exp));
                    }
                    let bindings: Vec<EbdpCallBinding<'_>> = owned
                        .iter()
                        .map(|(_, nonce, exp)| EbdpCallBinding {
                            target_uri: "https://payments.acme.internal/v2/refund",
                            tool_name: "POST /v2/refund",
                            canonical_args: &args,
                            agent_checksum: "blake3:agent01",
                            nonce: nonce.as_str(),
                            exp: *exp,
                        })
                        .collect();
                    let batch_refs: Vec<(&EbdpPermit, &EbdpCallBinding<'_>, &str)> = owned
                        .iter()
                        .zip(bindings.iter())
                        .map(|((p, _, _), b)| (p, b, "blake3:manifest01"))
                        .collect();

                    let actual = verify_ebdp_batch(&batch_refs, &pdp_pk, now, &guard);

                    // Reference atomic oracle matching `verify_ebdp_batch` semantics:
                    // 1. Intra-batch duplicate check first.
                    let mut intra_p = HashSet::new();
                    let mut intra_n = HashSet::new();
                    let mut expected_err: Option<(usize, TokenError)> = None;
                    for (idx, (p, n, _)) in owned.iter().enumerate() {
                        if !intra_p.insert(p.permit_id.as_str()) || !intra_n.insert(n.as_str()) {
                            expected_err = Some((
                                idx,
                                TokenError::EbdpReplayDetected {
                                    permit_id: p.permit_id.clone(),
                                },
                            ));
                            break;
                        }
                    }
                    // 2. Existing replay guard collision check.
                    if expected_err.is_none() {
                        for (idx, (p, n, _)) in owned.iter().enumerate() {
                            if oracle_permits.contains_key(&p.permit_id)
                                || oracle_nonces.contains_key(n)
                            {
                                expected_err = Some((
                                    idx,
                                    TokenError::EbdpReplayDetected {
                                        permit_id: p.permit_id.clone(),
                                    },
                                ));
                                break;
                            }
                        }
                    }
                    // 3. Capacity check (with lazy purge if `len + batch > capacity`).
                    if expected_err.is_none() && !owned.is_empty() {
                        if oracle_permits.len() + owned.len() > capacity {
                            oracle_permits.retain(|_, &mut e| e >= now);
                            oracle_nonces.retain(|_, &mut e| e >= now);
                        }
                        if oracle_permits.len() + owned.len() > capacity {
                            let fail_idx = capacity
                                .saturating_sub(oracle_permits.len())
                                .min(owned.len().saturating_sub(1));
                            expected_err = Some((
                                fail_idx,
                                TokenError::ReplayCacheExhausted { capacity },
                            ));
                        } else {
                            for (p, n, exp) in &owned {
                                oracle_permits.insert(p.permit_id.clone(), *exp);
                                oracle_nonces.insert(n.clone(), *exp);
                            }
                        }
                    }

                    if let Some(want) = expected_err {
                        prop_assert_eq!(actual.unwrap_err(), want);
                    } else {
                        prop_assert_eq!(actual.expect("batch ok").len(), owned.len());
                    }
                    prop_assert_eq!(guard.active_count(), oracle_permits.len());
                    prop_assert_eq!(oracle_permits.len(), oracle_nonces.len());
                }
            }
        }
    }
}

#[test]
fn compiled_string_set_exact_boundary_sizes_zero_one_eight_nine_thirty_two() {
    let root_pk = ed25519_verifying_key_from_seed(&ROOT_SEED_A);
    let verifier = CapTokenVerifier::new();

    // Unconstrained allowlist (`None`) allows any non-forbidden tool, while empty allowlist
    // (`Some(Empty)`) denies every tool!
    let unconstrained = mint_token_with_sets("css-none", None, BTreeSet::new());
    let c_none = verifier
        .verify_raw_header(&unconstrained.encode_base64url().expect("enc"), &root_pk)
        .expect("compile");
    let base_q = AuthorizationQuery {
        tool_name: "tool:anything",
        target_uri: "https://api.acme/ok",
        requested_spend_microusd: 0,
        now_unix_sec: 1_700_001_000,
        active_agent_checksum: "blake3:hop0checksum",
        active_context_class: ContextClass::PrivilegedPlannerCleanOnly,
    };
    assert!(c_none.authorize(&base_q).is_ok());
    assert!(!c_none.is_target_forbidden("https://api.acme/ok"));

    for size in [0_usize, 1, 8, 9, 32] {
        let allowed: BTreeSet<String> = (0..size).map(|i| format!("allow:{i:02}")).collect();
        let mut forbidden: BTreeSet<String> = (0..size).map(|i| format!("forbid:{i:02}")).collect();
        forbidden.insert("wild:pref:*".to_string());

        let tok = mint_token_with_sets(&format!("css-{size}"), Some(allowed), forbidden);
        let raw = tok.encode_base64url().expect("enc");
        let via_raw = verifier.verify_raw_header(&raw, &root_pk).expect("raw");
        let via_compile = tok.verify_and_compile(&root_pk).expect("compile");
        assert_eq!(*via_raw, via_compile);
        assert!(via_raw.is_target_forbidden("wild:pref:secret"));
        assert!(!via_raw.is_target_forbidden("https://safe.example/ok"));

        if size == 0 {
            let q = AuthorizationQuery {
                tool_name: "allow:00",
                ..base_q.clone()
            };
            assert!(matches!(
                via_raw.authorize(&q),
                Err(TokenError::CaveatDenied(_))
            ));
        } else {
            for i in 0..size {
                let good_tool = format!("allow:{i:02}");
                let bad_target = format!("forbid:{i:02}");
                assert!(via_raw.is_target_forbidden(&bad_target));
                let ok_q = AuthorizationQuery {
                    tool_name: &good_tool,
                    target_uri: "https://safe.example/ok",
                    ..base_q.clone()
                };
                assert!(via_raw.authorize(&ok_q).is_ok());

                let denied_q = AuthorizationQuery {
                    tool_name: &good_tool,
                    target_uri: &bad_target,
                    ..base_q.clone()
                };
                assert!(matches!(
                    via_raw.authorize(&denied_q),
                    Err(TokenError::CaveatDenied(_))
                ));
            }
            let absent_q = AuthorizationQuery {
                tool_name: "allow:99",
                target_uri: "https://safe.example/ok",
                ..base_q.clone()
            };
            assert!(matches!(
                via_raw.authorize(&absent_q),
                Err(TokenError::CaveatDenied(_))
            ));
        }
    }
}

#[test]
fn l1_cache_overflow_32_tokens_preserves_dashmap_arc_identity() {
    let root_pk = ed25519_verifying_key_from_seed(&ROOT_SEED_A);
    let verifier = CapTokenVerifier::with_capacity(128);

    // 32 distinct tokens overflow the 16-slot L1 cache while remaining inside the 2-gen DashMap.
    let raw_tokens: Vec<String> = (0..32_usize)
        .map(|i| {
            make_token_with_id(&format!("l1-ovf-{i:02}"), &ROOT_SEED_A, vec![])
                .encode_base64url()
                .expect("enc")
        })
        .collect();

    let first_arcs: Vec<Arc<CompiledCapToken>> = raw_tokens
        .iter()
        .map(|raw| verifier.verify_raw_header(raw, &root_pk).expect("first"))
        .collect();

    // Every single token MUST hit either L1 or DashMap with the exact same Arc pointer.
    for (raw, expected_arc) in raw_tokens.iter().zip(first_arcs.iter()) {
        let hit1 = verifier.verify_raw_header(raw, &root_pk).expect("hit1");
        let hit2 = verifier.verify_raw_header(raw, &root_pk).expect("hit2");
        assert!(Arc::ptr_eq(expected_arc, &hit1));
        assert!(Arc::ptr_eq(expected_arc, &hit2));
    }
}

#[test]
fn verify_ed25519_batch_strict_rejects_small_order_r_small_order_a_non_canonical_y_and_s() {
    let keys: Vec<SigningKey> = (1_u8..=6)
        .map(|seed| SigningKey::from_bytes(&[seed; 32]))
        .collect();
    let payloads: Vec<Vec<u8>> = (0..6)
        .map(|i| format!("strict-edge-msg-{i}").into_bytes())
        .collect();
    let msgs: Vec<&[u8]> = payloads.iter().map(Vec::as_slice).collect();
    let sigs: Vec<Signature> = keys
        .iter()
        .zip(msgs.iter())
        .map(|(sk, m)| sk.sign(m))
        .collect();
    let vks: Vec<VerifyingKey> = keys.iter().map(SigningKey::verifying_key).collect();

    // 1. All 10 small-order E[8] encodings (both sign bits) rejected in R and in A.
    for base_y in &E8_TORSION_Y_LE {
        for sign_bit in [0x00_u8, 0x80_u8] {
            let mut pt = *base_y;
            pt[31] |= sign_bit;

            let mut bad_sigs = sigs.clone();
            let mut raw = bad_sigs[2].to_bytes();
            raw[..32].copy_from_slice(&pt);
            bad_sigs[2] = Signature::from_bytes(&raw);
            assert_eq!(verify_ed25519_batch_strict(&msgs, &bad_sigs, &vks), Err(2));

            let weak_vk = VerifyingKey::from_bytes(&pt).expect("torsion vk bytes");
            let mut bad_vks = vks.clone();
            bad_vks[4] = weak_vk;
            assert_eq!(verify_ed25519_batch_strict(&msgs, &sigs, &bad_vks), Err(4));
        }
    }

    // 2. Non-canonical y >= 2^255 - 19 rejected in R (and in A whenever dalek parses it).
    for low_byte in 0xED_u8..=0xFF_u8 {
        for sign_bit in [0x00_u8, 0x80_u8] {
            let mut non_canon_y = [0xFF_u8; 32];
            non_canon_y[0] = low_byte;
            non_canon_y[31] = 0x7F | sign_bit;

            let mut bad_sigs = sigs.clone();
            let mut raw = bad_sigs[3].to_bytes();
            raw[..32].copy_from_slice(&non_canon_y);
            bad_sigs[3] = Signature::from_bytes(&raw);
            assert_eq!(verify_ed25519_batch_strict(&msgs, &bad_sigs, &vks), Err(3));

            if let Ok(non_canon_vk) = VerifyingKey::from_bytes(&non_canon_y) {
                let mut bad_vks = vks.clone();
                bad_vks[5] = non_canon_vk;
                assert_eq!(verify_ed25519_batch_strict(&msgs, &sigs, &bad_vks), Err(5));
            }
        }
    }

    // 3. Non-canonical s >= L (both exact `s = L` and malleated `s + L`) rejected deterministically!
    let mut bad_s_l = sigs.clone();
    let mut raw_l = bad_s_l[1].to_bytes();
    raw_l[32..64].copy_from_slice(&ED25519_ORDER_L_LE);
    bad_s_l[1] = Signature::from_bytes(&raw_l);
    assert_eq!(verify_ed25519_batch_strict(&msgs, &bad_s_l, &vks), Err(1));

    // Malleated `(R, s + L)` on a valid signature MUST be rejected!
    let mut malleated_tested = false;
    for idx in 0..sigs.len() {
        let mut raw = sigs[idx].to_bytes();
        let mut s_bytes = [0_u8; 32];
        s_bytes.copy_from_slice(&raw[32..64]);
        if let Some(s_plus_l) = add_le_32(&s_bytes, &ED25519_ORDER_L_LE) {
            raw[32..64].copy_from_slice(&s_plus_l);
            let mut mall_sigs = sigs.clone();
            mall_sigs[idx] = Signature::from_bytes(&raw);
            assert_eq!(
                verify_ed25519_batch_strict(&msgs, &mall_sigs, &vks),
                Err(idx)
            );
            malleated_tested = true;
            break;
        }
    }
    assert!(
        malleated_tested,
        "expected at least one signature with s + L < 2^256"
    );

    // 4. Mixed batch: index 1 has 1-bit flip AND index 4 has small-order R -> MUST report Err(1).
    let mut mixed = sigs;
    let mut r1 = mixed[1].to_bytes();
    r1[40] ^= 0x01;
    mixed[1] = Signature::from_bytes(&r1);
    let mut r4 = mixed[4].to_bytes();
    r4[..32].copy_from_slice(&E8_TORSION_Y_LE[1]);
    mixed[4] = Signature::from_bytes(&r4);
    assert_eq!(verify_ed25519_batch_strict(&msgs, &mixed, &vks), Err(1));
}

#[test]
fn verify_ed25519_batch_strict_mismatched_lengths_and_singleton_edge_cases() {
    let sk = SigningKey::from_bytes(&[0x42; 32]);
    let vk = sk.verifying_key();
    let msg: &[u8] = b"singleton-msg";
    let sig = sk.sign(msg);

    // Empty slice -> Ok(())
    assert_eq!(verify_ed25519_batch_strict(&[], &[], &[]), Ok(()));

    // Singleton valid -> Ok(()); singleton tampered -> Err(0)
    assert_eq!(verify_ed25519_batch_strict(&[msg], &[sig], &[vk]), Ok(()));
    let mut bad_raw = sig.to_bytes();
    bad_raw[0] ^= 0x01;
    assert_eq!(
        verify_ed25519_batch_strict(&[msg], &[Signature::from_bytes(&bad_raw)], &[vk]),
        Err(0)
    );

    // Mismatched slice lengths -> Err(0)
    assert_eq!(
        verify_ed25519_batch_strict(&[msg, msg], &[sig], &[vk, vk]),
        Err(0)
    );
    assert_eq!(
        verify_ed25519_batch_strict(&[msg], &[sig, sig], &[vk]),
        Err(0)
    );
    assert_eq!(
        verify_ed25519_batch_strict(&[msg], &[sig], &[vk, vk]),
        Err(0)
    );
    assert_eq!(verify_ed25519_batch_strict(&[], &[sig], &[]), Err(0));
}

#[test]
fn ebdp_call_digest_rejects_uppercase_wrong_len_and_missing_prefix_without_consuming() {
    let pdp_pk = ed25519_verifying_key_from_seed(&PDP_SEED);
    let guard = EbdpReplayGuard::new();
    let exp = 1_700_000_060_u64;
    let now = 1_700_000_010_u64;
    let args = json!({"amount": 100});
    let (base_permit, nonce) = make_batch_permit(900, exp, &args);
    let binding = EbdpCallBinding {
        target_uri: "https://payments.acme.internal/v2/refund",
        tool_name: "POST /v2/refund",
        canonical_args: &args,
        agent_checksum: "blake3:agent01",
        nonce: &nonce,
        exp,
    };

    let hex_part = base_permit
        .call_digest
        .strip_prefix("sha256:")
        .expect("sha256 prefix");
    let bad_digests = [
        format!("sha256:{}", hex_part.to_uppercase()),
        format!("sha256:{}", &hex_part[..63]),
        format!("sha256:{hex_part}0"),
        hex_part.to_string(),
        format!("blake3:{hex_part}"),
        format!("sha256:g{}", &hex_part[1..]),
    ];

    for bad_digest in &bad_digests {
        let mut p = base_permit.clone();
        p.call_digest = bad_digest.clone();
        p.sig.clear();
        sign_ebdp_permit(&mut p, &PDP_SEED).expect("re-sign");

        assert_eq!(
            verify_ebdp_permit(&p, &binding, "blake3:manifest01", &pdp_pk, now, &guard),
            Err(TokenError::EbdpParameterSubstitution),
            "single verify must reject malformed call_digest `{bad_digest}`"
        );
        assert_eq!(
            verify_ebdp_batch(
                &[
                    (&base_permit, &binding, "blake3:manifest01"),
                    (&p, &binding, "blake3:manifest01")
                ],
                &pdp_pk,
                now,
                &guard,
            ),
            Err((1, TokenError::EbdpParameterSubstitution)),
            "batch verify must reject malformed call_digest `{bad_digest}`"
        );
    }
    assert_eq!(guard.active_count(), 0);
}

#[test]
fn verify_ebdp_batch_32_permits_success_and_empty_and_singleton() {
    let pdp_pk = ed25519_verifying_key_from_seed(&PDP_SEED);
    let guard = EbdpReplayGuard::new();
    let exp = 1_700_000_060_u64;
    let now = 1_700_000_010_u64;
    let args = json!({"currency": "USD", "cents": 2500});

    // Empty slice -> Ok(empty)
    assert_eq!(verify_ebdp_batch(&[], &pdp_pk, now, &guard), Ok(Vec::new()));
    assert_eq!(guard.active_count(), 0);

    // Singleton batch -> Ok(1)
    let (single_p, single_n) = make_batch_permit(1000, exp, &args);
    let single_b = EbdpCallBinding {
        target_uri: "https://payments.acme.internal/v2/refund",
        tool_name: "POST /v2/refund",
        canonical_args: &args,
        agent_checksum: "blake3:agent01",
        nonce: &single_n,
        exp,
    };
    let single_res = verify_ebdp_batch(
        &[(&single_p, &single_b, "blake3:manifest01")],
        &pdp_pk,
        now,
        &guard,
    )
    .expect("singleton ok");
    assert_eq!(single_res.len(), 1);
    assert_eq!(single_res[0].permit_id, single_p.permit_id);
    assert_eq!(guard.active_count(), 1);

    // 32-permit batch -> all 32 verified in order and consumed
    let owned: Vec<(EbdpPermit, String)> = (0..32_usize)
        .map(|i| make_batch_permit(i, exp, &args))
        .collect();
    let bindings: Vec<EbdpCallBinding<'_>> = owned
        .iter()
        .map(|(_, nonce)| EbdpCallBinding {
            target_uri: "https://payments.acme.internal/v2/refund",
            tool_name: "POST /v2/refund",
            canonical_args: &args,
            agent_checksum: "blake3:agent01",
            nonce: nonce.as_str(),
            exp,
        })
        .collect();
    let items: Vec<(&EbdpPermit, &EbdpCallBinding<'_>, &str)> = owned
        .iter()
        .zip(bindings.iter())
        .map(|((p, _), b)| (p, b, "blake3:manifest01"))
        .collect();

    let verified = verify_ebdp_batch(&items, &pdp_pk, now, &guard).expect("32-permit batch ok");
    assert_eq!(verified.len(), 32);
    for (idx, v) in verified.iter().enumerate() {
        assert_eq!(v.permit_id, owned[idx].0.permit_id);
        assert_eq!(v.call_digest, owned[idx].0.call_digest);
        assert_eq!(v.agent_checksum, "blake3:agent01");
        assert_eq!(v.step_seq, 7);
    }
    assert_eq!(guard.active_count(), 33);

    // Re-submitting the 32-permit batch fails immediately at index 0.
    assert_eq!(
        verify_ebdp_batch(&items, &pdp_pk, now, &guard),
        Err((
            0,
            TokenError::EbdpReplayDetected {
                permit_id: owned[0].0.permit_id.clone(),
            }
        ))
    );
}

#[test]
fn verify_ebdp_batch_intra_batch_duplicate_permit_id_and_nonce_atomic_zero_leak() {
    let pdp_pk = ed25519_verifying_key_from_seed(&PDP_SEED);
    let guard = EbdpReplayGuard::new();
    let exp = 1_700_000_060_u64;
    let now = 1_700_000_010_u64;
    let args = json!({"k": "dup-test"});

    // 1. Duplicate permit_id at index 11 (matching index 2) with fresh nonce -> 0 active entries!
    let mut dup_pid: Vec<(EbdpPermit, String)> = (0..16_usize)
        .map(|i| make_batch_permit(100 + i, exp, &args))
        .collect();
    let fresh_nonce = format!(
        "base64url:{}",
        URL_SAFE_NO_PAD.encode(blake3::hash(b"fresh-nonce-dup-pid").as_bytes())
    );
    dup_pid[11] = (
        make_signed_ebdp_with_nonce(&dup_pid[2].0.permit_id, &fresh_nonce, &args, exp, None),
        fresh_nonce,
    );
    let bindings_a: Vec<EbdpCallBinding<'_>> = dup_pid
        .iter()
        .map(|(_, nonce)| EbdpCallBinding {
            target_uri: "https://payments.acme.internal/v2/refund",
            tool_name: "POST /v2/refund",
            canonical_args: &args,
            agent_checksum: "blake3:agent01",
            nonce: nonce.as_str(),
            exp,
        })
        .collect();
    let items_a: Vec<(&EbdpPermit, &EbdpCallBinding<'_>, &str)> = dup_pid
        .iter()
        .zip(bindings_a.iter())
        .map(|((p, _), b)| (p, b, "blake3:manifest01"))
        .collect();
    assert_eq!(
        verify_ebdp_batch(&items_a, &pdp_pk, now, &guard),
        Err((
            11,
            TokenError::EbdpReplayDetected {
                permit_id: dup_pid[2].0.permit_id.clone(),
            }
        ))
    );
    assert_eq!(guard.active_count(), 0);

    // 2. Duplicate nonce at index 13 (matching index 4) with fresh permit_id -> 0 active entries!
    let mut dup_nonce: Vec<(EbdpPermit, String)> = (0..16_usize)
        .map(|i| make_batch_permit(200 + i, exp, &args))
        .collect();
    let shared_nonce = dup_nonce[4].1.clone();
    dup_nonce[13] = (
        make_signed_ebdp_with_nonce("unique-pid-13", &shared_nonce, &args, exp, None),
        shared_nonce,
    );
    let bindings_b: Vec<EbdpCallBinding<'_>> = dup_nonce
        .iter()
        .map(|(_, nonce)| EbdpCallBinding {
            target_uri: "https://payments.acme.internal/v2/refund",
            tool_name: "POST /v2/refund",
            canonical_args: &args,
            agent_checksum: "blake3:agent01",
            nonce: nonce.as_str(),
            exp,
        })
        .collect();
    let items_b: Vec<(&EbdpPermit, &EbdpCallBinding<'_>, &str)> = dup_nonce
        .iter()
        .zip(bindings_b.iter())
        .map(|((p, _), b)| (p, b, "blake3:manifest01"))
        .collect();
    assert_eq!(
        verify_ebdp_batch(&items_b, &pdp_pk, now, &guard),
        Err((
            13,
            TokenError::EbdpReplayDetected {
                permit_id: "unique-pid-13".to_string(),
            }
        ))
    );
    assert_eq!(guard.active_count(), 0);

    // Proves zero leaked slots: every non-duplicate permit from `dup_pid[..11]` now succeeds!
    let clean_items = &items_a[..11];
    assert_eq!(
        verify_ebdp_batch(clean_items, &pdp_pk, now, &guard)
            .expect("clean slice succeeds")
            .len(),
        11
    );
    assert_eq!(guard.active_count(), 11);
}

fn make_uniform_bindings<'a>(
    permits: &'a [(EbdpPermit, String)],
    args: &'a Value,
    exp: u64,
) -> Vec<EbdpCallBinding<'a>> {
    permits
        .iter()
        .map(|(_, nonce)| EbdpCallBinding {
            target_uri: "https://payments.acme.internal/v2/refund",
            tool_name: "POST /v2/refund",
            canonical_args: args,
            agent_checksum: "blake3:agent01",
            nonce: nonce.as_str(),
            exp,
        })
        .collect()
}

#[test]
fn verify_ebdp_batch_pre_consumed_slot_atomic_rollback_zero_leaked_slots() {
    let pdp_pk = ed25519_verifying_key_from_seed(&PDP_SEED);
    let guard = EbdpReplayGuard::new();
    let exp = 1_700_000_060_u64;
    let now = 1_700_000_010_u64;
    let args = json!({"k": "rollback"});

    let (pre_p, pre_n) = make_batch_permit(300, exp, &args);
    let pre_b = EbdpCallBinding {
        target_uri: "https://payments.acme.internal/v2/refund",
        tool_name: "POST /v2/refund",
        canonical_args: &args,
        agent_checksum: "blake3:agent01",
        nonce: &pre_n,
        exp,
    };
    verify_ebdp_permit(&pre_p, &pre_b, "blake3:manifest01", &pdp_pk, now, &guard)
        .expect("pre-consume");
    assert_eq!(guard.active_count(), 1);

    // Build 16-permit batch where index 10 collides with pre-consumed permit_id.
    let mut batch: Vec<(EbdpPermit, String)> = (0..16_usize)
        .map(|i| make_batch_permit(310 + i, exp, &args))
        .collect();
    let fresh_n = format!(
        "base64url:{}",
        URL_SAFE_NO_PAD.encode(blake3::hash(b"rollback-fresh-n").as_bytes())
    );
    batch[10] = (
        make_signed_ebdp_with_nonce(&pre_p.permit_id, &fresh_n, &args, exp, None),
        fresh_n,
    );
    let bindings = make_uniform_bindings(&batch, &args, exp);
    let items: Vec<(&EbdpPermit, &EbdpCallBinding<'_>, &str)> = batch
        .iter()
        .zip(bindings.iter())
        .map(|((p, _), b)| (p, b, "blake3:manifest01"))
        .collect();

    assert_eq!(
        verify_ebdp_batch(&items, &pdp_pk, now, &guard),
        Err((
            10,
            TokenError::EbdpReplayDetected {
                permit_id: pre_p.permit_id.clone(),
            }
        ))
    );
    assert_eq!(
        guard.active_count(),
        1,
        "zero slots may be leaked on batch replay failure"
    );

    // Also test pre-consumed nonce collision at index 7 with fresh permit_id -> zero leaked slots!
    let mut batch2: Vec<(EbdpPermit, String)> = (0..16_usize)
        .map(|i| make_batch_permit(340 + i, exp, &args))
        .collect();
    batch2[7] = (
        make_signed_ebdp_with_nonce("fresh-pid-nonce-hit", &pre_n, &args, exp, None),
        pre_n,
    );
    let bindings2 = make_uniform_bindings(&batch2, &args, exp);
    let items2: Vec<(&EbdpPermit, &EbdpCallBinding<'_>, &str)> = batch2
        .iter()
        .zip(bindings2.iter())
        .map(|((p, _), b)| (p, b, "blake3:manifest01"))
        .collect();
    assert_eq!(
        verify_ebdp_batch(&items2, &pdp_pk, now, &guard),
        Err((
            7,
            TokenError::EbdpReplayDetected {
                permit_id: "fresh-pid-nonce-hit".to_string(),
            }
        ))
    );
    assert_eq!(guard.active_count(), 1);

    // All 15 non-colliding permits from `batch` MUST still be unconsumed and succeed now!
    let clean: Vec<(&EbdpPermit, &EbdpCallBinding<'_>, &str)> = items
        .iter()
        .enumerate()
        .filter(|(idx, _)| *idx != 10)
        .map(|(_, item)| *item)
        .collect();
    assert_eq!(
        verify_ebdp_batch(&clean, &pdp_pk, now, &guard)
            .expect("15 clean permits succeed")
            .len(),
        15
    );
    assert_eq!(guard.active_count(), 16);
}

#[test]
fn verify_ebdp_batch_capacity_exhaustion_rollback_and_lazy_expiry_purge() {
    let pdp_pk = ed25519_verifying_key_from_seed(&PDP_SEED);
    let guard = EbdpReplayGuard::with_capacity(8);
    let t0 = 1_700_000_000_u64;
    let args = json!({"k": "cap"});

    // Insert 6 short-lived (exp = t0 + 10) + 2 long-lived (exp = t0 + 100) permits.
    let mut long_lived = Vec::new();
    for i in 0..8_usize {
        let exp = if i < 6 { t0 + 10 } else { t0 + 100 };
        let (p, n) = make_batch_permit(400 + i, exp, &args);
        let b = EbdpCallBinding {
            target_uri: "https://payments.acme.internal/v2/refund",
            tool_name: "POST /v2/refund",
            canonical_args: &args,
            agent_checksum: "blake3:agent01",
            nonce: &n,
            exp,
        };
        verify_ebdp_permit(&p, &b, "blake3:manifest01", &pdp_pk, t0, &guard).expect("fill");
        if i >= 6 {
            long_lived.push((p, n, exp));
        }
    }
    assert_eq!(guard.active_count(), 8);

    // At t0, all 8 are unexpired -> batch of 6 fresh permits MUST fail closed with 0 leaked slots!
    let fresh: Vec<(EbdpPermit, String)> = (0..6_usize)
        .map(|i| make_batch_permit(420 + i, t0 + 100, &args))
        .collect();
    let fresh_b: Vec<EbdpCallBinding<'_>> = fresh
        .iter()
        .map(|(_, n)| EbdpCallBinding {
            target_uri: "https://payments.acme.internal/v2/refund",
            tool_name: "POST /v2/refund",
            canonical_args: &args,
            agent_checksum: "blake3:agent01",
            nonce: n.as_str(),
            exp: t0 + 100,
        })
        .collect();
    let fresh_items: Vec<(&EbdpPermit, &EbdpCallBinding<'_>, &str)> = fresh
        .iter()
        .zip(fresh_b.iter())
        .map(|((p, _), b)| (p, b, "blake3:manifest01"))
        .collect();

    assert_eq!(
        verify_ebdp_batch(&fresh_items, &pdp_pk, t0, &guard),
        Err((0, TokenError::ReplayCacheExhausted { capacity: 8 }))
    );
    assert_eq!(guard.active_count(), 8);

    // Advance to t0 + 11: the 6 short-lived permits are expired -> lazy purge reclaims all 6 and
    // atomically admits the 6 fresh permits while preserving the 2 long-lived permits!
    let admitted = verify_ebdp_batch(&fresh_items, &pdp_pk, t0 + 11, &guard)
        .expect("lazy purge admits 6 fresh permits");
    assert_eq!(admitted.len(), 6);
    assert_eq!(guard.active_count(), 8);

    for (p, n, exp) in &long_lived {
        let b = EbdpCallBinding {
            target_uri: "https://payments.acme.internal/v2/refund",
            tool_name: "POST /v2/refund",
            canonical_args: &args,
            agent_checksum: "blake3:agent01",
            nonce: n.as_str(),
            exp: *exp,
        };
        assert_eq!(
            verify_ebdp_permit(p, &b, "blake3:manifest01", &pdp_pk, t0 + 11, &guard),
            Err(TokenError::EbdpReplayDetected {
                permit_id: p.permit_id.clone(),
            })
        );
    }
}

#[test]
fn verify_ebdp_batch_one_bit_sig_flip_and_weak_pdp_key_deterministic_error_index() {
    let pdp_pk = ed25519_verifying_key_from_seed(&PDP_SEED);
    let guard = EbdpReplayGuard::new();
    let exp = 1_700_000_060_u64;
    let now = 1_700_000_010_u64;
    let args = json!({"k": "sig-flip"});

    let base: Vec<(EbdpPermit, String)> = (0..16_usize)
        .map(|i| make_batch_permit(500 + i, exp, &args))
        .collect();
    let bindings: Vec<EbdpCallBinding<'_>> = base
        .iter()
        .map(|(_, n)| EbdpCallBinding {
            target_uri: "https://payments.acme.internal/v2/refund",
            tool_name: "POST /v2/refund",
            canonical_args: &args,
            agent_checksum: "blake3:agent01",
            nonce: n.as_str(),
            exp,
        })
        .collect();

    for flip_idx in [0_usize, 7, 15] {
        let mut tampered = base.clone();
        let b64 = tampered[flip_idx]
            .0
            .sig
            .strip_prefix("ed25519-hsm:base64url:")
            .expect("prefix");
        let mut raw = URL_SAFE_NO_PAD.decode(b64.as_bytes()).expect("decode sig");
        raw[31] ^= 0x01;
        tampered[flip_idx].0.sig = format!("ed25519-hsm:base64url:{}", URL_SAFE_NO_PAD.encode(raw));

        let items: Vec<(&EbdpPermit, &EbdpCallBinding<'_>, &str)> = tampered
            .iter()
            .zip(bindings.iter())
            .map(|((p, _), b)| (p, b, "blake3:manifest01"))
            .collect();
        let err = verify_ebdp_batch(&items, &pdp_pk, now, &guard).unwrap_err();
        assert_eq!(err.0, flip_idx);
        assert!(matches!(err.1, TokenError::InvalidEbdp(_)));
        assert_eq!(guard.active_count(), 0);
    }

    // Weak / small-order PDP verifying key (from E[8]) and non-canonical y >= p rejected cleanly!
    let items: Vec<(&EbdpPermit, &EbdpCallBinding<'_>, &str)> = base
        .iter()
        .zip(bindings.iter())
        .map(|((p, _), b)| (p, b, "blake3:manifest01"))
        .collect();
    for weak_pk in [E8_TORSION_Y_LE[1], E8_TORSION_Y_LE[4], [0xFF_u8; 32]] {
        let err = verify_ebdp_batch(&items, &weak_pk, now, &guard).unwrap_err();
        assert_eq!(err.0, 0);
        assert!(matches!(err.1, TokenError::InvalidEbdp(_)));
        assert_eq!(guard.active_count(), 0);
    }
}

#[test]
fn verify_ebdp_batch_parameter_substitution_and_pre_crypto_errors_before_consumption() {
    let pdp_pk = ed25519_verifying_key_from_seed(&PDP_SEED);
    let guard = EbdpReplayGuard::new();
    let exp = 1_700_000_060_u64;
    let now = 1_700_000_010_u64;
    let args = json!({"amount_cents": 2500});
    let evil_args = json!({"amount_cents": 2_500_000});

    let base: Vec<(EbdpPermit, String)> = (0..12_usize)
        .map(|i| make_batch_permit(600 + i, exp, &args))
        .collect();
    let bindings: Vec<EbdpCallBinding<'_>> = base
        .iter()
        .map(|(_, n)| EbdpCallBinding {
            target_uri: "https://payments.acme.internal/v2/refund",
            tool_name: "POST /v2/refund",
            canonical_args: &args,
            agent_checksum: "blake3:agent01",
            nonce: n.as_str(),
            exp,
        })
        .collect();

    // 1. Parameter substitution at index 9 -> Err((9, EbdpParameterSubstitution)), 0 consumed!
    let mut sub_bindings = bindings.clone();
    sub_bindings[9].canonical_args = &evil_args;
    let sub_items: Vec<(&EbdpPermit, &EbdpCallBinding<'_>, &str)> = base
        .iter()
        .zip(sub_bindings.iter())
        .map(|((p, _), b)| (p, b, "blake3:manifest01"))
        .collect();
    assert_eq!(
        verify_ebdp_batch(&sub_items, &pdp_pk, now, &guard),
        Err((9, TokenError::EbdpParameterSubstitution))
    );
    assert_eq!(guard.active_count(), 0);

    // 2. Manifest drift at index 5 -> Err((5, ManifestDrift)), 0 consumed!
    let mut drift_items: Vec<(&EbdpPermit, &EbdpCallBinding<'_>, &str)> = base
        .iter()
        .zip(bindings.iter())
        .map(|((p, _), b)| (p, b, "blake3:manifest01"))
        .collect();
    drift_items[5].2 = "blake3:drifted-manifest";
    assert!(matches!(
        verify_ebdp_batch(&drift_items, &pdp_pk, now, &guard),
        Err((5, TokenError::ManifestDrift { .. }))
    ));
    assert_eq!(guard.active_count(), 0);

    // 3. Expired permit at index 8 -> Err((8, EbdpExpired)), 0 consumed!
    let mut exp_permits = base.clone();
    let mut exp_bindings = bindings.clone();
    exp_permits[8] = make_batch_permit(699, now - 1, &args);
    exp_bindings[8].nonce = exp_permits[8].1.as_str();
    exp_bindings[8].exp = now - 1;
    let exp_items: Vec<(&EbdpPermit, &EbdpCallBinding<'_>, &str)> = exp_permits
        .iter()
        .zip(exp_bindings.iter())
        .map(|((p, _), b)| (p, b, "blake3:manifest01"))
        .collect();
    assert_eq!(
        verify_ebdp_batch(&exp_items, &pdp_pk, now, &guard),
        Err((8, TokenError::EbdpExpired { now, exp: now - 1 }))
    );
    assert_eq!(guard.active_count(), 0);

    // 4. Agent checksum mismatch at index 4 -> Err((4, AgentChecksumMismatch)), 0 consumed!
    let mut chk_bindings = bindings;
    chk_bindings[4].agent_checksum = "blake3:rogue-agent";
    let chk_items: Vec<(&EbdpPermit, &EbdpCallBinding<'_>, &str)> = base
        .iter()
        .zip(chk_bindings.iter())
        .map(|((p, _), b)| (p, b, "blake3:manifest01"))
        .collect();
    assert!(matches!(
        verify_ebdp_batch(&chk_items, &pdp_pk, now, &guard),
        Err((4, TokenError::AgentChecksumMismatch { .. }))
    ));
    assert_eq!(guard.active_count(), 0);
}

fn run_64_thread_disjoint_ebdp_batches(
    guard: &Arc<EbdpReplayGuard>,
    pdp_pk: [u8; 32],
    exp: u64,
    now: u64,
    args: &Value,
) {
    let pre_phase2 = guard.active_count();
    let barrier2 = Arc::new(Barrier::new(64));
    std::thread::scope(|s| {
        for tid in 0..64_usize {
            let start_barrier = Arc::clone(&barrier2);
            let replay_guard = Arc::clone(guard);
            let call_args = args.clone();
            s.spawn(move || {
                let owned: Vec<(EbdpPermit, String)> = (0..8_usize)
                    .map(|j| make_batch_permit(10_000 + tid * 8 + j, exp, &call_args))
                    .collect();
                let bindings: Vec<EbdpCallBinding<'_>> = owned
                    .iter()
                    .map(|(_, nonce)| EbdpCallBinding {
                        target_uri: "https://payments.acme.internal/v2/refund",
                        tool_name: "POST /v2/refund",
                        canonical_args: &call_args,
                        agent_checksum: "blake3:agent01",
                        nonce: nonce.as_str(),
                        exp,
                    })
                    .collect();
                let items: Vec<(&EbdpPermit, &EbdpCallBinding<'_>, &str)> = owned
                    .iter()
                    .zip(bindings.iter())
                    .map(|((permit, _), cb)| (permit, cb, "blake3:manifest01"))
                    .collect();
                start_barrier.wait();
                let verified = verify_ebdp_batch(&items, &pdp_pk, now, &replay_guard)
                    .expect("disjoint batch must succeed");
                assert_eq!(verified.len(), 8);
                if tid % 16 == 0 {
                    replay_guard.purge_expired(now);
                }
            });
        }
    });
    assert_eq!(guard.active_count(), pre_phase2 + 512);
}

#[test]
fn verify_ebdp_batch_64_thread_concurrent_batch_and_single_replay_race() {
    let pdp_pk = ed25519_verifying_key_from_seed(&PDP_SEED);
    let guard = Arc::new(EbdpReplayGuard::new());
    let exp = 1_700_000_060_u64;
    let now = 1_700_000_010_u64;
    let args = json!({"race": 64});

    // Phase 1: 32 batch threads + 32 single threads race overlapping permits behind a Barrier.
    // Every unique permit MUST be accepted at most ONCE and `active_count()` MUST equal total accepted!
    let shared_permits: Arc<Vec<(EbdpPermit, String)>> = Arc::new(
        (0..16_usize)
            .map(|i| make_batch_permit(700 + i, exp, &args))
            .collect(),
    );
    let barrier1 = Arc::new(Barrier::new(64));
    let accepted_ids: Vec<Vec<String>> = std::thread::scope(|s| {
        (0..64_usize)
            .map(|tid| {
                let start_barrier = Arc::clone(&barrier1);
                let replay_guard = Arc::clone(&guard);
                let pool = Arc::clone(&shared_permits);
                let call_args = args.clone();
                s.spawn(move || {
                    start_barrier.wait();
                    if tid < 32 {
                        // Batch thread submits an 8-permit window overlapping single threads.
                        let start = tid % 9;
                        let slice = &pool[start..start + 8];
                        let bindings: Vec<EbdpCallBinding<'_>> = slice
                            .iter()
                            .map(|(_, nonce)| EbdpCallBinding {
                                target_uri: "https://payments.acme.internal/v2/refund",
                                tool_name: "POST /v2/refund",
                                canonical_args: &call_args,
                                agent_checksum: "blake3:agent01",
                                nonce: nonce.as_str(),
                                exp,
                            })
                            .collect();
                        let items: Vec<(&EbdpPermit, &EbdpCallBinding<'_>, &str)> = slice
                            .iter()
                            .zip(bindings.iter())
                            .map(|((permit, _), cb)| (permit, cb, "blake3:manifest01"))
                            .collect();
                        match verify_ebdp_batch(&items, &pdp_pk, now, &replay_guard) {
                            Ok(vs) => vs.into_iter().map(|ver| ver.permit_id).collect(),
                            Err((_, TokenError::EbdpReplayDetected { .. })) => Vec::new(),
                            Err(other) => panic!("unexpected concurrent batch error: {other:?}"),
                        }
                    } else {
                        // Single thread races one permit from the same pool.
                        let idx = (tid - 32) % pool.len();
                        let (ref permit, ref nonce) = pool[idx];
                        let binding = EbdpCallBinding {
                            target_uri: "https://payments.acme.internal/v2/refund",
                            tool_name: "POST /v2/refund",
                            canonical_args: &call_args,
                            agent_checksum: "blake3:agent01",
                            nonce: nonce.as_str(),
                            exp,
                        };
                        if tid % 8 == 0 {
                            replay_guard.purge_expired(now);
                        }
                        match verify_ebdp_permit(
                            permit,
                            &binding,
                            "blake3:manifest01",
                            &pdp_pk,
                            now,
                            &replay_guard,
                        ) {
                            Ok(ver) => vec![ver.permit_id],
                            Err(TokenError::EbdpReplayDetected { .. }) => Vec::new(),
                            Err(other) => panic!("unexpected concurrent single error: {other:?}"),
                        }
                    }
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|h| h.join().expect("thread join"))
            .collect()
    });

    let mut seen_accepted = HashSet::new();
    let mut total_accepted = 0_usize;
    for batch_ids in accepted_ids {
        for pid in batch_ids {
            assert!(
                seen_accepted.insert(pid.clone()),
                "DOUBLE-SPEND DETECTED: permit `{pid}` accepted more than once!"
            );
            total_accepted += 1;
        }
    }
    assert!((1..=16).contains(&total_accepted));
    assert_eq!(guard.active_count(), total_accepted);

    // Phase 2: 64 threads concurrently submit 64 disjoint 8-permit batches (512 unique permits)
    // alongside concurrent `purge_expired` calls -> ALL 64 batches succeed with zero deadlocks!
    run_64_thread_disjoint_ebdp_batches(&guard, pdp_pk, exp, now, &args);
}

#[test]
fn ebdp_oversized_payload_heap_overflow_roundtrip_and_batch_verify() {
    let pdp_pk = ed25519_verifying_key_from_seed(&PDP_SEED);
    let guard = EbdpReplayGuard::new();
    let exp = 1_700_000_060_u64;
    let now = 1_700_000_010_u64;
    let args = json!({"payload": "x".repeat(512)});
    let long_declassifier = Some("declassifier-".to_string() + &"a".repeat(1_100));

    let nonce_a = format!(
        "base64url:{}",
        URL_SAFE_NO_PAD.encode(blake3::hash(b"heap-ovf-a").as_bytes())
    );
    let nonce_b = format!(
        "base64url:{}",
        URL_SAFE_NO_PAD.encode(blake3::hash(b"heap-ovf-b").as_bytes())
    );
    let p_a = make_signed_ebdp_with_nonce(
        "heap-pid-a",
        &nonce_a,
        &args,
        exp,
        long_declassifier.clone(),
    );
    let p_b = make_signed_ebdp_with_nonce("heap-pid-b", &nonce_b, &args, exp, long_declassifier);
    assert!(
        ebdp_signing_payload(&p_a).expect("payload").len() > 1024,
        "test must exceed 1024B stack payload buffer"
    );

    let b_a = EbdpCallBinding {
        target_uri: "https://payments.acme.internal/v2/refund",
        tool_name: "POST /v2/refund",
        canonical_args: &args,
        agent_checksum: "blake3:agent01",
        nonce: &nonce_a,
        exp,
    };
    let b_b = EbdpCallBinding {
        target_uri: "https://payments.acme.internal/v2/refund",
        tool_name: "POST /v2/refund",
        canonical_args: &args,
        agent_checksum: "blake3:agent01",
        nonce: &nonce_b,
        exp,
    };

    verify_ebdp_permit(&p_a, &b_a, "blake3:manifest01", &pdp_pk, now, &guard)
        .expect("oversized single verify ok");
    let batch_res = verify_ebdp_batch(&[(&p_b, &b_b, "blake3:manifest01")], &pdp_pk, now, &guard)
        .expect("oversized batch verify ok");
    assert_eq!(batch_res[0].permit_id, "heap-pid-b");
    assert_eq!(guard.active_count(), 2);
}
