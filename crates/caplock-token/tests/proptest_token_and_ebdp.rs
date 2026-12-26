//! Property-based (`proptest`) fuzzing and high-concurrency stress tests for `caplock-token`
//! v0.2.0 (`CompiledCapToken`, two-generation `CapTokenVerifier`, SPIFFE URI parser, direct
//! `EBDP/v1` JCS, and 64-stripe lock-ordered `EbdpReplayGuard`).

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Barrier};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use caplock_taint::TaintLabel;
use caplock_token::{
    compute_ebdp_call_digest, ebdp_signing_payload, sign_ebdp_permit, verify_ebdp_permit,
    AttenuationBlock, AuthorizationQuery, CapToken, CapTokenVerifier, Caveat, CompiledCapToken,
    ContextClass, EbdpCallBinding, EbdpPermit, EbdpReplayGuard, EbdpTaintState, EpochWatermark,
    MintAuthorityParams, SpiffeId, TokenError, CAPTOKEN_AUTHORITY_DOMAIN, CAPTOKEN_BLOCK_DOMAIN,
    EBDP_DOMAIN_SEP, EBDP_SCHEMA_V1, MAX_SPIFFE_URI_LEN, MAX_TRUST_DOMAIN_LEN,
};
use ed25519_dalek::{Signer as _, SigningKey};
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
