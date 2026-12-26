//! Exhaustive Pass 2 corner-case integration tests for `caplock-token`
//! (`spiffe.rs`, `attenuation.rs`, `bundle.rs`, and `ebdp.rs`).

use std::collections::{BTreeMap, BTreeSet};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use caplock_taint::TaintLabel;
use caplock_token::{
    compute_agent_checksum, compute_ebdp_call_digest, compute_keyid, dsse_pae,
    sign_build_trust_bundle, sign_ebdp_permit, verify_build_trust_bundle, verify_ebdp_permit,
    AttenuationBlock, AuthorizationQuery, BuildTrustBundlePredicate, BuildTrustBundleStatement,
    BulkheadHandoff, CapToken, CapTokenVerifier, CaplockHandoff, Caveat, CognitiveSlsa,
    ContextClass, DsseSignature, EbdpCallBinding, EbdpPermit, EbdpReplayGuard, EbdpTaintState,
    EpochWatermark, EuCra2027Dossier, ExpectedServiceEdge, KevSymbolEntry, MintAuthorityParams,
    ProofLockRef, SharedDaemonProfile, SpiffeId, Subject, TokenError, TrustDomainPolicy,
    WimseWorkloadIdentity, BUILD_TRUST_BUNDLE_PREDICATE_V1, CAPTOKEN_BLOCK_DOMAIN, EBDP_SCHEMA_V1,
    IN_TOTO_STATEMENT_V1, MAX_SPIFFE_URI_LEN, MAX_TRUST_DOMAIN_LEN,
};
use ed25519_dalek::{Signer as _, SigningKey};
use intentseal_verify::{canonicalize_jcs_value, ed25519_verifying_key_from_seed, MAX_JCS_DEPTH};
use serde_json::{json, Map, Value};

const ROOT_SEED: [u8; 32] = [0x11; 32];
const HOP0_SEED: [u8; 32] = [0x22; 32];
const HOP1_SEED: [u8; 32] = [0x33; 32];
const HOP2_SEED: [u8; 32] = [0x44; 32];
const PDP_SEED: [u8; 32] = [0x55; 32];
const PLANE_B_SEED_A: [u8; 32] = [0x66; 32];
const PLANE_B_SEED_B: [u8; 32] = [0x77; 32];

fn base_spiffe(sa: &str) -> SpiffeId {
    SpiffeId::parse(&format!("spiffe://acme.prod/ns/agents/sa/{sa}")).expect("valid spiffe")
}

fn mint_root_token(caveats: Vec<Caveat>) -> (CapToken, [u8; 32]) {
    let root_pk = ed25519_verifying_key_from_seed(&ROOT_SEED);
    let hop0_pk = ed25519_verifying_key_from_seed(&HOP0_SEED);
    let tok = CapToken::mint(
        MintAuthorityParams {
            token_id: "tok-corner-001".to_string(),
            sub: "did:caplock:acme:alice".to_string(),
            root_seal_id: "0194b8f2-7c41-7e20-9a11-4d3e8f2a901b".to_string(),
            epoch_prefix: 0x0194_b8f2_7c41_7e20,
            actor_spiffe_id: base_spiffe("orchestrator"),
            agent_checksum: "blake3:hop0".to_string(),
            caveats,
            next_key: hop0_pk,
            iat: 1_700_000_000,
            exp: 1_700_003_600,
        },
        &ROOT_SEED,
    )
    .expect("mint root token");
    (tok, root_pk)
}

/// Manually signs an `AttenuationBlock` bypassing `CapToken::attenuate()` so we can prove the
/// verifier rejects forged widening / out-of-depth / sealed-continuation blocks cryptographically.
fn forge_signed_block(
    parent: &CapToken,
    holder_seed: &[u8; 32],
    hop_index: u32,
    caveats: Vec<Caveat>,
    next_key: [u8; 32],
) -> CapToken {
    let mut valid_dummy = parent
        .attenuate(
            holder_seed,
            base_spiffe("child"),
            "blake3:child",
            vec![],
            next_key,
        )
        .ok();
    let prev_block_digest = if let Some(ref d) = valid_dummy {
        d.blocks.last().expect("dummy block").prev_block_digest
    } else {
        // Recompute prev_block_digest directly using a sibling zero-caveat token if parent depth=0
        let mut unsealed_parent = parent.clone();
        unsealed_parent
            .authority
            .caveats
            .retain(|c| !matches!(c, Caveat::MaxDelegationDepth(_)));
        // We need the exact prev_block_digest of the real `parent`, so derive it by flipping a
        // copy of `parent` whose tip has depth raised ONLY inside a throwaway clone? No:
        // `prev_block_digest` commits to `authority.caveats`, so instead hash authority or last block.
        // We can compute it cleanly by temporarily calling attenuate on a parent with matching block
        // if parent has >= 1 block, or computing BLAKE3 over the exact same domain.
        let _ = valid_dummy.take();
        compute_prev_digest_for_test(parent)
    };

    let mut blk = AttenuationBlock {
        hop_index,
        prev_block_digest,
        actor_spiffe_id: base_spiffe("forged-child"),
        agent_checksum: "blake3:forged".to_string(),
        caveats,
        next_key,
        sig: [0u8; 64],
    };
    let digest = hash_block_for_test(&blk);
    blk.sig = SigningKey::from_bytes(holder_seed).sign(&digest).to_bytes();

    let mut out = parent.clone();
    out.blocks.push(blk);
    out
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

fn hash_block_for_test(blk: &AttenuationBlock) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(CAPTOKEN_BLOCK_DOMAIN);
    h.update(&blk.hop_index.to_be_bytes());
    h.update(&blk.prev_block_digest);
    hash_len_str(&mut h, blk.actor_spiffe_id.as_str());
    hash_len_str(&mut h, &blk.agent_checksum);
    hash_caveats(&mut h, &blk.caveats);
    h.update(&blk.next_key);
    *h.finalize().as_bytes()
}

fn compute_prev_digest_for_test(parent: &CapToken) -> [u8; 32] {
    let (payload_digest, sig) = if let Some(last) = parent.blocks.last() {
        (hash_block_for_test(last), &last.sig)
    } else {
        let auth = &parent.authority;
        let mut h = blake3::Hasher::new();
        h.update(caplock_token::CAPTOKEN_AUTHORITY_DOMAIN);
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
        (*h.finalize().as_bytes(), &auth.sig)
    };
    let mut link = blake3::Hasher::new();
    link.update(&payload_digest);
    link.update(sig);
    *link.finalize().as_bytes()
}

fn sample_bundle_statement() -> BuildTrustBundleStatement {
    let mut subject_digest = BTreeMap::new();
    subject_digest.insert(
        "sha256".to_string(),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string(),
    );
    let mut pinned = BTreeMap::new();
    pinned.insert(
        "mcp://search".to_string(),
        "blake3:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
    );
    BuildTrustBundleStatement {
        statement_type: IN_TOTO_STATEMENT_V1.to_string(),
        predicate_type: BUILD_TRUST_BUNDLE_PREDICATE_V1.to_string(),
        subject: vec![Subject {
            name: "oci://registry.acme/app:v1".to_string(),
            digest: subject_digest,
        }],
        predicate: BuildTrustBundlePredicate {
            cognitive_slsa: CognitiveSlsa {
                plane_a_diff_digest: "blake3:11".to_string(),
                context_lock_root: "blake3:22".to_string(),
                tr39_prompt_digest: "blake3:33".to_string(),
                pkggate_lock_digest: "blake3:44".to_string(),
                allowed_model_digests: vec!["model:v1@sha256:55".to_string()],
                plane_b_builder_id: "https://builder.acme/v1".to_string(),
            },
            caplock_handoff: CaplockHandoff {
                pinned_mcp_manifests: pinned,
                tier0_ebdp_sinks: vec!["POST /v2/refund".to_string()],
                intentseal_refs: vec!["rekor://1".to_string()],
            },
            bulkhead_handoff: BulkheadHandoff {
                elf_build_ids: vec!["deadbeef".to_string()],
                shared_daemon_profile: SharedDaemonProfile {
                    is_multitenant: false,
                    immutable_pools: vec![],
                },
                expected_service_edges: vec![ExpectedServiceEdge {
                    proc: "/app/bin".to_string(),
                    allow_sinks: vec![],
                }],
                kev_symbol_map: vec![KevSymbolEntry {
                    purl: "pkg:cargo/foo@1.0.0".to_string(),
                    entry_symbols: vec!["main".to_string()],
                }],
                symbol_digest_map_oci: None,
            },
            proof_lock: Some(ProofLockRef {
                digest: "blake3:66".to_string(),
                verified: true,
            }),
            eu_cra_2027_dossier: EuCra2027Dossier {
                regulation: "EU-2024-2847".to_string(),
                sbom_ref: "cyclonedx://1".to_string(),
                aibom_ref: "spdx://1".to_string(),
                continuous_boundary_delta: "ZERO".to_string(),
                rekor_uuid: "0000".to_string(),
            },
        },
    }
}

fn make_signed_ebdp(
    permit_id: &str,
    nonce_byte: u8,
    args: &Value,
    exp: u64,
) -> (EbdpPermit, String) {
    let nonce = format!("base64url:{}", URL_SAFE_NO_PAD.encode([nonce_byte; 24]));
    let binding = EbdpCallBinding {
        target_uri: "https://payments.acme.internal/v2/refund",
        tool_name: "POST /v2/refund",
        canonical_args: args,
        agent_checksum: "blake3:agent01",
        nonce: &nonce,
        exp,
    };
    let mut permit = EbdpPermit {
        schema: EBDP_SCHEMA_V1.to_string(),
        permit_id: permit_id.to_string(),
        ibct_digest: "blake3:ibct01".to_string(),
        agent_checksum: "blake3:agent01".to_string(),
        call_digest: compute_ebdp_call_digest(&binding).expect("call digest"),
        tool_manifest_hash: "blake3:manifest01".to_string(),
        taint_state: EbdpTaintState::from_taint_label(TaintLabel::clean_signed(), None),
        step_seq: 1,
        epoch_watermark: EpochWatermark {
            tenant_epoch: 10,
            branch_prefix: "0194b8f27c417e20".to_string(),
        },
        nonce: nonce.clone(),
        exp,
        pdp_quorum_policy_hash: "blake3:policy01".to_string(),
        sig: String::new(),
    };
    sign_ebdp_permit(&mut permit, &PDP_SEED).expect("sign ebdp");
    (permit, nonce)
}

// =========================================================================
// 1. SPIFFE URI & WIMSE Edge Cases (`spiffe.rs`)
// =========================================================================

#[test]
fn spiffe_uri_exhaustive_syntax_boundaries() {
    // Valid trust-domain-only (no path)
    let no_path = SpiffeId::parse("spiffe://acme.prod").expect("no-path spiffe valid");
    assert_eq!(no_path.trust_domain(), "acme.prod");
    assert_eq!(no_path.path(), "");
    assert_eq!(no_path.segments().count(), 0);
    assert_eq!(no_path.namespace(), None);
    assert_eq!(no_path.service_account(), None);

    // Valid uppercase & dots (`...`, `.hidden`) in path
    let upper_path =
        SpiffeId::parse("spiffe://a-1_b.prod/ns/Prod-1/sa/My_App.v2/.../.hidden").expect("valid");
    assert_eq!(upper_path.namespace(), Some("Prod-1"));
    assert_eq!(upper_path.service_account(), Some("My_App.v2"));

    // Exact 255-byte trust domain passes; 256-byte fails
    let td_255 = "a".repeat(MAX_TRUST_DOMAIN_LEN);
    let td_256 = "a".repeat(MAX_TRUST_DOMAIN_LEN + 1);
    assert!(SpiffeId::parse(&format!("spiffe://{td_255}")).is_ok());
    assert!(matches!(
        SpiffeId::parse(&format!("spiffe://{td_256}")),
        Err(TokenError::InvalidSpiffeId { .. })
    ));

    // Exact 2048-byte URI passes; 2049-byte fails
    let prefix = "spiffe://acme.prod/";
    let exact_2048 = format!("{prefix}{}", "a".repeat(MAX_SPIFFE_URI_LEN - prefix.len()));
    assert_eq!(exact_2048.len(), MAX_SPIFFE_URI_LEN);
    assert!(SpiffeId::parse(&exact_2048).is_ok());

    let over_2049 = format!("{exact_2048}a");
    assert_eq!(over_2049.len(), MAX_SPIFFE_URI_LEN + 1);
    assert!(matches!(
        SpiffeId::parse(&over_2049),
        Err(TokenError::InvalidSpiffeId { .. })
    ));

    // Every forbidden SPIFFE URI corner case MUST be rejected
    for bad in [
        "",
        "spiffe://",
        "spiffe:///",
        "spiffe:///ns/a",
        "spiffe://acme.prod/",          // single slash / trailing slash
        "spiffe://acme.prod/a/",        // trailing slash on path
        "SPIFFE://acme.prod/a",         // scheme uppercase
        "Spiffe://acme.prod/a",         // scheme mixed case
        "spiffe:/acme.prod/a",          // single slash scheme
        "http://acme.prod/a",           // wrong scheme
        "spiffe://ACME.prod/a",         // uppercase trust domain
        "spiffe://acme.Prod/a",         // mixed case trust domain
        "spiffe://.acme.prod/a",        // leading dot in trust domain
        "spiffe://acme.prod./a",        // trailing dot in trust domain
        "spiffe://acme..prod/a",        // double dot in trust domain
        "spiffe://acme.prod:443/a",     // port in trust domain
        "spiffe://user@acme.prod/a",    // userinfo in trust domain
        "spiffe://acme prod/a",         // space in trust domain
        "spiffe://acmé.prod/a",         // non-ASCII in trust domain
        "spiffe://acme.prod\0/a",       // NUL in trust domain
        "spiffe://acme.prod/.",         // dot segment
        "spiffe://acme.prod/..",        // dot-dot segment
        "spiffe://acme.prod/a/./b",     // embedded dot segment
        "spiffe://acme.prod/a/../b",    // embedded dot-dot segment
        "spiffe://acme.prod/a/..",      // trailing dot-dot segment
        "spiffe://acme.prod//a",        // leading empty segment
        "spiffe://acme.prod/a//b",      // middle empty segment
        "spiffe://acme.prod?q=1",       // query without path
        "spiffe://acme.prod#frag",      // fragment without path
        "spiffe://acme.prod/a?q=1",     // query with path
        "spiffe://acme.prod/a#frag",    // fragment with path
        "spiffe://acme.prod/a%2fb",     // percent-encoding in path
        "spiffe://acme.prod/a\\b",      // backslash in path
        "spiffe://acme.prod/a\nb",      // newline control char
        "spiffe://acme.prod/a\rb",      // CR control char
        "spiffe://acme.prod/a\tb",      // tab control char
        "spiffe://acme.prod/a\0b",      // NUL control char
        "spiffe://acme.prod/a\u{007f}", // DEL control char
        "spiffe://acme.prod/café",      // non-ASCII UTF-8
        "spiffe://acme.prod/🚀",        // emoji UTF-8
    ] {
        assert!(
            matches!(
                SpiffeId::parse(bad),
                Err(TokenError::InvalidSpiffeId { .. })
            ),
            "expected invalid SPIFFE URI `{bad:?}` to be rejected"
        );
    }

    // Serde rejects malformed SPIFFE URI on deserialization
    assert!(serde_json::from_str::<SpiffeId>("\"spiffe://BAD.UPPER/ns/a\"").is_err());

    // TrustDomainPolicy empty allowlist denies everything; path prefix enforces prefix
    let empty_policy = TrustDomainPolicy::default();
    assert!(matches!(
        empty_policy.validate(&no_path),
        Err(TokenError::UntrustedSpiffeDomain { .. })
    ));

    let mut policy = TrustDomainPolicy::allowing_domains(["acme.prod"]);
    policy.require_path_prefix("/ns/agents/");
    assert!(matches!(
        policy.validate(&no_path),
        Err(TokenError::UntrustedSpiffeDomain { .. })
    ));
}

#[test]
fn wimse_pop_time_window_and_invalid_key_edges() {
    let sk = SigningKey::from_bytes(&HOP0_SEED);
    let sig = sk.sign(b"challenge").to_bytes();

    // exp == iat and exp < iat rejected
    for (iat, exp) in [(1000, 1000), (1000, 999)] {
        let w = WimseWorkloadIdentity {
            spiffe_id: base_spiffe("w"),
            pop_verifying_key: sk.verifying_key().to_bytes(),
            agent_checksum: "blake3:x".to_string(),
            iat,
            exp,
        };
        assert!(matches!(
            w.verify_pop(b"challenge", &sig, None),
            Err(TokenError::WimsePopFailed(_))
        ));
    }

    // Exact [iat, exp] boundaries
    let w = WimseWorkloadIdentity {
        spiffe_id: base_spiffe("w"),
        pop_verifying_key: sk.verifying_key().to_bytes(),
        agent_checksum: "blake3:x".to_string(),
        iat: 1000,
        exp: 2000,
    };
    w.verify_pop(b"challenge", &sig, Some(1000))
        .expect("iat ok");
    w.verify_pop(b"challenge", &sig, Some(2000))
        .expect("exp ok");
    assert!(w.verify_pop(b"challenge", &sig, Some(999)).is_err());
    assert!(w.verify_pop(b"challenge", &sig, Some(2001)).is_err());

    // Invalid public key rejected
    let mut bad_key = w;
    bad_key.pop_verifying_key = [0xFF; 32];
    assert!(matches!(
        bad_key.verify_pop(b"challenge", &sig, Some(1500)),
        Err(TokenError::WimsePopFailed(_))
    ));
}

// =========================================================================
// 2. CapToken Attenuation, Depth, Widening & Tampering (`attenuation.rs`)
// =========================================================================

#[test]
fn captoken_depth_zero_and_spend_float_edges() {
    // 0-block token with MaxDelegationDepth(0) is valid at hop 0, cannot attenuate further
    let (tok, root_pk) = mint_root_token(vec![
        Caveat::AllowedTools(BTreeSet::from(["tool:read".to_string()])),
        Caveat::MaxDelegationDepth(0),
    ]);
    assert_eq!(tok.blocks, Vec::new());

    let query = AuthorizationQuery {
        tool_name: "tool:read",
        target_uri: "https://api.acme/items",
        requested_spend_microusd: 0,
        now_unix_sec: 1_700_000_100,
        active_agent_checksum: "blake3:hop0",
        active_context_class: ContextClass::PrivilegedPlannerCleanOnly,
    };
    let decision = tok
        .verify_and_authorize(&root_pk, &query)
        .expect("0-block depth-0 token valid");
    assert_eq!(decision.current_depth, 0);

    // Attenuating depth-0 token MUST fail
    assert!(matches!(
        tok.attenuate(
            &HOP0_SEED,
            base_spiffe("sub"),
            "blake3:sub",
            vec![],
            [0u8; 32]
        ),
        Err(TokenError::NonMonotonicAttenuation(_))
    ));

    // Even a manually forged cryptographically signed Hop-1 block MUST fail BOTH verify_chain
    // and verify_and_authorize!
    let forged = forge_signed_block(&tok, &HOP0_SEED, 1, vec![], [0u8; 32]);
    assert!(matches!(
        forged.verify_chain(&root_pk),
        Err(TokenError::NonMonotonicAttenuation(_))
    ));
    let mut forged_q = query;
    forged_q.active_agent_checksum = "blake3:forged";
    assert!(matches!(
        forged.verify_and_authorize(&root_pk, &forged_q),
        Err(TokenError::NonMonotonicAttenuation(_))
    ));

    // Caveat::max_spend_usd float edge cases
    assert_eq!(
        Caveat::max_spend_usd(-0.0).expect("-0.0 canonicalizes to 0"),
        Caveat::MaxSpendMicroUsd(0)
    );
    assert_eq!(
        Caveat::max_spend_usd(0.0).expect("0.0"),
        Caveat::MaxSpendMicroUsd(0)
    );
    for bad_usd in [
        f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
        -0.000_001,
        -1.0,
        f64::MIN,
        f64::MAX,
        // 18_446_744_073_709.555 * 1e6 rounds to 2^64 (overflows u64!)
        18_446_744_073_709.555_f64,
    ] {
        assert!(
            matches!(
                Caveat::max_spend_usd(bad_usd),
                Err(TokenError::NonMonotonicAttenuation(_))
            ),
            "expected spend {bad_usd:?} to be rejected"
        );
    }
}

#[test]
fn captoken_widening_rejected_on_every_caveat_type() {
    let hop1_pk = ed25519_verifying_key_from_seed(&HOP1_SEED);
    let (root, root_pk) = mint_root_token(vec![
        Caveat::AllowedTools(BTreeSet::from([
            "tool:read".to_string(),
            "tool:list".to_string(),
        ])),
        Caveat::ForbiddenSinks(BTreeSet::from(["aws:iam:*".to_string()])),
        Caveat::MaxSpendMicroUsd(10_000_000),
        Caveat::MaxDelegationDepth(3),
        Caveat::ExpiresAt(1_700_002_000),
        Caveat::TargetPrefix("https://api.acme/v1/".to_string()),
        Caveat::RequireContextClass(ContextClass::UntrustedWorkerZeroSecret),
        Caveat::RequireAgentChecksum("blake3:pinned".to_string()),
    ]);

    let widening_caveats = [
        // 1. Adding an allowed tool
        Caveat::AllowedTools(BTreeSet::from([
            "tool:read".to_string(),
            "tool:delete".to_string(),
        ])),
        // 2. Raising max_spend_usd
        Caveat::MaxSpendMicroUsd(10_000_001),
        // 3. Raising max_delegation_depth
        Caveat::MaxDelegationDepth(4),
        // 4. Extending exp beyond parent ExpiresAt
        Caveat::ExpiresAt(1_700_002_001),
        // 5. Broadening target_prefix
        Caveat::TargetPrefix("https://api.acme/".to_string()),
        // 6. Unrelated target_prefix
        Caveat::TargetPrefix("https://evil.example/".to_string()),
        // 7. Upgrading Untrusted -> Privileged
        Caveat::RequireContextClass(ContextClass::PrivilegedPlannerCleanOnly),
        // 8. Overriding RequireAgentChecksum to a different digest
        Caveat::RequireAgentChecksum("blake3:evil".to_string()),
    ];

    let ok_query = AuthorizationQuery {
        tool_name: "tool:read",
        target_uri: "https://api.acme/v1/orders",
        requested_spend_microusd: 1_000_000,
        now_unix_sec: 1_700_001_000,
        active_agent_checksum: "blake3:pinned",
        active_context_class: ContextClass::UntrustedWorkerZeroSecret,
    };

    for bad_caveat in widening_caveats {
        // Rejected by attenuate()
        assert!(
            matches!(
                root.attenuate(
                    &HOP0_SEED,
                    base_spiffe("child"),
                    "blake3:pinned",
                    vec![bad_caveat.clone()],
                    hop1_pk,
                ),
                Err(TokenError::NonMonotonicAttenuation(_))
            ),
            "attenuate() must reject widening caveat {bad_caveat:?}"
        );

        // Also rejected when forged directly by a malicious holder bypassing attenuate()!
        let forged = forge_signed_block(&root, &HOP0_SEED, 1, vec![bad_caveat.clone()], hop1_pk);
        assert!(
            matches!(
                forged.verify_chain(&root_pk),
                Err(TokenError::NonMonotonicAttenuation(_))
            ),
            "verify_chain() must reject forged widening caveat {bad_caveat:?}"
        );
        assert!(
            matches!(
                forged.verify_and_authorize(&root_pk, &ok_query),
                Err(TokenError::NonMonotonicAttenuation(_))
            ),
            "verify_and_authorize() must reject forged widening caveat {bad_caveat:?}"
        );
    }

    // Attempting to "remove" a forbidden sink by passing an empty or disjoint ForbiddenSinks set
    // MUST still enforce the parent's `aws:iam:*` forbidden sink!
    let child_empty_sinks = root
        .attenuate(
            &HOP0_SEED,
            base_spiffe("child"),
            "blake3:pinned",
            vec![Caveat::ForbiddenSinks(BTreeSet::new())],
            [0u8; 32],
        )
        .expect("empty additional forbidden sinks is a no-op union");
    let eff = child_empty_sinks.verify_chain(&root_pk).expect("chain");
    assert!(eff.forbidden_sinks.contains("aws:iam:*"));
    let mut forbidden_q = ok_query;
    forbidden_q.target_uri = "aws:iam:role/Admin";
    assert!(matches!(
        child_empty_sinks.verify_and_authorize(&root_pk, &forbidden_q),
        Err(TokenError::CaveatDenied(_))
    ));
}

#[test]
fn captoken_multi_allowed_tools_intersection_and_valid_downgrades() {
    // Extending ExpiresAt beyond authority.exp when authority had NO ExpiresAt caveat MUST fail
    let (no_exp_caveat_root, root_pk2) = mint_root_token(vec![]);
    assert!(matches!(
        no_exp_caveat_root.attenuate(
            &HOP0_SEED,
            base_spiffe("child"),
            "blake3:c",
            vec![Caveat::ExpiresAt(no_exp_caveat_root.authority.exp + 1)],
            [0u8; 32],
        ),
        Err(TokenError::NonMonotonicAttenuation(_))
    ));

    // Multi-caveat authority AllowedTools intersection: A1={a,b}, A2={b,c} => effective={b};
    // forged child attempting {b,c} MUST be rejected by BOTH verify_chain and verify_and_authorize!
    let (multi_root, multi_pk) = mint_root_token(vec![
        Caveat::AllowedTools(BTreeSet::from(["a".to_string(), "b".to_string()])),
        Caveat::AllowedTools(BTreeSet::from(["b".to_string(), "c".to_string()])),
    ]);
    let forged_multi = forge_signed_block(
        &multi_root,
        &HOP0_SEED,
        1,
        vec![Caveat::AllowedTools(BTreeSet::from([
            "b".to_string(),
            "c".to_string(),
        ]))],
        [0u8; 32],
    );
    assert!(matches!(
        forged_multi.verify_chain(&multi_pk),
        Err(TokenError::NonMonotonicAttenuation(_))
    ));
    let multi_q = AuthorizationQuery {
        tool_name: "b",
        target_uri: "https://api.acme/x",
        requested_spend_microusd: 0,
        now_unix_sec: 1_700_000_100,
        active_agent_checksum: "blake3:forged",
        active_context_class: ContextClass::PrivilegedPlannerCleanOnly,
    };
    assert!(matches!(
        forged_multi.verify_and_authorize(&multi_pk, &multi_q),
        Err(TokenError::NonMonotonicAttenuation(_))
    ));

    // Downgrading Privileged -> Untrusted IS allowed, and re-pinning same RequireAgentChecksum IS allowed
    let (priv_root, _) = mint_root_token(vec![
        Caveat::RequireContextClass(ContextClass::PrivilegedPlannerCleanOnly),
        Caveat::RequireAgentChecksum("blake3:same".to_string()),
    ]);
    let downgraded = priv_root
        .attenuate(
            &HOP0_SEED,
            base_spiffe("worker"),
            "blake3:same",
            vec![
                Caveat::RequireContextClass(ContextClass::UntrustedWorkerZeroSecret),
                Caveat::RequireAgentChecksum("blake3:same".to_string()),
            ],
            [0u8; 32],
        )
        .expect("Privileged -> Untrusted downgrade allowed");
    let _ = downgraded.verify_chain(&root_pk2).expect("downgrade valid");
}

#[test]
fn captoken_100_block_chain_and_depth_enforcement() {
    let (mut tok, root_pk) = mint_root_token(vec![
        Caveat::AllowedTools(BTreeSet::from(["tool:read".to_string()])),
        Caveat::MaxDelegationDepth(100),
    ]);

    let mut current_seed = HOP0_SEED;
    for hop in 1_u32..=100 {
        let mut next_seed = [0u8; 32];
        next_seed[0..4].copy_from_slice(&hop.to_be_bytes());
        next_seed[4] = 0xA5;
        let next_pk = ed25519_verifying_key_from_seed(&next_seed);
        tok = tok
            .attenuate(
                &current_seed,
                base_spiffe(&format!("hop-{hop}")),
                format!("blake3:hop-{hop}"),
                vec![],
                next_pk,
            )
            .expect("hop within 100-block depth");
        current_seed = next_seed;
    }

    assert_eq!(tok.blocks.len(), 100);
    let q = AuthorizationQuery {
        tool_name: "tool:read",
        target_uri: "https://api.acme/x",
        requested_spend_microusd: 0,
        now_unix_sec: 1_700_000_500,
        active_agent_checksum: "blake3:hop-100",
        active_context_class: ContextClass::PrivilegedPlannerCleanOnly,
    };
    let decision = tok
        .verify_and_authorize(&root_pk, &q)
        .expect("100-block chain verifies cleanly");
    assert_eq!(decision.current_depth, 100);

    let verifier = CapTokenVerifier::new();
    let cached = verifier
        .verify_and_authorize(&tok, &root_pk, &q)
        .expect("cached 100-block verifies");
    assert_eq!(cached.current_depth, 100);

    // 101st block MUST be rejected by MaxDelegationDepth(100)
    assert!(matches!(
        tok.attenuate(
            &current_seed,
            base_spiffe("hop-101"),
            "blake3:hop-101",
            vec![],
            [0u8; 32],
        ),
        Err(TokenError::NonMonotonicAttenuation(_))
    ));
}

#[test]
fn captoken_swapped_tampered_wrong_holder_and_expiry_boundaries() {
    let hop1_pk = ed25519_verifying_key_from_seed(&HOP1_SEED);
    let hop2_pk = ed25519_verifying_key_from_seed(&HOP2_SEED);
    let (root, root_pk) = mint_root_token(vec![
        Caveat::AllowedTools(BTreeSet::from(["tool:read".to_string()])),
        Caveat::MaxDelegationDepth(4),
    ]);

    // Wrong holder key in attenuate()
    assert!(matches!(
        root.attenuate(&HOP1_SEED, base_spiffe("h1"), "blake3:h1", vec![], hop1_pk),
        Err(TokenError::InvalidCapTokenChain(_))
    ));

    let hop1 = root
        .attenuate(&HOP0_SEED, base_spiffe("h1"), "blake3:h1", vec![], hop1_pk)
        .expect("hop1");
    let hop2 = hop1
        .attenuate(&HOP1_SEED, base_spiffe("h2"), "blake3:h2", vec![], hop2_pk)
        .expect("hop2");

    let q = AuthorizationQuery {
        tool_name: "tool:read",
        target_uri: "https://api.acme/x",
        requested_spend_microusd: 0,
        now_unix_sec: 1_700_000_500,
        active_agent_checksum: "blake3:h2",
        active_context_class: ContextClass::PrivilegedPlannerCleanOnly,
    };

    // Swapped / reordered blocks rejected
    let mut swapped = hop2.clone();
    swapped.blocks.swap(0, 1);
    assert!(matches!(
        swapped.verify_and_authorize(&root_pk, &q),
        Err(TokenError::InvalidCapTokenChain(_))
    ));

    // Duplicated block rejected
    let mut dup_blk = hop2.clone();
    dup_blk.blocks[1] = dup_blk.blocks[0].clone();
    assert!(matches!(
        dup_blk.verify_and_authorize(&root_pk, &q),
        Err(TokenError::InvalidCapTokenChain(_))
    ));

    // Tampered block payload fields (agent_checksum, actor_spiffe_id, next_key, sig)
    let mut t_chk = hop2.clone();
    t_chk.blocks[1].agent_checksum = "blake3:tampered".to_string();
    assert!(matches!(
        t_chk.verify_chain(&root_pk),
        Err(TokenError::InvalidCapTokenChain(_))
    ));

    let mut t_spiffe = hop2.clone();
    t_spiffe.blocks[0].actor_spiffe_id = base_spiffe("evil");
    assert!(matches!(
        t_spiffe.verify_chain(&root_pk),
        Err(TokenError::InvalidCapTokenChain(_))
    ));

    let mut t_sig = hop2.clone();
    t_sig.authority.sig[0] ^= 0x80;
    assert!(matches!(
        t_sig.verify_chain(&root_pk),
        Err(TokenError::InvalidCapTokenChain(_))
    ));

    // Wrong root key & invalid Ed25519 root key bytes
    let wrong_root_pk = ed25519_verifying_key_from_seed(&HOP2_SEED);
    assert!(matches!(
        hop2.verify_chain(&wrong_root_pk),
        Err(TokenError::InvalidCapTokenChain(_))
    ));
    assert!(matches!(
        hop2.verify_chain(&[0xFF; 32]),
        Err(TokenError::InvalidCapTokenChain(_))
    ));

    // Sealed block followed by forged block rejected
    let sealed = hop1
        .attenuate(
            &HOP1_SEED,
            base_spiffe("leaf"),
            "blake3:leaf",
            vec![],
            [0u8; 32],
        )
        .expect("sealed");
    let forged_after_seal = forge_signed_block(&sealed, &HOP2_SEED, 3, vec![], [0u8; 32]);
    assert!(matches!(
        forged_after_seal.verify_chain(&root_pk),
        Err(TokenError::InvalidCapTokenChain(_))
    ));
}

#[test]
fn captoken_expiry_iat_boundaries_and_base64url_decode_errors() {
    let hop1_pk = ed25519_verifying_key_from_seed(&HOP1_SEED);
    let hop2_pk = ed25519_verifying_key_from_seed(&HOP2_SEED);
    let (root, root_pk) = mint_root_token(vec![
        Caveat::AllowedTools(BTreeSet::from(["tool:read".to_string()])),
        Caveat::MaxDelegationDepth(4),
    ]);
    let hop1 = root
        .attenuate(&HOP0_SEED, base_spiffe("h1"), "blake3:h1", vec![], hop1_pk)
        .expect("hop1");
    let hop2 = hop1
        .attenuate(&HOP1_SEED, base_spiffe("h2"), "blake3:h2", vec![], hop2_pk)
        .expect("hop2");
    let q = AuthorizationQuery {
        tool_name: "tool:read",
        target_uri: "https://api.acme/x",
        requested_spend_microusd: 0,
        now_unix_sec: 1_700_000_500,
        active_agent_checksum: "blake3:h2",
        active_context_class: ContextClass::PrivilegedPlannerCleanOnly,
    };

    // Exact exp == now (allowed) vs exp < now (denied) and iat boundaries
    let mut at_exp = q.clone();
    at_exp.now_unix_sec = hop2.authority.exp;
    hop2.verify_and_authorize(&root_pk, &at_exp)
        .expect("exp == now allowed");

    let mut past_exp = q.clone();
    past_exp.now_unix_sec = hop2.authority.exp + 1;
    assert!(matches!(
        hop2.verify_and_authorize(&root_pk, &past_exp),
        Err(TokenError::CaveatDenied(_))
    ));

    let mut before_iat = q;
    before_iat.now_unix_sec = hop2.authority.iat - 1;
    assert!(matches!(
        hop2.verify_and_authorize(&root_pk, &before_iat),
        Err(TokenError::CaveatDenied(_))
    ));

    // Minting with exp <= iat rejected
    assert!(matches!(
        CapToken::mint(
            MintAuthorityParams {
                token_id: "bad-time".to_string(),
                sub: "did:alice".to_string(),
                root_seal_id: "seal-1".to_string(),
                epoch_prefix: 1,
                actor_spiffe_id: base_spiffe("a"),
                agent_checksum: "blake3:a".to_string(),
                caveats: vec![],
                next_key: [0u8; 32],
                iat: 1000,
                exp: 1000,
            },
            &ROOT_SEED,
        ),
        Err(TokenError::InvalidCapTokenChain(_))
    ));

    // Bad base64url / JSON decode rejected
    assert!(matches!(
        CapToken::decode_base64url("not+valid/base64="),
        Err(TokenError::InvalidCapTokenChain(_))
    ));
    assert!(matches!(
        CapToken::decode_base64url(&URL_SAFE_NO_PAD.encode(b"{invalid")),
        Err(TokenError::InvalidCapTokenChain(_))
    ));
}

// =========================================================================
// 3. BuildTrustBundle/v1 DSSE, PAE & agent_checksum (`bundle.rs`)
// =========================================================================

#[test]
fn dsse_pae_encoding_and_bundle_verification_edge_cases() {
    // DSSE v1.0 PAE encoding edges
    assert_eq!(dsse_pae("", b""), b"DSSEv1 0  0 ");
    // Multi-byte UTF-8 payloadType uses UTF-8 byte length (6 bytes for "a/é/b"), not char count (5)
    assert_eq!(
        dsse_pae("a/é/b", b"\x00\xff"),
        b"DSSEv1 6 a/\xc3\xa9/b 2 \x00\xff"
    );
    // Ambiguity resistance
    assert_ne!(dsse_pae("a b", b"c"), dsse_pae("a", b"b c"));

    let pk_a = ed25519_verifying_key_from_seed(&PLANE_B_SEED_A);
    let pk_b = ed25519_verifying_key_from_seed(&PLANE_B_SEED_B);
    let keyid_a = compute_keyid(&pk_a);
    let keyid_b = compute_keyid(&pk_b);

    let mut trusted = BTreeMap::new();
    trusted.insert(keyid_a.clone(), pk_a);

    let stmt = sample_bundle_statement();
    let env = sign_build_trust_bundle(&stmt, &PLANE_B_SEED_A).expect("sign bundle");

    // Empty / wrong payloadType rejected
    for bad_pt in ["", "application/json", "application/vnd.in-toto+json "] {
        let mut e = env.clone();
        e.payload_type = bad_pt.to_string();
        assert!(matches!(
            verify_build_trust_bundle(&e, &trusted),
            Err(TokenError::InvalidDsseEnvelope(_))
        ));
    }

    // Zero signatures & empty trusted_keys rejected
    let mut no_sigs = env.clone();
    no_sigs.signatures.clear();
    assert!(matches!(
        verify_build_trust_bundle(&no_sigs, &trusted),
        Err(TokenError::InvalidDsseEnvelope(_))
    ));
    assert!(matches!(
        verify_build_trust_bundle(&env, &BTreeMap::new()),
        Err(TokenError::InvalidDsseEnvelope(_))
    ));

    // Duplicate signer keyid in multi-sig envelope MUST be rejected!
    let mut dup_sig = env.clone();
    dup_sig.signatures.push(env.signatures[0].clone());
    assert!(matches!(
        verify_build_trust_bundle(&dup_sig, &trusted),
        Err(TokenError::InvalidDsseEnvelope(_))
    ));

    // Empty keyid rejected
    let mut empty_kid = env.clone();
    empty_kid.signatures.insert(
        0,
        DsseSignature {
            keyid: String::new(),
            sig: env.signatures[0].sig.clone(),
        },
    );
    assert!(matches!(
        verify_build_trust_bundle(&empty_kid, &trusted),
        Err(TokenError::InvalidDsseEnvelope(_))
    ));

    // Distinct multi-sig (untrusted key B + trusted key A) succeeds and identifies key A
    let env_b = sign_build_trust_bundle(&stmt, &PLANE_B_SEED_B).expect("sign b");
    let mut multi_env = env.clone();
    multi_env.signatures.insert(0, env_b.signatures[0].clone());
    let verified_multi =
        verify_build_trust_bundle(&multi_env, &trusted).expect("distinct multi-sig ok");
    assert_eq!(verified_multi.verified_keyid, keyid_a);

    // Mismatched trusted_keys map entry (keyid_b -> pk_a) rejected
    let mut spoofed_map = BTreeMap::new();
    spoofed_map.insert(keyid_b, pk_a);
    assert!(matches!(
        verify_build_trust_bundle(&env_b, &spoofed_map),
        Err(TokenError::InvalidDsseEnvelope(_))
    ));

    // Malformed signature base64 / wrong byte length
    let mut bad_sig_b64 = env.clone();
    bad_sig_b64.signatures[0].sig = "!!!not-base64!!!".to_string();
    assert!(matches!(
        verify_build_trust_bundle(&bad_sig_b64, &trusted),
        Err(TokenError::InvalidDsseEnvelope(_))
    ));
    let mut short_sig = env;
    short_sig.signatures[0].sig = STANDARD.encode([0u8; 63]);
    assert!(matches!(
        verify_build_trust_bundle(&short_sig, &trusted),
        Err(TokenError::InvalidDsseEnvelope(_))
    ));
}

#[test]
fn bundle_statement_validation_and_agent_checksum_edges() {
    let pk_a = ed25519_verifying_key_from_seed(&PLANE_B_SEED_A);
    let mut trusted = BTreeMap::new();
    trusted.insert(compute_keyid(&pk_a), pk_a);

    // Malformed subject sha256 (empty, short, uppercase, non-hex) rejected
    for bad_sha in [
        "",
        "deadbeef",
        "sha256:deadbeef",
        "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855",
        "g3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ] {
        let mut s = sample_bundle_statement();
        s.subject[0]
            .digest
            .insert("sha256".to_string(), bad_sha.to_string());
        let env = sign_build_trust_bundle(&s, &PLANE_B_SEED_A).expect("sign");
        assert!(
            matches!(
                verify_build_trust_bundle(&env, &trusted),
                Err(TokenError::InvalidTrustBundle(_))
            ),
            "expected bad sha256 `{bad_sha}` to fail"
        );
    }

    // sha256 already prefixed with `sha256:` normalizes cleanly without double prefix
    let mut prefixed = sample_bundle_statement();
    prefixed.subject[0].digest.insert(
        "sha256".to_string(),
        "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string(),
    );
    let env_prefixed = sign_build_trust_bundle(&prefixed, &PLANE_B_SEED_A).expect("sign");
    let v = verify_build_trust_bundle(&env_prefixed, &trusted).expect("prefixed sha256 ok");
    assert_eq!(
        v.primary_artifact_digest,
        "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );

    // Wrong _type, wrong predicateType, empty subject, empty or NUL tr39_prompt_digest rejected
    let mut bad_type = sample_bundle_statement();
    bad_type.statement_type = "https://example.com/bad".to_string();
    assert!(matches!(
        verify_build_trust_bundle(
            &sign_build_trust_bundle(&bad_type, &PLANE_B_SEED_A).expect("sign"),
            &trusted
        ),
        Err(TokenError::InvalidTrustBundle(_))
    ));

    let mut bad_pred = sample_bundle_statement();
    bad_pred.predicate_type = "https://example.com/bad".to_string();
    assert!(matches!(
        verify_build_trust_bundle(
            &sign_build_trust_bundle(&bad_pred, &PLANE_B_SEED_A).expect("sign"),
            &trusted
        ),
        Err(TokenError::InvalidTrustBundle(_))
    ));

    let mut no_subj = sample_bundle_statement();
    no_subj.subject.clear();
    assert!(matches!(
        verify_build_trust_bundle(
            &sign_build_trust_bundle(&no_subj, &PLANE_B_SEED_A).expect("sign"),
            &trusted
        ),
        Err(TokenError::InvalidTrustBundle(_))
    ));

    for bad_prompt in ["", "blake3:abc\0def"] {
        let mut s = sample_bundle_statement();
        s.predicate.cognitive_slsa.tr39_prompt_digest = bad_prompt.to_string();
        assert!(matches!(
            verify_build_trust_bundle(
                &sign_build_trust_bundle(&s, &PLANE_B_SEED_A).expect("sign"),
                &trusted
            ),
            Err(TokenError::InvalidTrustBundle(_))
        ));
    }
}

#[test]
fn bundle_agent_checksum_and_live_mcp_manifest_json_edges() {
    let pk_a = ed25519_verifying_key_from_seed(&PLANE_B_SEED_A);
    let mut trusted = BTreeMap::new();
    trusted.insert(compute_keyid(&pk_a), pk_a);

    // agent_checksum edges: empty model list, unlisted model, NUL/empty model digest
    let mut no_models = sample_bundle_statement();
    no_models
        .predicate
        .cognitive_slsa
        .allowed_model_digests
        .clear();
    let v_no_models = verify_build_trust_bundle(
        &sign_build_trust_bundle(&no_models, &PLANE_B_SEED_A).expect("sign"),
        &trusted,
    )
    .expect("verify");
    assert!(matches!(
        v_no_models.default_agent_checksum(),
        Err(TokenError::InvalidTrustBundle(_))
    ));

    let mut nul_model = sample_bundle_statement();
    nul_model
        .predicate
        .cognitive_slsa
        .allowed_model_digests
        .push("bad\0model".to_string());
    let v_nul = verify_build_trust_bundle(
        &sign_build_trust_bundle(&nul_model, &PLANE_B_SEED_A).expect("sign"),
        &trusted,
    )
    .expect("verify");
    assert!(matches!(
        v_nul.agent_checksum_for_model("bad\0model"),
        Err(TokenError::InvalidTrustBundle(_))
    ));
    assert!(matches!(
        v_nul.agent_checksum_for_model(""),
        Err(TokenError::InvalidTrustBundle(_))
    ));
    assert!(matches!(
        v_nul.agent_checksum_for_model("unlisted:model"),
        Err(TokenError::InvalidTrustBundle(_))
    ));

    // Sensitivity of compute_agent_checksum to every input field
    let base = compute_agent_checksum("p1", "m1", "mod1", "art1");
    assert_ne!(base, compute_agent_checksum("p2", "m1", "mod1", "art1"));
    assert_ne!(base, compute_agent_checksum("p1", "m2", "mod1", "art1"));
    assert_ne!(base, compute_agent_checksum("p1", "m1", "mod2", "art1"));
    assert_ne!(base, compute_agent_checksum("p1", "m1", "mod1", "art2"));

    // Live MCP manifest JSON JCS canonicalization verification
    let tools_a = json!({"z": 1, "a": [1, 2]});
    let tools_b = json!({"a": [1, 2], "z": 1});
    let jcs_a = canonicalize_jcs_value(&tools_a).expect("jcs");
    let digest_a = format!(
        "blake3:{}",
        hex::encode(blake3::hash(jcs_a.as_bytes()).as_bytes())
    );
    let mut s = sample_bundle_statement();
    s.predicate
        .caplock_handoff
        .pinned_mcp_manifests
        .insert("mcp://search".to_string(), digest_a.clone());
    let verified = verify_build_trust_bundle(
        &sign_build_trust_bundle(&s, &PLANE_B_SEED_A).expect("sign"),
        &trusted,
    )
    .expect("verify");
    let reg = verified.to_mcp_pin_registry();
    assert_eq!(
        reg.verify_live_manifest_json("mcp://search", &tools_b)
            .expect("reordered JCS matches"),
        digest_a
    );
    assert!(matches!(
        reg.verify_live_manifest_json("mcp://search", &json!({"a": [1, 3], "z": 1})),
        Err(TokenError::ManifestDrift { .. })
    ));
}

// =========================================================================
// 4. EBDP/v1 Clock, Args Canonicalization, branch_prefix & Flood Guard (`ebdp.rs`)
// =========================================================================

#[test]
fn ebdp_args_canonicalization_clock_boundaries_and_malformed_branch_prefix() {
    let pdp_pk = ed25519_verifying_key_from_seed(&PDP_SEED);
    let nonce = format!("base64url:{}", URL_SAFE_NO_PAD.encode([0x21_u8; 24]));

    // 1. Empty string vs {} vs null vs [] MUST produce 4 strictly distinct call_digests
    let args_variants = [json!(""), json!({}), json!(null), json!([])];
    let digests: BTreeSet<String> = args_variants
        .iter()
        .map(|a| {
            compute_ebdp_call_digest(&EbdpCallBinding {
                target_uri: "https://payments.acme.internal/v2/refund",
                tool_name: "POST /v2/refund",
                canonical_args: a,
                agent_checksum: "blake3:agent01",
                nonce: &nonce,
                exp: 1_700_000_030,
            })
            .expect("digest")
        })
        .collect();
    assert_eq!(digests.len(), 4);

    // Permit signed for `{}` MUST reject `null`, `""`, and `[]` without consuming nonce
    let (permit_obj, obj_nonce) = make_signed_ebdp("p-obj", 0x31, &json!({}), 1_700_000_030);
    let guard = EbdpReplayGuard::new();
    for wrong_arg in [json!(null), json!(""), json!([])] {
        let wrong_binding = EbdpCallBinding {
            target_uri: "https://payments.acme.internal/v2/refund",
            tool_name: "POST /v2/refund",
            canonical_args: &wrong_arg,
            agent_checksum: "blake3:agent01",
            nonce: &obj_nonce,
            exp: 1_700_000_030,
        };
        assert_eq!(
            verify_ebdp_permit(
                &permit_obj,
                &wrong_binding,
                "blake3:manifest01",
                &pdp_pk,
                1_700_000_010,
                &guard,
            ),
            Err(TokenError::EbdpParameterSubstitution)
        );
    }
    assert_eq!(guard.active_count(), 0);

    // Deeply nested canonical_args exceeding MAX_JCS_DEPTH rejected
    let mut deep = Value::Null;
    for _ in 0..=MAX_JCS_DEPTH {
        let mut m = Map::new();
        m.insert("k".to_string(), deep);
        deep = Value::Object(m);
    }
    assert!(matches!(
        compute_ebdp_call_digest(&EbdpCallBinding {
            target_uri: "https://payments.acme.internal/v2/refund",
            tool_name: "POST /v2/refund",
            canonical_args: &deep,
            agent_checksum: "blake3:agent01",
            nonce: &nonce,
            exp: 1_700_000_030,
        }),
        Err(TokenError::Canonicalization(_))
    ));
}

#[test]
fn ebdp_malformed_branch_prefix_and_exact_clock_boundaries() {
    let pdp_pk = ed25519_verifying_key_from_seed(&PDP_SEED);
    let guard = EbdpReplayGuard::new();

    // 2. Malformed branch_prefix / hex MUST be rejected BEFORE consuming replay cache
    for bad_prefix in [
        "",
        "0194b8f27c417e2",   // 15 chars
        "0194b8f27c417e200", // 17 chars
        "0194B8F27C417E20",  // uppercase hex
        "0194b8f27c417e2g",  // non-hex
        "0x0194b8f27c417e",  // 0x prefix
        "not-valid-hex!!!",
    ] {
        let (mut bad_p, n) = make_signed_ebdp("p-bad-prefix", 0x32, &json!({}), 1_700_000_030);
        bad_p.epoch_watermark.branch_prefix = bad_prefix.to_string();
        bad_p.sig.clear();
        sign_ebdp_permit(&mut bad_p, &PDP_SEED).expect("re-sign with bad branch_prefix");
        let b = EbdpCallBinding {
            target_uri: "https://payments.acme.internal/v2/refund",
            tool_name: "POST /v2/refund",
            canonical_args: &json!({}),
            agent_checksum: "blake3:agent01",
            nonce: &n,
            exp: 1_700_000_030,
        };
        assert!(
            matches!(
                verify_ebdp_permit(
                    &bad_p,
                    &b,
                    "blake3:manifest01",
                    &pdp_pk,
                    1_700_000_010,
                    &guard
                ),
                Err(TokenError::InvalidEbdp(_))
            ),
            "expected malformed branch_prefix `{bad_prefix}` to fail"
        );
    }
    assert_eq!(guard.active_count(), 0);
}

#[test]
fn ebdp_exact_clock_boundaries_and_u64_max() {
    let pdp_pk = ed25519_verifying_key_from_seed(&PDP_SEED);
    let guard = EbdpReplayGuard::new();

    // Exact clock boundaries: now == exp passes, now == exp + 1 fails, u64::MAX safe
    let (p_exact, n_exact) = make_signed_ebdp("p-exact-exp", 0x33, &json!({}), 1_700_000_030);
    let b_exact = EbdpCallBinding {
        target_uri: "https://payments.acme.internal/v2/refund",
        tool_name: "POST /v2/refund",
        canonical_args: &json!({}),
        agent_checksum: "blake3:agent01",
        nonce: &n_exact,
        exp: 1_700_000_030,
    };
    // Expired by 1s rejected without consuming nonce
    assert_eq!(
        verify_ebdp_permit(
            &p_exact,
            &b_exact,
            "blake3:manifest01",
            &pdp_pk,
            1_700_000_031,
            &guard,
        ),
        Err(TokenError::EbdpExpired {
            now: 1_700_000_031,
            exp: 1_700_000_030,
        })
    );
    assert_eq!(guard.active_count(), 0);
    // Exact now == exp passes and consumes nonce
    verify_ebdp_permit(
        &p_exact,
        &b_exact,
        "blake3:manifest01",
        &pdp_pk,
        1_700_000_030,
        &guard,
    )
    .expect("now == exp valid");
    // Exact now == exp replay MUST still be blocked (purge_expired must NOT evict exp == now!)
    guard.purge_expired(1_700_000_030);
    assert_eq!(
        verify_ebdp_permit(
            &p_exact,
            &b_exact,
            "blake3:manifest01",
            &pdp_pk,
            1_700_000_030,
            &guard,
        ),
        Err(TokenError::EbdpReplayDetected {
            permit_id: "p-exact-exp".to_string(),
        })
    );

    // u64::MAX exp + now works with zero overflow
    let (p_max, n_max) = make_signed_ebdp("p-u64-max", 0x34, &json!({}), u64::MAX);
    let b_max = EbdpCallBinding {
        target_uri: "https://payments.acme.internal/v2/refund",
        tool_name: "POST /v2/refund",
        canonical_args: &json!({}),
        agent_checksum: "blake3:agent01",
        nonce: &n_max,
        exp: u64::MAX,
    };
    verify_ebdp_permit(
        &p_max,
        &b_max,
        "blake3:manifest01",
        &pdp_pk,
        u64::MAX,
        &guard,
    )
    .expect("u64::MAX safe");
}

#[test]
fn ebdp_replay_guard_fail_closed_under_unexpired_flood_and_reclaims_only_expired() {
    let pdp_pk = ed25519_verifying_key_from_seed(&PDP_SEED);
    let guard = EbdpReplayGuard::with_capacity(4);
    let t_now = 1_700_000_000_u64;

    // Fill cache to capacity=4 with 2 short-lived (exp = t+10) and 2 long-lived (exp = t+100) permits
    let mut permits = Vec::new();
    for i in 0_u8..4 {
        let exp = if i < 2 { t_now + 10 } else { t_now + 100 };
        let (p, n) = make_signed_ebdp(&format!("p-flood-{i}"), 0x40 + i, &json!({"i": i}), exp);
        let args = json!({"i": i});
        let b = EbdpCallBinding {
            target_uri: "https://payments.acme.internal/v2/refund",
            tool_name: "POST /v2/refund",
            canonical_args: &args,
            agent_checksum: "blake3:agent01",
            nonce: &n,
            exp,
        };
        verify_ebdp_permit(&p, &b, "blake3:manifest01", &pdp_pk, t_now, &guard)
            .expect("within capacity");
        permits.push((p, n, args, exp));
    }
    assert_eq!(guard.active_count(), 4);

    // 5th distinct valid unexpired permit at t_now MUST FAIL CLOSED (ReplayCacheExhausted)!
    let (p5, n5) = make_signed_ebdp("p-flood-5", 0x45, &json!({"i": 5}), t_now + 100);
    let args5 = json!({"i": 5});
    let b5 = EbdpCallBinding {
        target_uri: "https://payments.acme.internal/v2/refund",
        tool_name: "POST /v2/refund",
        canonical_args: &args5,
        agent_checksum: "blake3:agent01",
        nonce: &n5,
        exp: t_now + 100,
    };
    assert_eq!(
        verify_ebdp_permit(&p5, &b5, "blake3:manifest01", &pdp_pk, t_now, &guard),
        Err(TokenError::ReplayCacheExhausted { capacity: 4 })
    );

    // CRITICAL: NONE of the 4 unexpired permits may have been silently evicted!
    for (p, n, args, exp) in &permits {
        let b = EbdpCallBinding {
            target_uri: "https://payments.acme.internal/v2/refund",
            tool_name: "POST /v2/refund",
            canonical_args: args,
            agent_checksum: "blake3:agent01",
            nonce: n,
            exp: *exp,
        };
        assert_eq!(
            verify_ebdp_permit(p, &b, "blake3:manifest01", &pdp_pk, t_now, &guard),
            Err(TokenError::EbdpReplayDetected {
                permit_id: p.permit_id.clone(),
            })
        );
    }

    // Advance time to t_now + 11: permits 0 & 1 are now expired, permits 2 & 3 are STILL unexpired.
    // Presenting p5 MUST reclaim ONLY expired entries (0 & 1), admit p5, and KEEP 2 & 3 blocked!
    verify_ebdp_permit(&p5, &b5, "blake3:manifest01", &pdp_pk, t_now + 11, &guard)
        .expect("reclaimed expired slots and admitted p5");
    assert_eq!(guard.active_count(), 3); // permits 2, 3, and 5

    for (p, n, args, exp) in &permits[2..4] {
        let b = EbdpCallBinding {
            target_uri: "https://payments.acme.internal/v2/refund",
            tool_name: "POST /v2/refund",
            canonical_args: args,
            agent_checksum: "blake3:agent01",
            nonce: n,
            exp: *exp,
        };
        assert_eq!(
            verify_ebdp_permit(p, &b, "blake3:manifest01", &pdp_pk, t_now + 11, &guard),
            Err(TokenError::EbdpReplayDetected {
                permit_id: p.permit_id.clone(),
            })
        );
    }

    // Cross-key replay checks: reused nonce with fresh permit_id, and reused permit_id with fresh nonce
    assert!(matches!(
        guard.check_and_consume("brand-new-id", &n5, t_now + 100, t_now + 11),
        Err(TokenError::EbdpReplayDetected { .. })
    ));
    assert!(matches!(
        guard.check_and_consume(
            "p-flood-5",
            "base64url:brand_new_nonce_123456",
            t_now + 100,
            t_now + 11
        ),
        Err(TokenError::EbdpReplayDetected { .. })
    ));

    // with_capacity(0) safely clamps to 1 and fails closed on 2nd unexpired entry
    let min_guard = EbdpReplayGuard::with_capacity(0);
    min_guard
        .check_and_consume("id-1", "n-1", 100, 50)
        .expect("1st ok");
    assert_eq!(
        min_guard.check_and_consume("id-2", "n-2", 100, 50),
        Err(TokenError::ReplayCacheExhausted { capacity: 1 })
    );
}

#[test]
fn ebdp_negative_validation_and_forged_sig_no_cache_pollution() {
    let pdp_pk = ed25519_verifying_key_from_seed(&PDP_SEED);
    let guard = EbdpReplayGuard::new();
    let t = 1_700_000_010_u64;
    let exp = 1_700_000_030_u64;
    let args = json!({"k": "v"});
    let (permit, nonce) = make_signed_ebdp("p-neg-1", 0x61, &args, exp);
    let binding = EbdpCallBinding {
        target_uri: "https://payments.acme.internal/v2/refund",
        tool_name: "POST /v2/refund",
        canonical_args: &args,
        agent_checksum: "blake3:agent01",
        nonce: &nonce,
        exp,
    };

    // Wrong schema
    let mut bad = permit.clone();
    bad.schema = "caplock.ebdp/v2".to_string();
    assert!(matches!(
        verify_ebdp_permit(&bad, &binding, "blake3:manifest01", &pdp_pk, t, &guard),
        Err(TokenError::InvalidEbdp(_))
    ));

    // Empty permit_id
    let mut bad = permit.clone();
    bad.permit_id.clear();
    assert!(matches!(
        verify_ebdp_permit(&bad, &binding, "blake3:manifest01", &pdp_pk, t, &guard),
        Err(TokenError::InvalidEbdp(_))
    ));

    // Empty agent_checksum
    let mut bad = permit.clone();
    bad.agent_checksum.clear();
    let mut b_empty_chk = binding.clone();
    b_empty_chk.agent_checksum = "";
    assert!(matches!(
        verify_ebdp_permit(&bad, &b_empty_chk, "blake3:manifest01", &pdp_pk, t, &guard),
        Err(TokenError::InvalidEbdp(_))
    ));

    // context_segregation_verified == false
    let mut bad = permit.clone();
    bad.taint_state.context_segregation_verified = false;
    assert!(matches!(
        verify_ebdp_permit(&bad, &binding, "blake3:manifest01", &pdp_pk, t, &guard),
        Err(TokenError::InvalidEbdp(_))
    ));

    // Agent checksum mismatch
    let mut b_wrong_chk = binding.clone();
    b_wrong_chk.agent_checksum = "blake3:other";
    assert!(matches!(
        verify_ebdp_permit(
            &permit,
            &b_wrong_chk,
            "blake3:manifest01",
            &pdp_pk,
            t,
            &guard
        ),
        Err(TokenError::AgentChecksumMismatch { .. })
    ));

    // Manifest drift
    assert!(matches!(
        verify_ebdp_permit(&permit, &binding, "blake3:drifted", &pdp_pk, t, &guard),
        Err(TokenError::ManifestDrift { .. })
    ));
    assert_eq!(guard.active_count(), 0);
}

#[test]
fn ebdp_bad_nonce_forged_sig_no_cache_pollution_and_alt_prefix() {
    let pdp_pk = ed25519_verifying_key_from_seed(&PDP_SEED);
    let wrong_pk = ed25519_verifying_key_from_seed(&HOP0_SEED);
    let guard = EbdpReplayGuard::new();
    let t = 1_700_000_010_u64;
    let exp = 1_700_000_030_u64;
    let args = json!({"k": "v"});
    let (permit, nonce) = make_signed_ebdp("p-neg-2", 0x62, &args, exp);
    let binding = EbdpCallBinding {
        target_uri: "https://payments.acme.internal/v2/refund",
        tool_name: "POST /v2/refund",
        canonical_args: &args,
        agent_checksum: "blake3:agent01",
        nonce: &nonce,
        exp,
    };

    // Invalid nonce formats (short <16B, padding, missing prefix)
    for bad_nonce in [
        "raw:aaaaaaaaaaaaaaaaaaaaaaaa",
        "base64url:AAAA=",
        &format!("base64url:{}", URL_SAFE_NO_PAD.encode([0x11_u8; 15])),
    ] {
        let mut bad = permit.clone();
        bad.nonce = bad_nonce.to_string();
        let mut b_n = binding.clone();
        b_n.nonce = bad_nonce;
        assert!(matches!(
            verify_ebdp_permit(&bad, &b_n, "blake3:manifest01", &pdp_pk, t, &guard),
            Err(TokenError::InvalidEbdp(_))
        ));
    }

    // Wrong PDP key, invalid PDP key, and tampered step_seq all fail WITHOUT polluting replay cache
    assert!(matches!(
        verify_ebdp_permit(&permit, &binding, "blake3:manifest01", &wrong_pk, t, &guard),
        Err(TokenError::InvalidEbdp(_))
    ));
    assert!(matches!(
        verify_ebdp_permit(
            &permit,
            &binding,
            "blake3:manifest01",
            &[0xFF; 32],
            t,
            &guard
        ),
        Err(TokenError::InvalidEbdp(_))
    ));
    let mut tampered_step = permit.clone();
    tampered_step.step_seq += 1;
    assert!(matches!(
        verify_ebdp_permit(
            &tampered_step,
            &binding,
            "blake3:manifest01",
            &pdp_pk,
            t,
            &guard
        ),
        Err(TokenError::InvalidEbdp(_))
    ));
    assert_eq!(guard.active_count(), 0);

    // Non-HSM `ed25519:base64url:` sig prefix is also accepted
    let mut alt_prefix = permit;
    alt_prefix.sig = alt_prefix.sig.replace("ed25519-hsm:", "ed25519:");
    verify_ebdp_permit(
        &alt_prefix,
        &binding,
        "blake3:manifest01",
        &pdp_pk,
        t,
        &guard,
    )
    .expect("ed25519:base64url: prefix accepted");
    assert_eq!(guard.active_count(), 1);
}

#[test]
fn mint_from_intent_seal_mismatch_zero_ttl_and_u64_max_saturation() {
    use intentseal_verify::{
        compute_constraint_digest, sign_ed25519_single, verify_intent_seal, ActionTier, ActionType,
        Constraints, IntentSealV1, Quorum, QuorumScheme, Requester, StaticKeyResolver, Target,
        VerifyOptions, INTENTSEAL_SCHEMA_V1,
    };

    let alice_pk = ed25519_verifying_key_from_seed(&ROOT_SEED);
    let hop0_pk = ed25519_verifying_key_from_seed(&HOP0_SEED);
    let mut resolver = StaticKeyResolver::new();
    resolver.insert_signer("did:caplock:acme:alice", alice_pk);

    let constraints = Constraints {
        delta_summary_wysiwys: "test".to_string(),
        allowed_tools: vec!["tool:read".to_string()],
        forbidden_sinks: vec![],
        max_delegation_depth: 1,
        max_spend_usd: 5.0,
        max_external_calls: 10,
        ttl_sec: 0,
    };
    let mut seal = IntentSealV1 {
        schema: INTENTSEAL_SCHEMA_V1.to_string(),
        seal_id: "seal-a".to_string(),
        action_tier: ActionTier::Tier0SingleOob,
        action_type: ActionType::MintHop0AgentMandate,
        requester: Requester {
            sub: "did:caplock:acme:alice".to_string(),
            device_attestation: "oob-ios-secure-enclave:9f3a88c1e0b24d77".to_string(),
        },
        target: Target {
            relying_party_origin: "https://pdp.acme.internal".to_string(),
            resource_uri: "spiffe://acme.prod/ns/agents/sa/orch".to_string(),
            repo_uri: None,
            base_anchor_sha: None,
            target_commit_sha: None,
            build_trust_bundle_digest: None,
            constraint_digest: compute_constraint_digest(&constraints).expect("digest"),
        },
        constraints,
        behavioral_deltas: vec![],
        quorum: Quorum {
            scheme: QuorumScheme::Ed25519Single,
            threshold_m: 1,
            participants_n: 1,
            signers: vec!["did:caplock:acme:alice".to_string()],
            oob_verified: true,
        },
        nonce: format!("base64url:{}", URL_SAFE_NO_PAD.encode([0x88_u8; 24])),
        iat: 1_700_000_000,
        exp: 1_700_000_060,
        sig: String::new(),
        rekor_log_index: None,
    };
    sign_ed25519_single(&mut seal, &ROOT_SEED).expect("sign");
    let verified = verify_intent_seal(&seal, &resolver, &VerifyOptions::default()).expect("verify");

    // ttl_sec == 0 => exp == iat => rejected
    assert!(matches!(
        CapToken::mint_from_intent_seal(
            &verified,
            &seal,
            "tok-0",
            1,
            base_spiffe("orch"),
            "blake3:chk",
            hop0_pk,
            &ROOT_SEED,
        ),
        Err(TokenError::InvalidCapTokenChain(_))
    ));

    // Mismatched verified.seal_id != seal.seal_id rejected
    let mut wrong_verified = verified;
    wrong_verified.seal_id = "seal-other".to_string();
    assert!(matches!(
        CapToken::mint_from_intent_seal(
            &wrong_verified,
            &seal,
            "tok-mismatch",
            1,
            base_spiffe("orch"),
            "blake3:chk",
            hop0_pk,
            &ROOT_SEED,
        ),
        Err(TokenError::InvalidCapTokenChain(_))
    ));

    // iat = u64::MAX - 5, ttl_sec = 3600 saturates exp to u64::MAX cleanly
    seal.iat = u64::MAX - 5;
    seal.exp = u64::MAX;
    seal.constraints.ttl_sec = 3600;
    seal.target.constraint_digest = compute_constraint_digest(&seal.constraints).expect("digest");
    seal.sig.clear();
    sign_ed25519_single(&mut seal, &ROOT_SEED).expect("sign max");
    let v_max = verify_intent_seal(&seal, &resolver, &VerifyOptions::default()).expect("verify");
    let tok = CapToken::mint_from_intent_seal(
        &v_max,
        &seal,
        "tok-max",
        1,
        base_spiffe("orch"),
        "blake3:chk",
        hop0_pk,
        &ROOT_SEED,
    )
    .expect("saturating exp valid");
    assert_eq!(tok.authority.exp, u64::MAX);
}
