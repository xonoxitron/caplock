//! Cryptographic execution-bound agent authority tokens, SPIFFE/WIMSE identities,
//! `BuildTrustBundle/v1` DSSE verifier, offline Biscuit-style capability attenuation (`CapToken`),
//! and single-use `EBDP/v1` execution-bound delegation permits.

#![forbid(unsafe_code)]

pub mod attenuation;
pub mod batch_verify;
pub mod bundle;
pub mod ebdp;
pub mod error;
pub mod spiffe;

pub use attenuation::{
    AttenuationBlock, AuthorityBlock, AuthorizationDecision, AuthorizationQuery, CapToken,
    CapTokenVerifier, Caveat, CompiledCapToken, ContextClass, EffectiveCaveats,
    MintAuthorityParams, CAPTOKEN_AUTHORITY_DOMAIN, CAPTOKEN_BLOCK_DOMAIN,
};
pub use batch_verify::{is_canonical_non_small_order_ed25519_key, verify_ed25519_batch_strict};
pub use bundle::{
    caisson_declassifier_pin_uri, compute_agent_checksum, compute_bundle_digest, compute_keyid,
    compute_mcp_root, dsse_pae, sign_build_trust_bundle, verify_build_trust_bundle,
    BuildTrustBundlePredicate, BuildTrustBundleStatement, BulkheadHandoff, CaplockHandoff,
    CognitiveSlsa, DsseEnvelope, DsseSignature, EuCra2027Dossier, ExpectedServiceEdge,
    KevSymbolEntry, McpManifestPinRegistry, ProofLockRef, SharedDaemonProfile, Subject,
    VerifiedTrustBundle, AGENT_CHECKSUM_DOMAIN_SEP, AGENT_CHECKSUM_DOMAIN_V1,
    BUILD_TRUST_BUNDLE_PREDICATE_V1, CAISSON_DECLASSIFIER_URI_PREFIX, DSSE_IN_TOTO_PAYLOAD_TYPE,
    IN_TOTO_STATEMENT_V1,
};
pub use ebdp::{
    compute_ebdp_call_digest, compute_ebdp_call_digest_raw, ebdp_signing_payload, sign_ebdp_permit,
    verify_ebdp_batch, verify_ebdp_permit, EbdpCallBinding, EbdpPermit, EbdpReplayGuard,
    EbdpTaintState, EpochWatermark, VerifiedEbdp, DEFAULT_REPLAY_CACHE_CAPACITY, EBDP_DOMAIN_SEP,
    EBDP_SCHEMA_V1,
};
pub use error::TokenError;
pub use spiffe::{
    SpiffeId, TrustDomainPolicy, WimseWorkloadIdentity, MAX_SPIFFE_URI_LEN, MAX_TRUST_DOMAIN_LEN,
};

/// Re-exported `IntentSeal/v1` schema identifier for Hop-0 root-mandate binding.
pub const HOP0_SEAL_SCHEMA: &str = intentseal_verify::INTENTSEAL_SCHEMA_V1;

/// Re-exported `X-Caplock-Lineage` header name for taint-bound permit binding.
pub const TAINT_LINEAGE_HEADER: &str = caplock_taint::LINEAGE_HEADER_NAME;

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Arc;
    use std::time::Instant;

    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use base64::Engine as _;
    use caplock_taint::TaintLabel;
    use ed25519_dalek::{Signer as _, SigningKey};
    use intentseal_verify::{canonicalize_jcs, ed25519_verifying_key_from_seed};

    use super::*;

    const PLANE_B_SEED: [u8; 32] = [0x33; 32];
    const PLANE_B_PK_HEX: &str = "17cb79fb2b4120f2b1ec65e4198d6e08b28e813feb01e4a400839b85e18080ce";
    const PLANE_B_KEYID: &str =
        "blake3:af3da09f0f0b45c64f3259fb3870249e810be4383c4c5c89eeeb5f14a2723e51";
    const GOLDEN_BUNDLE_DIGEST: &str =
        "blake3:de32e242fb1a6cbf0dee353fc9f151d4070d99d087d87038d8f65ce6840dc1cd";
    const GOLDEN_PAE_BLAKE3: &str =
        "5a61f08f0230db912ceccdef2a8d81eb4c8c7c14c5fb2d7ec153b6adf6281a25";
    const GOLDEN_DSSE_SIG: &str =
        "v7Gm+mHCOqtu/LCBxwVJsm6JmGmPJE5fOrBJ4EYie8Mhv1FXu4UA59m016IQXa1Nz7gbYEa/nt0HnM6XwW1iAw==";
    const GOLDEN_MCP_ROOT: &str =
        "blake3:c5dd006fc16f6654b1361d26808aea79c38baa39390fdc74de342465b3ffc3dc";
    const GOLDEN_AGENT_CHECKSUM: &str =
        "blake3:9ced235689a6ca753f0e85bf45103e244bdd2080ad6537e987bfa200713916fe";

    fn golden_trust_bundle_statement() -> BuildTrustBundleStatement {
        let mut subject_digest = BTreeMap::new();
        subject_digest.insert(
            "sha256".to_string(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string(),
        );

        let mut pinned_mcp_manifests = BTreeMap::new();
        pinned_mcp_manifests.insert(
            "mcp://github-readonly".to_string(),
            "blake3:91d4f20000000000000000000000000000000000000000000000000000005c81".to_string(),
        );
        pinned_mcp_manifests.insert(
            "mcp://jira".to_string(),
            "blake3:55ee6600000000000000000000000000000000000000000000000000000010aa".to_string(),
        );

        BuildTrustBundleStatement {
            statement_type: IN_TOTO_STATEMENT_V1.to_string(),
            predicate_type: BUILD_TRUST_BUNDLE_PREDICATE_V1.to_string(),
            subject: vec![Subject {
                name: "oci://registry.acme/payments-api:v4.12.0".to_string(),
                digest: subject_digest,
            }],
            predicate: BuildTrustBundlePredicate {
                cognitive_slsa: CognitiveSlsa {
                    plane_a_diff_digest:
                        "blake3:11a9000000000000000000000000000000000000000000000000000000000001"
                            .to_string(),
                    context_lock_root:
                        "blake3:8f41c0000000000000000000000000000000000000000000000000000000d92a"
                            .to_string(),
                    tr39_prompt_digest:
                        "blake3:4a92e10000000000000000000000000000000000000000000000000000007b03"
                            .to_string(),
                    pkggate_lock_digest:
                        "blake3:5f02000000000000000000000000000000000000000000000000000000000002"
                            .to_string(),
                    allowed_model_digests: vec![
                        "anthropic:claude-opus-5.5@sha256:77b2000000000000000000000000000000000000000000000000000000000001"
                            .to_string(),
                    ],
                    plane_b_builder_id: "https://github.com/ironforge-dev/plane-b-runner@v1.4"
                        .to_string(),
                },
                caplock_handoff: CaplockHandoff {
                    pinned_mcp_manifests,
                    tier0_ebdp_sinks: vec![
                        "POST /v2/refund".to_string(),
                        "aws:iam:AssumeRole".to_string(),
                    ],
                    intentseal_refs: vec!["rekor://491827341".to_string()],
                },
                bulkhead_handoff: BulkheadHandoff {
                    elf_build_ids: vec!["4e9a11223344556677889900aabbccddeeff00f1".to_string()],
                    shared_daemon_profile: SharedDaemonProfile {
                        is_multitenant: true,
                        immutable_pools: vec![
                            "tcp://postgres-ledger:5432".to_string(),
                            "tcp://redis:6379".to_string(),
                        ],
                    },
                    expected_service_edges: vec![ExpectedServiceEdge {
                        proc: "/app/payments-api".to_string(),
                        allow_sinks: vec![
                            "tls://postgres-ledger:5432".to_string(),
                            "file:/etc/app/cfg.yaml".to_string(),
                        ],
                    }],
                    kev_symbol_map: vec![KevSymbolEntry {
                        purl: "pkg:deb/debian/openssl@3.0.11".to_string(),
                        entry_symbols: vec!["SSL_do_handshake".to_string()],
                    }],
                    symbol_digest_map_oci: Some(
                        "oci://registry.acme/payments-api:v4.12.0.symbols.zst".to_string(),
                    ),
                },
                proof_lock: Some(ProofLockRef {
                    digest:
                        "blake3:7d33000000000000000000000000000000000000000000000000000000000003"
                            .to_string(),
                    verified: true,
                }),
                eu_cra_2027_dossier: EuCra2027Dossier {
                    regulation: "EU-2024-2847".to_string(),
                    sbom_ref: "cyclonedx-1.6://blake3:aa12000000000000000000000000000000000000000000000000000000000004"
                        .to_string(),
                    aibom_ref: "spdx-3.0-ai://blake3:bb34000000000000000000000000000000000000000000000000000000000005"
                        .to_string(),
                    continuous_boundary_delta: "MONOTONIC_ZERO_UNRATIFIED_EXPANSION".to_string(),
                    rekor_uuid:
                        "24296fb24b8ad77a000000000000000000000000000000000000000000000001"
                            .to_string(),
                },
            },
        }
    }

    #[test]
    fn protocol_constants_match_spec() {
        assert_eq!(EBDP_SCHEMA_V1, "caplock.ebdp/v1");
        assert_eq!(AGENT_CHECKSUM_DOMAIN_V1, "caplock.checksum.v1");
        assert_eq!(HOP0_SEAL_SCHEMA, "intentseal/v1");
        assert_eq!(TAINT_LINEAGE_HEADER, "X-Caplock-Lineage");
    }

    #[test]
    fn spiffe_and_wimse_parsing_trust_domain_and_pop() {
        let id = SpiffeId::parse("spiffe://acme.prod/ns/agents/sa/issue-triage").expect("valid");
        assert_eq!(id.trust_domain(), "acme.prod");
        assert_eq!(id.path(), "/ns/agents/sa/issue-triage");
        assert_eq!(id.namespace(), Some("agents"));
        assert_eq!(id.service_account(), Some("issue-triage"));

        let mut policy = TrustDomainPolicy::allowing_domains(["acme.prod"]);
        policy.require_path_prefix("/ns/agents/");
        policy.validate(&id).expect("allowed domain & prefix");

        let foreign = SpiffeId::parse("spiffe://evil.ext/ns/agents/sa/x").expect("valid syntax");
        assert!(matches!(
            policy.validate(&foreign),
            Err(TokenError::UntrustedSpiffeDomain { .. })
        ));

        // Reject malformed SPIFFE URIs
        for bad in [
            "https://acme.prod/ns/a",
            "spiffe://ACME.PROD/ns/a",
            "spiffe://acme.prod/ns/../sa/a",
            "spiffe://acme.prod/ns/a/",
            "spiffe://acme.prod/ns/a?foo=1",
            "spiffe://.acme.prod/ns/a",
        ] {
            assert!(
                SpiffeId::parse(bad).is_err(),
                "expected `{bad}` to be rejected"
            );
        }

        // WIMSE Proof-of-Possession verification
        let pop_seed = [0x42_u8; 32];
        let sk = SigningKey::from_bytes(&pop_seed);
        let wimse = WimseWorkloadIdentity {
            spiffe_id: id,
            pop_verifying_key: sk.verifying_key().to_bytes(),
            agent_checksum: GOLDEN_AGENT_CHECKSUM.to_string(),
            iat: 1_798_234_800,
            exp: 1_798_238_400,
        };
        let challenge = b"caplock-wimse-challenge-v1";
        let sig = sk.sign(challenge).to_bytes();
        wimse
            .verify_pop(challenge, &sig, Some(1_798_235_000))
            .expect("valid PoP");
        assert!(wimse
            .verify_pop(b"wrong-challenge", &sig, Some(1_798_235_000))
            .is_err());
        assert!(wimse
            .verify_pop(challenge, &sig, Some(1_798_238_401))
            .is_err());
    }

    #[test]
    fn golden_vector_build_trust_bundle_dsse_and_agent_checksum() {
        let plane_b_pk = ed25519_verifying_key_from_seed(&PLANE_B_SEED);
        assert_eq!(hex::encode(plane_b_pk), PLANE_B_PK_HEX);
        assert_eq!(compute_keyid(&plane_b_pk), PLANE_B_KEYID);

        let stmt = golden_trust_bundle_statement();
        let jcs = canonicalize_jcs(&stmt).expect("bundle jcs");
        assert_eq!(jcs.len(), 2213);

        let bundle_digest = compute_bundle_digest(&stmt).expect("bundle digest");
        assert_eq!(bundle_digest, GOLDEN_BUNDLE_DIGEST);

        let pae = dsse_pae(DSSE_IN_TOTO_PAYLOAD_TYPE, jcs.as_bytes());
        assert_eq!(
            hex::encode(blake3::hash(&pae).as_bytes()),
            GOLDEN_PAE_BLAKE3
        );

        let envelope = sign_build_trust_bundle(&stmt, &PLANE_B_SEED).expect("dsse sign");
        assert_eq!(envelope.payload.len(), 2952);
        assert_eq!(envelope.signatures.len(), 1);
        assert_eq!(envelope.signatures[0].keyid, PLANE_B_KEYID);
        assert_eq!(envelope.signatures[0].sig, GOLDEN_DSSE_SIG);

        // Verify DSSE envelope and check extracted pins + agent_checksum
        let mut trusted = BTreeMap::new();
        trusted.insert(PLANE_B_KEYID.to_string(), plane_b_pk);
        let verified = verify_build_trust_bundle(&envelope, &trusted).expect("verify bundle");
        assert_eq!(verified.bundle_digest, GOLDEN_BUNDLE_DIGEST);
        assert_eq!(verified.mcp_root, GOLDEN_MCP_ROOT);
        assert_eq!(
            verified.default_agent_checksum().expect("checksum"),
            GOLDEN_AGENT_CHECKSUM
        );

        // Pin registry enforces MCP manifest digest and Tier-0 EBDP sinks
        let registry = verified.to_mcp_pin_registry();
        assert!(registry.requires_tier0_ebdp("POST /v2/refund"));
        assert!(registry.requires_tier0_ebdp("aws:iam:AssumeRole"));
        assert!(!registry.requires_tier0_ebdp("GET /healthz"));
        registry
            .verify_live_manifest_digest(
                "mcp://github-readonly",
                "blake3:91d4f20000000000000000000000000000000000000000000000000000005c81",
            )
            .expect("pinned digest matches");
        assert!(matches!(
            registry.verify_live_manifest_digest("mcp://github-readonly", "blake3:deadbeef"),
            Err(TokenError::ManifestDrift { .. })
        ));
        assert!(matches!(
            registry.verify_live_manifest_digest("mcp://unknown", "blake3:0000"),
            Err(TokenError::UnpinnedMcpServer(_))
        ));

        // Negative DSSE test: tampered payload MUST fail verification
        let mut tampered = envelope;
        let mut raw = STANDARD.decode(tampered.payload.as_bytes()).expect("b64");
        raw[10] ^= 0x01;
        tampered.payload = STANDARD.encode(&raw);
        assert!(matches!(
            verify_build_trust_bundle(&tampered, &trusted),
            Err(TokenError::InvalidDsseEnvelope(_))
        ));
    }

    fn sample_captoken_chain() -> (CapToken, CapToken, [u8; 32], [u8; 32], [u8; 32]) {
        let root_seed = [0x11_u8; 32];
        let hop0_seed = [0x22_u8; 32];
        let hop1_seed = [0x33_u8; 32];
        let root_pk = ed25519_verifying_key_from_seed(&root_seed);
        let hop0_pk = ed25519_verifying_key_from_seed(&hop0_seed);

        let orchestrator =
            SpiffeId::parse("spiffe://acme.prod/ns/agents/sa/orchestrator").expect("spiffe");
        let triage =
            SpiffeId::parse("spiffe://acme.prod/ns/agents/sa/issue-triage").expect("spiffe");

        let root_token = CapToken::mint(
            MintAuthorityParams {
                token_id: "tok-hop0-001".to_string(),
                sub: "did:caplock:acme:eng-alice".to_string(),
                root_seal_id: "0194b8f2-7c41-7e20-9a11-4d3e8f2a901b".to_string(),
                epoch_prefix: 0x0194_b8f2_7c41_7e20,
                actor_spiffe_id: orchestrator,
                agent_checksum: "blake3:hop0checksum".to_string(),
                caveats: vec![
                    Caveat::AllowedTools(BTreeSet::from([
                        "mcp://github-readonly/issues:read".to_string(),
                        "mcp://github-readonly/issues:label".to_string(),
                        "mcp://code-search/query".to_string(),
                    ])),
                    Caveat::ForbiddenSinks(BTreeSet::from(["aws:iam:*".to_string()])),
                    Caveat::max_spend_usd(25.0).expect("usd"),
                    Caveat::MaxDelegationDepth(3),
                    Caveat::ExpiresAt(1_798_238_400),
                    Caveat::TargetPrefix("https://api.github.com/repos/acme/".to_string()),
                ],
                next_key: hop0_pk,
                iat: 1_798_234_800,
                exp: 1_798_238_400,
            },
            &root_seed,
        )
        .expect("mint root token");

        let hop1_token = root_token
            .attenuate(
                &hop0_seed,
                triage,
                "blake3:hop1checksum",
                vec![
                    Caveat::AllowedTools(BTreeSet::from([
                        "mcp://github-readonly/issues:read".to_string()
                    ])),
                    Caveat::ForbiddenSinks(BTreeSet::from(["shell:*".to_string()])),
                    Caveat::max_spend_usd(2.0).expect("usd"),
                    Caveat::MaxDelegationDepth(1),
                    Caveat::ExpiresAt(1_798_236_000),
                    Caveat::TargetPrefix(
                        "https://api.github.com/repos/acme/payments-api/".to_string(),
                    ),
                    Caveat::RequireContextClass(ContextClass::UntrustedWorkerZeroSecret),
                ],
                [0u8; 32],
            )
            .expect("valid monotonic hop-1 attenuation");

        (root_token, hop1_token, root_pk, hop0_seed, hop1_seed)
    }

    #[test]
    fn captoken_monotonic_attenuation_and_widening_rejection() {
        let (root_token, hop1_token, root_pk, hop0_seed, hop1_seed) = sample_captoken_chain();
        let hop1_pk = ed25519_verifying_key_from_seed(&hop1_seed);
        let triage =
            SpiffeId::parse("spiffe://acme.prod/ns/agents/sa/issue-triage").expect("spiffe");

        for bad_caveat in [
            Caveat::AllowedTools(BTreeSet::from(["shell:exec".to_string()])),
            Caveat::max_spend_usd(50.0).expect("usd"),
            Caveat::ExpiresAt(1_798_240_000),
            Caveat::TargetPrefix("https://api.github.com/".to_string()),
        ] {
            assert!(matches!(
                root_token.attenuate(
                    &hop0_seed,
                    triage.clone(),
                    "blake3:hop1checksum",
                    vec![bad_caveat],
                    hop1_pk,
                ),
                Err(TokenError::NonMonotonicAttenuation(_))
            ));
        }

        let encoded = hop1_token.encode_base64url().expect("encode");
        let decoded = CapToken::decode_base64url(&encoded).expect("decode");
        assert_eq!(decoded, hop1_token);

        let ok_query = AuthorizationQuery {
            tool_name: "mcp://github-readonly/issues:read",
            target_uri: "https://api.github.com/repos/acme/payments-api/issues/42",
            requested_spend_microusd: 1_500_000,
            now_unix_sec: 1_798_235_000,
            active_agent_checksum: "blake3:hop1checksum",
            active_context_class: ContextClass::UntrustedWorkerZeroSecret,
        };
        let eff = decoded
            .verify_and_authorize(&root_pk, &ok_query)
            .expect("authorized");
        assert_eq!(eff.current_depth, 1);
        assert_eq!(eff.max_spend_microusd, Some(2_000_000));

        let mut over_spend = ok_query.clone();
        over_spend.requested_spend_microusd = 2_500_000;
        assert!(matches!(
            decoded.verify_and_authorize(&root_pk, &over_spend),
            Err(TokenError::CaveatDenied(_))
        ));
        let mut pruned_tool = ok_query.clone();
        pruned_tool.tool_name = "mcp://code-search/query";
        assert!(matches!(
            decoded.verify_and_authorize(&root_pk, &pruned_tool),
            Err(TokenError::CaveatDenied(_))
        ));
        let mut wrong_class = ok_query.clone();
        wrong_class.active_context_class = ContextClass::PrivilegedPlannerCleanOnly;
        assert!(matches!(
            decoded.verify_and_authorize(&root_pk, &wrong_class),
            Err(TokenError::CaveatDenied(_))
        ));

        let mut tampered_link = decoded.clone();
        tampered_link.blocks[0].prev_block_digest[0] ^= 0xFF;
        assert!(matches!(
            tampered_link.verify_and_authorize(&root_pk, &ok_query),
            Err(TokenError::InvalidCapTokenChain(_))
        ));
        assert!(matches!(
            decoded.attenuate(
                &hop1_seed,
                SpiffeId::parse("spiffe://acme.prod/ns/agents/sa/leaf").expect("spiffe"),
                "blake3:leaf",
                vec![],
                [0u8; 32],
            ),
            Err(TokenError::InvalidCapTokenChain(_))
        ));
    }

    #[test]
    fn captoken_offline_verification_sub_100us_benchmark() {
        let (root_token, hop1_token, root_pk, _, _) = sample_captoken_chain();
        let hop0_query = AuthorizationQuery {
            tool_name: "mcp://github-readonly/issues:read",
            target_uri: "https://api.github.com/repos/acme/payments-api/issues/42",
            requested_spend_microusd: 1_000_000,
            now_unix_sec: 1_798_235_000,
            active_agent_checksum: "blake3:hop0checksum",
            active_context_class: ContextClass::PrivilegedPlannerCleanOnly,
        };
        let ok_query = AuthorizationQuery {
            tool_name: "mcp://github-readonly/issues:read",
            target_uri: "https://api.github.com/repos/acme/payments-api/issues/42",
            requested_spend_microusd: 1_500_000,
            now_unix_sec: 1_798_235_000,
            active_agent_checksum: "blake3:hop1checksum",
            active_context_class: ContextClass::UntrustedWorkerZeroSecret,
        };

        // 1. Cold Hop-0 Ed25519 verify_strict + Datalog caveat eval (zero cache) < 0.1 ms
        for _ in 0..20 {
            let _ = root_token.verify_and_authorize(&root_pk, &hop0_query);
        }
        let cold_iters = 500_u32;
        let cold_start = Instant::now();
        for _ in 0..cold_iters {
            root_token
                .verify_and_authorize(&root_pk, &hop0_query)
                .expect("cold verify");
        }
        let cold_avg_us = cold_start.elapsed().as_secs_f64() * 1_000_000.0 / f64::from(cold_iters);
        let cold_budget_us = if cfg!(debug_assertions) {
            1_000.0
        } else {
            100.0
        };
        assert!(
            cold_avg_us < cold_budget_us,
            "cold offline CapToken verify_strict exceeded {cold_budget_us}us budget: avg = {cold_avg_us:.2} us"
        );

        // 2. Multi-hop steady-state offline CapTokenVerifier < 0.02 ms (20 us) in release
        let verifier = CapTokenVerifier::new();
        verifier
            .verify_and_authorize(&hop1_token, &root_pk, &ok_query)
            .expect("prime verifier");
        let hot_iters = 2_000_u32;
        let hot_start = Instant::now();
        for _ in 0..hot_iters {
            verifier
                .verify_and_authorize(&hop1_token, &root_pk, &ok_query)
                .expect("hot verify");
        }
        let hot_avg_us = hot_start.elapsed().as_secs_f64() * 1_000_000.0 / f64::from(hot_iters);
        let hot_budget_us = if cfg!(debug_assertions) { 250.0 } else { 20.0 };
        assert!(
            hot_avg_us < hot_budget_us,
            "hot multi-hop CapTokenVerifier exceeded {hot_budget_us}us budget: avg = {hot_avg_us:.2} us"
        );

        // 1-bit tampered signature MUST miss commitment cache and fail verify_strict
        let mut tampered_sig = hop1_token;
        tampered_sig.blocks[0].sig[0] ^= 0x01;
        assert!(matches!(
            verifier.verify_and_authorize(&tampered_sig, &root_pk, &ok_query),
            Err(TokenError::InvalidCapTokenChain(_))
        ));
    }

    fn make_signed_ebdp(
        pdp_seed: &[u8; 32],
        args: &serde_json::Value,
        manifest_hash: &str,
        nonce: &str,
        exp: u64,
    ) -> EbdpPermit {
        let binding = EbdpCallBinding {
            target_uri: "https://payments.acme.internal/v2/refund",
            tool_name: "POST /v2/refund",
            canonical_args: args,
            agent_checksum: GOLDEN_AGENT_CHECKSUM,
            nonce,
            exp,
        };
        let mut permit = EbdpPermit {
            schema: EBDP_SCHEMA_V1.to_string(),
            permit_id: "0194b8f5-9012-7b11-88c3-9a01f2d34e55".to_string(),
            ibct_digest: "blake3:44f9e81c00000000000000000000000000000000000000000000000000000001"
                .to_string(),
            agent_checksum: GOLDEN_AGENT_CHECKSUM.to_string(),
            call_digest: compute_ebdp_call_digest(&binding).expect("call digest"),
            tool_manifest_hash: manifest_hash.to_string(),
            taint_state: EbdpTaintState::from_taint_label(TaintLabel::clean_signed(), None),
            step_seq: 14,
            epoch_watermark: EpochWatermark {
                tenant_epoch: 4091,
                branch_prefix: "0194b8f27c417e20".to_string(),
            },
            nonce: nonce.to_string(),
            exp,
            pdp_quorum_policy_hash:
                "blake3:f00d123400000000000000000000000000000000000000000000000000000001"
                    .to_string(),
            sig: String::new(),
        };
        sign_ebdp_permit(&mut permit, pdp_seed).expect("sign ebdp");
        permit
    }

    #[test]
    fn ebdp_canonical_call_hash_substitution_defense_and_concurrent_replay_guard() {
        let pdp_seed = [0x55_u8; 32];
        let pdp_pk = ed25519_verifying_key_from_seed(&pdp_seed);
        let nonce = format!("base64url:{}", URL_SAFE_NO_PAD.encode([0xAB_u8; 32]));
        let exp = 1_798_234_830_u64;
        let now = 1_798_234_810_u64;
        let manifest_hash =
            "blake3:91d4f20000000000000000000000000000000000000000000000000000005c81";

        let args_a = serde_json::json!({
            "amount_cents": 2500,
            "currency": "USD",
            "invoice_id": "inv_98765"
        });
        let args_reordered = serde_json::json!({
            "invoice_id": "inv_98765",
            "currency": "USD",
            "amount_cents": 2500
        });
        let permit = make_signed_ebdp(&pdp_seed, &args_a, manifest_hash, &nonce, exp);
        let replay_guard = EbdpReplayGuard::new();

        // Parameter substitution attack ($25 -> $25000) MUST fail BEFORE consuming nonce
        let substituted_args = serde_json::json!({
            "amount_cents": 2_500_000,
            "currency": "USD",
            "invoice_id": "inv_98765"
        });
        let bad_binding = EbdpCallBinding {
            target_uri: "https://payments.acme.internal/v2/refund",
            tool_name: "POST /v2/refund",
            canonical_args: &substituted_args,
            agent_checksum: GOLDEN_AGENT_CHECKSUM,
            nonce: &nonce,
            exp,
        };
        assert_eq!(
            verify_ebdp_permit(
                &permit,
                &bad_binding,
                manifest_hash,
                &pdp_pk,
                now,
                &replay_guard,
            ),
            Err(TokenError::EbdpParameterSubstitution)
        );
        assert_eq!(replay_guard.active_count(), 0);

        // 16-thread concurrent replay race with reordered JCS args: EXACTLY 1 ok, 15 replays
        let shared_guard = Arc::new(replay_guard);
        let shared_permit = Arc::new(permit);
        let results: Vec<Result<VerifiedEbdp, TokenError>> = std::thread::scope(|s| {
            let mut handles = Vec::new();
            for _ in 0..16 {
                let g = Arc::clone(&shared_guard);
                let p = Arc::clone(&shared_permit);
                let args = args_reordered.clone();
                let n = nonce.clone();
                handles.push(s.spawn(move || {
                    let binding = EbdpCallBinding {
                        target_uri: "https://payments.acme.internal/v2/refund",
                        tool_name: "POST /v2/refund",
                        canonical_args: &args,
                        agent_checksum: GOLDEN_AGENT_CHECKSUM,
                        nonce: &n,
                        exp,
                    };
                    verify_ebdp_permit(&p, &binding, manifest_hash, &pdp_pk, now, &g)
                }));
            }
            handles
                .into_iter()
                .map(|h| h.join().expect("thread join"))
                .collect()
        });

        let ok_count = results.iter().filter(|r| r.is_ok()).count();
        let replay_count = results
            .iter()
            .filter(|r| matches!(r, Err(TokenError::EbdpReplayDetected { .. })))
            .count();
        assert_eq!(
            ok_count, 1,
            "exactly one single-use EBDP consumption allowed"
        );
        assert_eq!(
            replay_count, 15,
            "all 15 concurrent replays must be blocked"
        );
    }

    #[test]
    fn mint_from_intent_seal_and_forged_widening_block_rejected() {
        use intentseal_verify::{
            compute_constraint_digest, sign_ed25519_single, verify_intent_seal, ActionTier,
            ActionType, Constraints, IntentSealV1, Quorum, QuorumScheme, Requester,
            StaticKeyResolver, Target, VerifyOptions, INTENTSEAL_SCHEMA_V1,
        };

        let alice_seed = [0x11_u8; 32];
        let root_seed = [0x66_u8; 32];
        let hop0_seed = [0x77_u8; 32];
        let alice_pk = ed25519_verifying_key_from_seed(&alice_seed);
        let root_pk = ed25519_verifying_key_from_seed(&root_seed);
        let hop0_pk = ed25519_verifying_key_from_seed(&hop0_seed);

        let constraints = Constraints {
            delta_summary_wysiwys: "Hop-0 mandate for issue-triage".to_string(),
            allowed_tools: vec!["mcp://github-readonly/issues:read".to_string()],
            forbidden_sinks: vec!["aws:iam:*".to_string(), "shell:exec".to_string()],
            max_delegation_depth: 2,
            max_spend_usd: 10.0,
            max_external_calls: 50,
            ttl_sec: 1800,
        };
        let mut seal = IntentSealV1 {
            schema: INTENTSEAL_SCHEMA_V1.to_string(),
            seal_id: "0194b8f2-7c41-7e20-9a11-4d3e8f2a9099".to_string(),
            action_tier: ActionTier::Tier0SingleOob,
            action_type: ActionType::MintHop0AgentMandate,
            requester: Requester {
                sub: "did:caplock:acme:eng-alice".to_string(),
                device_attestation: "oob-ios-secure-enclave:9f3a88c1e0b24d77".to_string(),
            },
            target: Target {
                relying_party_origin: "https://caplock-pdp.acme.internal".to_string(),
                resource_uri: "spiffe://acme.prod/ns/agents/sa/orchestrator".to_string(),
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
                signers: vec!["did:caplock:acme:eng-alice".to_string()],
                oob_verified: true,
            },
            nonce: format!("base64url:{}", URL_SAFE_NO_PAD.encode([0x5A_u8; 32])),
            iat: 1_798_234_800,
            exp: 1_798_234_860,
            sig: String::new(),
            rekor_log_index: None,
        };
        sign_ed25519_single(&mut seal, &alice_seed).expect("sign seal");

        let mut resolver = StaticKeyResolver::new();
        resolver.insert_signer("did:caplock:acme:eng-alice", alice_pk);
        let verified =
            verify_intent_seal(&seal, &resolver, &VerifyOptions::default()).expect("verify seal");

        let spiffe = SpiffeId::parse("spiffe://acme.prod/ns/agents/sa/orchestrator").expect("id");
        let epoch_prefix = caplock_taint::LineageTaint::build_epoch_prefix(42, &seal.seal_id, 1);
        let token = CapToken::mint_from_intent_seal(
            &verified,
            &seal,
            "tok-from-seal",
            epoch_prefix,
            spiffe.clone(),
            GOLDEN_AGENT_CHECKSUM,
            hop0_pk,
            &root_seed,
        )
        .expect("mint from seal");

        let q = AuthorizationQuery {
            tool_name: "mcp://github-readonly/issues:read",
            target_uri: "mcp://github-readonly",
            requested_spend_microusd: 5_000_000,
            now_unix_sec: 1_798_235_000,
            active_agent_checksum: GOLDEN_AGENT_CHECKSUM,
            active_context_class: ContextClass::PrivilegedPlannerCleanOnly,
        };
        let decision = token
            .verify_and_authorize(&root_pk, &q)
            .expect("authorized");
        assert_eq!(decision.max_spend_microusd, Some(10_000_000));

        // Even if an attacker with hop0_seed manually forges a block with wider spend ($999)
        // bypassing CapToken::attenuate(), the verifier MUST still reject it!
        let valid_hop = token
            .attenuate(
                &hop0_seed,
                spiffe,
                GOLDEN_AGENT_CHECKSUM,
                vec![Caveat::MaxSpendMicroUsd(5_000_000)],
                [0u8; 32],
            )
            .expect("valid hop");
        let mut forged = valid_hop.clone();
        forged.blocks[0].caveats = vec![Caveat::MaxSpendMicroUsd(999_000_000)];
        // Tampered caveat without re-signing fails chain crypto immediately
        assert!(matches!(
            forged.verify_and_authorize(&root_pk, &q),
            Err(TokenError::InvalidCapTokenChain(_))
        ));
    }

    #[test]
    fn caisson_declassifier_pin_verification_and_build_trust_bundle_interop() {
        let mut stmt = golden_trust_bundle_statement();
        let valid_wasm = "blake3:7777777777777777777777777777777777777777777777777777777777777777";
        let pin_uri = caisson_declassifier_pin_uri("caisson-c7-jcs-enum-v1").expect("pin uri");
        assert_eq!(pin_uri, "caisson://declassifier/caisson-c7-jcs-enum-v1");
        stmt.predicate
            .caplock_handoff
            .pinned_mcp_manifests
            .insert(pin_uri, valid_wasm.to_string());

        let plane_b_pk = ed25519_verifying_key_from_seed(&PLANE_B_SEED);
        let envelope = sign_build_trust_bundle(&stmt, &PLANE_B_SEED).expect("sign bundle");
        let mut trusted = BTreeMap::new();
        trusted.insert(PLANE_B_KEYID.to_string(), plane_b_pk);
        let verified = verify_build_trust_bundle(&envelope, &trusted).expect("verify bundle");

        // Adding a CAISSON declassifier pin seamlessly folds into mcp_root and agent_checksum!
        assert_ne!(verified.mcp_root, GOLDEN_MCP_ROOT);
        assert_ne!(
            verified.default_agent_checksum().expect("checksum"),
            GOLDEN_AGENT_CHECKSUM
        );

        let registry = verified.to_mcp_pin_registry();
        assert_eq!(
            registry.pinned_caisson_declassifier_digest("caisson-c7-jcs-enum-v1"),
            Some(valid_wasm)
        );
        registry
            .verify_caisson_declassifier_pin("caisson-c7-jcs-enum-v1", valid_wasm)
            .expect("matching CAISSON C7 pin passes");

        // Tampered, bare, uppercase, or multi-valued digests fail closed with ManifestDrift
        for bad_digest in [
            "blake3:8888888888888888888888888888888888888888888888888888888888888888",
            "7777777777777777777777777777777777777777777777777777777777777777",
            "blake3:777777777777777777777777777777777777777777777777777777777777777A",
            "blake3:7777777777777777777777777777777777777777777777777777777777777777, blake3:0000000000000000000000000000000000000000000000000000000000000000",
        ] {
            assert!(matches!(
                registry.verify_caisson_declassifier_pin("caisson-c7-jcs-enum-v1", bad_digest),
                Err(TokenError::ManifestDrift { .. })
            ));
        }

        // Unpinned or path-traversal IDs fail closed
        for bad_id in ["unpinned-id", "", ".", "../escape", "a/b", "id with space"] {
            assert!(matches!(
                registry.verify_caisson_declassifier_pin(bad_id, valid_wasm),
                Err(TokenError::UnpinnedMcpServer(_))
            ));
        }
    }
}
