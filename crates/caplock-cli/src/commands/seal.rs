//! `caplock seal init|sign|verify` - Ed25519 & RFC 9591 2-of-3 FROST `IntentSeal/v1` governance.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::{anyhow, bail, Context as _, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use frost_ed25519 as frost;
use intentseal_verify::{
    compute_constraint_digest, ed25519_verifying_key_from_seed, generate_frost_quorum_keys,
    parse_oob_attestation, sign_ed25519_multisig, sign_ed25519_single, sign_frost_quorum,
    verify_intent_seal_with_origin, ActionTier, ActionType, Constraints, FrostKeyset, IntentSealV1,
    PromptRateGuard, Quorum, QuorumScheme, Requester, StaticKeyResolver, Target,
    DEFAULT_MAX_CLOCK_SKEW_SECS, INTENTSEAL_SCHEMA_V1,
};
use rand::rngs::OsRng;
use rand::RngCore as _;
use rand_chacha::rand_core::SeedableRng as _;
use rand_chacha::ChaCha20Rng;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::cli::{SealCommand, SealInitArgs, SealSchemeArg, SealSignArgs, SealVerifyArgs};
use crate::crypto::{
    decode_hex_32, load_pubkey_32, now_unix_sec, write_output_file, write_secret_file,
};
use crate::theme::Theme;

const KEYSET_SCHEMA_V1: &str = "caplock.seal_keyset/v1";

/// Serializable keyset file written by `caplock seal init` and consumed by `sign` / `verify`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealKeysetFile {
    /// Keyset schema identifier (`"caplock.seal_keyset/v1"`).
    pub schema: String,
    /// Signing quorum scheme.
    pub scheme: QuorumScheme,
    /// Minimum approvers `M`.
    pub threshold_m: u16,
    /// Total participants `N`.
    pub participants_n: u16,
    /// Compressed 32-byte Ed25519 FROST group verifying key hex (when scheme is FROST).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_verifying_key_hex: Option<String>,
    /// Serialized FROST `PublicKeyPackage` hex (when scheme is FROST).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frost_pub_key_package_hex: Option<String>,
    /// Serialized FROST `KeyPackage` hex per 1-based participant index.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub frost_key_packages_hex: BTreeMap<u16, String>,
    /// Participant entries (DID + Ed25519 seed/pubkey for single/multisig, or DID labels for FROST).
    pub signers: Vec<SignerKeyEntry>,
}

/// Individual participant record inside [`SealKeysetFile`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignerKeyEntry {
    /// 1-based participant index (`1..=N`).
    pub index: u16,
    /// Approver DID.
    pub did: String,
    /// Optional 32-byte Ed25519 seed hex (for `ED25519_SINGLE` / `ED25519_THRESHOLD_MULTISIG`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seed_hex: Option<String>,
    /// Optional 32-byte Ed25519 verifying key hex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verifying_key_hex: Option<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct PromptHistoryFile {
    approvers: BTreeMap<String, Vec<u64>>,
}

/// Dispatches `caplock seal init|sign|verify`.
///
/// # Errors
/// Returns an error if keygen, signing, verification, or policy guards fail.
pub fn run(cmd: SealCommand, theme: Theme) -> Result<()> {
    match cmd {
        SealCommand::Init(args) => run_init(&args, theme),
        SealCommand::Sign(args) => run_sign(&args, theme),
        SealCommand::Verify(args) => run_verify(&args, theme),
    }
}

#[allow(clippy::too_many_lines)]
fn run_init(args: &SealInitArgs, theme: Theme) -> Result<()> {
    let scheme_arg = if args.tier0_oob {
        SealSchemeArg::Frost
    } else {
        args.scheme
    };

    let (scheme, default_m, default_n) = match scheme_arg {
        SealSchemeArg::Ed25519 => (QuorumScheme::Ed25519Single, 1_u16, 1_u16),
        SealSchemeArg::Frost => (QuorumScheme::FrostEd25519Sha512, 2_u16, 3_u16),
        SealSchemeArg::Multisig => (QuorumScheme::Ed25519ThresholdMultisig, 2_u16, 3_u16),
    };
    let threshold_m = args.threshold.unwrap_or(default_m);
    let participants_n = args.participants.unwrap_or(default_n);
    if threshold_m < 1 || threshold_m > participants_n {
        bail!("invalid quorum parameters: threshold M={threshold_m} must be in 1..=N={participants_n}");
    }
    match scheme {
        QuorumScheme::Ed25519Single if threshold_m != 1 || participants_n != 1 => {
            bail!("ED25519_SINGLE requires 1-of-1 quorum (got {threshold_m}-of-{participants_n})");
        }
        QuorumScheme::FrostEd25519Sha512 if threshold_m < 2 || participants_n < 2 => {
            bail!(
                "FROST_ED25519_SHA512 requires threshold M>=2 and participants N>=2 (got {threshold_m}-of-{participants_n})"
            );
        }
        _ => {}
    }

    let custom_dids: Vec<String> = args
        .signers
        .as_deref()
        .map(|s| {
            s.split(',')
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();

    let default_names = ["eng-alice", "sec-bob", "ops-carol", "sre-dave", "ciso-eve"];
    let did_for = |idx: u16| -> String {
        let zero = usize::from(idx.saturating_sub(1));
        if let Some(d) = custom_dids.get(zero) {
            return d.clone();
        }
        if let Some(name) = default_names.get(zero) {
            format!("did:caplock:acme:{name}")
        } else {
            format!("did:caplock:acme:approver-{idx}")
        }
    };
    {
        let mut seen_dids = std::collections::BTreeSet::new();
        for idx in 1..=participants_n {
            let did = did_for(idx);
            if !seen_dids.insert(did.clone()) {
                bail!("duplicate signer DID `{did}` in quorum participant list");
            }
        }
    }

    let rng_seed = if let Some(hex_seed) = args.seed.as_deref() {
        decode_hex_32(hex_seed).context("invalid --seed")?
    } else {
        let mut buf = [0_u8; 32];
        OsRng.fill_bytes(&mut buf);
        buf
    };
    let mut rng = ChaCha20Rng::from_seed(rng_seed);

    let keyset_file = match scheme {
        QuorumScheme::FrostEd25519Sha512 => {
            let frost_keys = generate_frost_quorum_keys(participants_n, threshold_m, &mut rng)
                .map_err(|e| anyhow!("FROST keygen failed: {e}"))?;
            let pub_pkg_bytes = frost_keys
                .pub_key_package
                .serialize()
                .map_err(|e| anyhow!("FROST PublicKeyPackage serialize failed: {e}"))?;
            let mut key_packages_hex = BTreeMap::new();
            let mut signers = Vec::with_capacity(usize::from(participants_n));
            for idx in 1..=participants_n {
                let kp = frost_keys
                    .key_packages
                    .get(&idx)
                    .ok_or_else(|| anyhow!("missing FROST key package for participant {idx}"))?;
                let kp_bytes = kp
                    .serialize()
                    .map_err(|e| anyhow!("FROST KeyPackage serialize failed for {idx}: {e}"))?;
                key_packages_hex.insert(idx, hex::encode(kp_bytes));
                signers.push(SignerKeyEntry {
                    index: idx,
                    did: did_for(idx),
                    seed_hex: None,
                    verifying_key_hex: None,
                });
            }
            SealKeysetFile {
                schema: KEYSET_SCHEMA_V1.to_string(),
                scheme,
                threshold_m,
                participants_n,
                group_verifying_key_hex: Some(hex::encode(frost_keys.group_verifying_key)),
                frost_pub_key_package_hex: Some(hex::encode(pub_pkg_bytes)),
                frost_key_packages_hex: key_packages_hex,
                signers,
            }
        }
        QuorumScheme::Ed25519Single | QuorumScheme::Ed25519ThresholdMultisig => {
            let mut signers = Vec::with_capacity(usize::from(participants_n));
            for idx in 1..=participants_n {
                let mut seed = [0_u8; 32];
                rng.fill_bytes(&mut seed);
                let vk = ed25519_verifying_key_from_seed(&seed);
                signers.push(SignerKeyEntry {
                    index: idx,
                    did: did_for(idx),
                    seed_hex: Some(hex::encode(seed)),
                    verifying_key_hex: Some(hex::encode(vk)),
                });
            }
            SealKeysetFile {
                schema: KEYSET_SCHEMA_V1.to_string(),
                scheme,
                threshold_m,
                participants_n,
                group_verifying_key_hex: None,
                frost_pub_key_package_hex: None,
                frost_key_packages_hex: BTreeMap::new(),
                signers,
            }
        }
    };

    let serialized = serde_json::to_string_pretty(&keyset_file)?;
    if let Some(ref out_path) = args.out {
        write_secret_file(out_path, &serialized)?;
    }

    if theme.json {
        #[derive(Serialize)]
        struct InitOut<'a> {
            written_to: Option<String>,
            keyset: &'a SealKeysetFile,
        }
        theme.print_json(&InitOut {
            written_to: args.out.as_ref().map(|p| p.display().to_string()),
            keyset: &keyset_file,
        })?;
        return Ok(());
    }

    theme.banner(
        "INTENTSEAL/V1 HOP-0 KEYSET INITIALIZED",
        "Out-of-band Tier-0 human governance cryptography",
    );
    theme.kv("Scheme", &format!("{:?}", keyset_file.scheme));
    theme.kv(
        "Quorum Threshold",
        &format!(
            "{}-of-{}",
            keyset_file.threshold_m, keyset_file.participants_n
        ),
    );
    if let Some(ref gvk) = keyset_file.group_verifying_key_hex {
        theme.kv_cyan("FROST Group PubKey", gvk);
    }
    for s in &keyset_file.signers {
        if let Some(ref pk) = s.verifying_key_hex {
            theme.kv_cyan(&format!("Signer #{} ({})", s.index, s.did), pk);
        } else {
            theme.kv(&format!("Participant #{}", s.index), &s.did);
        }
    }
    if let Some(ref out_path) = args.out {
        theme.pass(&format!(
            "Saved keyset (mode 0600) to {}",
            out_path.display()
        ));
    } else {
        println!("\n{serialized}");
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn run_sign(args: &SealSignArgs, theme: Theme) -> Result<()> {
    let keyset = load_seal_keyset_or_seed(&args.keyset)?;

    let mut seal = if let Some(ref in_path) = args.r#in {
        let raw = fs::read_to_string(in_path)
            .with_context(|| format!("failed reading draft seal `{}`", in_path.display()))?;
        let mut parsed: IntentSealV1 = serde_json::from_str(&raw)
            .with_context(|| format!("invalid IntentSeal/v1 JSON in `{}`", in_path.display()))?;
        parsed.target.constraint_digest = compute_constraint_digest(&parsed.constraints)
            .map_err(|e| anyhow!("constraint_digest computation failed: {e}"))?;
        parsed.sig.clear();
        parsed
    } else {
        if !args.max_spend_usd.is_finite() || args.max_spend_usd < 0.0 {
            bail!("--max-spend-usd must be finite and non-negative");
        }
        if args.ttl_sec == 0 {
            bail!("--ttl-sec must be >= 1");
        }
        if args.seal_ttl_sec == 0 {
            bail!("--seal-ttl-sec must be >= 1");
        }
        let action_type = parse_action_type(&args.action_type)?;
        let action_tier = match args.action_tier.as_deref() {
            Some(t) => parse_action_tier(t)?,
            None => match keyset.scheme {
                QuorumScheme::FrostEd25519Sha512 | QuorumScheme::Ed25519ThresholdMultisig => {
                    ActionTier::Tier0Quorum
                }
                QuorumScheme::Ed25519Single => ActionTier::Tier0SingleOob,
            },
        };
        let allowed_tools = if args.allowed_tool.is_empty() {
            vec!["mcp://github-readonly/issues:read".to_string()]
        } else {
            args.allowed_tool.clone()
        };
        let forbidden_sinks = if args.forbidden_sink.is_empty() {
            vec!["aws:iam:*".to_string(), "shell:exec".to_string()]
        } else {
            args.forbidden_sink.clone()
        };
        let constraints = Constraints {
            delta_summary_wysiwys: args.summary.clone(),
            allowed_tools,
            forbidden_sinks,
            max_delegation_depth: args.max_depth,
            max_spend_usd: args.max_spend_usd,
            max_external_calls: args.max_calls,
            ttl_sec: args.ttl_sec,
        };
        let constraint_digest = compute_constraint_digest(&constraints)
            .map_err(|e| anyhow!("constraint_digest computation failed: {e}"))?;

        let now = now_unix_sec();
        let mut nonce_bytes = [0_u8; 32];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = format!("base64url:{}", URL_SAFE_NO_PAD.encode(nonce_bytes));

        let participant_indices =
            resolve_participant_indices(&keyset, args.participants.as_deref())?;
        let signers = resolve_signer_dids(&keyset, &participant_indices, args.signers.as_deref());
        let oob_verified = !matches!(action_tier, ActionTier::Tier1Standard);

        IntentSealV1 {
            schema: INTENTSEAL_SCHEMA_V1.to_string(),
            seal_id: Uuid::now_v7().to_string(),
            action_tier,
            action_type,
            requester: Requester {
                sub: args.requester.clone(),
                device_attestation: args.device_attestation.clone(),
            },
            target: Target {
                relying_party_origin: args.relying_party.clone(),
                resource_uri: args.resource_uri.clone(),
                repo_uri: args.repo_uri.clone(),
                base_anchor_sha: args.base_anchor_sha.clone(),
                target_commit_sha: args.target_commit_sha.clone(),
                build_trust_bundle_digest: args.bundle_digest.clone(),
                constraint_digest,
            },
            constraints,
            behavioral_deltas: args.delta.clone(),
            quorum: Quorum {
                scheme: keyset.scheme,
                threshold_m: keyset.threshold_m,
                participants_n: keyset.participants_n,
                signers,
                oob_verified,
            },
            nonce,
            iat: now,
            exp: now.saturating_add(args.seal_ttl_sec.max(1)),
            sig: String::new(),
            rekor_log_index: args.rekor_log_index,
        }
    };

    // Enforce OOB attestation before signing whenever oob_verified is set.
    if seal.quorum.oob_verified {
        let _ = parse_oob_attestation(&seal.requester.device_attestation)
            .map_err(|e| anyhow!("OOB device attestation rejected: {e}"))?;
    }

    let participant_indices = resolve_participant_indices(&keyset, args.participants.as_deref())?;
    match keyset.scheme {
        QuorumScheme::FrostEd25519Sha512 => {
            let frost_keyset = reconstruct_frost_keyset(&keyset)?;
            sign_frost_quorum(&mut seal, &frost_keyset, &participant_indices, &mut OsRng)
                .map_err(|e| anyhow!("FROST threshold signing failed: {e}"))?;
        }
        QuorumScheme::Ed25519Single => {
            let seed_hex = keyset
                .signers
                .first()
                .and_then(|s| s.seed_hex.as_deref())
                .ok_or_else(|| anyhow!("keyset missing Ed25519 seed for single signer"))?;
            let seed = decode_hex_32(seed_hex)?;
            sign_ed25519_single(&mut seal, &seed)
                .map_err(|e| anyhow!("Ed25519 signing failed: {e}"))?;
        }
        QuorumScheme::Ed25519ThresholdMultisig => {
            let mut seeds = Vec::with_capacity(participant_indices.len());
            for idx in &participant_indices {
                let entry = keyset
                    .signers
                    .iter()
                    .find(|s| s.index == *idx)
                    .ok_or_else(|| anyhow!("participant index {idx} not found in keyset"))?;
                let seed_hex = entry
                    .seed_hex
                    .as_deref()
                    .ok_or_else(|| anyhow!("participant {idx} missing seed_hex"))?;
                seeds.push(decode_hex_32(seed_hex)?);
            }
            sign_ed25519_multisig(&mut seal, &seeds)
                .map_err(|e| anyhow!("Ed25519 multisig signing failed: {e}"))?;
        }
    }

    // Immediate cryptographic self-verification!
    let resolver = build_resolver_from_keyset(&keyset)?;
    let verified = verify_intent_seal_with_origin(
        &seal,
        &resolver,
        Some(seal.iat),
        DEFAULT_MAX_CLOCK_SKEW_SECS,
        Some(&seal.target.relying_party_origin),
    )
    .map_err(|e| anyhow!("post-sign self-verification failed: {e}"))?;

    let seal_json = serde_json::to_string_pretty(&seal)?;
    if let Some(ref out_path) = args.out {
        write_output_file(out_path, &seal_json)?;
    }

    if theme.json {
        #[derive(Serialize)]
        struct SignOut<'a> {
            written_to: Option<String>,
            signing_input_blake3: String,
            constraint_digest: String,
            seal: &'a IntentSealV1,
        }
        theme.print_json(&SignOut {
            written_to: args.out.as_ref().map(|p| p.display().to_string()),
            signing_input_blake3: verified.signing_input_blake3,
            constraint_digest: verified.constraint_digest,
            seal: &seal,
        })?;
        return Ok(());
    }

    theme.banner(
        "INTENTSEAL/V1 SIGNED & SELF-VERIFIED",
        "RFC 8785 JCS canonical WYSIWYS mandate",
    );
    theme.kv("Seal ID", &seal.seal_id);
    theme.kv(
        "Action",
        &format!("{:?} ({:?})", seal.action_type, seal.action_tier),
    );
    theme.kv(
        "Quorum",
        &format!(
            "{:?} ({}-of-{})",
            seal.quorum.scheme, seal.quorum.threshold_m, seal.quorum.participants_n
        ),
    );
    theme.kv("Signers", &seal.quorum.signers.join(", "));
    theme.kv("OOB Device", &seal.requester.device_attestation);
    theme.kv_cyan("Constraint Digest", &verified.constraint_digest);
    theme.kv_cyan("Signing BLAKE3", &verified.signing_input_blake3);
    theme.kv_cyan("Signature", &seal.sig);
    if let Some(ref out_path) = args.out {
        theme.pass(&format!(
            "Wrote signed IntentSeal/v1 to {}",
            out_path.display()
        ));
    } else {
        println!("\n{seal_json}");
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn run_verify(args: &SealVerifyArgs, theme: Theme) -> Result<()> {
    let raw = fs::read_to_string(&args.seal)
        .with_context(|| format!("failed reading seal `{}`", args.seal.display()))?;
    let seal: IntentSealV1 = serde_json::from_str(&raw).with_context(|| {
        format!(
            "failed parsing IntentSeal/v1 JSON in `{}`",
            args.seal.display()
        )
    })?;

    let mut resolver = match args.keyset.as_deref() {
        Some(path) => {
            let ks = load_seal_keyset_file(path)?;
            build_resolver_from_keyset(&ks)?
        }
        None => StaticKeyResolver::new(),
    };

    if let Some(ref pk_spec) = args.pubkey {
        let pk = load_pubkey_32(pk_spec).context("invalid --pubkey")?;
        resolver.set_default_frost_group_key(pk);
        if let Some(first_signer) = seal.quorum.signers.first() {
            resolver.insert_signer(first_signer.clone(), pk);
        }
    }
    if let Some(ref frost_spec) = args.frost_pubkey {
        let pk = load_pubkey_32(frost_spec).context("invalid --frost-pubkey")?;
        resolver.set_default_frost_group_key(pk);
    }
    for mapping in &args.signer_key {
        let Some((did, pk_spec)) = mapping.split_once('=') else {
            bail!("--signer-key must be in `DID=<64-hex|path>` format, got `{mapping}`");
        };
        let pk =
            load_pubkey_32(pk_spec).with_context(|| format!("invalid key for signer `{did}`"))?;
        resolver.insert_signer(did.trim().to_string(), pk);
    }

    let now_opt = if args.skip_expiry {
        None
    } else {
        Some(args.now.unwrap_or_else(now_unix_sec))
    };

    let started = std::time::Instant::now();
    let verified = verify_intent_seal_with_origin(
        &seal,
        &resolver,
        now_opt,
        DEFAULT_MAX_CLOCK_SKEW_SECS,
        args.expected_origin.as_deref(),
    )
    .map_err(|e| anyhow!("IntentSeal/v1 verification FAILED: {e}"))?;
    let verify_us = started.elapsed().as_secs_f64() * 1_000_000.0;

    // Explicit OOB hardware attestation readout
    let oob_parsed = if seal.quorum.oob_verified {
        Some(
            parse_oob_attestation(&seal.requester.device_attestation)
                .map_err(|e| anyhow!("OOB attestation validation failed: {e}"))?,
        )
    } else {
        None
    };

    // PromptRateGuard <=5/wk anti-fatigue check (persisted if --prompt-history supplied).
    let guard_now = args.now.unwrap_or(seal.iat);
    let mut history_data = if let Some(ref hist_path) = args.prompt_history {
        if hist_path.exists() {
            let txt = fs::read_to_string(hist_path)?;
            serde_json::from_str::<PromptHistoryFile>(&txt)?
        } else {
            PromptHistoryFile::default()
        }
    } else {
        PromptHistoryFile::default()
    };

    let mut guard = PromptRateGuard::new();
    for (approver, timestamps) in &history_data.approvers {
        for &ts in timestamps {
            let _ = guard.check_and_record(approver, ts);
        }
    }
    let quota = guard
        .check_and_record(&seal.requester.sub, guard_now)
        .map_err(|e| anyhow!("PromptRateGuard anti-fatigue check FAILED: {e}"))?;

    if let Some(ref hist_path) = args.prompt_history {
        history_data
            .approvers
            .entry(seal.requester.sub.clone())
            .or_default()
            .push(guard_now);
        write_output_file(hist_path, &serde_json::to_string_pretty(&history_data)?)?;
    }

    if theme.json {
        #[derive(Serialize)]
        struct VerifyOut {
            valid: bool,
            seal_id: String,
            action_tier: ActionTier,
            action_type: ActionType,
            scheme: QuorumScheme,
            signers: Vec<String>,
            oob_device_kind: Option<String>,
            constraint_digest: String,
            signing_input_blake3: String,
            rekor_log_index: Option<u64>,
            prompt_quota_used: usize,
            prompt_quota_limit: usize,
            prompt_quota_remaining: usize,
            verify_us: f64,
        }
        theme.print_json(&VerifyOut {
            valid: true,
            seal_id: verified.seal_id,
            action_tier: verified.action_tier,
            action_type: verified.action_type,
            scheme: verified.scheme,
            signers: verified.signers,
            oob_device_kind: oob_parsed.map(|o| format!("{:?}", o.kind)),
            constraint_digest: verified.constraint_digest,
            signing_input_blake3: verified.signing_input_blake3,
            rekor_log_index: verified.rekor_log_index,
            prompt_quota_used: quota.used,
            prompt_quota_limit: quota.limit,
            prompt_quota_remaining: quota.remaining,
            verify_us,
        })?;
        return Ok(());
    }

    theme.banner(
        "INTENTSEAL/V1 VERIFICATION",
        "Strict RFC 8785 JCS + Ed25519 verify_strict + OOB + PromptRateGuard",
    );
    theme.pass(&format!(
        "Cryptographic signature & invariants VALID in {verify_us:.1} µs"
    ));
    theme.kv("Seal ID", &verified.seal_id);
    theme.kv(
        "Action",
        &format!("{:?} ({:?})", verified.action_type, verified.action_tier),
    );
    theme.kv("Scheme", &format!("{:?}", verified.scheme));
    theme.kv("Signers", &verified.signers.join(", "));
    if let Some(oob) = oob_parsed {
        theme.kv(
            "OOB Hardware",
            &format!("{:?} ({})", oob.kind, oob.evidence_hex),
        );
    }
    theme.kv(
        "PromptRateGuard",
        &format!(
            "{}/{} weekly Tier-0 prompts used ({} remaining)",
            quota.used, quota.limit, quota.remaining
        ),
    );
    theme.kv_cyan("Constraint Digest", &verified.constraint_digest);
    theme.kv_cyan("Signing BLAKE3", &verified.signing_input_blake3);
    if let Some(idx) = verified.rekor_log_index {
        theme.kv("Rekor Log Index", &idx.to_string());
    }
    Ok(())
}

/// Loads a [`SealKeysetFile`] from disk.
///
/// # Errors
/// Returns an error if reading or parsing fails.
pub fn load_seal_keyset_file(path: &Path) -> Result<SealKeysetFile> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("failed reading seal keyset `{}`", path.display()))?;
    serde_json::from_str(&raw)
        .with_context(|| format!("invalid seal keyset JSON in `{}`", path.display()))
}

fn load_seal_keyset_or_seed(spec: &str) -> Result<SealKeysetFile> {
    if let Ok(seed) = decode_hex_32(spec) {
        let vk = ed25519_verifying_key_from_seed(&seed);
        return Ok(SealKeysetFile {
            schema: KEYSET_SCHEMA_V1.to_string(),
            scheme: QuorumScheme::Ed25519Single,
            threshold_m: 1,
            participants_n: 1,
            group_verifying_key_hex: None,
            frost_pub_key_package_hex: None,
            frost_key_packages_hex: BTreeMap::new(),
            signers: vec![SignerKeyEntry {
                index: 1,
                did: "did:caplock:acme:eng-alice".to_string(),
                seed_hex: Some(hex::encode(seed)),
                verifying_key_hex: Some(hex::encode(vk)),
            }],
        });
    }
    load_seal_keyset_file(Path::new(spec))
}

fn reconstruct_frost_keyset(ks: &SealKeysetFile) -> Result<FrostKeyset> {
    let gvk_hex = ks
        .group_verifying_key_hex
        .as_deref()
        .ok_or_else(|| anyhow!("FROST keyset missing group_verifying_key_hex"))?;
    let group_verifying_key = decode_hex_32(gvk_hex)?;
    let pub_hex = ks
        .frost_pub_key_package_hex
        .as_deref()
        .ok_or_else(|| anyhow!("FROST keyset missing frost_pub_key_package_hex"))?;
    let pub_bytes = hex::decode(pub_hex).context("invalid frost_pub_key_package_hex")?;
    let pub_key_package = frost::keys::PublicKeyPackage::deserialize(&pub_bytes)
        .map_err(|e| anyhow!("failed deserializing FROST PublicKeyPackage: {e}"))?;

    let mut key_packages = BTreeMap::new();
    for (&idx, kp_hex) in &ks.frost_key_packages_hex {
        let kp_bytes = hex::decode(kp_hex)
            .with_context(|| format!("invalid frost_key_packages_hex[{idx}]"))?;
        let kp = frost::keys::KeyPackage::deserialize(&kp_bytes)
            .map_err(|e| anyhow!("failed deserializing FROST KeyPackage[{idx}]: {e}"))?;
        key_packages.insert(idx, kp);
    }

    Ok(FrostKeyset {
        pub_key_package,
        key_packages,
        group_verifying_key,
    })
}

fn build_resolver_from_keyset(ks: &SealKeysetFile) -> Result<StaticKeyResolver> {
    let mut resolver = StaticKeyResolver::new();
    if let Some(ref gvk) = ks.group_verifying_key_hex {
        resolver.set_default_frost_group_key(decode_hex_32(gvk)?);
    }
    for s in &ks.signers {
        if let Some(ref pk_hex) = s.verifying_key_hex {
            resolver.insert_signer(s.did.clone(), decode_hex_32(pk_hex)?);
        }
    }
    Ok(resolver)
}

fn resolve_participant_indices(ks: &SealKeysetFile, spec: Option<&str>) -> Result<Vec<u16>> {
    if let Some(raw) = spec {
        let mut out = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        for part in raw.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let idx: u16 = trimmed
                .parse()
                .with_context(|| format!("invalid participant index `{trimmed}`"))?;
            if idx < 1 || idx > ks.participants_n {
                bail!(
                    "participant index {idx} out of range 1..={}",
                    ks.participants_n
                );
            }
            if !seen.insert(idx) {
                bail!("duplicate participant index {idx} in --participants");
            }
            out.push(idx);
        }
        if out.len() < usize::from(ks.threshold_m) {
            bail!(
                "supplied {} participants, but quorum threshold requires at least {}",
                out.len(),
                ks.threshold_m
            );
        }
        Ok(out)
    } else {
        Ok((1..=ks.threshold_m).collect())
    }
}

fn resolve_signer_dids(
    ks: &SealKeysetFile,
    participant_indices: &[u16],
    override_spec: Option<&str>,
) -> Vec<String> {
    if let Some(raw) = override_spec {
        return raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();
    }
    participant_indices
        .iter()
        .map(|&idx| {
            ks.signers.iter().find(|s| s.index == idx).map_or_else(
                || format!("did:caplock:acme:approver-{idx}"),
                |s| s.did.clone(),
            )
        })
        .collect()
}

fn parse_action_type(raw: &str) -> Result<ActionType> {
    match raw.trim().to_ascii_uppercase().replace('-', "_").as_str() {
        "MINT_HOP0_AGENT_MANDATE" => Ok(ActionType::MintHop0AgentMandate),
        "HELPDESK_MFA_RESET" => Ok(ActionType::HelpdeskMfaReset),
        "BACKUP_VAULT_OP" => Ok(ActionType::BackupVaultOp),
        "IRONFORGE_BOUNDARY_WAIVER" => Ok(ActionType::IronforgeBoundaryWaiver),
        "IRONFORGE_BUILD_FILE_EDIT" => Ok(ActionType::IronforgeBuildFileEdit),
        "IRONFORGE_SPEC_LOCK" => Ok(ActionType::IronforgeSpecLock),
        "CAPLOCK_POLICY_UPDATE" => Ok(ActionType::CaplockPolicyUpdate),
        other => bail!("unknown --action-type `{other}`"),
    }
}

fn parse_action_tier(raw: &str) -> Result<ActionTier> {
    match raw.trim().to_ascii_uppercase().replace('-', "_").as_str() {
        "TIER_0_QUORUM" => Ok(ActionTier::Tier0Quorum),
        "TIER_0_SINGLE_OOB" => Ok(ActionTier::Tier0SingleOob),
        "TIER_1_STANDARD" => Ok(ActionTier::Tier1Standard),
        other => bail!("unknown --action-tier `{other}`"),
    }
}
