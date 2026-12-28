//! `caplock token mint|attenuate|verify` - Biscuit-style monotonic capability tokens (`<0.05 ms`).

use std::collections::BTreeSet;
use std::fs;
use std::time::Instant;

use anyhow::{anyhow, bail, Context as _, Result};
use caplock_epoch::{format_epoch_prefix, parse_epoch_prefix_hex};
use caplock_taint::LineageTaint;
use caplock_token::{
    AuthorizationQuery, CapToken, CapTokenVerifier, Caveat, MintAuthorityParams, SpiffeId,
};
use intentseal_verify::{
    ed25519_verifying_key_from_seed, verify_intent_seal_with_origin, IntentSealV1,
    StaticKeyResolver, DEFAULT_MAX_CLOCK_SKEW_SECS,
};
use serde::Serialize;
use uuid::Uuid;

use crate::cli::{TokenAttenuateArgs, TokenCommand, TokenMintArgs, TokenVerifyArgs};
use crate::commands::seal::load_seal_keyset_file;
use crate::crypto::{
    decode_hex_32, load_captoken_arg, load_pubkey_32, load_seed_32, load_verified_trust_bundle,
    now_unix_sec, parse_context_class, write_output_file,
};
use crate::theme::Theme;

/// Dispatches `caplock token mint|attenuate|verify`.
///
/// # Errors
/// Returns an error if token minting, monotonic attenuation, or offline verification fails.
pub fn run(cmd: TokenCommand, theme: Theme) -> Result<()> {
    match cmd {
        TokenCommand::Mint(args) => run_mint(args, theme),
        TokenCommand::Attenuate(args) => run_attenuate(args, theme),
        TokenCommand::Verify(args) => run_verify(&args, theme),
    }
}

#[allow(clippy::too_many_lines)]
fn run_mint(args: TokenMintArgs, theme: Theme) -> Result<()> {
    let root_seed = load_seed_32(&args.root_key).context("invalid --root-key")?;
    let root_pubkey = ed25519_verifying_key_from_seed(&root_seed);
    let spiffe = SpiffeId::parse(&args.spiffe_id)
        .map_err(|e| anyhow!("invalid --spiffe-id `{}`: {e}", args.spiffe_id))?;

    let next_key = if let Some(ref nk) = args.next_key {
        load_pubkey_32(nk).context("invalid --next-key")?
    } else if let Some(ref ns) = args.next_seed {
        let seed = load_seed_32(ns).context("invalid --next-seed")?;
        ed25519_verifying_key_from_seed(&seed)
    } else {
        [0_u8; 32]
    };

    if args.bundle.is_none() && args.bundle_pubkey.is_some() {
        bail!("fail-closed: --bundle-pubkey was supplied without --bundle <path>");
    }
    if args.seal.is_none() && (args.seal_pubkey.is_some() || args.seal_keyset.is_some()) {
        bail!("fail-closed: --seal-pubkey / --seal-keyset was supplied without --seal <path>");
    }

    // Derive agent_checksum from BuildTrustBundle/v1 if provided, else require --agent-checksum.
    let agent_checksum = if let Some(ref bundle_path) = args.bundle {
        let pubkey_spec = args.bundle_pubkey.as_deref().ok_or_else(|| {
            anyhow!("--bundle requires --bundle-pubkey <64-hex|path> for strict DSSE verification")
        })?;
        let verified_bundle = load_verified_trust_bundle(bundle_path, pubkey_spec)?;
        verified_bundle
            .default_agent_checksum()
            .map_err(|e| anyhow!("failed deriving agent_checksum from bundle: {e}"))?
    } else {
        let chk = args.agent_checksum.clone().ok_or_else(|| {
            anyhow!("provide either --agent-checksum <blake3:...> or --bundle <path> --bundle-pubkey <hex>")
        })?;
        if chk.trim().is_empty() {
            bail!("--agent-checksum must not be empty");
        }
        chk
    };

    let token_id = format!("tok-{}", Uuid::now_v7());
    let token = if let Some(ref seal_path) = args.seal {
        let seal_raw = fs::read_to_string(seal_path)
            .with_context(|| format!("failed reading --seal `{}`", seal_path.display()))?;
        let seal: IntentSealV1 = serde_json::from_str(&seal_raw)
            .with_context(|| format!("invalid IntentSeal/v1 JSON in `{}`", seal_path.display()))?;

        let epoch_prefix = match args.epoch_prefix.as_deref() {
            Some(ep_hex) => parse_epoch_prefix_hex(ep_hex)
                .map_err(|e| anyhow!("invalid --epoch-prefix: {e}"))?,
            None => LineageTaint::build_epoch_prefix(args.tenant_id, &seal.seal_id, 1),
        };

        if args.seal_pubkey.is_none() && args.seal_keyset.is_none() {
            bail!(
                "fail-closed: --seal requires --seal-pubkey <64-hex|path> or --seal-keyset <path> to verify IntentSeal/v1 signature & OOB invariants before minting"
            );
        }

        let mut resolver = StaticKeyResolver::new();
        if let Some(ref ks_path) = args.seal_keyset {
            let ks = load_seal_keyset_file(ks_path)?;
            if let Some(ref gvk) = ks.group_verifying_key_hex {
                resolver.set_default_frost_group_key(decode_hex_32(gvk)?);
            }
            for s in &ks.signers {
                if let Some(ref pk_hex) = s.verifying_key_hex {
                    resolver.insert_signer(s.did.clone(), decode_hex_32(pk_hex)?);
                }
            }
        }
        if let Some(ref seal_pk_spec) = args.seal_pubkey {
            let pk = load_pubkey_32(seal_pk_spec).context("invalid --seal-pubkey")?;
            resolver.set_default_frost_group_key(pk);
            if let Some(first) = seal.quorum.signers.first() {
                resolver.insert_signer(first.clone(), pk);
            }
        }

        let now_opt = if args.skip_seal_expiry {
            None
        } else {
            Some(now_unix_sec())
        };
        let verified_seal = verify_intent_seal_with_origin(
            &seal,
            &resolver,
            now_opt,
            DEFAULT_MAX_CLOCK_SKEW_SECS,
            None,
        )
        .map_err(|e| anyhow!("IntentSeal/v1 verification failed before mint: {e}"))?;

        CapToken::mint_from_intent_seal(
            &verified_seal,
            &seal,
            token_id,
            epoch_prefix,
            spiffe,
            agent_checksum,
            next_key,
            &root_seed,
        )
        .map_err(|e| anyhow!("CapToken::mint_from_intent_seal failed: {e}"))?
    } else {
        if args.ttl_sec == 0 {
            bail!("--ttl-sec must be >= 1");
        }
        let now = now_unix_sec();
        let exp = now.saturating_add(args.ttl_sec);
        let root_seal_id = args
            .root_seal_id
            .clone()
            .unwrap_or_else(|| Uuid::now_v7().to_string());
        let epoch_prefix = match args.epoch_prefix.as_deref() {
            Some(ep_hex) => parse_epoch_prefix_hex(ep_hex)
                .map_err(|e| anyhow!("invalid --epoch-prefix: {e}"))?,
            None => LineageTaint::build_epoch_prefix(args.tenant_id, &root_seal_id, 1),
        };
        let mut caveats = Vec::new();
        if !args.allowed_tool.is_empty() {
            caveats.push(Caveat::AllowedTools(
                args.allowed_tool.iter().cloned().collect(),
            ));
        }
        if !args.forbidden_sink.is_empty() {
            caveats.push(Caveat::ForbiddenSinks(
                args.forbidden_sink.iter().cloned().collect(),
            ));
        }
        if let Some(usd) = args.max_spend_usd {
            caveats.push(
                Caveat::max_spend_usd(usd).map_err(|e| anyhow!("invalid --max-spend-usd: {e}"))?,
            );
        }
        if let Some(depth) = args.max_depth {
            caveats.push(Caveat::MaxDelegationDepth(depth));
        }
        if let Some(ref pfx) = args.target_prefix {
            caveats.push(Caveat::TargetPrefix(pfx.clone()));
        }
        if let Some(ref cc) = args.context_class {
            caveats.push(Caveat::RequireContextClass(parse_context_class(cc)?));
        }
        caveats.push(Caveat::ExpiresAt(exp));

        CapToken::mint(
            MintAuthorityParams {
                token_id,
                sub: args.sub,
                root_seal_id,
                epoch_prefix,
                actor_spiffe_id: spiffe,
                agent_checksum,
                caveats,
                next_key,
                iat: now,
                exp,
            },
            &root_seed,
        )
        .map_err(|e| anyhow!("CapToken::mint failed: {e}"))?
    };

    let token_b64 = token
        .encode_base64url()
        .map_err(|e| anyhow!("CapToken encode failed: {e}"))?;
    let ibct_digest = token.ibct_digest();
    let epoch_hex = format_epoch_prefix(token.authority.epoch_prefix);

    if let Some(ref out_path) = args.out {
        write_output_file(out_path, &token_b64)?;
    }

    if theme.json {
        #[derive(Serialize)]
        struct MintOut {
            token_id: String,
            root_seal_id: String,
            epoch_prefix: String,
            spiffe_id: String,
            agent_checksum: String,
            ibct_digest: String,
            root_pubkey_hex: String,
            exp: u64,
            delegation_depth: usize,
            token_b64: String,
            written_to: Option<String>,
        }
        theme.print_json(&MintOut {
            token_id: token.authority.token_id,
            root_seal_id: token.authority.root_seal_id,
            epoch_prefix: epoch_hex,
            spiffe_id: token.authority.actor_spiffe_id.as_str().to_string(),
            agent_checksum: token.authority.agent_checksum,
            ibct_digest,
            root_pubkey_hex: hex::encode(root_pubkey),
            exp: token.authority.exp,
            delegation_depth: token.blocks.len(),
            token_b64,
            written_to: args.out.as_ref().map(|p| p.display().to_string()),
        })?;
        return Ok(());
    }

    theme.banner(
        "HOP-0 CAPTOKEN MINTED",
        "Biscuit-style offline monotonic capability authority block",
    );
    theme.kv("Token ID", &token.authority.token_id);
    theme.kv("Root Seal ID", &token.authority.root_seal_id);
    theme.kv("Actor SPIFFE ID", token.authority.actor_spiffe_id.as_str());
    theme.kv_cyan("Epoch Prefix", &epoch_hex);
    theme.kv_cyan("agent_checksum", &token.authority.agent_checksum);
    theme.kv_cyan("IBCT Digest", &ibct_digest);
    theme.kv_cyan("Root Verifying Key", &hex::encode(root_pubkey));
    if let Some(ref out_path) = args.out {
        theme.pass(&format!("Saved CapToken to {}", out_path.display()));
    } else {
        theme.kv("Base64URL Token", &token_b64);
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn run_attenuate(args: TokenAttenuateArgs, theme: Theme) -> Result<()> {
    let parent = load_captoken_arg(&args.token)?;
    let holder_seed = load_seed_32(&args.holder_key).context("invalid --holder-key")?;
    let child_spiffe = SpiffeId::parse(&args.child_spiffe_id)
        .map_err(|e| anyhow!("invalid --child-spiffe-id: {e}"))?;
    let child_checksum = args.child_checksum.unwrap_or_else(|| {
        parent.blocks.last().map_or_else(
            || parent.authority.agent_checksum.clone(),
            |b| b.agent_checksum.clone(),
        )
    });

    let child_next_key = if let Some(ref nk) = args.next_key {
        load_pubkey_32(nk).context("invalid --next-key")?
    } else if let Some(ref ns) = args.next_seed {
        let seed = load_seed_32(ns).context("invalid --next-seed")?;
        ed25519_verifying_key_from_seed(&seed)
    } else {
        [0_u8; 32]
    };

    let mut caveats = Vec::new();
    if !args.allowed_tool.is_empty() {
        caveats.push(Caveat::AllowedTools(
            args.allowed_tool.iter().cloned().collect(),
        ));
    }
    if !args.forbidden_sink.is_empty() {
        caveats.push(Caveat::ForbiddenSinks(
            args.forbidden_sink.iter().cloned().collect(),
        ));
    }
    if let Some(usd) = args.max_spend_usd {
        caveats
            .push(Caveat::max_spend_usd(usd).map_err(|e| anyhow!("invalid --max-spend-usd: {e}"))?);
    }
    if let Some(depth) = args.max_depth {
        caveats.push(Caveat::MaxDelegationDepth(depth));
    }
    if let Some(exp) = args.expires_at {
        caveats.push(Caveat::ExpiresAt(exp));
    }
    if let Some(ref pfx) = args.target_prefix {
        caveats.push(Caveat::TargetPrefix(pfx.clone()));
    }
    if let Some(ref cc) = args.context_class {
        caveats.push(Caveat::RequireContextClass(parse_context_class(cc)?));
    }

    let started = Instant::now();
    let child = parent
        .attenuate(
            &holder_seed,
            child_spiffe,
            child_checksum,
            caveats,
            child_next_key,
        )
        .map_err(|e| anyhow!("monotonic attenuation rejected: {e}"))?;
    let attenuate_us = started.elapsed().as_secs_f64() * 1_000_000.0;

    let token_b64 = child
        .encode_base64url()
        .map_err(|e| anyhow!("CapToken encode failed: {e}"))?;
    let ibct_digest = child.ibct_digest();
    let sealed_leaf = child_next_key == [0_u8; 32];

    if let Some(ref out_path) = args.out {
        write_output_file(out_path, &token_b64)?;
    }

    if theme.json {
        #[derive(Serialize)]
        struct AttenuateOut {
            hop_depth: usize,
            child_spiffe_id: String,
            ibct_digest: String,
            sealed_leaf: bool,
            attenuate_us: f64,
            token_b64: String,
            written_to: Option<String>,
        }
        theme.print_json(&AttenuateOut {
            hop_depth: child.blocks.len(),
            child_spiffe_id: args.child_spiffe_id,
            ibct_digest,
            sealed_leaf,
            attenuate_us,
            token_b64,
            written_to: args.out.as_ref().map(|p| p.display().to_string()),
        })?;
        return Ok(());
    }

    theme.banner(
        "CAPTOKEN ATTENUATED OFFLINE",
        "Zero IdP round-trips · Strict monotonic narrowing",
    );
    theme.pass(&format!(
        "Appended Hop-{} attenuation block in {:.1} µs",
        child.blocks.len(),
        attenuate_us
    ));
    theme.kv("Child SPIFFE ID", &args.child_spiffe_id);
    theme.kv(
        "Sealed Leaf",
        if sealed_leaf {
            "yes (cannot delegate further)"
        } else {
            "no"
        },
    );
    theme.kv_cyan("New IBCT Digest", &ibct_digest);
    if let Some(ref out_path) = args.out {
        theme.pass(&format!(
            "Saved attenuated CapToken to {}",
            out_path.display()
        ));
    } else {
        theme.kv("Base64URL Token", &token_b64);
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn run_verify(args: &TokenVerifyArgs, theme: Theme) -> Result<()> {
    let token = load_captoken_arg(&args.token)?;
    let root_pubkey = load_pubkey_32(&args.root_pubkey).context("invalid --root-pubkey")?;
    let now_sec = args.now.unwrap_or_else(now_unix_sec);
    let context_class = parse_context_class(&args.context_class)?;

    if !args.spend_usd.is_finite() || args.spend_usd < 0.0 {
        bail!("--spend-usd must be finite and non-negative");
    }
    let scaled_microusd = (args.spend_usd * 1_000_000.0).round();
    #[allow(clippy::cast_precision_loss)]
    if !scaled_microusd.is_finite() || scaled_microusd >= (u64::MAX as f64) {
        bail!("--spend-usd exceeds maximum representable micro-USD range");
    }
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let spend_microusd = scaled_microusd as u64;

    // 1. Cold full chain cryptographic verify_strict + caveat folding.
    let cold_start = Instant::now();
    let effective = token
        .verify_chain(&root_pubkey)
        .map_err(|e| anyhow!("CapToken chain verification FAILED: {e}"))?;
    let cold_verify_us = cold_start.elapsed().as_secs_f64() * 1_000_000.0;

    // 2. Enforce expiry, explicit checksum, context class, and spend ceiling even when `--tool` is omitted.
    if now_sec >= effective.effective_exp {
        bail!(
            "CapToken expired (now={now_sec} >= effective_exp={})",
            effective.effective_exp
        );
    }
    if let Some(ref explicit_chk) = args.agent_checksum {
        if explicit_chk != &effective.active_agent_checksum {
            bail!(
                "CapToken agent_checksum mismatch: expected `{}`, got `{explicit_chk}`",
                effective.active_agent_checksum
            );
        }
    }
    if let Some(required_ctx) = effective.required_context_class {
        if required_ctx != context_class {
            bail!(
                "CapToken context_class mismatch: required `{required_ctx:?}`, got `{context_class:?}`"
            );
        }
    }
    if let Some(max_spend) = effective.max_spend_microusd {
        if spend_microusd > max_spend {
            bail!(
                "CapToken spend cap exceeded: requested {spend_microusd} micro-USD > cap {max_spend} micro-USD"
            );
        }
    }

    // 2. Optional live authorization query + hot verifier benchmark.
    let active_checksum = args
        .agent_checksum
        .as_deref()
        .unwrap_or(effective.active_agent_checksum.as_str());
    let mut auth_authorized = None;
    let mut hot_avg_us = None;

    if let Some(ref tool_name) = args.tool {
        let query = AuthorizationQuery {
            tool_name,
            target_uri: &args.target_uri,
            requested_spend_microusd: spend_microusd,
            now_unix_sec: now_sec,
            active_agent_checksum: active_checksum,
            active_context_class: context_class,
        };
        let verifier = CapTokenVerifier::new();
        let _ = verifier
            .verify_and_authorize(&token, &root_pubkey, &query)
            .map_err(|e| anyhow!("CapToken authorization DENIED: {e}"))?;

        let iters = args.bench_iters.max(1);
        let hot_start = Instant::now();
        for _ in 0..iters {
            let _ = verifier
                .verify_and_authorize(&token, &root_pubkey, &query)
                .map_err(|e| anyhow!("CapToken authorization DENIED: {e}"))?;
        }
        hot_avg_us = Some(hot_start.elapsed().as_secs_f64() * 1_000_000.0 / f64::from(iters));
        auth_authorized = Some(true);
    }

    let allowed_tools: Option<Vec<String>> = effective
        .allowed_tools
        .as_ref()
        .map(|set: &BTreeSet<String>| set.iter().cloned().collect());
    let forbidden_sinks: Vec<String> = effective.forbidden_sinks.iter().cloned().collect();
    let epoch_hex = format_epoch_prefix(token.authority.epoch_prefix);
    let ibct_digest = token.ibct_digest();

    if theme.json {
        #[derive(Serialize)]
        struct VerifyOut {
            valid: bool,
            authorized: Option<bool>,
            token_id: String,
            root_seal_id: String,
            epoch_prefix: String,
            active_spiffe_id: String,
            active_agent_checksum: String,
            ibct_digest: String,
            delegation_depth: u32,
            max_delegation_depth: Option<u32>,
            max_spend_microusd: Option<u64>,
            effective_exp: u64,
            allowed_tools: Option<Vec<String>>,
            forbidden_sinks: Vec<String>,
            target_prefix: Option<String>,
            cold_verify_us: f64,
            hot_verify_us: Option<f64>,
        }
        theme.print_json(&VerifyOut {
            valid: true,
            authorized: auth_authorized,
            token_id: token.authority.token_id,
            root_seal_id: token.authority.root_seal_id,
            epoch_prefix: epoch_hex,
            active_spiffe_id: effective.active_spiffe_id.as_str().to_string(),
            active_agent_checksum: effective.active_agent_checksum,
            ibct_digest,
            delegation_depth: effective.current_depth,
            max_delegation_depth: effective.max_delegation_depth,
            max_spend_microusd: effective.max_spend_microusd,
            effective_exp: effective.effective_exp,
            allowed_tools,
            forbidden_sinks,
            target_prefix: effective.target_prefix,
            cold_verify_us,
            hot_verify_us: hot_avg_us,
        })?;
        return Ok(());
    }

    theme.banner(
        "CAPTOKEN OFFLINE VERIFICATION",
        "Zero IdP round-trips · Ed25519 verify_strict + Datalog caveats",
    );
    let timing_str = match hot_avg_us {
        Some(h) => format!("cold {cold_verify_us:.1} µs · hot {h:.2} µs"),
        None => format!("cold {cold_verify_us:.1} µs"),
    };
    theme.pass(&format!(
        "Chain verified ({} hop(s)) in {}",
        effective.current_depth,
        theme.pill(&timing_str)
    ));
    theme.kv("Token ID", &token.authority.token_id);
    theme.kv("Active SPIFFE ID", effective.active_spiffe_id.as_str());
    theme.kv_cyan("Epoch Prefix", &epoch_hex);
    theme.kv_cyan("agent_checksum", &effective.active_agent_checksum);
    theme.kv_cyan("IBCT Digest", &ibct_digest);
    if let Some(usd_micro) = effective.max_spend_microusd {
        #[allow(clippy::cast_precision_loss)]
        let usd = usd_micro as f64 / 1_000_000.0;
        theme.kv("Max Spend Cap", &format!("${usd:.4} USD"));
    }
    if let Some(ref tools) = allowed_tools {
        theme.kv("Allowed Tools", &tools.join(", "));
    }
    if !forbidden_sinks.is_empty() {
        theme.kv("Forbidden Sinks", &forbidden_sinks.join(", "));
    }
    if let Some(true) = auth_authorized {
        if let Some(ref tool) = args.tool {
            theme.pass(&format!("Query authorized for tool `{tool}`"));
        }
    }
    Ok(())
}
