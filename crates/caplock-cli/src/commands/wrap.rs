//! `caplock wrap` - Live cross-OS L7 HTTP/MCP/LLM reverse proxy & UDS `KillSignal/v1` listener.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context as _, Result};
use caplock_epoch::CanaryKind;
use caplock_proxy::{
    parse_and_compile_policy_toml_with_base_dir, CaplockProxy, ProxyConfig, ProxyMode, ProxyState,
    SpendLimit, VelocityPolicy,
};
use caplock_token::SpiffeId;
use intentseal_verify::{ed25519_verifying_key_from_seed, IntentSealV1};
use rand::rngs::OsRng;
use rand::RngCore as _;
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use tokio::sync::watch;

use crate::cli::WrapArgs;
use crate::crypto::{load_key_16, load_pubkey_32, load_seed_32, load_verified_trust_bundle};
use crate::theme::Theme;

#[derive(Debug, Serialize)]
struct CanaryStartupEntry {
    canary_id: String,
    label: String,
    token: String,
}

#[derive(Debug, Serialize)]
#[allow(clippy::struct_excessive_bools)]
struct WrapStartupInfo {
    status: &'static str,
    mode: String,
    listen: String,
    proxy_spiffe_id: String,
    tenant_id: u16,
    mcp_upstream: Option<String>,
    api_upstream: Option<String>,
    llm_upstream: Option<String>,
    control_sock: Option<String>,
    bulkhead_sock: Option<String>,
    node_pubkey_hex: String,
    captoken_pubkey_hex: String,
    ebdp_pubkey_hex: String,
    bulkhead_pubkey_hex: String,
    lineage_key_sha256_prefix: String,
    spend_cap_usd: f64,
    bundle_digest: Option<String>,
    default_agent_checksum: Option<String>,
    canaries: Vec<CanaryStartupEntry>,
    local_heartbeat_enabled: bool,
    policy_path: Option<String>,
    policy_digest: Option<String>,
    reload_endpoint_enabled: bool,
    epoch_sync_endpoints_enabled: bool,
    velocity_enabled: bool,
}

/// Runs the live `CaplockProxy` HTTP/MCP/LLM reverse proxy and optional UDS control plane.
///
/// # Errors
/// Returns an error if arguments, keys, policy, trust bundle, TCP listener, or UDS socket fail.
#[allow(clippy::too_many_lines)]
pub async fn run(args: WrapArgs, theme: Theme) -> Result<()> {
    // Load & pre-validate optional declarative `caplock.toml` policy up front (fail-closed!).
    let initial_policy = if let Some(ref policy_path) = args.policy {
        let raw_toml = std::fs::read_to_string(policy_path)
            .with_context(|| format!("failed reading --policy file `{}`", policy_path.display()))?;
        let compiled = parse_and_compile_policy_toml_with_base_dir(&raw_toml, policy_path.parent())
            .map_err(|e| anyhow!("invalid --policy `{}`: {e}", policy_path.display()))?;
        let initial_seal = match args.policy_seal {
            Some(ref seal_path) => {
                let raw_seal = std::fs::read_to_string(seal_path).with_context(|| {
                    format!(
                        "failed reading --policy-seal file `{}`",
                        seal_path.display()
                    )
                })?;
                let parsed: IntentSealV1 = serde_json::from_str(&raw_seal).with_context(|| {
                    format!("invalid IntentSeal/v1 JSON in `{}`", seal_path.display())
                })?;
                Some(parsed)
            }
            None => None,
        };
        Some((
            raw_toml,
            compiled,
            initial_seal,
            policy_path.parent().map(std::path::Path::to_path_buf),
        ))
    } else {
        if args.policy_seal.is_some() {
            bail!("--policy-seal was supplied without --policy <path>");
        }
        None
    };

    let policy_has_upstream = initial_policy.as_ref().is_some_and(|(_, c, _, _)| {
        c.upstream_targets.as_ref().is_some_and(|u| {
            u.mcp_upstream.is_some() || u.llm_upstream.is_some() || u.api_upstream.is_some()
        })
    });

    let mode = if args.observe {
        ProxyMode::Observe
    } else if args.enforce {
        ProxyMode::Enforce
    } else if let Some(m) = initial_policy.as_ref().and_then(|(_, c, _, _)| c.mode) {
        m
    } else if let Ok(raw_mode) = std::env::var("CAPLOCK_MODE") {
        let trimmed = raw_mode.trim();
        if trimmed.eq_ignore_ascii_case("observe") {
            ProxyMode::Observe
        } else if trimmed.eq_ignore_ascii_case("enforce") {
            ProxyMode::Enforce
        } else {
            bail!("invalid CAPLOCK_MODE=`{raw_mode}`; expected `observe` or `enforce`");
        }
    } else {
        ProxyMode::Enforce
    };

    if args.upstream.is_none() && args.llm_upstream.is_none() && !policy_has_upstream {
        bail!("at least one of --upstream <url>, --llm-upstream <url>, or --policy <caplock.toml> with [upstreams] must be provided");
    }
    if let Some(ref upstream) = args.upstream {
        validate_upstream_url("--upstream", upstream)?;
    }
    if let Some(ref llm_url) = args.llm_upstream {
        validate_upstream_url("--llm-upstream", llm_url)?;
    }
    let effective_spiffe = initial_policy
        .as_ref()
        .and_then(|(_, c, _, _)| c.proxy_spiffe_id.clone())
        .unwrap_or_else(|| args.proxy_spiffe_id.clone());
    let _ = SpiffeId::parse(&effective_spiffe)
        .map_err(|e| anyhow!("invalid proxy SPIFFE ID `{effective_spiffe}`: {e}"))?;
    let effective_tenant_id = initial_policy
        .as_ref()
        .and_then(|(_, c, _, _)| c.tenant_id)
        .unwrap_or(args.tenant_id);
    let effective_kill_bits = initial_policy
        .as_ref()
        .and_then(|(_, c, _, _)| c.kill_prefix_bits)
        .unwrap_or(args.kill_prefix_bits);
    if !(1..=64).contains(&effective_kill_bits) {
        bail!("--kill-prefix-bits must be in 1..=64, got {effective_kill_bits}");
    }
    if args.bundle.is_none() && args.bundle_pubkey.is_some() {
        bail!("--bundle-pubkey was supplied without --bundle <path>");
    }
    if mode == ProxyMode::Enforce && args.control_sock.is_some() && args.bulkhead_pubkey.is_none() {
        bail!(
            "fail-closed: --control-sock in enforce mode requires --bulkhead-pubkey <64-hex|path> (or CAPLOCK_BULKHEAD_PUBKEY)"
        );
    }

    let node_seed = if let Some(spec) = args.node_key.as_deref() {
        load_seed_32(spec).context("invalid --node-key")?
    } else {
        let mut seed = [0_u8; 32];
        OsRng.fill_bytes(&mut seed);
        seed
    };
    let node_pubkey = ed25519_verifying_key_from_seed(&node_seed);

    let captoken_pubkey = match args.captoken_pubkey.as_deref() {
        Some(spec) => load_pubkey_32(spec).context("invalid --captoken-pubkey")?,
        None => node_pubkey,
    };
    let ebdp_pubkey = match args.ebdp_pubkey.as_deref() {
        Some(spec) => load_pubkey_32(spec).context("invalid --ebdp-pubkey")?,
        None => node_pubkey,
    };
    let bulkhead_pubkey = match args.bulkhead_pubkey.as_deref() {
        Some(spec) => load_pubkey_32(spec).context("invalid --bulkhead-pubkey")?,
        None => node_pubkey,
    };

    let lineage_key = if let Some(spec) = args.lineage_key.as_deref() {
        load_key_16(spec).context("invalid --lineage-key")?
    } else {
        let derived = blake3::derive_key("caplock.lineage.session_key.v1", &node_seed);
        let mut key16 = [0_u8; 16];
        key16.copy_from_slice(&derived[..16]);
        key16
    };

    let spend_limit = SpendLimit::from_usd(args.spend_cap_usd)
        .map_err(|e| anyhow::anyhow!("invalid --spend-cap-usd: {e}"))?;

    let mut config = ProxyConfig::new(
        node_seed,
        lineage_key,
        captoken_pubkey,
        ebdp_pubkey,
        bulkhead_pubkey,
    )
    .with_mode(mode)
    .with_proxy_spiffe_id(effective_spiffe)
    .with_tenant_id(effective_tenant_id)
    .with_default_spend_limit(spend_limit)
    .with_kill_signal_prefix_bit_len(effective_kill_bits)
    .with_bootstrap_local_heartbeat(!args.disable_local_heartbeat)
    .with_reload_endpoint(args.enable_reload_endpoint);

    if let Some(ref pubkey_spec) = args.policy_seal_pubkey {
        let pk = load_pubkey_32(pubkey_spec).context("invalid --policy-seal-pubkey")?;
        config = config
            .with_reload_seal_pubkey(pk)
            .with_require_signed_reload(true);
    }
    if let Some(ref admin_tok) = args.reload_admin_token {
        config = config.with_reload_admin_token(admin_tok.clone());
    }
    if args.enable_epoch_sync {
        if args.epoch_sync_token.is_none() {
            bail!(
                "fail-closed: --enable-epoch-sync requires --epoch-sync-token <token> (or CAPLOCK_EPOCH_SYNC_TOKEN)"
            );
        }
        config = config.with_epoch_sync_endpoints(true);
    }
    if let Some(ref sync_tok) = args.epoch_sync_token {
        config = config.with_epoch_sync_bearer_token(sync_tok.clone());
    }
    let mut cli_gossip_pubkeys = Vec::with_capacity(args.trusted_gossip_pubkey.len());
    for peer_spec in &args.trusted_gossip_pubkey {
        let pk = load_pubkey_32(peer_spec).context("invalid --trusted-gossip-pubkey")?;
        cli_gossip_pubkeys.push(pk);
        config = config.with_trusted_gossip_pubkey(pk);
    }
    if let Some(rps) = args.agent_max_rps {
        if rps == 0 {
            bail!("--agent-max-rps must be >= 1");
        }
        config = config.with_velocity_policy(VelocityPolicy {
            enabled: true,
            agent_max_requests_per_sec: Some(rps),
            agent_burst_requests: Some(rps),
            ..VelocityPolicy::default()
        });
    }

    if let Some(ref upstream) = args.upstream {
        config = config
            .with_mcp_upstream(upstream.clone())
            .with_api_upstream(upstream.clone())
            .with_forward_proxy(true, vec![upstream.clone()]);
        if args.llm_upstream.is_none() {
            config = config.with_llm_upstream(upstream.clone());
        }
    }
    if let Some(ref llm_url) = args.llm_upstream {
        config = config.with_llm_upstream(llm_url.clone());
    }
    if let Some(ref control_sock) = args.control_sock {
        if let Some(parent) = control_sock.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).with_context(|| {
                    format!(
                        "failed creating directory for --control-sock `{}`",
                        control_sock.display()
                    )
                })?;
            }
        }
        config = config.with_control_sock(control_sock.clone());
    }
    if let Some(ref bulkhead_sock) = args.bulkhead_sock {
        config = config.with_bulkhead_trigger_sock(bulkhead_sock.clone());
    }
    if let Some(ref receipt_log) = args.receipt_log {
        if let Some(parent) = receipt_log.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).with_context(|| {
                    format!(
                        "failed creating directory for --receipt-log `{}`",
                        receipt_log.display()
                    )
                })?;
            }
        }
        config = config.with_receipt_log_path(receipt_log.clone());
    }

    let state = ProxyState::new(config).map_err(|e| anyhow::anyhow!("proxy init failed: {e}"))?;

    // Apply declarative `caplock.toml` policy atomically (including optional IntentSeal/v1 check).
    let mut active_policy_digest = None;
    if let Some((raw_toml, _compiled, initial_seal, base_dir)) = initial_policy {
        let summary = state
            .apply_policy_toml_with_base_dir(
                &raw_toml,
                base_dir.as_deref(),
                initial_seal.as_ref(),
                Some(state.now_unix_sec()),
            )
            .map_err(|e| anyhow!("failed applying initial --policy: {e}"))?;
        active_policy_digest = Some(summary.policy_digest);
    }

    // Re-apply explicit CLI overrides AFTER `--policy` so CLI flags always take precedence
    // over declarative `caplock.toml` `[velocity]` and `[gossip]` defaults.
    if let Some(rps) = args.agent_max_rps {
        let mut pol = state.velocity_limiter.policy();
        pol.enabled = true;
        pol.agent_max_requests_per_sec = Some(rps);
        pol.agent_burst_requests = Some(rps);
        state.velocity_limiter.update_policy(pol);
    }
    for pk in &cli_gossip_pubkeys {
        state.add_trusted_gossip_pubkey(*pk);
    }
    if args.enable_epoch_sync {
        state.set_epoch_sync_endpoints_enabled(true);
    }

    // Populate optional vaulted LLM keys from flag or standard provider env vars.
    if let Some(ref llm_key) = args.llm_api_key {
        state.vault.insert_bearer("default", llm_key.clone());
        state.vault.insert_bearer("openai", llm_key.clone());
        state
            .vault
            .insert_api_key("anthropic", "x-api-key", llm_key.clone());
    } else {
        if let Ok(openai) = std::env::var("OPENAI_API_KEY") {
            if !openai.is_empty() {
                state.vault.insert_bearer("openai", openai.clone());
                state.vault.insert_bearer("default", openai);
            }
        }
        if let Ok(anthropic) = std::env::var("ANTHROPIC_API_KEY") {
            if !anthropic.is_empty() {
                state
                    .vault
                    .insert_api_key("anthropic", "x-api-key", anthropic);
            }
        }
    }

    // Load & strictly verify BuildTrustBundle/v1 if supplied.
    let mut bundle_digest = None;
    let mut default_agent_checksum = None;
    if let Some(ref bundle_path) = args.bundle {
        let pubkey_spec = args.bundle_pubkey.as_deref().ok_or_else(|| {
            anyhow::anyhow!(
                "--bundle requires --bundle-pubkey <64-hex|path> for strict DSSE verification"
            )
        })?;
        let verified = load_verified_trust_bundle(bundle_path, pubkey_spec)?;
        let chk = state
            .load_trust_bundle(&verified)
            .map_err(|e| anyhow::anyhow!("failed arming BuildTrustBundle pins: {e}"))?;
        bundle_digest = Some(verified.bundle_digest);
        default_agent_checksum = Some(chk);
    }

    // Plant passive CHeaT canaries if requested.
    let mut planted_canaries = Vec::new();
    for label in &args.canary {
        let canary = state
            .cheat_tripwire
            .plant_canary(
                args.tenant_id,
                0,
                args.kill_prefix_bits,
                CanaryKind::McpDormantParam,
                label.clone(),
            )
            .map_err(|e| anyhow::anyhow!("failed planting CHeaT canary `{label}`: {e}"))?;
        planted_canaries.push(CanaryStartupEntry {
            canary_id: canary.canary_id,
            label: canary.label,
            token: canary.token,
        });
    }

    let running = CaplockProxy::new(Arc::clone(&state))
        .bind_and_serve(args.listen)
        .await
        .map_err(|e| anyhow::anyhow!("failed starting CAPLOCK proxy: {e}"))?;

    // Keep Tier-0 CAP Lease alive continuously during standalone operation (every 500 ms).
    let (hb_stop_tx, mut hb_stop_rx) = watch::channel(false);
    let hb_task = if args.disable_local_heartbeat {
        None
    } else {
        let hb_state = Arc::clone(&state);
        Some(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_millis(500));
            loop {
                tokio::select! {
                    _ = hb_stop_rx.changed() => {
                        if *hb_stop_rx.borrow() {
                            break;
                        }
                    }
                    _ = ticker.tick() => {
                        hb_state.refresh_local_heartbeat();
                    }
                }
            }
        }))
    };

    let active_upstreams = state.active_upstreams();
    let lineage_fp = hex::encode(&Sha256::digest(lineage_key)[..8]);
    let startup = WrapStartupInfo {
        status: "listening",
        mode: state.active_mode().as_str().to_string(),
        listen: running.local_addr().to_string(),
        proxy_spiffe_id: state.config.proxy_spiffe_id.clone(),
        tenant_id: state.config.tenant_id,
        mcp_upstream: active_upstreams.mcp_upstream.clone(),
        api_upstream: active_upstreams.api_upstream.clone(),
        llm_upstream: active_upstreams.llm_upstream.clone(),
        control_sock: running.control_sock_path().map(|p| p.display().to_string()),
        bulkhead_sock: state
            .config
            .bulkhead_trigger_sock
            .as_ref()
            .map(|p| p.display().to_string()),
        node_pubkey_hex: hex::encode(node_pubkey),
        captoken_pubkey_hex: hex::encode(captoken_pubkey),
        ebdp_pubkey_hex: hex::encode(ebdp_pubkey),
        bulkhead_pubkey_hex: hex::encode(bulkhead_pubkey),
        lineage_key_sha256_prefix: lineage_fp,
        spend_cap_usd: args.spend_cap_usd,
        bundle_digest,
        default_agent_checksum,
        canaries: planted_canaries,
        local_heartbeat_enabled: !args.disable_local_heartbeat,
        policy_path: args.policy.as_ref().map(|p| p.display().to_string()),
        policy_digest: active_policy_digest,
        reload_endpoint_enabled: args.enable_reload_endpoint,
        epoch_sync_endpoints_enabled: state.epoch_sync_endpoints_enabled(),
        velocity_enabled: state.velocity_limiter.is_enabled(),
    };

    if theme.json {
        // Print single-line NDJSON startup readiness event so orchestrators can parse immediately.
        println!("{}", serde_json::to_string(&startup)?);
    } else {
        theme.banner(
            "L7 AUTHORITY & IFC REVERSE PROXY",
            "Zero kernel drivers · Zero runtime LLMs · Deterministic cryptographic wire TCB",
        );
        theme.live(
            "LIVE",
            &format!(
                "Listening on {} in {} mode (Ctrl+C / SIGTERM to stop)",
                theme.pill(&startup.listen),
                if mode == ProxyMode::Enforce {
                    theme.emerald("ENFORCE")
                } else {
                    theme.amber("OBSERVE")
                }
            ),
        );
        theme.kv("Proxy SPIFFE ID", &startup.proxy_spiffe_id);
        if let Some(ref mcp) = startup.mcp_upstream {
            theme.kv_cyan("MCP / API Upstream", mcp);
        }
        if let Some(ref llm) = startup.llm_upstream {
            theme.kv_cyan("Keyless LLM Upstream", llm);
        }
        if let Some(ref sock) = startup.control_sock {
            theme.kv_cyan("Inbound Kill Sock", sock);
        }
        if let Some(ref bsock) = startup.bulkhead_sock {
            theme.kv_cyan("Outbound Trigger Sock", bsock);
        }
        theme.kv_cyan("Node Verifying Key", &startup.node_pubkey_hex);
        theme.kv_cyan("Bulkhead PubKey", &startup.bulkhead_pubkey_hex);
        theme.kv(
            "Spend Cap Ceiling",
            &format!("${:.2} USD / lineage", startup.spend_cap_usd),
        );
        if let Some(ref bd) = startup.bundle_digest {
            theme.kv_cyan("BuildTrustBundle", bd);
        }
        if let Some(ref chk) = startup.default_agent_checksum {
            theme.kv_cyan("Pinned agent_checksum", chk);
        }
        for c in &startup.canaries {
            theme.kv_cyan(
                &format!("CHeaT Canary [{}]", c.label),
                &format!("{} (id={})", c.token, c.canary_id),
            );
        }
    }

    wait_for_shutdown_or_sighup(Arc::clone(&state), args.policy, args.policy_seal, theme).await;

    let _ = hb_stop_tx.send(true);
    if let Some(task) = hb_task {
        let _ = task.await;
    }
    running.shutdown().await;

    if !theme.json {
        theme.pass("CAPLOCK proxy shut down cleanly.");
    }
    Ok(())
}

fn validate_upstream_url(flag: &str, raw: &str) -> Result<()> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b <= 0x1f || b == 0x7f) {
        bail!("{flag} must be a non-empty http(s) URL without control characters");
    }
    let parsed =
        reqwest::Url::parse(trimmed).with_context(|| format!("invalid {flag} URL `{trimmed}`"))?;
    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        bail!("{flag} scheme `{scheme}` rejected; only `http` and `https` are permitted");
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        bail!("{flag} must not embed URL userinfo credentials (`user:pass@`)");
    }
    if parsed.host_str().is_none() {
        bail!("{flag} URL `{trimmed}` is missing a valid host");
    }
    Ok(())
}

#[cfg(unix)]
async fn wait_for_shutdown_or_sighup(
    state: Arc<ProxyState>,
    policy_path: Option<PathBuf>,
    policy_seal_path: Option<PathBuf>,
    theme: Theme,
) {
    use tokio::signal::unix::{signal, SignalKind};
    let mut sigterm = signal(SignalKind::terminate()).ok();
    let mut sighup = signal(SignalKind::hangup()).ok();

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                break;
            }
            () = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                break;
            }
            () = async {
                if let Some(ref mut s) = sighup {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                if let Some(ref path) = policy_path {
                    reload_policy_from_disk(&state, path, policy_seal_path.as_deref(), theme);
                }
            }
        }
    }
}

#[cfg(unix)]
fn reload_policy_from_disk(
    state: &ProxyState,
    policy_path: &std::path::Path,
    seal_path: Option<&std::path::Path>,
    theme: Theme,
) {
    let raw_toml = match std::fs::read_to_string(policy_path) {
        Ok(s) => s,
        Err(err) => {
            if !theme.json {
                theme.warn_line(
                    "RELOAD",
                    &format!("SIGHUP failed reading `{}`: {err}", policy_path.display()),
                );
            }
            return;
        }
    };
    let seal = if let Some(sp) = seal_path {
        if let Some(parsed) = std::fs::read_to_string(sp)
            .ok()
            .and_then(|s| serde_json::from_str::<IntentSealV1>(&s).ok())
        {
            Some(parsed)
        } else {
            if !theme.json {
                theme.warn_line(
                    "RELOAD",
                    &format!("SIGHUP failed reading/parsing seal `{}`", sp.display()),
                );
            }
            return;
        }
    } else {
        None
    };

    match state.apply_policy_toml_with_base_dir(
        &raw_toml,
        policy_path.parent(),
        seal.as_ref(),
        Some(state.now_unix_sec()),
    ) {
        Ok(summary) => {
            if !theme.json {
                theme.pass(&format!(
                    "SIGHUP live policy hot-reload succeeded (epoch={}, digest={})",
                    summary.reload_epoch, summary.policy_digest
                ));
            }
        }
        Err(err) => {
            if !theme.json {
                theme.block(
                    "RELOAD",
                    &format!("SIGHUP policy reload rejected (live state preserved): {err}"),
                );
            }
        }
    }
}

#[cfg(not(unix))]
async fn wait_for_shutdown_or_sighup(
    _state: Arc<ProxyState>,
    _policy_path: Option<PathBuf>,
    _policy_seal_path: Option<PathBuf>,
    _theme: Theme,
) {
    let _ = tokio::signal::ctrl_c().await;
}
