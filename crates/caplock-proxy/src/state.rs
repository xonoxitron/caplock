//! Shared proxy configuration, operational modes (`Observe` / `Enforce`), in-memory `KeylessVault`,
//! shadow findings ledger, and thread-safe [`ProxyState`].

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use caplock_epoch::{
    CapLeaseEnforcer, CapLeasePolicy, CheatTripwire, ContainmentTriggerV1, EpochGossipHub,
    EpochRevocationFrameV1, EpochTree, KillSignalReplayGuard, DEFAULT_BULKHEAD_TRIGGER_SOCK,
    DEFAULT_CAPLOCK_CONTROL_SOCK, DEFAULT_GOSSIP_CHANNEL_CAPACITY, DEFAULT_SIGNAL_FRESHNESS_MS,
};
use caplock_taint::{
    DeclassifierRule, IntegrityLevel, ProgentRule, SinkClass, TaintPdp, TAINT_C_CLEAN,
};
use caplock_token::{
    CapTokenVerifier, EbdpReplayGuard, McpManifestPinRegistry, VerifiedTrustBundle,
};
use dashmap::DashMap;
use parking_lot::{Mutex, RwLock};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::budget::{SpendLedger, SpendLimit};
use crate::error::ProxyError;
use crate::receipts::ActionReceiptLogger;

/// Environment variable overriding the inbound `KillSignal/v1` UDS socket path.
pub const ENV_CAPLOCK_CONTROL_SOCK: &str = "CAPLOCK_CONTROL_SOCK";

/// Environment variable overriding the outbound `ContainmentTrigger/v1` UDS socket path.
pub const ENV_BULKHEAD_TRIGGER_SOCK: &str = "BULKHEAD_TRIGGER_SOCK";

/// Default proxy SPIFFE workload identifier.
pub const DEFAULT_PROXY_SPIFFE_ID: &str = "spiffe://caplock.local/ns/sec/sa/caplock-proxy";

/// Default UDS connect/read/write timeout in milliseconds.
pub const DEFAULT_UDS_TIMEOUT_MS: u64 = 2_000;

/// Default prefix bit length used when installing `KillSignal/v1` mandate subtree revocations.
pub const DEFAULT_KILL_SIGNAL_PREFIX_BIT_LEN: u8 = 48;

/// Maximum in-memory [`ShadowFinding`] entries retained in [`ProxyState`] (bounded ring buffer).
pub const DEFAULT_MAX_SHADOW_FINDINGS: usize = 8_192;

/// Maximum in-memory outbound [`ContainmentTriggerV1`] entries retained in [`ProxyState`] (bounded ring buffer).
pub const DEFAULT_MAX_EMITTED_TRIGGERS: usize = 8_192;

/// Operational mode of the CAPLOCK L7 reverse proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProxyMode {
    /// Zero-disruption `<5 min` wedge logging shadow findings (unauthenticated MCP servers,
    /// leaked static LLM keys, manifest drift, missing `EBDP`/taint violations) without blocking traffic.
    #[serde(rename = "observe")]
    Observe,
    /// Hard fail-closed deterministic cryptographic enforcement on every L7 boundary.
    #[serde(rename = "enforce")]
    Enforce,
}

impl ProxyMode {
    /// Returns the lowercase canonical string representation (`"observe"` or `"enforce"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Observe => "observe",
            Self::Enforce => "enforce",
        }
    }
}

impl fmt::Display for ProxyMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Classification of shadow findings collected during [`ProxyMode::Observe`] execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ShadowFindingKind {
    /// MCP server accessed without authentication (`40.55%` live exposure).
    #[serde(rename = "UNAUTHENTICATED_MCP")]
    UnauthenticatedMcp,
    /// Caller leaked a static upstream LLM API key in request headers.
    #[serde(rename = "STATIC_LLM_KEY_LEAKED")]
    StaticLlmKeyLeaked,
    /// Live MCP `tools/list` BLAKE3 digest differed from pinned `BuildTrustBundle/v1`.
    #[serde(rename = "MANIFEST_DRIFT")]
    ManifestDrift,
    /// Invoked MCP server is not pinned in `BuildTrustBundle/v1`.
    #[serde(rename = "UNPINNED_MCP_SERVER")]
    UnpinnedMcpServer,
    /// Request lacked a `CapToken` credential.
    #[serde(rename = "MISSING_CAPTOKEN")]
    MissingCapToken,
    /// Request carried an invalid or non-monotonic `CapToken`.
    #[serde(rename = "INVALID_CAPTOKEN")]
    InvalidCapToken,
    /// Workload `agent_checksum` was unpinned or mismatched.
    #[serde(rename = "AGENT_CHECKSUM_MISMATCH")]
    AgentChecksumMismatch,
    /// Tier-0 or mutating tool lacked a single-use `EBDP/v1` permit.
    #[serde(rename = "MISSING_EBDP")]
    MissingEbdp,
    /// `EBDP/v1` permit failed replay, substitution, or cryptographic verification.
    #[serde(rename = "EBDP_VIOLATION")]
    EbdpViolation,
    /// `FIDES` `(C,I)` taint lattice or `Progent` policy would block this invocation.
    #[serde(rename = "TAINT_VIOLATION")]
    TaintViolation,
    /// Lineage `epoch_prefix` was already revoked in `EpochTree`.
    #[serde(rename = "REVOKED_EPOCH")]
    RevokedEpoch,
    /// Tiered CAP Lease heartbeat was missing or stale.
    #[serde(rename = "LEASE_EXPIRED")]
    LeaseExpired,
    /// Passive `CHeaT` honeytoken canary was observed in traffic.
    #[serde(rename = "CHEAT_CANARY_HIT")]
    CheatCanaryHit,
    /// Inference request would exceed hard per-lineage USD/token spend ceiling.
    #[serde(rename = "SPEND_CAP_EXCEEDED")]
    SpendCapExceeded,
}

/// Shadow finding recorded in [`ProxyMode::Observe`] for `<5 min` wedge visibility.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowFinding {
    /// Event timestamp in Unix milliseconds.
    pub timestamp_ms: u64,
    /// `OpenTelemetry` 32-char lowercase hex `trace_id`.
    pub trace_id: String,
    /// Finding category.
    pub kind: ShadowFindingKind,
    /// Route category (`"mcp"`, `"llm"`, `"api"`, `"forward"`).
    pub route_kind: String,
    /// Target URI or server identifier.
    pub target_uri: String,
    /// Human-readable diagnostic summary.
    pub detail: String,
}

/// Zeroizing vaulted upstream provider credential stored inside [`KeylessVault`].
#[derive(Clone)]
pub struct VaultCredential {
    /// HTTP header name injected upstream (e.g., `"authorization"` or `"x-api-key"`).
    pub header_name: String,
    /// Prefix prepended to the secret (e.g., `"Bearer "` or `""`).
    pub header_prefix: String,
    /// Zeroized upstream API secret.
    secret: Zeroizing<String>,
}

impl fmt::Debug for VaultCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultCredential")
            .field("header_name", &self.header_name)
            .field("header_prefix", &self.header_prefix)
            .field("secret", &"<redacted>")
            .finish()
    }
}

impl VaultCredential {
    /// Creates a Bearer token credential (`Authorization: Bearer <secret>`).
    #[must_use]
    pub fn bearer(secret: impl Into<String>) -> Self {
        Self {
            header_name: "authorization".to_string(),
            header_prefix: "Bearer ".to_string(),
            secret: Zeroizing::new(secret.into()),
        }
    }

    /// Creates a custom API-key header credential (e.g., `x-api-key: <secret>`).
    #[must_use]
    pub fn api_key(header_name: impl Into<String>, secret: impl Into<String>) -> Self {
        Self {
            header_name: header_name.into(),
            header_prefix: String::new(),
            secret: Zeroizing::new(secret.into()),
        }
    }

    /// Formats the complete header value into a `Zeroizing<String>`.
    #[must_use]
    pub fn formatted_header_value(&self) -> Zeroizing<String> {
        Zeroizing::new(format!("{}{}", self.header_prefix, self.secret.as_str()))
    }

    /// Returns the raw vaulted secret string for internal response scrubbing only.
    #[must_use]
    pub(crate) fn secret_str(&self) -> &str {
        self.secret.as_str()
    }
}

/// In-memory zeroizing keyless credential vault holding upstream LLM/API secrets.
///
/// Agents authenticate exclusively via SPIFFE/`CapToken`; upstream provider keys never leave
/// [`KeylessVault`] into agent process environments or prompts.
#[derive(Debug, Default)]
pub struct KeylessVault {
    entries: DashMap<String, VaultCredential>,
}

impl KeylessVault {
    /// Creates an empty [`KeylessVault`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: DashMap::new(),
        }
    }

    /// Inserts or replaces a [`VaultCredential`] for `provider` (case-insensitive normalized).
    pub fn insert(&self, provider: impl Into<String>, credential: VaultCredential) {
        self.entries
            .insert(provider.into().to_ascii_lowercase(), credential);
    }

    /// Convenience helper storing a Bearer token credential for `provider`.
    pub fn insert_bearer(&self, provider: impl Into<String>, secret: impl Into<String>) {
        self.insert(provider, VaultCredential::bearer(secret));
    }

    /// Convenience helper storing a custom header API key for `provider`.
    pub fn insert_api_key(
        &self,
        provider: impl Into<String>,
        header_name: impl Into<String>,
        secret: impl Into<String>,
    ) {
        self.insert(provider, VaultCredential::api_key(header_name, secret));
    }

    /// Resolves the vaulted credential for `provider`, falling back to `"default"` if configured.
    #[must_use]
    pub fn resolve(&self, provider: &str) -> Option<VaultCredential> {
        let key = provider.to_ascii_lowercase();
        if let Some(found) = self.entries.get(&key) {
            return Some(found.clone());
        }
        self.entries.get("default").map(|v| v.clone())
    }

    /// Returns the number of configured vaulted provider credentials.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no vaulted credentials are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Upstream routing targets for the three CAPLOCK L7 proxy planes plus transparent forward mode.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamTargets {
    /// Default base URL for `/mcp/*` upstream forwarding (e.g., `"http://127.0.0.1:9001"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_upstream: Option<String>,
    /// Optional per-MCP-server upstream URL overrides keyed by logical URI (`"mcp://github-readonly"`).
    #[serde(default)]
    pub mcp_routes: BTreeMap<String, String>,
    /// Default base URL for keyless LLM routes (`/v1/chat/completions`, `/v1/messages`, `/v1/responses`, `/llm/*`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub llm_upstream: Option<String>,
    /// Optional per-provider upstream URL overrides (`"openai"`, `"anthropic"`, `"bedrock"`).
    #[serde(default)]
    pub llm_routes: BTreeMap<String, String>,
    /// Default base URL for generic authenticated `/api/*` forwarding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_upstream: Option<String>,
    /// Enables transparent forward proxy mode via `X-Caplock-Upstream` target header.
    #[serde(default)]
    pub allow_forward_proxy: bool,
    /// Optional URL prefix allowlist enforced when `allow_forward_proxy` is enabled.
    #[serde(default)]
    pub forward_allowlist: Vec<String>,
}

/// Complete configuration for initializing a [`ProxyState`] and live [`crate::CaplockProxy`].
#[derive(Clone)]
pub struct ProxyConfig {
    /// Operational mode (`Observe` or `Enforce`).
    pub mode: ProxyMode,
    /// Issuing CAPLOCK proxy SPIFFE workload identifier.
    pub proxy_spiffe_id: String,
    /// 16-bit tenant identifier stamped into 92-byte gossip revocation frames.
    pub tenant_id: u16,
    /// 32-byte Ed25519 signing seed for receipts, gossip frames, and outbound `ContainmentTrigger/v1`.
    pub proxy_signing_seed: [u8; 32],
    /// 16-byte SipHash-2-4 / HMAC-SHA256 node-local session key shared with `BULKHEAD`.
    pub lineage_session_key: [u8; 16],
    /// 32-byte Ed25519 verifying key for `CapToken` Hop-0 root authority signatures.
    pub captoken_root_verifying_key: [u8; 32],
    /// 32-byte Ed25519 verifying key for single-use `EBDP/v1` PDP signatures.
    pub ebdp_pdp_verifying_key: [u8; 32],
    /// Default 32-byte Ed25519 verifying key for inbound `KillSignal/v1` frames from `BULKHEAD`.
    pub bulkhead_verifying_key: [u8; 32],
    /// Optional per-`source_spiffe_id` verifying keys for multi-node `BULKHEAD` fleets.
    pub trusted_bulkhead_keys: BTreeMap<String, [u8; 32]>,
    /// 32-byte BLAKE3 master key for deterministic passive `CHeaT` honeytoken minting.
    pub cheat_master_key: [u8; 32],
    /// Optional inbound UDS path listening for NDJSON `KillSignal/v1` lines.
    pub control_sock_path: Option<PathBuf>,
    /// Optional outbound UDS path receiving signed NDJSON `ContainmentTrigger/v1` lines.
    pub bulkhead_trigger_sock: Option<PathBuf>,
    /// Prefix bit length (`1..=64`, default `48`) applied on inbound `KillSignal/v1` revocations.
    pub kill_signal_prefix_bit_len: u8,
    /// Maximum timestamp freshness skew in milliseconds for inbound `KillSignal/v1` (default `30_000`).
    pub kill_signal_freshness_ms: u64,
    /// UDS connect/read/write timeout in milliseconds (default `2_000`).
    pub uds_timeout_ms: u64,
    /// Tiered CAP Lease staleness thresholds (`Tier0 <= 2s`, `Tier1 <= 10s`, `Tier2 <= 60s`).
    pub lease_policy: CapLeasePolicy,
    /// Upstream routing targets for MCP, LLM, API, and transparent forward proxy planes.
    pub upstream_targets: UpstreamTargets,
    /// Default per-lineage USD, token, and request-loop circuit-breaker ceiling.
    pub default_spend_limit: SpendLimit,
    /// Optional NDJSON file sink for signed `ActionReceipt/v1` audit records.
    pub receipt_log_path: Option<PathBuf>,
    /// Whether to record an initial self-signed local heartbeat on startup (set `false` in strict cluster mode).
    pub bootstrap_local_heartbeat: bool,
    /// Whether to canonicalize structured LLM/tool JSON payloads via RFC 8785 JCS before forwarding.
    pub canonicalize_llm_tool_ipc: bool,
}

impl fmt::Debug for ProxyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyConfig")
            .field("mode", &self.mode)
            .field("proxy_spiffe_id", &self.proxy_spiffe_id)
            .field("tenant_id", &self.tenant_id)
            .field("proxy_signing_seed", &"<redacted>")
            .field("lineage_session_key", &"<redacted>")
            .field("cheat_master_key", &"<redacted>")
            .field("control_sock_path", &self.control_sock_path)
            .field("bulkhead_trigger_sock", &self.bulkhead_trigger_sock)
            .field(
                "kill_signal_prefix_bit_len",
                &self.kill_signal_prefix_bit_len,
            )
            .field("upstream_targets", &self.upstream_targets)
            .field("default_spend_limit", &self.default_spend_limit)
            .finish_non_exhaustive()
    }
}

impl ProxyConfig {
    /// Creates a [`ProxyConfig`] in [`ProxyMode::Enforce`] with explicit cryptographic keys.
    #[must_use]
    pub fn new(
        proxy_signing_seed: [u8; 32],
        lineage_session_key: [u8; 16],
        captoken_root_verifying_key: [u8; 32],
        ebdp_pdp_verifying_key: [u8; 32],
        bulkhead_verifying_key: [u8; 32],
    ) -> Self {
        let cheat_master_key = *blake3::hash(&proxy_signing_seed).as_bytes();
        Self {
            mode: ProxyMode::Enforce,
            proxy_spiffe_id: DEFAULT_PROXY_SPIFFE_ID.to_string(),
            tenant_id: 1,
            proxy_signing_seed,
            lineage_session_key,
            captoken_root_verifying_key,
            ebdp_pdp_verifying_key,
            bulkhead_verifying_key,
            trusted_bulkhead_keys: BTreeMap::new(),
            cheat_master_key,
            control_sock_path: None,
            bulkhead_trigger_sock: None,
            kill_signal_prefix_bit_len: DEFAULT_KILL_SIGNAL_PREFIX_BIT_LEN,
            kill_signal_freshness_ms: DEFAULT_SIGNAL_FRESHNESS_MS,
            uds_timeout_ms: DEFAULT_UDS_TIMEOUT_MS,
            lease_policy: CapLeasePolicy::default(),
            upstream_targets: UpstreamTargets::default(),
            default_spend_limit: SpendLimit::default(),
            receipt_log_path: None,
            bootstrap_local_heartbeat: true,
            canonicalize_llm_tool_ipc: true,
        }
    }

    /// Resolves the inbound `KillSignal/v1` control socket path from `CAPLOCK_CONTROL_SOCK`
    /// or falls back to the canonical production default (`/run/caplock/control.sock`).
    #[must_use]
    pub fn default_control_sock_from_env() -> PathBuf {
        std::env::var_os(ENV_CAPLOCK_CONTROL_SOCK).map_or_else(
            || PathBuf::from(DEFAULT_CAPLOCK_CONTROL_SOCK),
            PathBuf::from,
        )
    }

    /// Resolves the outbound `ContainmentTrigger/v1` socket path from `BULKHEAD_TRIGGER_SOCK`
    /// or falls back to the canonical production default (`/run/bulkhead/trigger.sock`).
    #[must_use]
    pub fn default_bulkhead_sock_from_env() -> PathBuf {
        std::env::var_os(ENV_BULKHEAD_TRIGGER_SOCK).map_or_else(
            || PathBuf::from(DEFAULT_BULKHEAD_TRIGGER_SOCK),
            PathBuf::from,
        )
    }

    /// Sets the proxy operational mode ([`ProxyMode::Observe`] or [`ProxyMode::Enforce`]).
    #[must_use]
    pub const fn with_mode(mut self, mode: ProxyMode) -> Self {
        self.mode = mode;
        self
    }

    /// Sets the proxy SPIFFE workload ID.
    #[must_use]
    pub fn with_proxy_spiffe_id(mut self, spiffe_id: impl Into<String>) -> Self {
        self.proxy_spiffe_id = spiffe_id.into();
        self
    }

    /// Sets the 16-bit tenant ID stamped into gossip revocation frames.
    #[must_use]
    pub const fn with_tenant_id(mut self, tenant_id: u16) -> Self {
        self.tenant_id = tenant_id;
        self
    }

    /// Configures the inbound `KillSignal/v1` UDS socket path.
    #[must_use]
    pub fn with_control_sock(mut self, path: impl Into<PathBuf>) -> Self {
        self.control_sock_path = Some(path.into());
        self
    }

    /// Configures the outbound `ContainmentTrigger/v1` UDS socket path.
    #[must_use]
    pub fn with_bulkhead_trigger_sock(mut self, path: impl Into<PathBuf>) -> Self {
        self.bulkhead_trigger_sock = Some(path.into());
        self
    }

    /// Sets the default MCP upstream base URL.
    #[must_use]
    pub fn with_mcp_upstream(mut self, url: impl Into<String>) -> Self {
        self.upstream_targets.mcp_upstream = Some(url.into());
        self
    }

    /// Sets the default LLM upstream base URL.
    #[must_use]
    pub fn with_llm_upstream(mut self, url: impl Into<String>) -> Self {
        self.upstream_targets.llm_upstream = Some(url.into());
        self
    }

    /// Sets the default generic API upstream base URL.
    #[must_use]
    pub fn with_api_upstream(mut self, url: impl Into<String>) -> Self {
        self.upstream_targets.api_upstream = Some(url.into());
        self
    }

    /// Enables transparent forward proxy mode via `X-Caplock-Upstream`.
    #[must_use]
    pub fn with_forward_proxy(mut self, allow: bool, allowlist: Vec<String>) -> Self {
        self.upstream_targets.allow_forward_proxy = allow;
        self.upstream_targets.forward_allowlist = allowlist;
        self
    }

    /// Sets the default per-lineage USD/token/request spend limit.
    #[must_use]
    pub const fn with_default_spend_limit(mut self, limit: SpendLimit) -> Self {
        self.default_spend_limit = limit;
        self
    }

    /// Sets the subtree prefix bit length (`1..=64`) revoked by inbound `KillSignal/v1` frames.
    #[must_use]
    pub const fn with_kill_signal_prefix_bit_len(mut self, bit_len: u8) -> Self {
        self.kill_signal_prefix_bit_len = bit_len;
        self
    }

    /// Sets an optional NDJSON file path for signed `ActionReceipt/v1` logging.
    #[must_use]
    pub fn with_receipt_log_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.receipt_log_path = Some(path.into());
        self
    }

    /// Registers an additional trusted `BULKHEAD` node verifying key for `source_spiffe_id`.
    #[must_use]
    pub fn with_trusted_bulkhead_key(
        mut self,
        source_spiffe_id: impl Into<String>,
        verifying_key: [u8; 32],
    ) -> Self {
        self.trusted_bulkhead_keys
            .insert(source_spiffe_id.into(), verifying_key);
        self
    }

    /// Sets the `CHeaT` master key explicitly.
    #[must_use]
    pub const fn with_cheat_master_key(mut self, key: [u8; 32]) -> Self {
        self.cheat_master_key = key;
        self
    }

    /// Controls whether an initial self-signed CAP lease heartbeat is recorded at startup.
    #[must_use]
    pub const fn with_bootstrap_local_heartbeat(mut self, enabled: bool) -> Self {
        self.bootstrap_local_heartbeat = enabled;
        self
    }
}

/// Shared, thread-safe runtime state of a running CAPLOCK L7 proxy instance.
#[derive(Debug)]
pub struct ProxyState {
    /// Active proxy configuration.
    pub config: ProxyConfig,
    /// Pure-Rust `rustls` async HTTP upstream forwarding client.
    pub http_client: Client,
    /// `<5 µs` Sparse Epoch-Tree revocation engine shared between L7 HTTP and UDS control plane.
    pub epoch_tree: Arc<EpochTree>,
    /// Async broadcast hub for 92-byte signed `EpochRevocationFrame/v1` gossip frames.
    pub gossip_hub: Arc<EpochGossipHub>,
    /// Tiered CAP Lease heartbeat enforcer (`Tier0 <= 2s`, `Tier1 <= 10s`, `Tier2 <= 60s`).
    pub cap_lease: Arc<CapLeaseEnforcer>,
    /// Offline Biscuit-style `CapToken` cryptographic chain & caveat verifier.
    pub captoken_verifier: Arc<CapTokenVerifier>,
    /// Atomic single-use `EBDP/v1` anti-replay guard.
    pub ebdp_replay_guard: Arc<EbdpReplayGuard>,
    /// Atomic inbound `KillSignal/v1` `causal_cut_id` anti-replay guard.
    pub kill_replay_guard: Arc<KillSignalReplayGuard>,
    /// Dynamic `FIDES` `(C,I)` taint lattice & `Progent` policy decision point.
    pub taint_pdp: Arc<Mutex<TaintPdp>>,
    /// Passive zero-fake-state `CHeaT` honeytoken tripwire engine.
    pub cheat_tripwire: Arc<CheatTripwire>,
    /// Pinned MCP `tools/list` manifest registry loaded from verified `BuildTrustBundle/v1`.
    pub mcp_pins: Arc<RwLock<Option<McpManifestPinRegistry>>>,
    /// Allowlist of `BuildTrustBundle/v1`-verified `agent_checksum` digests (empty = accept any token checksum).
    pub allowed_agent_checksums: Arc<RwLock<BTreeSet<String>>>,
    /// Zeroizing in-memory upstream provider credential vault.
    pub vault: Arc<KeylessVault>,
    /// Atomic per-lineage USD/token/request spend circuit breaker.
    pub spend_ledger: Arc<SpendLedger>,
    /// Signed `in-toto` / OCSF `ActionReceipt/v1` forensic audit logger.
    pub receipt_logger: Arc<ActionReceiptLogger>,
    shadow_findings: RwLock<VecDeque<ShadowFinding>>,
    emitted_triggers: RwLock<VecDeque<ContainmentTriggerV1>>,
    clock_override_ms: RwLock<Option<Arc<AtomicU64>>>,
}

impl ProxyState {
    /// Initializes a new [`ProxyState`] wrapped in `Arc`.
    ///
    /// # Errors
    /// Returns [`ProxyError::Io`] if building the pure-Rust HTTP client fails.
    pub fn new(config: ProxyConfig) -> Result<Arc<Self>, ProxyError> {
        let http_client = Client::builder()
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| {
                ProxyError::Io(format!("failed to initialize reqwest rustls client: {e}"))
            })?;

        let epoch_tree = Arc::new(EpochTree::new());
        let gossip_hub = Arc::new(EpochGossipHub::new(DEFAULT_GOSSIP_CHANNEL_CAPACITY));
        let cap_lease = Arc::new(CapLeaseEnforcer::with_policy(config.lease_policy));
        let receipt_logger = Arc::new(ActionReceiptLogger::new(
            config.proxy_signing_seed,
            config.lineage_session_key,
            config.receipt_log_path.clone(),
        ));
        let spend_ledger = Arc::new(SpendLedger::new(config.default_spend_limit));
        let cheat_tripwire = Arc::new(CheatTripwire::new(config.cheat_master_key));

        let state = Arc::new(Self {
            config,
            http_client,
            epoch_tree,
            gossip_hub,
            cap_lease,
            captoken_verifier: Arc::new(CapTokenVerifier::new()),
            ebdp_replay_guard: Arc::new(EbdpReplayGuard::new()),
            kill_replay_guard: Arc::new(KillSignalReplayGuard::new()),
            taint_pdp: Arc::new(Mutex::new(TaintPdp::with_secure_defaults())),
            cheat_tripwire,
            mcp_pins: Arc::new(RwLock::new(None)),
            allowed_agent_checksums: Arc::new(RwLock::new(BTreeSet::new())),
            vault: Arc::new(KeylessVault::new()),
            spend_ledger,
            receipt_logger,
            shadow_findings: RwLock::new(VecDeque::new()),
            emitted_triggers: RwLock::new(VecDeque::new()),
            clock_override_ms: RwLock::new(None),
        });

        if state.config.bootstrap_local_heartbeat {
            state.refresh_local_heartbeat();
        }

        Ok(state)
    }

    /// Loads a verified `BuildTrustBundle/v1` into this proxy, automatically arming:
    /// 1. The pinned [`McpManifestPinRegistry`],
    /// 2. All allowed `agent_checksum` digests derived from `cognitive_slsa.allowed_model_digests`,
    /// 3. Fail-closed `Tier0Critical` `ProgentRule` entries for every declared `tier0_ebdp_sinks`.
    ///
    /// Returns the default `agent_checksum` for convenience.
    ///
    /// # Errors
    /// Returns [`ProxyError::BadRequest`] if the bundle contains no allowed model digests.
    pub fn load_trust_bundle(&self, bundle: &VerifiedTrustBundle) -> Result<String, ProxyError> {
        let registry = bundle.to_mcp_pin_registry();
        *self.mcp_pins.write() = Some(registry);

        let default_checksum = bundle
            .default_agent_checksum()
            .map_err(|e| ProxyError::BadRequest(e.to_string()))?;

        {
            let mut allowed = self.allowed_agent_checksums.write();
            for model in &bundle
                .statement
                .predicate
                .cognitive_slsa
                .allowed_model_digests
            {
                if let Ok(chk) = bundle.agent_checksum_for_model(model) {
                    allowed.insert(chk);
                }
            }
        }

        {
            let mut pdp = self.taint_pdp.lock();
            for sink in bundle.tier0_ebdp_sinks() {
                pdp.register_rule(ProgentRule {
                    tool_pattern: sink.clone(),
                    sink_class: SinkClass::Tier0Critical,
                    max_allowed_taint_c: TAINT_C_CLEAN,
                    required_min_integrity: IntegrityLevel::Root,
                    requires_ebdp: true,
                    max_calls_per_session: Some(50),
                    max_payload_bytes: Some(65_536),
                });
            }
        }

        Ok(default_checksum)
    }

    /// Installs an explicit [`McpManifestPinRegistry`].
    pub fn set_mcp_pin_registry(&self, registry: McpManifestPinRegistry) {
        *self.mcp_pins.write() = Some(registry);
    }

    /// Adds a verified `agent_checksum` to the active allowlist.
    pub fn allow_agent_checksum(&self, checksum: impl Into<String>) {
        self.allowed_agent_checksums.write().insert(checksum.into());
    }

    /// Returns `true` if `checksum` is permitted by the loaded `BuildTrustBundle/v1` allowlist
    /// (or if no allowlist has been loaded).
    #[must_use]
    pub fn is_agent_checksum_allowed(&self, checksum: &str) -> bool {
        let guard = self.allowed_agent_checksums.read();
        guard.is_empty() || guard.contains(checksum)
    }

    /// Registers a `Progent` taint rule on the proxy's [`TaintPdp`].
    pub fn register_taint_rule(&self, rule: ProgentRule) {
        self.taint_pdp.lock().register_rule(rule);
    }

    /// Registers a bounded [`DeclassifierRule`] on the proxy's [`TaintPdp`].
    pub fn register_declassifier(&self, rule: DeclassifierRule) {
        self.taint_pdp.lock().register_declassifier(rule);
    }

    /// Resolves the trusted 32-byte Ed25519 verifying key for an inbound `BULKHEAD` `source_spiffe_id`.
    #[must_use]
    pub fn resolve_bulkhead_key(&self, source_spiffe_id: &str) -> [u8; 32] {
        self.config
            .trusted_bulkhead_keys
            .get(source_spiffe_id)
            .copied()
            .unwrap_or(self.config.bulkhead_verifying_key)
    }

    /// Records a fresh self-signed local `EpochRevocationFrame/v1` heartbeat advancing [`CapLeaseEnforcer`].
    pub fn refresh_local_heartbeat(&self) {
        let now_ms = self.now_unix_ms();
        let tenant_epoch = self.epoch_tree.tenant_epoch(self.config.tenant_id);
        let mut frame = EpochRevocationFrameV1::new_lease_heartbeat(
            self.config.tenant_id,
            tenant_epoch,
            now_ms,
        );
        if frame.sign(&self.config.proxy_signing_seed).is_ok() {
            let vk =
                intentseal_verify::ed25519_verifying_key_from_seed(&self.config.proxy_signing_seed);
            let _ = self
                .cap_lease
                .record_verified_heartbeat_frame(&frame, &vk, now_ms);
        }
    }

    /// Returns current wall-clock Unix milliseconds (or deterministic clock override if set).
    #[must_use]
    pub fn now_unix_ms(&self) -> u64 {
        if let Some(ref clock) = *self.clock_override_ms.read() {
            return clock.load(Ordering::Acquire);
        }
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
    }

    /// Returns current wall-clock Unix seconds (or deterministic clock override if set).
    #[must_use]
    pub fn now_unix_sec(&self) -> u64 {
        self.now_unix_ms() / 1_000
    }

    /// Overrides the internal proxy clock in Unix milliseconds for deterministic partition tests,
    /// or restores wall-clock time when `None` is passed.
    pub fn set_clock_override_ms(&self, now_ms: Option<u64>) {
        let mut guard = self.clock_override_ms.write();
        *guard = now_ms.map(|ts| Arc::new(AtomicU64::new(ts)));
    }

    /// Appends a [`ShadowFinding`] observed during [`ProxyMode::Observe`] operation into the
    /// bounded ring buffer (evicting the oldest entry once [`DEFAULT_MAX_SHADOW_FINDINGS`] is reached).
    pub fn record_shadow_finding(&self, finding: ShadowFinding) {
        let mut guard = self.shadow_findings.write();
        if guard.len() >= DEFAULT_MAX_SHADOW_FINDINGS {
            let _ = guard.pop_front();
        }
        guard.push_back(finding);
    }

    /// Returns a snapshot of all retained [`ShadowFinding`] entries in chronological order.
    #[must_use]
    pub fn shadow_findings(&self) -> Vec<ShadowFinding> {
        self.shadow_findings.read().iter().cloned().collect()
    }

    /// Records an emitted outbound [`ContainmentTriggerV1`] in the bounded observability ring buffer.
    pub fn record_emitted_trigger(&self, trigger: ContainmentTriggerV1) {
        let mut guard = self.emitted_triggers.write();
        if guard.len() >= DEFAULT_MAX_EMITTED_TRIGGERS {
            let _ = guard.pop_front();
        }
        guard.push_back(trigger);
    }

    /// Returns a snapshot of all retained outbound [`ContainmentTriggerV1`] envelopes.
    #[must_use]
    pub fn emitted_triggers(&self) -> Vec<ContainmentTriggerV1> {
        self.emitted_triggers.read().iter().cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_state_and_vault_debug_redact_all_secrets() {
        let cfg = ProxyConfig::new([0xAA; 32], [0xBB; 16], [0x11; 32], [0x22; 32], [0x33; 32]);
        let state = ProxyState::new(cfg).expect("state");
        state
            .vault
            .insert_bearer("openai", "sk-super-secret-vault-value-999999");

        let state_dbg = format!("{state:?}");
        assert!(!state_dbg.contains("sk-super-secret-vault-value-999999"));
        assert!(!state_dbg.contains("170, 170"));
        assert!(!state_dbg.contains("187, 187"));
        assert!(state_dbg.contains("<redacted>"));

        let cred = state
            .vault
            .resolve("OPENAI")
            .expect("case-insensitive resolve");
        let cred_dbg = format!("{cred:?}");
        assert!(!cred_dbg.contains("sk-super-secret-vault-value-999999"));
        assert!(cred_dbg.contains("<redacted>"));
    }

    #[test]
    fn proxy_state_concurrent_ring_writes_and_clock_overrides_no_deadlock() {
        let cfg = ProxyConfig::new([0x11; 32], [0x22; 16], [0x33; 32], [0x44; 32], [0x55; 32]);
        let state = ProxyState::new(cfg).expect("state");

        let mut threads = Vec::new();
        for t in 0..8_u64 {
            let st = Arc::clone(&state);
            threads.push(std::thread::spawn(move || {
                for i in 0..1_200_u64 {
                    let seq = t * 10_000 + i;
                    st.record_shadow_finding(ShadowFinding {
                        timestamp_ms: seq,
                        trace_id: "00000000000000000000000000000000".to_string(),
                        kind: ShadowFindingKind::MissingCapToken,
                        route_kind: "api".to_string(),
                        target_uri: "/test".to_string(),
                        detail: "d".to_string(),
                    });
                    st.record_emitted_trigger(caplock_epoch::ContainmentTriggerV1 {
                        schema: caplock_epoch::CONTAINMENT_TRIGGER_SCHEMA_V1.to_string(),
                        source_spiffe_id: DEFAULT_PROXY_SPIFFE_ID.to_string(),
                        epoch_prefix: "0194b8f27c417e20".to_string(),
                        spiffe_id: "spiffe://acme/ns/a/sa/b".to_string(),
                        pid_or_sock_cookie: seq,
                        trigger_reason: caplock_epoch::ContainmentTriggerReason::TaintViolation,
                        ocsf_sha256:
                            "sha256:0000000000000000000000000000000000000000000000000000000000000000"
                                .to_string(),
                        timestamp_ms: seq,
                        sig: String::new(),
                    });
                    if i % 100 == 0 {
                        st.set_clock_override_ms(Some(1_700_000_000_000 + seq));
                        let _ = st.now_unix_ms();
                        let _ = st.shadow_findings().len();
                        let _ = st.emitted_triggers().len();
                    }
                }
            }));
        }
        for th in threads {
            th.join().expect("join");
        }

        assert_eq!(state.shadow_findings().len(), DEFAULT_MAX_SHADOW_FINDINGS);
        assert_eq!(state.emitted_triggers().len(), DEFAULT_MAX_EMITTED_TRIGGERS);
        state.set_clock_override_ms(None);
        assert!(state.now_unix_ms() > 0);
    }
}
