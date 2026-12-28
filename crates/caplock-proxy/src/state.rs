//! Shared proxy configuration, operational modes (`Observe` / `Enforce`), in-memory `KeylessVault`,
//! shadow findings ledger, and thread-safe [`ProxyState`].

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fmt;
use std::hash::{BuildHasher, Hasher};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arc_swap::{ArcSwap, ArcSwapOption};
use bytes::Bytes;
use caplock_epoch::{
    format_epoch_prefix, CapLeaseEnforcer, CapLeasePolicy, CheatTripwire, ContainmentTriggerV1,
    EpochGossipHub, EpochRevocationFrameV1, EpochSyncLog, EpochTree, KillSignalReplayGuard,
    DEFAULT_BULKHEAD_TRIGGER_SOCK, DEFAULT_CAPLOCK_CONTROL_SOCK, DEFAULT_GOSSIP_CHANNEL_CAPACITY,
    DEFAULT_SIGNAL_FRESHNESS_MS,
};
use caplock_taint::{
    CounterKind, DeclassifierRule, IntegrityLevel, ProgentRule, SessionCounterStore, SinkClass,
    TaintPdp, TAINT_C_CLEAN,
};
use caplock_token::{
    CapTokenVerifier, EbdpReplayGuard, McpManifestPinRegistry, VerifiedTrustBundle,
};
use dashmap::DashMap;
use http_body_util::Full;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client as HyperClient;
use hyper_util::rt::TokioExecutor;
use intentseal_verify::{ed25519_verifying_key_from_seed, IntentSealV1};
use parking_lot::{Mutex, RwLock};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::budget::{SpendLedger, SpendLimit};
use crate::caisson::CAISSON_MAX_DECLASSIFIER_FUEL;
use crate::error::ProxyError;
use crate::metrics::ProxyMetrics;
use crate::policy::{
    parse_and_compile_policy_toml_with_base_dir, verify_policy_intent_seal, PolicyReloadSummary,
    PolicySealReplayGuard,
};
use crate::receipts::{
    generate_trace_id, ActionReceiptLogger, ActionReceiptV1, ReceiptDecision,
    ACTION_RECEIPT_SCHEMA_V1, OCSF_CLASS_AUTHENTICATION, OCSF_VERSION,
};
use crate::ssrf::{DnsLookup, EgressPolicy, SsrfGuard};
use crate::velocity::{VelocityLimiter, VelocityPolicy};
use crate::wasm_declassifier::CompiledC7Declassifier;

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
    /// Per-agent or per-tenant sliding-window velocity circuit breaker would trip.
    #[serde(rename = "VELOCITY_LIMIT_EXCEEDED")]
    VelocityLimitExceeded,
    /// Outbound target violated SSRF, Cloud IMDS, DNS-rebinding, or `[egress]` policy.
    #[serde(rename = "SSRF_BLOCKED")]
    SsrfBlocked,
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
#[allow(clippy::struct_excessive_bools)]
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
    /// Enables the `POST /_caplock/reload` hot-reload HTTP endpoint (disabled by default, fail-closed).
    pub enable_reload_endpoint: bool,
    /// When `true`, every live policy hot-reload MUST carry a verified `IntentSeal/v1` (`CAPLOCK_POLICY_UPDATE`).
    pub require_signed_reload: bool,
    /// Optional 32-byte Ed25519 / FROST group verifying key authenticating policy reload `IntentSeal/v1`s.
    pub reload_seal_pubkey: Option<[u8; 32]>,
    /// Optional expected `target.relying_party_origin` enforced on policy reload `IntentSeal/v1`s.
    pub reload_relying_party_origin: Option<String>,
    /// Optional dedicated admin bearer token authenticating `POST /_caplock/reload` (never accepts agent `CapToken`s).
    pub reload_admin_token: Option<Zeroizing<String>>,
    /// Declarative per-agent and per-tenant sliding-window velocity circuit-breaker policy.
    pub velocity_policy: VelocityPolicy,
    /// Enables authenticated `GET /_caplock/epochs/root` and `POST /_caplock/epochs/sync` endpoints (disabled by default, fail-closed).
    pub enable_epoch_sync_endpoints: bool,
    /// Dedicated constant-time verified bearer token authenticating `/_caplock/epochs/*` sync endpoints.
    pub epoch_sync_bearer_token: Option<Zeroizing<String>>,
    /// Additional trusted 32-byte Ed25519 peer verifying keys for multi-sidecar Epoch gossip sync
    /// (the proxy's own verifying key is always trusted in addition to these).
    pub trusted_gossip_pubkeys: Vec<[u8; 32]>,
    /// Declarative `[egress]` DNS-rebinding & Cloud IMDS SSRF defense policy.
    pub egress_policy: EgressPolicy,
    /// Optional injectable DNS lookup backend (defaults to [`crate::ssrf::SystemDnsLookup`]).
    pub dns_lookup: Option<Arc<dyn DnsLookup>>,
    /// When `true`, fail closed (`503 AUDIT_PERSISTENCE_FAILURE`) if audit receipt writes fail.
    pub fail_closed_on_receipt_error: bool,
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
            enable_reload_endpoint: false,
            require_signed_reload: false,
            reload_seal_pubkey: None,
            reload_relying_party_origin: None,
            reload_admin_token: None,
            velocity_policy: VelocityPolicy::default(),
            enable_epoch_sync_endpoints: false,
            epoch_sync_bearer_token: None,
            trusted_gossip_pubkeys: Vec::new(),
            egress_policy: EgressPolicy::default(),
            dns_lookup: None,
            fail_closed_on_receipt_error: false,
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

    /// Enables or disables the `POST /_caplock/reload` live policy hot-reload endpoint.
    #[must_use]
    pub const fn with_reload_endpoint(mut self, enabled: bool) -> Self {
        self.enable_reload_endpoint = enabled;
        self
    }

    /// Sets whether live policy hot-reloads require a verified `IntentSeal/v1` (`CAPLOCK_POLICY_UPDATE`).
    #[must_use]
    pub const fn with_require_signed_reload(mut self, required: bool) -> Self {
        self.require_signed_reload = required;
        self
    }

    /// Configures the 32-byte Ed25519 / FROST verifying key for `CAPLOCK_POLICY_UPDATE` reload seals.
    #[must_use]
    pub const fn with_reload_seal_pubkey(mut self, pubkey: [u8; 32]) -> Self {
        self.reload_seal_pubkey = Some(pubkey);
        self
    }

    /// Configures the expected `target.relying_party_origin` for policy reload `IntentSeal/v1` envelopes.
    #[must_use]
    pub fn with_reload_relying_party_origin(mut self, origin: impl Into<String>) -> Self {
        self.reload_relying_party_origin = Some(origin.into());
        self
    }

    /// Configures a dedicated constant-time verified admin bearer token for `POST /_caplock/reload`.
    #[must_use]
    pub fn with_reload_admin_token(mut self, token: impl Into<String>) -> Self {
        self.reload_admin_token = Some(Zeroizing::new(token.into()));
        self
    }

    /// Configures the sliding-window per-agent / per-tenant [`VelocityPolicy`].
    #[must_use]
    pub const fn with_velocity_policy(mut self, policy: VelocityPolicy) -> Self {
        self.velocity_policy = policy;
        self
    }

    /// Enables or disables authenticated `/_caplock/epochs/root` and `/_caplock/epochs/sync` endpoints.
    #[must_use]
    pub const fn with_epoch_sync_endpoints(mut self, enabled: bool) -> Self {
        self.enable_epoch_sync_endpoints = enabled;
        self
    }

    /// Configures a dedicated constant-time verified bearer token for `/_caplock/epochs/*` endpoints.
    #[must_use]
    pub fn with_epoch_sync_bearer_token(mut self, token: impl Into<String>) -> Self {
        self.epoch_sync_bearer_token = Some(Zeroizing::new(token.into()));
        self
    }

    /// Appends a single trusted 32-byte Ed25519 peer verifying key for multi-sidecar Epoch gossip sync.
    #[must_use]
    pub fn with_trusted_gossip_pubkey(mut self, pubkey: [u8; 32]) -> Self {
        if !self.trusted_gossip_pubkeys.contains(&pubkey) {
            self.trusted_gossip_pubkeys.push(pubkey);
        }
        self
    }

    /// Appends multiple trusted 32-byte Ed25519 peer verifying keys for multi-sidecar Epoch gossip sync.
    #[must_use]
    pub fn with_trusted_gossip_pubkeys(mut self, pubkeys: Vec<[u8; 32]>) -> Self {
        for pk in pubkeys {
            if !self.trusted_gossip_pubkeys.contains(&pk) {
                self.trusted_gossip_pubkeys.push(pk);
            }
        }
        self
    }

    /// Configures the `[egress]` DNS-rebinding & Cloud IMDS SSRF defense policy.
    #[must_use]
    pub fn with_egress_policy(mut self, policy: EgressPolicy) -> Self {
        self.egress_policy = policy;
        self
    }

    /// Overrides the DNS resolver used by [`SsrfGuard`] (useful for deterministic DNS-rebinding tests).
    #[must_use]
    pub fn with_dns_lookup(mut self, lookup: Arc<dyn DnsLookup>) -> Self {
        self.dns_lookup = Some(lookup);
        self
    }

    /// Enables or disables fail-closed request blocking when audit receipt journal persistence fails.
    #[must_use]
    pub const fn with_fail_closed_on_receipt_error(mut self, enabled: bool) -> Self {
        self.fail_closed_on_receipt_error = enabled;
        self
    }
}

/// Fast `u64`-slice hasher for 16-byte BLAKE3 composite session counter keys.
#[derive(Debug, Default, Clone, Copy)]
struct Key16BuildHasher;

struct Key16Hasher(u64);

impl Hasher for Key16Hasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        if bytes.len() >= 8 {
            let mut arr = [0_u8; 8];
            arr.copy_from_slice(&bytes[..8]);
            self.0 = u64::from_le_bytes(arr);
        } else {
            let mut h = self.0;
            for &b in bytes {
                h = h.rotate_left(5) ^ u64::from(b);
            }
            self.0 = h;
        }
    }
}

impl BuildHasher for Key16BuildHasher {
    type Hasher = Key16Hasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        Key16Hasher(0)
    }
}

/// Lock-free sharded [`SessionCounterStore`] backed by `DashMap<[u8; 16], AtomicU32>`.
#[derive(Debug)]
pub struct DashMapSessionCounters {
    rule_counts: DashMap<[u8; 16], AtomicU32, Key16BuildHasher>,
    declassifier_counts: DashMap<[u8; 16], AtomicU32, Key16BuildHasher>,
    rule_entries: AtomicUsize,
    declassifier_entries: AtomicUsize,
    insert_gate: Mutex<()>,
}

impl Default for DashMapSessionCounters {
    fn default() -> Self {
        Self::new()
    }
}

impl DashMapSessionCounters {
    /// Creates an empty lock-free sharded session counter store.
    #[must_use]
    pub fn new() -> Self {
        Self {
            rule_counts: DashMap::with_hasher(Key16BuildHasher),
            declassifier_counts: DashMap::with_hasher(Key16BuildHasher),
            rule_entries: AtomicUsize::new(0),
            declassifier_entries: AtomicUsize::new(0),
            insert_gate: Mutex::new(()),
        }
    }

    fn select(
        &self,
        kind: CounterKind,
    ) -> (
        &DashMap<[u8; 16], AtomicU32, Key16BuildHasher>,
        &AtomicUsize,
    ) {
        match kind {
            CounterKind::Rule => (&self.rule_counts, &self.rule_entries),
            CounterKind::Declassifier => (&self.declassifier_counts, &self.declassifier_entries),
        }
    }
}

impl SessionCounterStore for DashMapSessionCounters {
    fn can_increment(
        &self,
        kind: CounterKind,
        key: [u8; 16],
        limit: u32,
        max_tracked_sessions: usize,
    ) -> bool {
        let (map, count) = self.select(kind);
        if let Some(entry) = map.get(&key) {
            entry.load(Ordering::Acquire) < limit
        } else {
            limit > 0 && count.load(Ordering::Acquire) < max_tracked_sessions
        }
    }

    fn try_increment(
        &self,
        kind: CounterKind,
        key: [u8; 16],
        limit: u32,
        max_tracked_sessions: usize,
    ) -> Option<u32> {
        if limit == 0 {
            return None;
        }
        let (map, count) = self.select(kind);
        if let Some(entry) = map.get(&key) {
            let mut cur = entry.load(Ordering::Acquire);
            loop {
                if cur >= limit {
                    // Limit reached -> fail closed immediately without acquiring insert_gate.
                    return None;
                }
                if cur == 0 {
                    // Entry is being rolled back to 0 -> fall through to `insert_gate` slow path.
                    break;
                }
                let next = cur.saturating_add(1);
                match entry.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
                    Ok(_) => return Some(next),
                    Err(actual) => cur = actual,
                }
            }
        }

        let _gate = self.insert_gate.lock();
        if let Some(entry) = map.get(&key) {
            let mut cur = entry.load(Ordering::Acquire);
            loop {
                if cur >= limit {
                    return None;
                }
                let next = cur.saturating_add(1);
                match entry.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
                    Ok(_) => return Some(next),
                    Err(actual) => cur = actual,
                }
            }
        }
        if count.load(Ordering::Acquire) >= max_tracked_sessions {
            return None;
        }
        map.insert(key, AtomicU32::new(1));
        count.fetch_add(1, Ordering::AcqRel);
        Some(1)
    }

    fn rollback_increment(&self, kind: CounterKind, key: [u8; 16]) {
        let (map, count) = self.select(kind);
        let _gate = self.insert_gate.lock();
        let became_zero = if let Some(entry) = map.get(&key) {
            let mut cur = entry.load(Ordering::Acquire);
            loop {
                match entry.compare_exchange_weak(
                    cur,
                    cur.saturating_sub(1),
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(prev) => break prev <= 1,
                    Err(actual) => cur = actual,
                }
            }
        } else {
            false
        };
        if became_zero
            && map
                .remove_if(&key, |_, v| v.load(Ordering::Acquire) == 0)
                .is_some()
        {
            let mut cur = count.load(Ordering::Acquire);
            while let Err(actual) = count.compare_exchange_weak(
                cur,
                cur.saturating_sub(1),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                cur = actual;
            }
        }
    }
}

/// Shared, thread-safe runtime state of a running CAPLOCK L7 proxy instance.
#[derive(Debug)]
pub struct ProxyState {
    /// Immutable startup configuration (hot-reloaded fields live in wait-free `ArcSwap`/atomics).
    pub config: ProxyConfig,
    /// Pure-Rust `rustls` async HTTP upstream forwarding client with connection pooling & `TCP_NODELAY`.
    pub http_client: Client,
    /// Direct pooled HTTP/1.1 `hyper-util` client for zero-overhead non-SSE `http://` upstreams.
    pub(crate) hyper_http_client: HyperClient<HttpConnector, Full<Bytes>>,
    /// `<5 µs` wait-free Sparse Epoch-Tree revocation engine shared between L7 HTTP and UDS control plane.
    pub epoch_tree: Arc<EpochTree>,
    /// Bounded, deduplicated monotonic journal of verified 92-byte `EpochRevocationFrame/v1` frames.
    pub epoch_sync_log: Arc<EpochSyncLog>,
    /// Async broadcast hub for 92-byte signed `EpochRevocationFrame/v1` gossip frames.
    pub gossip_hub: Arc<EpochGossipHub>,
    /// Lock-free Tiered CAP Lease heartbeat enforcer (`Tier0 <= 2s`, `Tier1 <= 10s`, `Tier2 <= 60s`).
    pub cap_lease: Arc<CapLeaseEnforcer>,
    /// Offline Biscuit-style `CapToken` 2-generation raw-header verifier & cache.
    pub captoken_verifier: Arc<CapTokenVerifier>,
    /// 64-stripe lock-ordered atomic single-use `EBDP/v1` anti-replay guard.
    pub ebdp_replay_guard: Arc<EbdpReplayGuard>,
    /// Atomic inbound `KillSignal/v1` `causal_cut_id` anti-replay guard.
    pub kill_replay_guard: Arc<KillSignalReplayGuard>,
    /// Wait-free `ArcSwap` dynamic `FIDES` `(C,I)` taint lattice & pre-indexed `Progent` PDP.
    pub taint_pdp: Arc<ArcSwap<TaintPdp>>,
    /// Wait-free registry of verified, eagerly compiled zero-import `CAISSON` C7 Wasm declassifiers.
    pub c7_declassifiers: Arc<ArcSwap<BTreeMap<String, Arc<CompiledC7Declassifier>>>>,
    /// DNS-rebinding-immune SSRF guard and `SocketAddr`-pinning outbound resolution engine.
    pub ssrf_guard: Arc<SsrfGuard>,
    /// Lock-free sharded per-session call/declassifier counters backing `taint_pdp`.
    pub taint_counters: Arc<DashMapSessionCounters>,
    /// Passive zero-fake-state `CHeaT` honeytoken tripwire engine with L1 4B-prefix bitset.
    pub cheat_tripwire: Arc<CheatTripwire>,
    /// Wait-free pinned MCP `tools/list` manifest registry loaded from verified `BuildTrustBundle/v1`.
    pub mcp_pins: Arc<ArcSwapOption<McpManifestPinRegistry>>,
    /// Wait-free allowlist of `BuildTrustBundle/v1`-verified `agent_checksum` digests (`None` = accept any token checksum).
    pub allowed_agent_checksums: Arc<ArcSwapOption<HashSet<String>>>,
    /// Zeroizing in-memory upstream provider credential vault.
    pub vault: Arc<KeylessVault>,
    /// Atomic per-lineage USD/token/request spend circuit breaker with O(1) global metrics.
    pub spend_ledger: Arc<SpendLedger>,
    /// Lock-free atomic GCRA sliding-window per-agent / per-tenant velocity circuit breaker.
    pub velocity_limiter: Arc<VelocityLimiter>,
    /// Signed `in-toto` / OCSF `ActionReceipt/v1` forensic audit logger with async signing worker.
    pub receipt_logger: Arc<ActionReceiptLogger>,
    /// Lock-free Prometheus exposition metrics registry.
    pub metrics: Arc<ProxyMetrics>,
    /// Anti-replay guard for signed `CAPLOCK_POLICY_UPDATE` reload envelopes.
    pub policy_replay_guard: Arc<PolicySealReplayGuard>,
    active_mode: AtomicU8,
    active_upstreams: ArcSwap<UpstreamTargets>,
    canonicalize_llm_ipc: AtomicBool,
    require_signed_reload: AtomicBool,
    reload_seal_pubkey: ArcSwap<Option<[u8; 32]>>,
    reload_relying_party_origin: ArcSwap<Option<String>>,
    enable_epoch_sync_endpoints: AtomicBool,
    trusted_gossip_pubkeys: ArcSwap<Vec<[u8; 32]>>,
    proxy_verifying_key: [u8; 32],
    policy_write_lock: Mutex<()>,
    shadow_findings: RwLock<VecDeque<ShadowFinding>>,
    emitted_triggers: RwLock<VecDeque<ContainmentTriggerV1>>,
    clock_override_active: AtomicBool,
    clock_override_ms: AtomicU64,
}

const MODE_OBSERVE: u8 = 0;
const MODE_ENFORCE: u8 = 1;

const fn encode_mode(mode: ProxyMode) -> u8 {
    match mode {
        ProxyMode::Observe => MODE_OBSERVE,
        ProxyMode::Enforce => MODE_ENFORCE,
    }
}

const fn decode_mode(raw: u8) -> ProxyMode {
    if raw == MODE_OBSERVE {
        ProxyMode::Observe
    } else {
        ProxyMode::Enforce
    }
}

impl ProxyState {
    /// Initializes a new [`ProxyState`] wrapped in `Arc`.
    ///
    /// # Errors
    /// Returns [`ProxyError::BadRequest`] if the configured `velocity_policy` is invalid, or
    /// [`ProxyError::Io`] if building the pure-Rust HTTP client fails.
    pub fn new(config: ProxyConfig) -> Result<Arc<Self>, ProxyError> {
        config.velocity_policy.validate()?;

        let ssrf_guard = Arc::new(match config.dns_lookup.clone() {
            Some(lookup) => SsrfGuard::with_dns_lookup(lookup, config.egress_policy.clone()),
            None => SsrfGuard::new(config.egress_policy.clone()),
        });

        let http_client = Client::builder()
            .tcp_nodelay(true)
            .tcp_keepalive(Duration::from_secs(60))
            .pool_max_idle_per_host(64)
            .pool_idle_timeout(Duration::from_secs(90))
            .connect_timeout(Duration::from_secs(5))
            .read_timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .dns_resolver(ssrf_guard.reqwest_resolver())
            .build()
            .map_err(|e| {
                ProxyError::Io(format!("failed to initialize reqwest rustls client: {e}"))
            })?;

        let mut hyper_connector = HttpConnector::new();
        hyper_connector.set_nodelay(true);
        hyper_connector.set_keepalive(Some(Duration::from_secs(60)));
        hyper_connector.set_connect_timeout(Some(Duration::from_secs(5)));
        let hyper_http_client = HyperClient::builder(TokioExecutor::new())
            .pool_max_idle_per_host(64)
            .pool_idle_timeout(Duration::from_secs(90))
            .http1_writev(true)
            .build(hyper_connector);

        let epoch_tree = Arc::new(EpochTree::new());
        let epoch_sync_log = Arc::new(EpochSyncLog::new());
        let gossip_hub = Arc::new(EpochGossipHub::new(DEFAULT_GOSSIP_CHANNEL_CAPACITY));
        let cap_lease = Arc::new(CapLeaseEnforcer::with_policy(config.lease_policy));
        let receipt_logger = Arc::new(ActionReceiptLogger::new(
            config.proxy_signing_seed,
            config.lineage_session_key,
            config.receipt_log_path.clone(),
        ));
        receipt_logger.set_fail_closed_on_write_error(config.fail_closed_on_receipt_error);
        let spend_ledger = Arc::new(SpendLedger::new(config.default_spend_limit));
        let velocity_limiter = Arc::new(VelocityLimiter::new(config.velocity_policy));
        let cheat_tripwire = Arc::new(CheatTripwire::new(config.cheat_master_key));
        let proxy_verifying_key = ed25519_verifying_key_from_seed(&config.proxy_signing_seed);

        let mut initial_gossip_keys = Vec::with_capacity(1 + config.trusted_gossip_pubkeys.len());
        initial_gossip_keys.push(proxy_verifying_key);
        for &pk in &config.trusted_gossip_pubkeys {
            if !initial_gossip_keys.contains(&pk) {
                initial_gossip_keys.push(pk);
            }
        }

        let initial_mode = encode_mode(config.mode);
        let initial_upstreams = config.upstream_targets.clone();
        let initial_canon = config.canonicalize_llm_tool_ipc;
        let initial_req_signed = config.require_signed_reload;
        let initial_seal_pk = config.reload_seal_pubkey;
        let initial_rp_origin = config.reload_relying_party_origin.clone();
        let initial_epoch_sync = config.enable_epoch_sync_endpoints;

        let state = Arc::new(Self {
            config,
            http_client,
            hyper_http_client,
            epoch_tree,
            epoch_sync_log,
            gossip_hub,
            cap_lease,
            captoken_verifier: Arc::new(CapTokenVerifier::new()),
            ebdp_replay_guard: Arc::new(EbdpReplayGuard::new()),
            kill_replay_guard: Arc::new(KillSignalReplayGuard::new()),
            taint_pdp: Arc::new(ArcSwap::from_pointee(TaintPdp::with_secure_defaults())),
            c7_declassifiers: Arc::new(ArcSwap::from_pointee(BTreeMap::new())),
            ssrf_guard,
            taint_counters: Arc::new(DashMapSessionCounters::new()),
            cheat_tripwire,
            mcp_pins: Arc::new(ArcSwapOption::empty()),
            allowed_agent_checksums: Arc::new(ArcSwapOption::empty()),
            vault: Arc::new(KeylessVault::new()),
            spend_ledger,
            velocity_limiter,
            receipt_logger,
            metrics: Arc::new(ProxyMetrics::new()),
            policy_replay_guard: Arc::new(PolicySealReplayGuard::new()),
            active_mode: AtomicU8::new(initial_mode),
            active_upstreams: ArcSwap::from_pointee(initial_upstreams),
            canonicalize_llm_ipc: AtomicBool::new(initial_canon),
            require_signed_reload: AtomicBool::new(initial_req_signed),
            reload_seal_pubkey: ArcSwap::from_pointee(initial_seal_pk),
            reload_relying_party_origin: ArcSwap::from_pointee(initial_rp_origin),
            enable_epoch_sync_endpoints: AtomicBool::new(initial_epoch_sync),
            trusted_gossip_pubkeys: ArcSwap::from_pointee(initial_gossip_keys),
            proxy_verifying_key,
            policy_write_lock: Mutex::new(()),
            shadow_findings: RwLock::new(VecDeque::new()),
            emitted_triggers: RwLock::new(VecDeque::new()),
            clock_override_active: AtomicBool::new(false),
            clock_override_ms: AtomicU64::new(0),
        });

        if state.config.bootstrap_local_heartbeat {
            state.refresh_local_heartbeat();
        }

        Ok(state)
    }

    /// Returns the currently active operational mode (`Observe` or `Enforce`) wait-free.
    #[must_use]
    pub fn active_mode(&self) -> ProxyMode {
        decode_mode(self.active_mode.load(Ordering::Acquire))
    }

    /// Returns an `Arc` snapshot of the currently active [`UpstreamTargets`] wait-free.
    #[must_use]
    pub fn active_upstreams(&self) -> Arc<UpstreamTargets> {
        self.active_upstreams.load_full()
    }

    /// Returns a zero-RMW wait-free guard over the active [`UpstreamTargets`] for hot request paths.
    #[must_use]
    pub(crate) fn active_upstreams_guard(&self) -> arc_swap::Guard<Arc<UpstreamTargets>> {
        self.active_upstreams.load()
    }

    /// Returns whether `/_caplock/epochs/root` and `/_caplock/epochs/sync` endpoints are enabled.
    #[must_use]
    pub fn epoch_sync_endpoints_enabled(&self) -> bool {
        self.enable_epoch_sync_endpoints.load(Ordering::Acquire)
    }

    /// Atomically toggles `/_caplock/epochs/root` and `/_caplock/epochs/sync` endpoints.
    ///
    /// Fail-closed: enabling is honored ONLY when a dedicated `epoch_sync_bearer_token` is configured.
    pub fn set_epoch_sync_endpoints_enabled(&self, enabled: bool) {
        let effective = enabled && self.config.epoch_sync_bearer_token.is_some();
        self.enable_epoch_sync_endpoints
            .store(effective, Ordering::Release);
    }

    /// Returns the configured dedicated bearer token authenticating `/_caplock/epochs/*`, if any.
    #[must_use]
    pub(crate) fn epoch_sync_bearer_token(&self) -> Option<&str> {
        self.config
            .epoch_sync_bearer_token
            .as_deref()
            .map(String::as_str)
    }

    /// Returns the active list of trusted 32-byte Ed25519 verifying keys for Epoch gossip sync.
    #[must_use]
    pub fn trusted_gossip_pubkeys(&self) -> Arc<Vec<[u8; 32]>> {
        self.trusted_gossip_pubkeys.load_full()
    }

    /// Returns this proxy's own 32-byte Ed25519 verifying key.
    #[must_use]
    pub const fn proxy_verifying_key(&self) -> [u8; 32] {
        self.proxy_verifying_key
    }

    /// Atomically adds a trusted peer 32-byte Ed25519 verifying key for Epoch gossip sync.
    pub fn add_trusted_gossip_pubkey(&self, pubkey: [u8; 32]) {
        let _guard = self.policy_write_lock.lock();
        let current = self.trusted_gossip_pubkeys.load();
        if current.contains(&pubkey) {
            return;
        }
        let mut next = Vec::with_capacity(current.len() + 1);
        next.extend_from_slice(current.as_slice());
        next.push(pubkey);
        self.trusted_gossip_pubkeys.store(Arc::new(next));
    }

    /// Returns whether structured LLM/tool JSON payloads are currently JCS-canonicalized.
    #[must_use]
    pub fn canonicalize_llm_tool_ipc(&self) -> bool {
        self.canonicalize_llm_ipc.load(Ordering::Acquire)
    }

    /// Returns whether live policy hot-reloads currently mandate a signed `IntentSeal/v1`.
    #[must_use]
    pub fn requires_signed_reload(&self) -> bool {
        self.require_signed_reload.load(Ordering::Acquire)
            || self.reload_seal_pubkey.load().is_some()
    }

    /// Atomically compiles, optionally verifies via `IntentSeal/v1` (`CAPLOCK_POLICY_UPDATE`),
    /// and hot-swaps a declarative `caplock.toml` policy onto this live proxy.
    ///
    /// If ANY validation, signature, digest, or anti-replay check fails, live proxy state
    /// remains 100% untouched and a signed OCSF Class `3002` `POLICY_RELOAD_DENIED` receipt is recorded.
    ///
    /// # Errors
    /// Returns [`ProxyError::BadRequest`] on invalid TOML/schema/URLs/rules or [`ProxyError::Crypto`]
    /// on missing/invalid/replayed `IntentSeal/v1`.
    pub fn apply_policy_toml(
        &self,
        raw_toml: &str,
        intent_seal: Option<&IntentSealV1>,
        now_unix_sec: Option<u64>,
    ) -> Result<PolicyReloadSummary, ProxyError> {
        self.apply_policy_toml_with_base_dir(raw_toml, None, intent_seal, now_unix_sec)
    }

    /// Atomically compiles and hot-swaps a declarative `caplock.toml` policy, resolving relative
    /// `[[taint.declassifiers]]` `wasm_path` / `caisson_manifest_path` entries against `base_dir`.
    ///
    /// # Errors
    /// Returns [`ProxyError::BadRequest`], [`ProxyError::ManifestDrift`], or [`ProxyError::Crypto`]
    /// if validation, Wasm bytecode gating, digest pinning, or `IntentSeal/v1` verification fails.
    #[allow(clippy::too_many_lines)]
    pub fn apply_policy_toml_with_base_dir(
        &self,
        raw_toml: &str,
        base_dir: Option<&Path>,
        intent_seal: Option<&IntentSealV1>,
        now_unix_sec: Option<u64>,
    ) -> Result<PolicyReloadSummary, ProxyError> {
        let _write_guard = self.policy_write_lock.lock();

        // 1. Verify optional/required IntentSeal/v1 BEFORE mutating anything.
        let active_seal_pk = **self.reload_seal_pubkey.load();
        let must_verify = self.require_signed_reload.load(Ordering::Acquire)
            || active_seal_pk.is_some()
            || intent_seal.is_some();

        let mut verified_seal_id = None;
        if must_verify {
            let Some(seal) = intent_seal else {
                let err = ProxyError::Crypto(
                    "policy reload requires a signed IntentSeal/v1 (CAPLOCK_POLICY_UPDATE)"
                        .to_string(),
                );
                self.record_policy_reload_receipt(
                    ReceiptDecision::Deny,
                    "POLICY_RELOAD_DENIED",
                    403,
                );
                return Err(err);
            };
            let Some(seal_pk) = active_seal_pk else {
                let err = ProxyError::Crypto(
                    "policy reload IntentSeal/v1 supplied but no reload_seal_pubkey is configured"
                        .to_string(),
                );
                self.record_policy_reload_receipt(
                    ReceiptDecision::Deny,
                    "POLICY_RELOAD_DENIED",
                    403,
                );
                return Err(err);
            };
            let expected_origin = self.reload_relying_party_origin.load();
            let verified = match verify_policy_intent_seal(
                raw_toml,
                seal,
                &seal_pk,
                &self.config.proxy_spiffe_id,
                expected_origin.as_deref(),
                now_unix_sec,
            ) {
                Ok(v) => v,
                Err(err) => {
                    self.record_policy_reload_receipt(
                        ReceiptDecision::Deny,
                        "POLICY_RELOAD_DENIED",
                        403,
                    );
                    return Err(err);
                }
            };
            if let Err(err) = self
                .policy_replay_guard
                .check_and_consume(&seal.seal_id, &seal.nonce)
            {
                self.record_policy_reload_receipt(
                    ReceiptDecision::Deny,
                    "POLICY_RELOAD_DENIED",
                    403,
                );
                return Err(err);
            }
            verified_seal_id = Some(verified.seal_id);
        }

        // 2. Parse & validate ALL policy sections completely before touching live state.
        let compiled = match parse_and_compile_policy_toml_with_base_dir(raw_toml, base_dir) {
            Ok(c) => c,
            Err(err) => {
                self.record_policy_reload_receipt(
                    ReceiptDecision::Deny,
                    "POLICY_RELOAD_DENIED",
                    400,
                );
                return Err(err);
            }
        };

        // Validate velocity policy fail-closed BEFORE mutating any live state.
        if let Some(ref vp) = compiled.velocity_policy {
            if let Err(err) = vp.validate() {
                self.record_policy_reload_receipt(
                    ReceiptDecision::Deny,
                    "POLICY_RELOAD_DENIED",
                    400,
                );
                return Err(err);
            }
        }

        // Build fresh CheatTripwire staging copy BEFORE committing any fields (fail-closed!).
        let staged_cheat = if compiled.canaries.is_empty() {
            None
        } else {
            let fresh = CheatTripwire::new(self.config.cheat_master_key);
            for c in &compiled.canaries {
                if let Err(err) = fresh.plant_canary(
                    c.tenant_id,
                    c.bound_epoch_prefix,
                    c.revoke_prefix_bit_len,
                    c.kind,
                    c.label.clone(),
                ) {
                    self.record_policy_reload_receipt(
                        ReceiptDecision::Deny,
                        "POLICY_RELOAD_DENIED",
                        400,
                    );
                    return Err(ProxyError::BadRequest(format!(
                        "failed planting policy canary `{}`: {err}",
                        c.label
                    )));
                }
            }
            Some(fresh)
        };

        // 3. Atomic all-or-nothing publication into live wait-free pointers & atomics!
        self.taint_pdp.store(Arc::new(compiled.taint_pdp));
        if !compiled.compiled_c7_declassifiers.is_empty() {
            let mut merged = (**self.c7_declassifiers.load()).clone();
            for (id, dec) in compiled.compiled_c7_declassifiers {
                merged.insert(id, dec);
            }
            self.c7_declassifiers.store(Arc::new(merged));
        }
        if let Some(egress_policy) = compiled.egress_policy {
            self.ssrf_guard.update_policy(egress_policy);
        }
        if let Some(fail_closed_rcpt) = compiled.fail_closed_on_receipt_error {
            self.receipt_logger
                .set_fail_closed_on_write_error(fail_closed_rcpt);
        }

        if let Some(mode) = compiled.mode {
            self.active_mode.store(encode_mode(mode), Ordering::Release);
        }
        if let Some(canon) = compiled.canonicalize_llm_tool_ipc {
            self.canonicalize_llm_ipc.store(canon, Ordering::Release);
        }
        if let Some(lease_policy) = compiled.lease_policy {
            self.cap_lease.set_policy(lease_policy);
        }
        if let Some(limit) = compiled.spend_limit {
            self.spend_ledger.set_default_limit(limit);
        }
        for (model, pricing) in &compiled.model_pricing {
            self.spend_ledger.set_model_pricing(model.clone(), *pricing);
        }
        if let Some(upstreams) = compiled.upstream_targets {
            self.active_upstreams.store(Arc::new(upstreams));
        }
        if let Some(fresh_cheat) = staged_cheat {
            self.cheat_tripwire.replace_all_from(&fresh_cheat);
        }
        if let Some(req_signed) = compiled.require_signed_reload {
            // Security invariant: once signed reloads are required, policy cannot downgrade to unsigned!
            if req_signed {
                self.require_signed_reload.store(true, Ordering::Release);
            }
        }
        if let Some(pk) = compiled.reload_seal_pubkey {
            self.reload_seal_pubkey.store(Arc::new(Some(pk)));
        }
        if let Some(origin) = compiled.reload_relying_party_origin {
            self.reload_relying_party_origin
                .store(Arc::new(Some(origin)));
        }
        if let Some(vp) = compiled.velocity_policy {
            self.velocity_limiter.update_policy(vp);
        }
        if let Some(ref gossip) = compiled.gossip_policy {
            if !gossip.trusted_peer_pubkeys.is_empty() {
                let mut next_keys = Vec::with_capacity(1 + gossip.trusted_peer_pubkeys.len());
                next_keys.push(self.proxy_verifying_key);
                for &pk in &gossip.trusted_peer_pubkeys {
                    if !next_keys.contains(&pk) {
                        next_keys.push(pk);
                    }
                }
                self.trusted_gossip_pubkeys.store(Arc::new(next_keys));
            }
            if let Some(enable) = gossip.enable_sync_endpoints {
                if enable {
                    // Fail-closed invariant: never enable sync endpoints without a configured bearer token.
                    if self
                        .epoch_sync_bearer_token()
                        .is_some_and(|tok| !tok.is_empty())
                    {
                        self.enable_epoch_sync_endpoints
                            .store(true, Ordering::Release);
                    }
                } else {
                    self.enable_epoch_sync_endpoints
                        .store(false, Ordering::Release);
                }
            }
        }

        let reload_epoch = self.metrics.bump_policy_reload_epoch();
        self.record_policy_reload_receipt(ReceiptDecision::Allow, "POLICY_RELOADED", 200);

        Ok(PolicyReloadSummary {
            policy_digest: compiled.raw_digest,
            reload_epoch,
            mode: self.active_mode().as_str().to_string(),
            rules_count: compiled.custom_rules_count,
            declassifiers_count: compiled.custom_declassifiers_count,
            canaries_count: self.cheat_tripwire.canary_count(),
            verified_seal_id,
        })
    }

    fn record_policy_reload_receipt(
        &self,
        decision: ReceiptDecision,
        reason_code: &str,
        http_status: u16,
    ) {
        let receipt = ActionReceiptV1 {
            schema: ACTION_RECEIPT_SCHEMA_V1.to_string(),
            receipt_id: Uuid::now_v7().to_string(),
            ocsf_version: OCSF_VERSION.to_string(),
            class_uid: OCSF_CLASS_AUTHENTICATION,
            trace_id: generate_trace_id(),
            span_id: None,
            parent_span_id: None,
            timestamp_ms: self.now_unix_ms(),
            proxy_mode: self.active_mode().as_str().to_string(),
            decision,
            reason_code: reason_code.to_string(),
            proxy_spiffe_id: self.config.proxy_spiffe_id.clone(),
            actor_spiffe_id: None,
            epoch_prefix: format_epoch_prefix(0),
            agent_checksum: None,
            route_kind: "api".to_string(),
            method: "POLICY_RELOAD".to_string(),
            target_uri: "/_caplock/reload".to_string(),
            tool_name: Some("caplock:policy:reload".to_string()),
            taint_c: 0,
            taint_i: 0,
            decision_latency_us: 0,
            http_status,
            spend_microusd: None,
            lineage_hex: None,
            chain_seq: None,
            prev_receipt_digest: None,
            sig: String::new(),
        };
        let _ = self.receipt_logger.record(receipt);
        self.metrics
            .record_decision("api", http_status, decision, reason_code, 0);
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
        self.mcp_pins.store(Some(Arc::new(registry)));

        let default_checksum = bundle
            .default_agent_checksum()
            .map_err(|e| ProxyError::BadRequest(e.to_string()))?;

        {
            let _guard = self.policy_write_lock.lock();
            let mut next_allowed = self
                .allowed_agent_checksums
                .load()
                .as_deref()
                .cloned()
                .unwrap_or_default();
            for model in &bundle
                .statement
                .predicate
                .cognitive_slsa
                .allowed_model_digests
            {
                if let Ok(chk) = bundle.agent_checksum_for_model(model) {
                    next_allowed.insert(chk);
                }
            }
            if !next_allowed.is_empty() {
                self.allowed_agent_checksums
                    .store(Some(Arc::new(next_allowed)));
            }

            let mut pdp = (**self.taint_pdp.load()).clone();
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
            self.taint_pdp.store(Arc::new(pdp));
        }

        Ok(default_checksum)
    }

    /// Installs an explicit [`McpManifestPinRegistry`] wait-free.
    pub fn set_mcp_pin_registry(&self, registry: McpManifestPinRegistry) {
        self.mcp_pins.store(Some(Arc::new(registry)));
    }

    /// Adds a verified `agent_checksum` to the active wait-free allowlist.
    pub fn allow_agent_checksum(&self, checksum: impl Into<String>) {
        let _guard = self.policy_write_lock.lock();
        let mut next = self
            .allowed_agent_checksums
            .load()
            .as_deref()
            .cloned()
            .unwrap_or_default();
        next.insert(checksum.into());
        self.allowed_agent_checksums.store(Some(Arc::new(next)));
    }

    /// Returns `true` if `checksum` is permitted by the loaded `BuildTrustBundle/v1` allowlist
    /// (or if no allowlist has been loaded), completely wait-free.
    #[must_use]
    pub fn is_agent_checksum_allowed(&self, checksum: &str) -> bool {
        let guard = self.allowed_agent_checksums.load();
        guard
            .as_deref()
            .is_none_or(|allowed| allowed.is_empty() || allowed.contains(checksum))
    }

    /// Registers a `Progent` taint rule on the proxy's wait-free [`TaintPdp`] snapshot.
    pub fn register_taint_rule(&self, rule: ProgentRule) {
        let _guard = self.policy_write_lock.lock();
        let mut pdp = (**self.taint_pdp.load()).clone();
        pdp.register_rule(rule);
        self.taint_pdp.store(Arc::new(pdp));
    }

    /// Registers a bounded [`DeclassifierRule`] on the proxy's wait-free [`TaintPdp`] snapshot.
    pub fn register_declassifier(&self, rule: DeclassifierRule) {
        let _guard = self.policy_write_lock.lock();
        let mut pdp = (**self.taint_pdp.load()).clone();
        pdp.register_declassifier(rule);
        self.taint_pdp.store(Arc::new(pdp));
    }

    /// Compiles, cryptographically pins, statically gates (zero WASI imports, pure MVP,
    /// `<= 1 MiB` memory, `<= 50_000` fuel), and atomically registers a real `CAISSON` C7 Wasm
    /// declassifier alongside its [`DeclassifierRule`].
    ///
    /// # Errors
    /// Returns [`ProxyError::BadRequest`] on invalid Wasm bytecode/bounds or
    /// [`ProxyError::ManifestDrift`] if `wasm_bytes` does not match `rule.wasm_blake3`.
    pub fn register_c7_declassifier_wasm(
        &self,
        mut rule: DeclassifierRule,
        wasm_bytes: &[u8],
        max_memory_bytes: u64,
    ) -> Result<Arc<CompiledC7Declassifier>, ProxyError> {
        let max_fuel = rule.max_fuel.unwrap_or(CAISSON_MAX_DECLASSIFIER_FUEL);
        let compiled = Arc::new(CompiledC7Declassifier::compile(
            rule.id.clone(),
            wasm_bytes,
            rule.wasm_blake3.as_deref(),
            rule.max_output_bytes,
            max_memory_bytes,
            max_fuel,
        )?);
        if rule.wasm_blake3.is_none() {
            rule.wasm_blake3 = Some(compiled.wasm_blake3().to_string());
        }
        if rule.max_fuel.is_none() {
            rule.max_fuel = Some(max_fuel);
        }

        let _guard = self.policy_write_lock.lock();
        let mut pdp = (**self.taint_pdp.load()).clone();
        pdp.register_declassifier(rule);
        self.taint_pdp.store(Arc::new(pdp));

        let mut next_map = (**self.c7_declassifiers.load()).clone();
        next_map.insert(
            compiled.declassifier_id().to_string(),
            Arc::clone(&compiled),
        );
        self.c7_declassifiers.store(Arc::new(next_map));
        Ok(compiled)
    }

    /// Returns the verified compiled `CAISSON` C7 Wasm declassifier for `declassifier_id`, if loaded.
    #[must_use]
    pub fn c7_declassifier(&self, declassifier_id: &str) -> Option<Arc<CompiledC7Declassifier>> {
        self.c7_declassifiers.load().get(declassifier_id).cloned()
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
            let _ = self.cap_lease.record_verified_heartbeat_frame(
                &frame,
                &self.proxy_verifying_key,
                now_ms,
            );
        }
    }

    /// Returns current wall-clock Unix milliseconds (or deterministic clock override if set) wait-free.
    #[must_use]
    pub fn now_unix_ms(&self) -> u64 {
        if self.clock_override_active.load(Ordering::Acquire) {
            return self.clock_override_ms.load(Ordering::Acquire);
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
        if let Some(ts) = now_ms {
            self.clock_override_ms.store(ts, Ordering::Release);
            self.clock_override_active.store(true, Ordering::Release);
        } else {
            self.clock_override_active.store(false, Ordering::Release);
        }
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

    #[test]
    fn dashmap_session_counters_rollback_reclaims_zeroed_entries_and_capacity() {
        let counters = DashMapSessionCounters::new();
        let k1 = [0x11_u8; 16];
        let k2 = [0x22_u8; 16];

        // Fill max_tracked_sessions = 1 with k1
        assert_eq!(counters.try_increment(CounterKind::Rule, k1, 5, 1), Some(1));
        // k2 rejected because capacity = 1 is full
        assert_eq!(counters.try_increment(CounterKind::Rule, k2, 5, 1), None);

        // Rollback k1 to 0 -> must remove key AND restore capacity!
        counters.rollback_increment(CounterKind::Rule, k1);
        assert_eq!(counters.rule_entries.load(Ordering::Acquire), 0);
        assert!(counters.rule_counts.get(&k1).is_none());

        // k2 now succeeds cleanly
        assert_eq!(counters.try_increment(CounterKind::Rule, k2, 5, 1), Some(1));
        assert_eq!(counters.rule_entries.load(Ordering::Acquire), 1);
    }
}
