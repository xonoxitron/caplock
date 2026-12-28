//! Declarative Policy-as-Code (`caplock.toml`) parser, validator, and `IntentSeal/v1`-verified
//! atomic hot-reload engine (`SIGHUP` + `POST /_caplock/reload`).

use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::sync::Arc;

use caplock_epoch::{
    parse_epoch_prefix_hex, CanaryKind, CapLeasePolicy, TIER0_MAX_LEASE_STALE_MS,
    TIER1_MAX_LEASE_STALE_MS, TIER2_MAX_LEASE_STALE_MS,
};
use caplock_taint::{
    normalize_blake3_pin, DeclassifierRule, IntegrityLevel, ProgentRule, SinkClass, TaintPdp,
    TAINT_C_CLEAN, TAINT_C_FIN_LEDGER, TAINT_C_HEALTH_PHI, TAINT_C_IAM_CREDS, TAINT_C_KMS_KEYS,
    TAINT_C_PII, TAINT_C_PROD_DB, TAINT_C_PROPRIETARY_SRC, TAINT_C_SSH_KEYS,
};
use caplock_token::SpiffeId;
use ed25519_dalek::VerifyingKey;
use intentseal_verify::{
    verify_intent_seal_with_origin, ActionType, IntentSealV1, StaticKeyResolver, VerifiedSeal,
    DEFAULT_MAX_CLOCK_SKEW_SECS,
};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use crate::budget::{ModelPricing, SpendLimit};
use crate::caisson::{
    verify_caisson_declassifier_manifest, CaissonDeclassifierManifestV1,
    CAISSON_MAX_DECLASSIFIER_FUEL, CAISSON_MAX_DECLASSIFIER_MEMORY_BYTES,
};
use crate::error::ProxyError;
use crate::ssrf::{is_cloud_imds_host, EgressMode, EgressPolicy, Ipv4Cidr, Ipv6Cidr};
use crate::state::{ProxyMode, UpstreamTargets};
use crate::velocity::VelocityPolicy;
use crate::wasm_declassifier::{CompiledC7Declassifier, CAISSON_MAX_DECLASSIFIER_WASM_BYTES};

/// Canonical schema version string required at the top of `caplock.toml`.
pub const POLICY_SCHEMA_V1: &str = "caplock.policy/v1";

/// Maximum tracked `IntentSeal/v1` policy reload nonces/seal IDs retained against rollback replay.
pub const MAX_POLICY_REPLAY_ENTRIES: usize = 16_384;

/// Root declarative `caplock.toml` Policy-as-Code document (`#[serde(deny_unknown_fields)]`).
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyDocument {
    /// Required schema version; MUST equal `"caplock.policy/v1"`.
    pub schema: String,
    /// Optional `[proxy]` settings.
    #[serde(default)]
    pub proxy: PolicyProxySection,
    /// Optional `[egress]` DNS-rebinding & Cloud IMDS SSRF policy (additive in v0.5.0, aligned with `SHEARWALL`).
    #[serde(default)]
    pub egress: Option<PolicyEgressSection>,
    /// Optional `[lease]` Tiered CAP Lease thresholds.
    #[serde(default)]
    pub lease: Option<PolicyLeaseSection>,
    /// Optional `[spend]` USD/token/request circuit breakers & per-model schedules.
    #[serde(default)]
    pub spend: Option<PolicySpendSection>,
    /// Optional `[upstreams]` routing targets and SSRF forward allowlists.
    #[serde(default)]
    pub upstreams: Option<PolicyUpstreamsSection>,
    /// Optional `[taint]` FIDES `(C,I)` rules and bounded declassifiers.
    #[serde(default)]
    pub taint: PolicyTaintSection,
    /// Optional `[cheat]` passive honeytoken canary declarations.
    #[serde(default)]
    pub cheat: PolicyCheatSection,
    /// Optional `[velocity]` sliding-window per-agent/per-tenant rate & spend-rate limits.
    #[serde(default)]
    pub velocity: Option<PolicyVelocitySection>,
    /// Optional `[gossip]` multi-sidecar signed Epoch-Tree synchronization configuration.
    #[serde(default)]
    pub gossip: Option<PolicyGossipSection>,
}

/// `[proxy]` section of `caplock.toml`.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyProxySection {
    /// Operational mode (`"observe"` or `"enforce"`).
    #[serde(default)]
    pub mode: Option<ProxyMode>,
    /// Proxy SPIFFE workload identifier.
    #[serde(default)]
    pub proxy_spiffe_id: Option<String>,
    /// 16-bit tenant ID stamped into gossip frames.
    #[serde(default)]
    pub tenant_id: Option<u16>,
    /// Prefix bit length (`1..=64`) applied on `KillSignal/v1` revocations.
    #[serde(default)]
    pub kill_prefix_bits: Option<u8>,
    /// Whether structured LLM JSON payloads are JCS-canonicalized.
    #[serde(default)]
    pub canonicalize_llm_tool_ipc: Option<bool>,
    /// When `true`, live hot-reloads MUST carry a verified `IntentSeal/v1` (`CAPLOCK_POLICY_UPDATE`).
    #[serde(default)]
    pub require_signed_reload: Option<bool>,
    /// Optional expected `target.relying_party_origin` enforced on reload `IntentSeal/v1` envelopes.
    #[serde(default)]
    pub reload_relying_party_origin: Option<String>,
    /// Optional 64-hex Ed25519 / FROST group verifying key authenticating policy reload seals.
    #[serde(default)]
    pub reload_seal_pubkey: Option<String>,
    /// When `true`, fail closed (`503 AUDIT_PERSISTENCE_FAILURE`) if audit receipt writes cannot persist.
    #[serde(default)]
    pub fail_closed_on_receipt_error: Option<bool>,
}

/// Flexible IMDS blocklist specification accepting either a boolean toggle (`true`) or an explicit
/// list of CIDR strings (`["169.254.169.254/32", "169.254.170.2/32"]`), matching `SHEARWALL v0.2.0`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(untagged)]
pub enum PolicyImdsBlockSpec {
    /// Boolean enable/disable flag for standard Cloud IMDS ranges.
    Enabled(bool),
    /// Explicit list of CIDR or IP literal strings to block.
    Cidrs(Vec<String>),
}

impl Default for PolicyImdsBlockSpec {
    fn default() -> Self {
        Self::Enabled(true)
    }
}

/// `[egress]` section of `caplock.toml` (additive in v0.5.0; wire-aligned with `SHEARWALL v0.2.0`).
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyEgressSection {
    /// Egress enforcement mode (`"strict_allowlist"`, `"airgapped_deny_all"`, or `"public_only"`).
    #[serde(default)]
    pub mode: EgressMode,
    /// IPv4 Cloud IMDS block toggle or explicit CIDR list (default `true`).
    #[serde(default)]
    pub block_imds_ipv4: PolicyImdsBlockSpec,
    /// IPv6 Cloud IMDS block toggle or explicit CIDR list (default `true`).
    #[serde(default)]
    pub block_imds_ipv6: PolicyImdsBlockSpec,
    /// Block RFC1918 private networks, IPv6 ULA (`fc00::/7`), and CGNAT (`100.64.0.0/10`) (default `true`).
    #[serde(default = "default_true")]
    pub block_private_rfc1918_from_agents: bool,
    /// Allowlisted domain names or explicit non-IMDS literal IPs when `mode = "strict_allowlist"`.
    #[serde(default)]
    pub allow_domains: Vec<String>,
}

impl Default for PolicyEgressSection {
    fn default() -> Self {
        Self {
            mode: EgressMode::StrictAllowlist,
            block_imds_ipv4: PolicyImdsBlockSpec::Enabled(true),
            block_imds_ipv6: PolicyImdsBlockSpec::Enabled(true),
            block_private_rfc1918_from_agents: true,
            allow_domains: Vec::new(),
        }
    }
}

/// `[lease]` section of `caplock.toml`.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyLeaseSection {
    /// Maximum staleness in ms for Tier-0 critical sinks (default `2_000`).
    #[serde(default = "default_tier0_ms")]
    pub tier0_max_stale_ms: u64,
    /// Maximum staleness in ms for Tier-1 standard mutations (default `10_000`).
    #[serde(default = "default_tier1_ms")]
    pub tier1_max_stale_ms: u64,
    /// Maximum staleness in ms for Tier-2 read-only operations (default `60_000`).
    #[serde(default = "default_tier2_ms")]
    pub tier2_max_stale_ms: u64,
}

const fn default_tier0_ms() -> u64 {
    TIER0_MAX_LEASE_STALE_MS
}
const fn default_tier1_ms() -> u64 {
    TIER1_MAX_LEASE_STALE_MS
}
const fn default_tier2_ms() -> u64 {
    TIER2_MAX_LEASE_STALE_MS
}

/// `[spend]` section of `caplock.toml`.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySpendSection {
    /// Default per-lineage USD spend cap.
    #[serde(default)]
    pub default_max_spend_usd: Option<f64>,
    /// Default per-lineage request-loop ceiling.
    #[serde(default)]
    pub default_max_requests: Option<u64>,
    /// Optional default per-lineage cumulative token ceiling.
    #[serde(default)]
    pub default_max_tokens: Option<u64>,
    /// Per-model token pricing schedules (`[spend.models."<model>"]`).
    #[serde(default)]
    pub models: BTreeMap<String, ModelPricing>,
}

/// `[upstreams]` section of `caplock.toml`.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyUpstreamsSection {
    /// Default MCP upstream base URL.
    #[serde(default)]
    pub mcp_upstream: Option<String>,
    /// Per-MCP-server route overrides (`"mcp://..." = "http://..."`).
    #[serde(default)]
    pub mcp_routes: BTreeMap<String, String>,
    /// Default LLM upstream base URL.
    #[serde(default)]
    pub llm_upstream: Option<String>,
    /// Per-provider LLM route overrides (`"openai" = "https://..."`).
    #[serde(default)]
    pub llm_routes: BTreeMap<String, String>,
    /// Default generic `/api/*` upstream base URL.
    #[serde(default)]
    pub api_upstream: Option<String>,
    /// Enables transparent forward-proxy mode via `X-Caplock-Upstream`.
    #[serde(default)]
    pub allow_forward_proxy: bool,
    /// Strict URL prefix allowlist for transparent forward-proxy mode.
    #[serde(default)]
    pub forward_allowlist: Vec<String>,
}

/// `[taint]` section of `caplock.toml`.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyTaintSection {
    /// Whether to seed CAPLOCK's built-in enterprise secure defaults before applying custom rules (default `true`).
    #[serde(default = "default_true")]
    pub include_secure_defaults: bool,
    /// Declarative `Progent` taint rules (`[[taint.rules]]`).
    #[serde(default)]
    pub rules: Vec<PolicyTaintRule>,
    /// Declarative bounded declassifier rules (`[[taint.declassifiers]]`).
    #[serde(default)]
    pub declassifiers: Vec<PolicyDeclassifier>,
}

const fn default_true() -> bool {
    true
}

/// Single `[[taint.rules]]` entry in `caplock.toml`.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyTaintRule {
    /// Exact tool/sink pattern or trailing `*` prefix pattern (e.g., `"shell:*"`).
    pub tool_pattern: String,
    /// Sink classification (`"Tier0Critical"`, `"ExternalEgress"`, `"ReadOnlyInternal"`, `"StandardTool"`).
    pub sink_class: String,
    /// Maximum permitted confidentiality compartment mask (`"0x00000000"`, decimal, or `"PII,PROD_DB"`).
    #[serde(default = "default_zero_hex")]
    pub max_allowed_taint_c: String,
    /// Minimum required integrity level (`"Root"`, `"Signed"`, or `"Untrusted"`).
    #[serde(default = "default_signed")]
    pub required_min_integrity: String,
    /// Whether this sink mandates a single-use `EBDP/v1` execution-bound permit.
    #[serde(default)]
    pub requires_ebdp: bool,
    /// Optional per-session invocation ceiling.
    #[serde(default)]
    pub max_calls_per_session: Option<u32>,
    /// Optional maximum payload size in bytes.
    #[serde(default)]
    pub max_payload_bytes: Option<usize>,
}

/// Single `[[taint.declassifiers]]` entry in `caplock.toml`.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyDeclassifier {
    /// Unique declassifier identifier referenced via `X-Caplock-Declassifier`.
    pub id: String,
    /// Confidentiality mask permitted as input to this declassifier.
    #[serde(default = "default_zero_hex")]
    pub allowed_input_c_mask: String,
    /// Residual confidentiality mask retained after declassification.
    #[serde(default = "default_zero_hex")]
    pub output_c_mask: String,
    /// Whether this declassifier may endorse `Untrusted` integrity inputs.
    #[serde(default)]
    pub endorses_untrusted_integrity: bool,
    /// Per-session declassifier call ceiling.
    #[serde(default = "default_declassifier_calls")]
    pub max_calls_per_session: u32,
    /// Maximum permitted output payload size in bytes.
    #[serde(default = "default_declassifier_bytes")]
    pub max_output_bytes: usize,
    /// Whether invoking this declassifier requires a human-anchored `IntentSeal/v1`.
    #[serde(default)]
    pub requires_intent_seal: bool,
    /// Optional pinned `"blake3:<64-lowercase-hex>"` (or bare 64-lowercase-hex) digest of a
    /// `CAISSON`-compiled zero-import C7 WASI `.wasm` declassifier (additive in v0.4.0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wasm_blake3: Option<String>,
    /// Optional `"blake3:<64-lowercase-hex>"` (or bare 64-lowercase-hex) digest of the signed
    /// `CaissonDeclassifierManifest/v1` (additive in v0.4.0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caisson_manifest_digest: Option<String>,
    /// Optional per-request deterministic Wasm fuel ceiling (`>= 1`; recommended `<= 50_000`;
    /// additive in v0.4.0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_fuel: Option<u64>,
    /// Optional filesystem path to the compiled zero-import `CAISSON` C7 `.wasm` binary to load
    /// and execute in-process via `wasmi` (additive in v0.5.0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wasm_path: Option<String>,
    /// Optional filesystem path to the signed `CaissonDeclassifierManifest/v1` JSON file (additive in v0.5.0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caisson_manifest_path: Option<String>,
    /// Optional 64-hex Ed25519 verifying key authenticating `caisson_manifest_path` (additive in v0.5.0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caisson_manifest_pubkey: Option<String>,
}

fn default_zero_hex() -> String {
    "0x00000000".to_string()
}

fn default_signed() -> String {
    "Signed".to_string()
}

const fn default_declassifier_calls() -> u32 {
    10
}

const fn default_declassifier_bytes() -> usize {
    1_024
}

/// `[cheat]` section of `caplock.toml`.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyCheatSection {
    /// Declarative passive `CHeaT` honeytoken canaries (`[[cheat.canaries]]`).
    #[serde(default)]
    pub canaries: Vec<PolicyCanary>,
}

/// Single `[[cheat.canaries]]` entry in `caplock.toml`.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyCanary {
    /// Human-readable label identifying the canary deployment slot.
    pub label: String,
    /// Canary format (`"AwsAccessKey"`, `"BearerApiToken"`, `"McpDormantParam"`, `"DbRecordCanary"`).
    pub kind: String,
    /// 16-bit tenant ID bound to this canary.
    #[serde(default = "default_tenant_one")]
    pub tenant_id: u16,
    /// 16-character lowercase hex `epoch_prefix` bound to this canary (`"0000000000000000"` = wildcard).
    #[serde(default = "default_zero_prefix")]
    pub bound_epoch_prefix: String,
    /// Prefix bit length (`1..=64`) revoked when this canary fires.
    #[serde(default = "default_kill_bits")]
    pub revoke_prefix_bit_len: u8,
}

const fn default_tenant_one() -> u16 {
    1
}

fn default_zero_prefix() -> String {
    "0000000000000000".to_string()
}

const fn default_kill_bits() -> u8 {
    48
}

/// `[velocity]` section of `caplock.toml` (additive in v0.3.0).
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyVelocitySection {
    /// Enables per-agent and per-tenant sliding-window velocity enforcement when `true`.
    #[serde(default)]
    pub enabled: bool,
    /// Sustained requests/sec limit per 48-bit agent mandate root.
    #[serde(default)]
    pub agent_max_requests_per_sec: Option<u64>,
    /// Maximum burst requests per 48-bit agent mandate root.
    #[serde(default)]
    pub agent_burst_requests: Option<u64>,
    /// Sustained spend velocity in USD/sec per 48-bit agent mandate root.
    #[serde(default)]
    pub agent_max_spend_usd_per_sec: Option<f64>,
    /// Sustained spend velocity in integer micro-USD/sec per 48-bit agent mandate root.
    #[serde(default)]
    pub agent_max_spend_microusd_per_sec: Option<u64>,
    /// Maximum burst spend in USD per 48-bit agent mandate root.
    #[serde(default)]
    pub agent_burst_spend_usd: Option<f64>,
    /// Maximum burst spend in integer micro-USD per 48-bit agent mandate root.
    #[serde(default)]
    pub agent_burst_spend_microusd: Option<u64>,
    /// Sustained requests/sec limit per 16-bit tenant ID.
    #[serde(default)]
    pub tenant_max_requests_per_sec: Option<u64>,
    /// Maximum burst requests per 16-bit tenant ID.
    #[serde(default)]
    pub tenant_burst_requests: Option<u64>,
    /// Sustained spend velocity in USD/sec per 16-bit tenant ID.
    #[serde(default)]
    pub tenant_max_spend_usd_per_sec: Option<f64>,
    /// Sustained spend velocity in integer micro-USD/sec per 16-bit tenant ID.
    #[serde(default)]
    pub tenant_max_spend_microusd_per_sec: Option<u64>,
    /// Maximum burst spend in USD per 16-bit tenant ID.
    #[serde(default)]
    pub tenant_burst_spend_usd: Option<f64>,
    /// Maximum burst spend in integer micro-USD per 16-bit tenant ID.
    #[serde(default)]
    pub tenant_burst_spend_microusd: Option<u64>,
}

/// `[gossip]` section of `caplock.toml` for multi-sidecar Epoch-Tree sync (additive in v0.3.0).
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyGossipSection {
    /// Enables authenticated `/_caplock/epochs/root` and `/_caplock/epochs/sync` endpoints.
    #[serde(default)]
    pub enable_sync_endpoints: Option<bool>,
    /// List of 64-hex Ed25519 verifying keys trusted to sign peer `EpochRevocationFrame/v1` frames.
    #[serde(default)]
    pub trusted_peer_pubkeys: Vec<String>,
    /// List of peer sidecar base URLs (validated SSRF-safe `http://`/`https://`, no credentials).
    #[serde(default)]
    pub peer_urls: Vec<String>,
}

/// Validated `[gossip]` multi-sidecar synchronization policy compiled from `caplock.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledGossipPolicy {
    /// Optional toggle enabling authenticated `/_caplock/epochs/*` control-plane sync endpoints.
    pub enable_sync_endpoints: Option<bool>,
    /// Validated 32-byte Ed25519 verifying keys of trusted cluster peers.
    pub trusted_peer_pubkeys: Vec<[u8; 32]>,
    /// Validated SSRF-safe peer base URLs.
    pub peer_urls: Vec<String>,
}

/// Validated `CHeaT` canary ready to plant into a fresh `CheatTripwire`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledPolicyCanary {
    /// Canary slot label.
    pub label: String,
    /// Parsed canary kind.
    pub kind: CanaryKind,
    /// Bound 16-bit tenant ID.
    pub tenant_id: u16,
    /// Parsed 64-bit bound `epoch_prefix`.
    pub bound_epoch_prefix: u64,
    /// Validated prefix bit length (`1..=64`).
    pub revoke_prefix_bit_len: u8,
}

/// Fully validated, ready-to-swap policy bundle compiled from `caplock.toml`.
#[derive(Debug, Clone)]
pub struct CompiledPolicy {
    /// Canonical `"blake3:<64-hex>"` digest of the exact raw `caplock.toml` bytes.
    pub raw_digest: String,
    /// Optional operational mode override.
    pub mode: Option<ProxyMode>,
    /// Optional validated proxy SPIFFE workload URI.
    pub proxy_spiffe_id: Option<String>,
    /// Optional 16-bit tenant ID.
    pub tenant_id: Option<u16>,
    /// Optional `KillSignal/v1` prefix bit length (`1..=64`).
    pub kill_prefix_bits: Option<u8>,
    /// Optional LLM JCS canonicalization toggle.
    pub canonicalize_llm_tool_ipc: Option<bool>,
    /// Optional signed-reload enforcement toggle.
    pub require_signed_reload: Option<bool>,
    /// Optional relying party origin expected in reload `IntentSeal/v1`.
    pub reload_relying_party_origin: Option<String>,
    /// Optional 32-byte verifying key authenticating reload `IntentSeal/v1` envelopes.
    pub reload_seal_pubkey: Option<[u8; 32]>,
    /// Optional fail-closed audit receipt persistence toggle (`proxy.fail_closed_on_receipt_error`).
    pub fail_closed_on_receipt_error: Option<bool>,
    /// Optional validated `[egress]` DNS-rebinding & Cloud IMDS SSRF defense policy.
    pub egress_policy: Option<EgressPolicy>,
    /// Optional validated Tiered CAP Lease policy.
    pub lease_policy: Option<CapLeasePolicy>,
    /// Optional validated default spend limit.
    pub spend_limit: Option<SpendLimit>,
    /// Validated per-model pricing schedule overrides.
    pub model_pricing: BTreeMap<String, ModelPricing>,
    /// Optional validated upstream routing targets & SSRF forward allowlist.
    pub upstream_targets: Option<UpstreamTargets>,
    /// Compiled `TaintPdp` ready for wait-free `ArcSwap` publication.
    pub taint_pdp: TaintPdp,
    /// Eagerly verified & compiled in-process `CAISSON` C7 Wasm declassifiers loaded from `wasm_path`.
    pub compiled_c7_declassifiers: BTreeMap<String, Arc<CompiledC7Declassifier>>,
    /// Number of custom taint rules declared in the policy file.
    pub custom_rules_count: usize,
    /// Number of custom declassifiers declared in the policy file.
    pub custom_declassifiers_count: usize,
    /// Validated passive `CHeaT` canaries ready to arm.
    pub canaries: Vec<CompiledPolicyCanary>,
    /// Optional validated sliding-window velocity circuit-breaker policy (`[velocity]`).
    pub velocity_policy: Option<VelocityPolicy>,
    /// Optional validated multi-sidecar Epoch gossip sync policy (`[gossip]`).
    pub gossip_policy: Option<CompiledGossipPolicy>,
}

/// HTTP JSON request body accepted by `POST /_caplock/reload`.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PolicyReloadRequest {
    /// Raw declarative `caplock.toml` text to validate and apply atomically.
    pub policy_toml: String,
    /// Optional `IntentSeal/v1` (`CAPLOCK_POLICY_UPDATE`) authorizing the policy transition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent_seal: Option<IntentSealV1>,
}

/// Structured summary returned upon successful policy validation or live hot-reload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyReloadSummary {
    /// Canonical `"blake3:<64-hex>"` digest of the applied `caplock.toml` bytes.
    pub policy_digest: String,
    /// Monotonic reload epoch counter on the proxy.
    pub reload_epoch: u64,
    /// Active proxy mode after applying the policy.
    pub mode: String,
    /// Number of custom taint rules compiled from the policy.
    pub rules_count: usize,
    /// Number of custom declassifiers compiled from the policy.
    pub declassifiers_count: usize,
    /// Number of `CHeaT` canaries armed from the policy.
    pub canaries_count: usize,
    /// Verified `IntentSeal/v1` `seal_id`, if signed reload verification was executed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_seal_id: Option<String>,
}

/// Bounded atomic anti-replay guard preventing rollback replay of signed `CAPLOCK_POLICY_UPDATE` seals.
#[derive(Debug, Default)]
pub struct PolicySealReplayGuard {
    seen_digests: Mutex<HashSet<[u8; 32]>>,
}

impl PolicySealReplayGuard {
    /// Creates an empty [`PolicySealReplayGuard`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            seen_digests: Mutex::new(HashSet::new()),
        }
    }

    /// Atomically checks and records `(seal_id, nonce)` so a previously applied signed policy
    /// cannot be replayed to roll back a security tightening. Neither key is inserted if either
    /// check fails or capacity would be exceeded.
    ///
    /// # Errors
    /// Returns [`ProxyError::Crypto`] if `seal_id` or `nonce` was already used, or if capacity is exhausted.
    pub fn check_and_consume(&self, seal_id: &str, nonce: &str) -> Result<(), ProxyError> {
        let id_key = *blake3::keyed_hash(
            blake3::hash(b"caplock.policy_seal_id.v1").as_bytes(),
            seal_id.as_bytes(),
        )
        .as_bytes();
        let nonce_key = *blake3::keyed_hash(
            blake3::hash(b"caplock.policy_seal_nonce.v1").as_bytes(),
            nonce.as_bytes(),
        )
        .as_bytes();

        let mut seen = self.seen_digests.lock();
        if seen.contains(&id_key) {
            return Err(ProxyError::Crypto(format!(
                "replayed policy reload IntentSeal seal_id `{seal_id}` rejected"
            )));
        }
        if seen.contains(&nonce_key) {
            return Err(ProxyError::Crypto(
                "replayed policy reload IntentSeal nonce rejected".to_string(),
            ));
        }
        if seen.len().saturating_add(2) > MAX_POLICY_REPLAY_ENTRIES {
            return Err(ProxyError::Crypto(
                "policy reload anti-replay table reached capacity (fail-closed)".to_string(),
            ));
        }
        seen.insert(id_key);
        seen.insert(nonce_key);
        Ok(())
    }
}

/// Computes the deterministic `"blake3:<64-lowercase-hex>"` digest of raw `caplock.toml` bytes.
#[must_use]
pub fn compute_policy_digest(raw_toml: &str) -> String {
    format!(
        "blake3:{}",
        hex::encode(blake3::hash(raw_toml.as_bytes()).as_bytes())
    )
}

/// Parses and strictly validates a declarative `caplock.toml` policy document into a
/// [`CompiledPolicy`] without mutating any live proxy state.
///
/// # Errors
/// Returns [`ProxyError::BadRequest`] if the TOML syntax, schema version, unknown fields, URLs,
/// SPIFFE IDs, taint masks, lease thresholds, spend caps, egress CIDRs, Wasm declassifiers, or
/// canary specs fail validation.
pub fn parse_and_compile_policy_toml(raw_toml: &str) -> Result<CompiledPolicy, ProxyError> {
    parse_and_compile_policy_toml_with_base_dir(raw_toml, None)
}

/// Parses and strictly validates a declarative `caplock.toml` policy document, resolving any
/// relative `[[taint.declassifiers]]` `wasm_path` / `caisson_manifest_path` entries against
/// `base_dir` (when provided).
///
/// # Errors
/// Returns [`ProxyError::BadRequest`] or [`ProxyError::ManifestDrift`] / [`ProxyError::Crypto`]
/// if policy compilation or pinned C7 Wasm verification fails.
#[allow(clippy::too_many_lines)]
pub fn parse_and_compile_policy_toml_with_base_dir(
    raw_toml: &str,
    base_dir: Option<&Path>,
) -> Result<CompiledPolicy, ProxyError> {
    let doc: PolicyDocument = toml::from_str(raw_toml)
        .map_err(|e| ProxyError::BadRequest(format!("invalid caplock.toml policy syntax: {e}")))?;

    if doc.schema != POLICY_SCHEMA_V1 {
        return Err(ProxyError::BadRequest(format!(
            "unsupported policy schema `{}`; expected `{POLICY_SCHEMA_V1}`",
            doc.schema
        )));
    }

    if let Some(ref spiffe) = doc.proxy.proxy_spiffe_id {
        let _ = SpiffeId::parse(spiffe).map_err(|e| {
            ProxyError::BadRequest(format!("invalid proxy.proxy_spiffe_id `{spiffe}`: {e}"))
        })?;
    }
    if let Some(bits) = doc.proxy.kill_prefix_bits {
        if !(1..=64).contains(&bits) {
            return Err(ProxyError::BadRequest(format!(
                "proxy.kill_prefix_bits must be in 1..=64, got {bits}"
            )));
        }
    }
    let reload_seal_pubkey = match doc.proxy.reload_seal_pubkey.as_deref() {
        Some(hex_str) => Some(decode_hex_32("proxy.reload_seal_pubkey", hex_str)?),
        None => None,
    };

    let lease_policy = match doc.lease {
        Some(ref l) => Some(
            CapLeasePolicy::new(
                l.tier0_max_stale_ms,
                l.tier1_max_stale_ms,
                l.tier2_max_stale_ms,
            )
            .map_err(|e| ProxyError::BadRequest(format!("invalid [lease] policy: {e}")))?,
        ),
        None => None,
    };

    let mut spend_limit = None;
    let mut model_pricing = BTreeMap::new();
    if let Some(ref sp) = doc.spend {
        if let Some(usd) = sp.default_max_spend_usd {
            let mut limit = SpendLimit::from_usd(usd)?;
            if let Some(reqs) = sp.default_max_requests {
                limit = limit.with_max_requests(reqs);
            }
            if let Some(toks) = sp.default_max_tokens {
                limit = limit.with_max_tokens(toks);
            }
            spend_limit = Some(limit);
        } else if sp.default_max_requests.is_some() || sp.default_max_tokens.is_some() {
            let mut limit = SpendLimit::default();
            if let Some(reqs) = sp.default_max_requests {
                limit = limit.with_max_requests(reqs);
            }
            if let Some(toks) = sp.default_max_tokens {
                limit = limit.with_max_tokens(toks);
            }
            spend_limit = Some(limit);
        }
        for (model, pricing) in &sp.models {
            if model.trim().is_empty() {
                return Err(ProxyError::BadRequest(
                    "spend.models contains an empty model name".to_string(),
                ));
            }
            model_pricing.insert(model.clone(), *pricing);
        }
    }

    let upstream_targets = match doc.upstreams {
        Some(ref up) => {
            if let Some(ref u) = up.mcp_upstream {
                validate_policy_url("upstreams.mcp_upstream", u)?;
            }
            if let Some(ref u) = up.llm_upstream {
                validate_policy_url("upstreams.llm_upstream", u)?;
            }
            if let Some(ref u) = up.api_upstream {
                validate_policy_url("upstreams.api_upstream", u)?;
            }
            for (k, v) in &up.mcp_routes {
                if k.trim().is_empty() {
                    return Err(ProxyError::BadRequest(
                        "upstreams.mcp_routes contains empty key".to_string(),
                    ));
                }
                validate_policy_url("upstreams.mcp_routes", v)?;
            }
            for (k, v) in &up.llm_routes {
                if k.trim().is_empty() {
                    return Err(ProxyError::BadRequest(
                        "upstreams.llm_routes contains empty key".to_string(),
                    ));
                }
                validate_policy_url("upstreams.llm_routes", v)?;
            }
            for entry in &up.forward_allowlist {
                validate_policy_url("upstreams.forward_allowlist", entry)?;
            }
            Some(UpstreamTargets {
                mcp_upstream: up.mcp_upstream.clone(),
                mcp_routes: up.mcp_routes.clone(),
                llm_upstream: up.llm_upstream.clone(),
                llm_routes: up
                    .llm_routes
                    .iter()
                    .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
                    .collect(),
                api_upstream: up.api_upstream.clone(),
                allow_forward_proxy: up.allow_forward_proxy,
                forward_allowlist: up.forward_allowlist.clone(),
            })
        }
        None => None,
    };

    let mut pdp = if doc.taint.include_secure_defaults {
        TaintPdp::with_secure_defaults()
    } else {
        TaintPdp::new()
    };

    for rule in &doc.taint.rules {
        if rule.tool_pattern.trim().is_empty() {
            return Err(ProxyError::BadRequest(
                "taint.rules entry has empty tool_pattern".to_string(),
            ));
        }
        let sink_class = parse_sink_class(&rule.sink_class)?;
        let max_allowed_taint_c = parse_taint_c_mask(&rule.max_allowed_taint_c)?;
        let required_min_integrity = parse_integrity_level(&rule.required_min_integrity)?;
        pdp.register_rule(ProgentRule {
            tool_pattern: rule.tool_pattern.clone(),
            sink_class,
            max_allowed_taint_c,
            required_min_integrity,
            requires_ebdp: rule.requires_ebdp,
            max_calls_per_session: rule.max_calls_per_session,
            max_payload_bytes: rule.max_payload_bytes,
        });
    }

    let mut compiled_c7_declassifiers: BTreeMap<String, Arc<CompiledC7Declassifier>> =
        BTreeMap::new();
    for dec in &doc.taint.declassifiers {
        if dec.id.trim().is_empty() {
            return Err(ProxyError::BadRequest(
                "taint.declassifiers entry has empty id".to_string(),
            ));
        }
        let allowed_input_c_mask = parse_taint_c_mask(&dec.allowed_input_c_mask)?;
        let output_c_mask = parse_taint_c_mask(&dec.output_c_mask)?;
        let mut wasm_blake3 = match dec.wasm_blake3.as_deref() {
            Some(raw) => Some(normalize_blake3_pin(raw).ok_or_else(|| {
                ProxyError::BadRequest(format!(
                    "taint.declassifiers `{}` invalid wasm_blake3 `{raw}`: expected 64-lowercase-hex or `blake3:<64-lowercase-hex>`",
                    dec.id
                ))
            })?),
            None => None,
        };
        let mut caisson_manifest_digest = match dec.caisson_manifest_digest.as_deref() {
            Some(raw) => Some(normalize_blake3_pin(raw).ok_or_else(|| {
                ProxyError::BadRequest(format!(
                    "taint.declassifiers `{}` invalid caisson_manifest_digest `{raw}`: expected 64-lowercase-hex or `blake3:<64-lowercase-hex>`",
                    dec.id
                ))
            })?),
            None => None,
        };
        if dec.max_fuel == Some(0) {
            return Err(ProxyError::BadRequest(format!(
                "taint.declassifiers `{}` max_fuel must be >= 1",
                dec.id
            )));
        }

        // Optional CAISSON C7 signed manifest verification & in-process Wasm loading:
        let mut manifest_max_mem = CAISSON_MAX_DECLASSIFIER_MEMORY_BYTES;
        let mut effective_max_fuel = dec.max_fuel.unwrap_or(CAISSON_MAX_DECLASSIFIER_FUEL);
        if let Some(ref m_path_str) = dec.caisson_manifest_path {
            let pk_hex = dec.caisson_manifest_pubkey.as_deref().ok_or_else(|| {
                ProxyError::BadRequest(format!(
                    "taint.declassifiers `{}` sets caisson_manifest_path without caisson_manifest_pubkey",
                    dec.id
                ))
            })?;
            let pk = decode_hex_32("taint.declassifiers.caisson_manifest_pubkey", pk_hex)?;
            let m_bytes = read_bounded_policy_asset(base_dir, m_path_str, 256 * 1024, "manifest")?;
            let manifest: CaissonDeclassifierManifestV1 = serde_json::from_slice(&m_bytes)
                .map_err(|e| {
                    ProxyError::BadRequest(format!(
                        "invalid CaissonDeclassifierManifestV1 JSON in `{m_path_str}`: {e}"
                    ))
                })?;
            let verified = verify_caisson_declassifier_manifest(&manifest, &pk)?;
            if verified.manifest.declassifier_id != dec.id {
                return Err(ProxyError::BadRequest(format!(
                    "manifest declassifier_id `{}` does not match policy id `{}`",
                    verified.manifest.declassifier_id, dec.id
                )));
            }
            if let Some(ref pinned_wasm) = wasm_blake3 {
                if pinned_wasm != &verified.manifest.wasm_blake3 {
                    return Err(ProxyError::ManifestDrift {
                        server_uri: verified.manifest.pin_uri.clone(),
                        expected: verified.manifest.wasm_blake3.clone(),
                        observed: pinned_wasm.clone(),
                    });
                }
            } else {
                wasm_blake3 = Some(verified.manifest.wasm_blake3.clone());
            }
            if let Some(ref pinned_md) = caisson_manifest_digest {
                if pinned_md != &verified.manifest_digest {
                    return Err(ProxyError::ManifestDrift {
                        server_uri: verified.manifest.pin_uri.clone(),
                        expected: verified.manifest_digest.clone(),
                        observed: pinned_md.clone(),
                    });
                }
            } else {
                caisson_manifest_digest = Some(verified.manifest_digest.clone());
            }
            manifest_max_mem = verified.manifest.max_memory_bytes;
            effective_max_fuel = effective_max_fuel.min(verified.manifest.max_fuel);
        } else if dec.caisson_manifest_pubkey.is_some() {
            return Err(ProxyError::BadRequest(format!(
                "taint.declassifiers `{}` sets caisson_manifest_pubkey without caisson_manifest_path",
                dec.id
            )));
        }

        if let Some(ref w_path_str) = dec.wasm_path {
            let wasm_bytes = read_bounded_policy_asset(
                base_dir,
                w_path_str,
                CAISSON_MAX_DECLASSIFIER_WASM_BYTES,
                "C7 wasm binary",
            )?;
            let compiled_wasm = CompiledC7Declassifier::compile(
                dec.id.clone(),
                &wasm_bytes,
                wasm_blake3.as_deref(),
                dec.max_output_bytes,
                manifest_max_mem,
                effective_max_fuel,
            )?;
            if wasm_blake3.is_none() {
                wasm_blake3 = Some(compiled_wasm.wasm_blake3().to_string());
            }
            compiled_c7_declassifiers.insert(dec.id.clone(), Arc::new(compiled_wasm));
        }

        let rule = DeclassifierRule {
            id: dec.id.clone(),
            allowed_input_c_mask,
            output_c_mask,
            endorses_untrusted_integrity: dec.endorses_untrusted_integrity,
            max_calls_per_session: dec.max_calls_per_session,
            max_output_bytes: dec.max_output_bytes,
            requires_intent_seal: dec.requires_intent_seal,
            wasm_blake3,
            caisson_manifest_digest,
            max_fuel: dec.max_fuel,
        };
        rule.validate_caisson_pins().map_err(|e| {
            ProxyError::BadRequest(format!(
                "taint.declassifiers `{}` invalid CAISSON pin: {e}",
                dec.id
            ))
        })?;
        pdp.register_declassifier(rule);
    }

    let mut canaries = Vec::with_capacity(doc.cheat.canaries.len());
    for c in &doc.cheat.canaries {
        if c.label.trim().is_empty() {
            return Err(ProxyError::BadRequest(
                "cheat.canaries entry has empty label".to_string(),
            ));
        }
        if !(1..=64).contains(&c.revoke_prefix_bit_len) {
            return Err(ProxyError::BadRequest(format!(
                "cheat.canaries `{}` revoke_prefix_bit_len must be in 1..=64, got {}",
                c.label, c.revoke_prefix_bit_len
            )));
        }
        let kind = parse_canary_kind(&c.kind)?;
        let bound_epoch_prefix = parse_epoch_prefix_hex(&c.bound_epoch_prefix).map_err(|e| {
            ProxyError::BadRequest(format!(
                "invalid cheat.canaries `{}` bound_epoch_prefix `{}`: {e}",
                c.label, c.bound_epoch_prefix
            ))
        })?;
        canaries.push(CompiledPolicyCanary {
            label: c.label.clone(),
            kind,
            tenant_id: c.tenant_id,
            bound_epoch_prefix,
            revoke_prefix_bit_len: c.revoke_prefix_bit_len,
        });
    }

    let egress_policy = match doc.egress {
        Some(ref eg) => Some(compile_egress_section(eg)?),
        None => None,
    };

    let velocity_policy = match doc.velocity {
        Some(ref v) => Some(compile_velocity_section(v)?),
        None => None,
    };

    let gossip_policy = match doc.gossip {
        Some(ref g) => Some(compile_gossip_section(g)?),
        None => None,
    };

    Ok(CompiledPolicy {
        raw_digest: compute_policy_digest(raw_toml),
        mode: doc.proxy.mode,
        proxy_spiffe_id: doc.proxy.proxy_spiffe_id,
        tenant_id: doc.proxy.tenant_id,
        kill_prefix_bits: doc.proxy.kill_prefix_bits,
        canonicalize_llm_tool_ipc: doc.proxy.canonicalize_llm_tool_ipc,
        require_signed_reload: doc.proxy.require_signed_reload,
        reload_relying_party_origin: doc.proxy.reload_relying_party_origin,
        reload_seal_pubkey,
        fail_closed_on_receipt_error: doc.proxy.fail_closed_on_receipt_error,
        egress_policy,
        lease_policy,
        spend_limit,
        model_pricing,
        upstream_targets,
        taint_pdp: pdp,
        compiled_c7_declassifiers,
        custom_rules_count: doc.taint.rules.len(),
        custom_declassifiers_count: doc.taint.declassifiers.len(),
        canaries,
        velocity_policy,
        gossip_policy,
    })
}

fn read_bounded_policy_asset(
    base_dir: Option<&Path>,
    raw_path: &str,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>, ProxyError> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(ProxyError::BadRequest(format!(
            "invalid {label} path `{raw_path}`"
        )));
    }
    let candidate = Path::new(trimmed);
    let resolved = if candidate.is_relative() {
        match base_dir {
            Some(dir) => dir.join(candidate),
            None => candidate.to_path_buf(),
        }
    } else {
        candidate.to_path_buf()
    };
    let lstat = std::fs::symlink_metadata(&resolved).map_err(|e| {
        ProxyError::BadRequest(format!(
            "failed inspecting {label} `{}`: {e}",
            resolved.display()
        ))
    })?;
    if !lstat.file_type().is_file() {
        return Err(ProxyError::BadRequest(format!(
            "{label} `{}` must be a regular file (symlinks/directories rejected)",
            resolved.display()
        )));
    }
    if usize::try_from(lstat.len()).unwrap_or(usize::MAX) > max_bytes {
        return Err(ProxyError::BadRequest(format!(
            "{label} `{}` exceeds {max_bytes}-byte limit",
            resolved.display()
        )));
    }
    let data = std::fs::read(&resolved).map_err(|e| {
        ProxyError::BadRequest(format!(
            "failed reading {label} `{}`: {e}",
            resolved.display()
        ))
    })?;
    if data.len() > max_bytes {
        return Err(ProxyError::BadRequest(format!(
            "{label} `{}` exceeded {max_bytes}-byte limit during read",
            resolved.display()
        )));
    }
    Ok(data)
}

fn compile_egress_section(eg: &PolicyEgressSection) -> Result<EgressPolicy, ProxyError> {
    let (block_imds_ipv4, extra_imds_ipv4_cidrs) = match &eg.block_imds_ipv4 {
        PolicyImdsBlockSpec::Enabled(flag) => (*flag, Vec::new()),
        PolicyImdsBlockSpec::Cidrs(list) => {
            let mut cidrs = Vec::with_capacity(list.len());
            for item in list {
                cidrs.push(Ipv4Cidr::parse(item)?);
            }
            (true, cidrs)
        }
    };
    let (block_imds_ipv6, extra_imds_ipv6_cidrs) = match &eg.block_imds_ipv6 {
        PolicyImdsBlockSpec::Enabled(flag) => (*flag, Vec::new()),
        PolicyImdsBlockSpec::Cidrs(list) => {
            let mut cidrs = Vec::with_capacity(list.len());
            for item in list {
                cidrs.push(Ipv6Cidr::parse(item)?);
            }
            (true, cidrs)
        }
    };

    let mut allow_domains = Vec::with_capacity(eg.allow_domains.len());
    let temp_policy = EgressPolicy {
        mode: eg.mode,
        explicit_egress_section: true,
        block_imds_ipv4,
        extra_imds_ipv4_cidrs: extra_imds_ipv4_cidrs.clone(),
        block_imds_ipv6,
        extra_imds_ipv6_cidrs: extra_imds_ipv6_cidrs.clone(),
        block_private_rfc1918_from_agents: eg.block_private_rfc1918_from_agents,
        allow_domains: Vec::new(),
    };
    for domain in &eg.allow_domains {
        let trimmed = domain.trim();
        if trimmed.is_empty()
            || trimmed
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
            || trimmed.contains('/')
            || trimmed.contains('@')
        {
            return Err(ProxyError::BadRequest(format!(
                "invalid host/domain `{domain}` in `egress.allow_domains`"
            )));
        }
        if is_cloud_imds_host(trimmed, &temp_policy) {
            return Err(ProxyError::BadRequest(format!(
                "Cloud IMDS host `{domain}` is forbidden in `egress.allow_domains`"
            )));
        }
        allow_domains.push(trimmed.to_string());
    }

    Ok(EgressPolicy {
        mode: eg.mode,
        explicit_egress_section: true,
        block_imds_ipv4,
        extra_imds_ipv4_cidrs,
        block_imds_ipv6,
        extra_imds_ipv6_cidrs,
        block_private_rfc1918_from_agents: eg.block_private_rfc1918_from_agents,
        allow_domains,
    })
}

fn compile_velocity_section(v: &PolicyVelocitySection) -> Result<VelocityPolicy, ProxyError> {
    let check_pos_u64 = |field: &str, val: Option<u64>| -> Result<Option<u64>, ProxyError> {
        if val == Some(0) {
            return Err(ProxyError::BadRequest(format!(
                "velocity.{field} must be >= 1"
            )));
        }
        Ok(val)
    };

    let agent_max_requests_per_sec =
        check_pos_u64("agent_max_requests_per_sec", v.agent_max_requests_per_sec)?;
    let agent_burst_requests = check_pos_u64("agent_burst_requests", v.agent_burst_requests)?;
    let tenant_max_requests_per_sec =
        check_pos_u64("tenant_max_requests_per_sec", v.tenant_max_requests_per_sec)?;
    let tenant_burst_requests = check_pos_u64("tenant_burst_requests", v.tenant_burst_requests)?;

    let agent_max_spend_microusd_per_sec = resolve_velocity_spend_field(
        "agent_max_spend_usd_per_sec",
        v.agent_max_spend_usd_per_sec,
        "agent_max_spend_microusd_per_sec",
        v.agent_max_spend_microusd_per_sec,
    )?;
    let agent_burst_spend_microusd = resolve_velocity_spend_field(
        "agent_burst_spend_usd",
        v.agent_burst_spend_usd,
        "agent_burst_spend_microusd",
        v.agent_burst_spend_microusd,
    )?;
    let tenant_max_spend_microusd_per_sec = resolve_velocity_spend_field(
        "tenant_max_spend_usd_per_sec",
        v.tenant_max_spend_usd_per_sec,
        "tenant_max_spend_microusd_per_sec",
        v.tenant_max_spend_microusd_per_sec,
    )?;
    let tenant_burst_spend_microusd = resolve_velocity_spend_field(
        "tenant_burst_spend_usd",
        v.tenant_burst_spend_usd,
        "tenant_burst_spend_microusd",
        v.tenant_burst_spend_microusd,
    )?;

    let policy = VelocityPolicy {
        enabled: v.enabled,
        agent_max_requests_per_sec,
        agent_burst_requests,
        agent_max_spend_microusd_per_sec,
        agent_burst_spend_microusd,
        tenant_max_requests_per_sec,
        tenant_burst_requests,
        tenant_max_spend_microusd_per_sec,
        tenant_burst_spend_microusd,
    };
    policy.validate()?;
    Ok(policy)
}

#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss
)]
fn resolve_velocity_spend_field(
    usd_field: &str,
    usd_val: Option<f64>,
    micro_field: &str,
    micro_val: Option<u64>,
) -> Result<Option<u64>, ProxyError> {
    match (usd_val, micro_val) {
        (Some(_), Some(_)) => Err(ProxyError::BadRequest(format!(
            "velocity.{usd_field} and velocity.{micro_field} are mutually exclusive"
        ))),
        (Some(usd), None) => {
            if !usd.is_finite() || usd <= 0.0 {
                return Err(ProxyError::BadRequest(format!(
                    "velocity.{usd_field} must be finite and strictly positive"
                )));
            }
            let scaled = (usd * 1_000_000.0).round();
            if !scaled.is_finite() || scaled < 1.0 || scaled >= (u64::MAX as f64) {
                return Err(ProxyError::BadRequest(format!(
                    "velocity.{usd_field} out of valid micro-USD range"
                )));
            }
            Ok(Some(scaled as u64))
        }
        (None, Some(micro)) => {
            if micro == 0 {
                return Err(ProxyError::BadRequest(format!(
                    "velocity.{micro_field} must be >= 1"
                )));
            }
            Ok(Some(micro))
        }
        (None, None) => Ok(None),
    }
}

fn compile_gossip_section(g: &PolicyGossipSection) -> Result<CompiledGossipPolicy, ProxyError> {
    let mut trusted_peer_pubkeys = Vec::with_capacity(g.trusted_peer_pubkeys.len());
    for hex_key in &g.trusted_peer_pubkeys {
        let bytes = decode_hex_32("gossip.trusted_peer_pubkeys", hex_key)?;
        if !caplock_token::is_canonical_non_small_order_ed25519_key(&bytes) {
            return Err(ProxyError::BadRequest(
                "non-canonical or small-order Ed25519 key rejected in gossip.trusted_peer_pubkeys"
                    .to_string(),
            ));
        }
        let vk = VerifyingKey::from_bytes(&bytes).map_err(|e| {
            ProxyError::BadRequest(format!(
                "invalid Ed25519 key in gossip.trusted_peer_pubkeys: {e}"
            ))
        })?;
        if vk.is_weak() {
            return Err(ProxyError::BadRequest(
                "small-order/weak Ed25519 key rejected in gossip.trusted_peer_pubkeys".to_string(),
            ));
        }
        trusted_peer_pubkeys.push(bytes);
    }

    let mut peer_urls = Vec::with_capacity(g.peer_urls.len());
    for url in &g.peer_urls {
        validate_policy_url("gossip.peer_urls", url)?;
        peer_urls.push(url.trim().to_string());
    }

    Ok(CompiledGossipPolicy {
        enable_sync_endpoints: g.enable_sync_endpoints,
        trusted_peer_pubkeys,
        peer_urls,
    })
}

/// Strictly verifies an `IntentSeal/v1` (`CAPLOCK_POLICY_UPDATE`) authorizing a `caplock.toml`
/// policy update against `seal_pubkey`, `expected_proxy_spiffe_id`, optional relying party origin,
/// and the exact `blake3:<64-hex>` digest of `raw_toml`.
///
/// # Errors
/// Returns [`ProxyError::Crypto`] if signature, action type, resource URI, or digest verification fails.
pub fn verify_policy_intent_seal(
    raw_toml: &str,
    seal: &IntentSealV1,
    seal_pubkey: &[u8; 32],
    expected_proxy_spiffe_id: &str,
    expected_relying_party_origin: Option<&str>,
    now_unix_sec: Option<u64>,
) -> Result<VerifiedSeal, ProxyError> {
    let mut resolver = StaticKeyResolver::new();
    resolver.set_default_frost_group_key(*seal_pubkey);
    for signer in &seal.quorum.signers {
        resolver.insert_signer(signer.clone(), *seal_pubkey);
    }

    let verified = verify_intent_seal_with_origin(
        seal,
        &resolver,
        now_unix_sec,
        DEFAULT_MAX_CLOCK_SKEW_SECS,
        expected_relying_party_origin,
    )
    .map_err(|e| ProxyError::Crypto(format!("policy IntentSeal/v1 verification failed: {e}")))?;

    if verified.action_type != ActionType::CaplockPolicyUpdate {
        return Err(ProxyError::Crypto(format!(
            "policy IntentSeal action_type must be CAPLOCK_POLICY_UPDATE, got {:?}",
            verified.action_type
        )));
    }

    if seal.target.resource_uri != expected_proxy_spiffe_id {
        return Err(ProxyError::Crypto(format!(
            "policy IntentSeal resource_uri `{}` does not match proxy SPIFFE ID `{expected_proxy_spiffe_id}`",
            seal.target.resource_uri
        )));
    }

    let expected_digest = compute_policy_digest(raw_toml);
    let actual_digest = seal.target.target_commit_sha.as_deref().unwrap_or_default();
    if actual_digest != expected_digest {
        return Err(ProxyError::Crypto(format!(
            "policy IntentSeal target_commit_sha `{actual_digest}` does not match policy digest `{expected_digest}`"
        )));
    }

    Ok(verified)
}

fn validate_policy_url(field: &str, raw: &str) -> Result<(), ProxyError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        || trimmed.contains('\\')
        || trimmed.contains('#')
    {
        return Err(ProxyError::BadRequest(format!(
            "invalid URL in `{field}`: `{raw}`"
        )));
    }
    let parsed = reqwest::Url::parse(trimmed).map_err(|e| {
        ProxyError::BadRequest(format!("malformed URL in `{field}` (`{raw}`): {e}"))
    })?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.cannot_be_a_base() {
        return Err(ProxyError::BadRequest(format!(
            "URL in `{field}` must use http:// or https:// scheme"
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ProxyError::BadRequest(format!(
            "URL in `{field}` must not contain embedded credentials"
        )));
    }
    let Some(host) = parsed.host_str().filter(|h| !h.is_empty()) else {
        return Err(ProxyError::BadRequest(format!(
            "URL in `{field}` is missing host"
        )));
    };
    if is_cloud_imds_host(host, &EgressPolicy::default()) {
        return Err(ProxyError::BadRequest(format!(
            "URL in `{field}` targets forbidden Cloud IMDS / link-local metadata address `{host}`"
        )));
    }
    Ok(())
}

fn decode_hex_32(field: &str, hex_str: &str) -> Result<[u8; 32], ProxyError> {
    let trimmed = hex_str.trim();
    let mut out = [0_u8; 32];
    hex::decode_to_slice(trimmed, &mut out)
        .map_err(|e| ProxyError::BadRequest(format!("invalid 64-hex key in `{field}`: {e}")))?;
    Ok(out)
}

fn parse_sink_class(raw: &str) -> Result<SinkClass, ProxyError> {
    match raw.trim() {
        "Tier0Critical" | "TIER_0_CRITICAL" | "tier0_critical" => Ok(SinkClass::Tier0Critical),
        "ExternalEgress" | "EXTERNAL_EGRESS" | "external_egress" => Ok(SinkClass::ExternalEgress),
        "ReadOnlyInternal" | "READ_ONLY_INTERNAL" | "read_only_internal" => {
            Ok(SinkClass::ReadOnlyInternal)
        }
        "MutatingInternal" | "MUTATING_INTERNAL" | "mutating_internal" => {
            Ok(SinkClass::MutatingInternal)
        }
        "SecretStore" | "SECRET_STORE" | "secret_store" => Ok(SinkClass::SecretStore),
        other => Err(ProxyError::BadRequest(format!(
            "unknown taint sink_class `{other}`"
        ))),
    }
}

fn parse_integrity_level(raw: &str) -> Result<IntegrityLevel, ProxyError> {
    match raw.trim() {
        "Root" | "ROOT" | "root" => Ok(IntegrityLevel::Root),
        "Signed" | "SIGNED" | "signed" => Ok(IntegrityLevel::Signed),
        "InternalDb" | "INTERNAL_DB" | "internal_db" => Ok(IntegrityLevel::InternalDb),
        "Untrusted" | "UNTRUSTED" | "untrusted" => Ok(IntegrityLevel::Untrusted),
        other => Err(ProxyError::BadRequest(format!(
            "unknown integrity level `{other}`"
        ))),
    }
}

fn parse_canary_kind(raw: &str) -> Result<CanaryKind, ProxyError> {
    match raw.trim() {
        "AwsAccessKey" | "aws_access_key" => Ok(CanaryKind::AwsAccessKey),
        "BearerApiToken" | "bearer_api_token" => Ok(CanaryKind::BearerApiToken),
        "McpDormantParam" | "mcp_dormant_param" => Ok(CanaryKind::McpDormantParam),
        "DbRecordCanary" | "db_record_canary" => Ok(CanaryKind::DbRecordCanary),
        other => Err(ProxyError::BadRequest(format!(
            "unknown CHeaT canary kind `{other}`"
        ))),
    }
}

fn parse_taint_c_mask(raw: &str) -> Result<u32, ProxyError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("CLEAN") {
        return Ok(TAINT_C_CLEAN);
    }
    if let Some(hex_str) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        return u32::from_str_radix(hex_str, 16)
            .map_err(|e| ProxyError::BadRequest(format!("invalid hex taint_c `{raw}`: {e}")));
    }
    if let Ok(num) = trimmed.parse::<u32>() {
        return Ok(num);
    }
    let mut mask = TAINT_C_CLEAN;
    for part in trimmed.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        match part.to_ascii_uppercase().as_str() {
            "CLEAN" => {}
            "PII" => mask |= TAINT_C_PII,
            "IAM_CREDS" | "IAM" => mask |= TAINT_C_IAM_CREDS,
            "KMS_KEYS" | "KMS" => mask |= TAINT_C_KMS_KEYS,
            "PROD_DB" => mask |= TAINT_C_PROD_DB,
            "SSH_KEYS" | "SSH" => mask |= TAINT_C_SSH_KEYS,
            "FIN_LEDGER" | "FIN" | "FINANCE" => mask |= TAINT_C_FIN_LEDGER,
            "PROPRIETARY_SRC" | "SOURCE" | "SOURCE_IP" => mask |= TAINT_C_PROPRIETARY_SRC,
            "HEALTH_PHI" | "PHI" => mask |= TAINT_C_HEALTH_PHI,
            other => {
                return Err(ProxyError::BadRequest(format!(
                    "unknown confidentiality taint compartment `{other}`"
                )));
            }
        }
    }
    Ok(mask)
}

#[cfg(test)]
mod tests {
    use super::*;
    use intentseal_verify::{
        compute_constraint_digest, ed25519_verifying_key_from_seed, sign_ed25519_single,
        ActionTier, Constraints, Quorum, QuorumScheme, Requester, Target, INTENTSEAL_SCHEMA_V1,
    };

    const SAMPLE_TOML: &str = r#"
schema = "caplock.policy/v1"

[proxy]
mode = "enforce"
proxy_spiffe_id = "spiffe://acme.prod/ns/sec/sa/caplock-proxy"
tenant_id = 42
kill_prefix_bits = 48
canonicalize_llm_tool_ipc = true
require_signed_reload = true

[lease]
tier0_max_stale_ms = 2000
tier1_max_stale_ms = 10000
tier2_max_stale_ms = 60000

[spend]
default_max_spend_usd = 12.5
default_max_requests = 200

[spend.models."gpt-5"]
input_microusd_per_1k = 5000
output_microusd_per_1k = 15000

[upstreams]
mcp_upstream = "http://127.0.0.1:9001"
llm_upstream = "https://api.openai.com"
api_upstream = "http://127.0.0.1:9002"
allow_forward_proxy = true
forward_allowlist = ["http://127.0.0.1:9002"]

[[taint.rules]]
tool_pattern = "shell:*"
sink_class = "Tier0Critical"
max_allowed_taint_c = "0x00000000"
required_min_integrity = "Root"
requires_ebdp = true
max_calls_per_session = 10
max_payload_bytes = 4096

[[taint.declassifiers]]
id = "jcs-enum-classifier-v1"
allowed_input_c_mask = "0x00000000"
output_c_mask = "0x00000000"
endorses_untrusted_integrity = true
max_calls_per_session = 5
max_output_bytes = 256
requires_intent_seal = false

[[cheat.canaries]]
label = "mcp-dormant-aws-key"
kind = "AwsAccessKey"
tenant_id = 42
bound_epoch_prefix = "002a000000000000"
revoke_prefix_bit_len = 48
"#;

    #[test]
    fn policy_toml_compiles_and_verifies_signed_intent_seal() {
        let compiled = parse_and_compile_policy_toml(SAMPLE_TOML).expect("compile policy");
        assert_eq!(compiled.mode, Some(ProxyMode::Enforce));
        assert_eq!(compiled.tenant_id, Some(42));
        assert_eq!(compiled.custom_rules_count, 1);
        assert_eq!(compiled.custom_declassifiers_count, 1);
        assert_eq!(compiled.canaries.len(), 1);
        assert_eq!(compiled.canaries[0].kind, CanaryKind::AwsAccessKey);

        let seed = [0x42_u8; 32];
        let pk = ed25519_verifying_key_from_seed(&seed);
        let constraints = Constraints {
            delta_summary_wysiwys: "Update caplock.toml policy".to_string(),
            allowed_tools: vec![],
            forbidden_sinks: vec![],
            max_delegation_depth: 1,
            max_spend_usd: 12.5,
            max_external_calls: 200,
            ttl_sec: 3600,
        };
        let mut seal = IntentSealV1 {
            schema: INTENTSEAL_SCHEMA_V1.to_string(),
            seal_id: "0194b8f2-7c41-7e20-9a11-4d3e8f2a9099".to_string(),
            action_tier: ActionTier::Tier0SingleOob,
            action_type: ActionType::CaplockPolicyUpdate,
            requester: Requester {
                sub: "did:caplock:acme:sec-lead".to_string(),
                device_attestation: "oob-ios-secure-enclave:9f3a88c1e0b24d77".to_string(),
            },
            target: Target {
                relying_party_origin: "https://caplock-pdp.acme.internal".to_string(),
                resource_uri: "spiffe://acme.prod/ns/sec/sa/caplock-proxy".to_string(),
                repo_uri: None,
                base_anchor_sha: None,
                target_commit_sha: Some(compiled.raw_digest.clone()),
                build_trust_bundle_digest: None,
                constraint_digest: compute_constraint_digest(&constraints).expect("digest"),
            },
            constraints,
            behavioral_deltas: vec![],
            quorum: Quorum {
                scheme: QuorumScheme::Ed25519Single,
                threshold_m: 1,
                participants_n: 1,
                signers: vec!["did:caplock:acme:sec-lead".to_string()],
                oob_verified: true,
            },
            nonce: "base64url:paWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaU".to_string(),
            iat: 1_798_234_800,
            exp: 1_798_235_400,
            sig: String::new(),
            rekor_log_index: None,
        };
        sign_ed25519_single(&mut seal, &seed).expect("sign");

        let verified = verify_policy_intent_seal(
            SAMPLE_TOML,
            &seal,
            &pk,
            "spiffe://acme.prod/ns/sec/sa/caplock-proxy",
            Some("https://caplock-pdp.acme.internal"),
            Some(1_798_234_850),
        )
        .expect("verify policy seal");
        assert_eq!(verified.action_type, ActionType::CaplockPolicyUpdate);

        // Tampered TOML fails digest check
        let tampered = format!("{SAMPLE_TOML}\n# tampered\n");
        assert!(verify_policy_intent_seal(
            &tampered,
            &seal,
            &pk,
            "spiffe://acme.prod/ns/sec/sa/caplock-proxy",
            Some("https://caplock-pdp.acme.internal"),
            Some(1_798_234_850),
        )
        .is_err());

        // Replay guard rejects second use of same seal_id / nonce atomically without leaking id_key
        let guard = PolicySealReplayGuard::new();
        guard
            .check_and_consume(&seal.seal_id, &seal.nonce)
            .expect("first consume");
        assert!(guard.check_and_consume(&seal.seal_id, &seal.nonce).is_err());

        // Replayed nonce with a fresh seal_id MUST fail without leaking the fresh seal_id
        assert!(guard
            .check_and_consume("fresh-seal-id", &seal.nonce)
            .is_err());
        guard
            .check_and_consume("fresh-seal-id", "base64url:fresh_nonce_0000000000000000")
            .expect("fresh seal_id was not leaked by prior rejected nonce");

        // InternalDb integrity level parses cleanly
        assert_eq!(
            parse_integrity_level("InternalDb").expect("InternalDb"),
            IntegrityLevel::InternalDb
        );
        assert_eq!(
            parse_integrity_level("INTERNAL_DB").expect("INTERNAL_DB"),
            IntegrityLevel::InternalDb
        );
        assert_eq!(
            parse_integrity_level("internal_db").expect("internal_db"),
            IntegrityLevel::InternalDb
        );
    }

    #[test]
    fn policy_toml_v03_velocity_and_gossip_sections_compile_and_preserve_v02_compat() {
        // v0.2.0 policy without [velocity] or [gossip] continues compiling cleanly
        let v02 = parse_and_compile_policy_toml(SAMPLE_TOML).expect("v0.2 compat");
        assert!(v02.velocity_policy.is_none());
        assert!(v02.gossip_policy.is_none());

        let peer_pk_hex = hex::encode(ed25519_verifying_key_from_seed(&[0x71_u8; 32]));
        let v03_toml = format!(
            r#"
schema = "caplock.policy/v1"

[velocity]
enabled = true
agent_max_requests_per_sec = 25
agent_burst_requests = 50
agent_max_spend_usd_per_sec = 0.25
agent_burst_spend_usd = 1.5
tenant_max_requests_per_sec = 200
tenant_burst_requests = 400
tenant_max_spend_microusd_per_sec = 5000000
tenant_burst_spend_microusd = 20000000

[gossip]
enable_sync_endpoints = true
trusted_peer_pubkeys = ["{peer_pk_hex}"]
peer_urls = ["https://caplock-peer-a.internal:9091", "http://127.0.0.1:9092"]
"#
        );

        let compiled = parse_and_compile_policy_toml(&v03_toml).expect("compile v0.3 toml");
        let vp = compiled.velocity_policy.expect("velocity policy");
        assert!(vp.enabled);
        assert_eq!(vp.agent_max_requests_per_sec, Some(25));
        assert_eq!(vp.agent_burst_requests, Some(50));
        assert_eq!(vp.agent_max_spend_microusd_per_sec, Some(250_000));
        assert_eq!(vp.agent_burst_spend_microusd, Some(1_500_000));
        assert_eq!(vp.tenant_max_requests_per_sec, Some(200));
        assert_eq!(vp.tenant_burst_requests, Some(400));
        assert_eq!(vp.tenant_max_spend_microusd_per_sec, Some(5_000_000));
        assert_eq!(vp.tenant_burst_spend_microusd, Some(20_000_000));

        let gp = compiled.gossip_policy.expect("gossip policy");
        assert_eq!(gp.enable_sync_endpoints, Some(true));
        assert_eq!(gp.trusted_peer_pubkeys.len(), 1);
        assert_eq!(
            gp.trusted_peer_pubkeys[0],
            ed25519_verifying_key_from_seed(&[0x71_u8; 32])
        );
        assert_eq!(
            gp.peer_urls,
            vec![
                "https://caplock-peer-a.internal:9091".to_string(),
                "http://127.0.0.1:9092".to_string()
            ]
        );
    }

    #[test]
    fn policy_toml_v03_velocity_and_gossip_reject_invalid_configs_fail_closed() {
        let invalid_cases = [
            // Zero request limit
            r#"
schema = "caplock.policy/v1"
[velocity]
enabled = true
agent_max_requests_per_sec = 0
"#,
            // Negative USD spend velocity
            r#"
schema = "caplock.policy/v1"
[velocity]
enabled = true
agent_max_spend_usd_per_sec = -0.5
"#,
            // Zero USD spend velocity
            r#"
schema = "caplock.policy/v1"
[velocity]
enabled = true
tenant_burst_spend_usd = 0.0
"#,
            // Non-finite NaN USD
            r#"
schema = "caplock.policy/v1"
[velocity]
enabled = true
agent_burst_spend_usd = nan
"#,
            // Infinite USD
            r#"
schema = "caplock.policy/v1"
[velocity]
enabled = true
tenant_max_spend_usd_per_sec = inf
"#,
            // Mutually exclusive USD & microUSD fields
            r#"
schema = "caplock.policy/v1"
[velocity]
enabled = true
agent_max_spend_usd_per_sec = 1.0
agent_max_spend_microusd_per_sec = 1000000
"#,
            // Invalid hex pubkey in [gossip]
            r#"
schema = "caplock.policy/v1"
[gossip]
trusted_peer_pubkeys = ["not-hex"]
"#,
            // Weak/small-order Ed25519 pubkey (all-zero point) in [gossip]
            r#"
schema = "caplock.policy/v1"
[gossip]
trusted_peer_pubkeys = ["0000000000000000000000000000000000000000000000000000000000000000"]
"#,
            // Non-canonical y = p + 3 (valid non-weak curve point, y >= 2^255 - 19) in [gossip]
            r#"
schema = "caplock.policy/v1"
[gossip]
trusted_peer_pubkeys = ["f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"]
"#,
            // Non-http scheme in gossip peer_urls
            r#"
schema = "caplock.policy/v1"
[gossip]
peer_urls = ["file:///etc/passwd"]
"#,
            // Embedded credentials in gossip peer_urls
            r#"
schema = "caplock.policy/v1"
[gossip]
peer_urls = ["https://user:pass@peer.internal:9091"]
"#,
        ];

        for (idx, bad) in invalid_cases.iter().enumerate() {
            assert!(
                parse_and_compile_policy_toml(bad).is_err(),
                "invalid v0.3 policy case #{idx} must fail closed"
            );
        }
    }

    #[test]
    fn policy_toml_v04_caisson_declassifier_pins_and_v03_backward_compat() {
        // Legacy v0.3 policy without CAISSON declassifier pin fields compiles cleanly with None pins
        let v03 = parse_and_compile_policy_toml(SAMPLE_TOML).expect("v0.3 compat");
        let legacy_rule = v03
            .taint_pdp
            .declassifier_rule("jcs-enum-classifier-v1")
            .expect("legacy rule");
        assert_eq!(legacy_rule.wasm_blake3, None);
        assert_eq!(legacy_rule.caisson_manifest_digest, None);
        assert_eq!(legacy_rule.max_fuel, None);

        // v0.4 policy with canonical blake3:<64-hex> AND bare 64-hex normalizes cleanly
        let hex_a = "1111111111111111111111111111111111111111111111111111111111111111";
        let hex_b = "2222222222222222222222222222222222222222222222222222222222222222";
        let v04_toml = format!(
            r#"
schema = "caplock.policy/v1"

[[taint.declassifiers]]
id = "caisson-c7-prefixed"
allowed_input_c_mask = "0x00000000"
output_c_mask = "0x00000000"
endorses_untrusted_integrity = true
max_calls_per_session = 10
max_output_bytes = 256
requires_intent_seal = false
wasm_blake3 = "blake3:{hex_a}"
caisson_manifest_digest = "blake3:{hex_b}"
max_fuel = 50000

[[taint.declassifiers]]
id = "caisson-c7-bare-hex"
allowed_input_c_mask = "0x00000000"
output_c_mask = "0x00000000"
endorses_untrusted_integrity = true
max_calls_per_session = 5
max_output_bytes = 128
requires_intent_seal = false
wasm_blake3 = "{hex_a}"
caisson_manifest_digest = "{hex_b}"
max_fuel = 25000
"#
        );
        let compiled = parse_and_compile_policy_toml(&v04_toml).expect("v0.4 policy compiles");
        assert_eq!(compiled.custom_declassifiers_count, 2);
        let r1 = compiled
            .taint_pdp
            .declassifier_rule("caisson-c7-prefixed")
            .expect("r1");
        assert_eq!(
            r1.wasm_blake3.as_deref(),
            Some(format!("blake3:{hex_a}").as_str())
        );
        assert_eq!(
            r1.caisson_manifest_digest.as_deref(),
            Some(format!("blake3:{hex_b}").as_str())
        );
        assert_eq!(r1.max_fuel, Some(50_000));
        let r2 = compiled
            .taint_pdp
            .declassifier_rule("caisson-c7-bare-hex")
            .expect("r2");
        assert_eq!(
            r2.wasm_blake3.as_deref(),
            Some(format!("blake3:{hex_a}").as_str())
        );
        assert_eq!(
            r2.caisson_manifest_digest.as_deref(),
            Some(format!("blake3:{hex_b}").as_str())
        );
        assert_eq!(r2.max_fuel, Some(25_000));

        // Invalid CAISSON pin cases MUST fail closed
        let invalid_cases = [
            // Bad wasm_blake3 length
            r#"
schema = "caplock.policy/v1"
[[taint.declassifiers]]
id = "bad-1"
wasm_blake3 = "blake3:deadbeef"
"#,
            // Uppercase wasm_blake3 rejected
            r#"
schema = "caplock.policy/v1"
[[taint.declassifiers]]
id = "bad-2"
wasm_blake3 = "blake3:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
"#,
            // Wrong algorithm prefix
            r#"
schema = "caplock.policy/v1"
[[taint.declassifiers]]
id = "bad-3"
caisson_manifest_digest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
"#,
            // Zero max_fuel rejected
            r#"
schema = "caplock.policy/v1"
[[taint.declassifiers]]
id = "bad-4"
max_fuel = 0
"#,
        ];
        for (idx, bad) in invalid_cases.iter().enumerate() {
            assert!(
                parse_and_compile_policy_toml(bad).is_err(),
                "invalid v0.4 CAISSON declassifier pin case #{idx} must fail closed"
            );
        }
    }
}
