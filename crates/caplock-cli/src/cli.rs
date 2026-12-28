//! Complete `clap` command-line interface definitions for the `caplock` enterprise binary.

use std::net::SocketAddr;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

/// CAPLOCK - Cryptographic Agentic Authority & Information-Flow Control Mesh.
#[derive(Debug, Parser)]
#[command(
    name = "caplock",
    version,
    about = "CAPLOCK - Cross-OS Cryptographic Agentic Authority, FIDES Taint IFC & <50 ms Epoch Revocation Mesh",
    long_about = "Zero kernel drivers · Zero runtime LLMs · Cross-OS pure Rust TCB.\n\
                  Enforces out-of-band FROST IntentSeal/v1 mandates, <0.05 ms Biscuit capability attenuation,\n\
                  single-use EBDP/v1 call-hash permits, FIDES (C,I) dynamic taint IFC, real wasmi C7 declassifiers,\n\
                  DNS-rebinding SSRF defense, keyless LLM spend caps, and <50 ms recursive Epoch-Tree revocation."
)]
pub struct Cli {
    /// Emit structured machine-readable JSON output on stdout.
    #[arg(long, global = true)]
    pub json: bool,

    /// Disable ANSI color styling in terminal output.
    #[arg(long, global = true)]
    pub no_color: bool,

    /// Subcommand to execute.
    #[command(subcommand)]
    pub command: Command,
}

/// Top-level `caplock` subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the live L7 HTTP/MCP/LLM enforcement reverse proxy and UDS KillSignal/v1 listener.
    Wrap(WrapArgs),

    /// Initialize keysets, sign RFC 8785 JCS IntentSeal/v1 envelopes, and verify OOB seals.
    Seal {
        /// `seal` action (`init`, `sign`, or `verify`).
        #[command(subcommand)]
        action: SealCommand,
    },

    /// Mint Hop-0 `CapTokens`, attenuate monotonic child tokens, and verify offline (<0.05 ms).
    Token {
        /// `token` action (`mint`, `attenuate`, or `verify`).
        #[command(subcommand)]
        action: TokenCommand,
    },

    /// Mint and verify single-use execution-bound EBDP/v1 canonical call-hash permits.
    Ebdp {
        /// `ebdp` action (`mint` or `verify`).
        #[command(subcommand)]
        action: EbdpCommand,
    },

    /// Encode or inspect 16-byte X-Caplock-Lineage (LineageTaint/v1) hex and W3C baggage tags.
    Lineage {
        /// `lineage` action (`encode` or `inspect`).
        #[command(subcommand)]
        action: LineageCommand,
    },

    /// Send a signed NDJSON KillSignal/v1 over Unix socket to revoke a live lineage subtree (<50 ms).
    Revoke(RevokeArgs),

    /// Audit live remote MCP endpoints or local MCP config files for 2027 exploit classes.
    #[command(name = "audit-mcp")]
    AuditMcp(AuditMcpArgs),

    /// Run the self-contained live End-to-End 2027 Agentic Defense Demo (all 9 defenses live).
    Demo(DemoArgs),

    /// Run built-in micro-benchmarks and live loopback proxy latency benchmarks (`--json`).
    Bench(BenchArgs),

    /// Generate battle-tested starter `caplock.toml` policies (`ai-agent`, `mcp-host`, `k8s-egress`, `zero-trust-dev`).
    Init(InitArgs),

    /// Run the native zero-dependency stdio JSON-RPC 2.0 MCP server for AI coding agents.
    Mcp(McpArgs),

    /// Generate a zero-JS Dark/Light HTML+SVG Policy, MCP Audit & Cryptographic Receipt Report.
    Report(ReportArgs),

    /// Validate declarative `caplock.toml` Policy-as-Code files and `IntentSeal/v1` reload seals.
    Policy {
        /// `policy` action (`validate`).
        #[command(subcommand)]
        action: PolicyCommand,
    },

    /// Forensically verify hash-chained `ActionReceipt/v1` NDJSON audit ledgers offline.
    Receipt {
        /// `receipt` action (`verify`).
        #[command(subcommand)]
        action: ReceiptCommand,
    },
}

/// Arguments for `caplock wrap`.
#[derive(Debug, Args)]
#[allow(clippy::struct_excessive_bools)]
pub struct WrapArgs {
    /// Run in zero-disruption observe mode (logs shadow findings without blocking traffic).
    #[arg(long, conflicts_with = "enforce")]
    pub observe: bool,

    /// Run in strict fail-closed enforcement mode (default unless `CAPLOCK_MODE=observe`).
    #[arg(long, conflicts_with = "observe")]
    pub enforce: bool,

    /// Local TCP socket address to bind the L7 HTTP/MCP/LLM proxy.
    #[arg(long, env = "CAPLOCK_PROXY_ADDR", default_value = "127.0.0.1:8787")]
    pub listen: SocketAddr,

    /// Default upstream base URL for MCP and API forwarding (also fallback for LLM if --llm-upstream omitted).
    #[arg(long, env = "CAPLOCK_UPSTREAM")]
    pub upstream: Option<String>,

    /// Dedicated upstream base URL for Keyless LLM inference routes (/v1/chat/completions, /v1/messages, /llm/*).
    #[arg(long, env = "CAPLOCK_LLM_UPSTREAM")]
    pub llm_upstream: Option<String>,

    /// Inbound Unix Domain Socket path receiving signed NDJSON KillSignal/v1 frames from BULKHEAD.
    #[arg(long, env = "CAPLOCK_CONTROL_SOCK")]
    pub control_sock: Option<PathBuf>,

    /// Outbound Unix Domain Socket path sending signed NDJSON ContainmentTrigger/v1 frames to BULKHEAD.
    #[arg(long, env = "BULKHEAD_TRIGGER_SOCK")]
    pub bulkhead_sock: Option<PathBuf>,

    /// Path to a signed BuildTrustBundle/v1 DSSE JSON pinning MCP manifests, `agent_checksum`, and Tier-0 sinks.
    #[arg(long, env = "CAPLOCK_BUNDLE")]
    pub bundle: Option<PathBuf>,

    /// 32-byte Ed25519 verifying key (64-hex or file path) authenticating --bundle DSSE signatures.
    #[arg(long, env = "CAPLOCK_BUNDLE_PUBKEY")]
    pub bundle_pubkey: Option<String>,

    /// 32-byte Ed25519 node signing seed (64-hex or file path) for receipts, gossip, and ContainmentTrigger/v1.
    #[arg(long, env = "CAPLOCK_NODE_KEY")]
    pub node_key: Option<String>,

    /// 32-byte Ed25519 verifying key (64-hex or file path) authenticating inbound BULKHEAD KillSignal/v1 frames.
    #[arg(long, env = "CAPLOCK_BULKHEAD_PUBKEY")]
    pub bulkhead_pubkey: Option<String>,

    /// Optional 32-byte Ed25519 verifying key (64-hex or file path) for `CapToken` root authority (defaults to --node-key pubkey).
    #[arg(long)]
    pub captoken_pubkey: Option<String>,

    /// Optional 32-byte Ed25519 verifying key (64-hex or file path) for EBDP/v1 PDP permits (defaults to --node-key pubkey).
    #[arg(long)]
    pub ebdp_pubkey: Option<String>,

    /// 16-byte SipHash-2-4 / HMAC-SHA256 X-Caplock-Lineage session key (32-hex or file path) shared with BULKHEAD.
    #[arg(long, env = "CAPLOCK_LINEAGE_KEY")]
    pub lineage_key: Option<String>,

    /// Hard per-lineage LLM USD spend ceiling (default $25.00).
    #[arg(long, default_value_t = 25.0)]
    pub spend_cap_usd: f64,

    /// Passive `CHeaT` honeytoken canary label(s) to arm on startup (repeatable).
    #[arg(long)]
    pub canary: Vec<String>,

    /// Vaulted upstream LLM provider API key injected by the Keyless Inference Broker.
    #[arg(long, env = "CAPLOCK_LLM_API_KEY")]
    pub llm_api_key: Option<String>,

    /// Optional NDJSON file path for appending signed OCSF ActionReceipt/v1 records.
    #[arg(long)]
    pub receipt_log: Option<PathBuf>,

    /// Proxy SPIFFE workload URI stamped into receipts and outbound ContainmentTrigger/v1 frames.
    #[arg(long, default_value = caplock_proxy::DEFAULT_PROXY_SPIFFE_ID)]
    pub proxy_spiffe_id: String,

    /// 16-bit tenant identifier stamped into 92-byte gossip revocation frames.
    #[arg(long, default_value_t = 1)]
    pub tenant_id: u16,

    /// Bit-prefix length (1..=64) installed on inbound KillSignal/v1 revocations.
    #[arg(long, default_value_t = 48)]
    pub kill_prefix_bits: u8,

    /// Disable periodic 500 ms local CAP Lease heartbeats (for external partition/staleness testing).
    #[arg(long)]
    pub disable_local_heartbeat: bool,

    /// Optional declarative `caplock.toml` Policy-as-Code file loaded on startup (and reloaded on Unix `SIGHUP`).
    #[arg(long, env = "CAPLOCK_POLICY")]
    pub policy: Option<PathBuf>,

    /// Optional companion `IntentSeal/v1` (`CAPLOCK_POLICY_UPDATE`) JSON file authenticating `--policy`.
    #[arg(long, env = "CAPLOCK_POLICY_SEAL")]
    pub policy_seal: Option<PathBuf>,

    /// Optional 32-byte Ed25519 / FROST verifying key (64-hex or path) authenticating `--policy-seal` and signed reloads.
    #[arg(long, env = "CAPLOCK_POLICY_SEAL_PUBKEY")]
    pub policy_seal_pubkey: Option<String>,

    /// Enable the `POST /_caplock/reload` HTTP policy hot-reload endpoint (disabled by default, fail-closed).
    #[arg(long)]
    pub enable_reload_endpoint: bool,

    /// Optional dedicated admin bearer token authenticating `POST /_caplock/reload` (never accepts agent `CapToken`s).
    #[arg(long, env = "CAPLOCK_RELOAD_TOKEN")]
    pub reload_admin_token: Option<String>,

    /// Enable the opt-in distributed Epoch-Tree sync endpoints (`GET /_caplock/epochs/root`, `POST /_caplock/epochs/sync`).
    #[arg(long)]
    pub enable_epoch_sync: bool,

    /// Dedicated bearer token authenticating multi-sidecar Epoch-Tree sync endpoints (fail-closed if omitted).
    #[arg(long, env = "CAPLOCK_EPOCH_SYNC_TOKEN")]
    pub epoch_sync_token: Option<String>,

    /// Additional 32-byte Ed25519 peer verifying keys (64-hex or file path) trusted for Epoch-Tree gossip sync (repeatable).
    #[arg(long)]
    pub trusted_gossip_pubkey: Vec<String>,

    /// Optional per-agent sustained requests/sec velocity limit override (enables GCRA velocity circuit breaker, HTTP 429).
    #[arg(long)]
    pub agent_max_rps: Option<u64>,
}

/// Cryptographic signing schemes supported by `caplock seal init`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SealSchemeArg {
    /// Single Ed25519 keypair (`ED25519_SINGLE`).
    Ed25519,
    /// RFC 9591 FROST M-of-N Ed25519-SHA512 threshold keyset (`FROST_ED25519_SHA512`).
    #[value(name = "frost", alias = "frost-2of3")]
    Frost,
    /// Multi-signature M-of-N Ed25519 keyset (`ED25519_THRESHOLD_MULTISIG`).
    #[value(name = "multisig", alias = "multisig-2of3")]
    Multisig,
}

/// Subcommands under `caplock seal`.
#[derive(Debug, Subcommand)]
pub enum SealCommand {
    /// Generate Ed25519, multi-sig, or RFC 9591 2-of-3 FROST keysets for IntentSeal/v1 ceremonies.
    Init(SealInitArgs),
    /// Sign a canonical RFC 8785 JCS IntentSeal/v1 envelope.
    Sign(Box<SealSignArgs>),
    /// Strictly verify an IntentSeal/v1 envelope, OOB attestation, and <=5/wk `PromptRateGuard` quota.
    Verify(SealVerifyArgs),
}

/// Arguments for `caplock seal init`.
#[derive(Debug, Args)]
pub struct SealInitArgs {
    /// Cryptographic quorum scheme (`frost`, `ed25519`, or `multisig`).
    #[arg(long, value_enum, default_value_t = SealSchemeArg::Frost)]
    pub scheme: SealSchemeArg,

    /// Convenience alias selecting Tier-0 out-of-band 2-of-3 FROST defaults.
    #[arg(long)]
    pub tier0_oob: bool,

    /// Threshold M of required approvers (default 2 for FROST/multisig, 1 for ed25519).
    #[arg(long)]
    pub threshold: Option<u16>,

    /// Total participant count N (default 3 for FROST/multisig, 1 for ed25519).
    #[arg(long)]
    pub participants: Option<u16>,

    /// Comma-separated signer DIDs assigned to generated participants.
    #[arg(long)]
    pub signers: Option<String>,

    /// Optional deterministic 32-byte seed (64-hex) for reproducible key generation.
    #[arg(long)]
    pub seed: Option<String>,

    /// Output path for the generated JSON keyset file (mode 0600 on Unix).
    #[arg(long, short = 'o')]
    pub out: Option<PathBuf>,
}

/// Arguments for `caplock seal sign`.
#[derive(Debug, Args)]
pub struct SealSignArgs {
    /// Path to keyset JSON produced by `caplock seal init` (or 64-hex Ed25519 seed for single signer).
    #[arg(long)]
    pub keyset: String,

    /// Optional draft IntentSeal/v1 JSON file to canonicalize, re-digest, and sign.
    #[arg(long, short = 'i')]
    pub r#in: Option<PathBuf>,

    /// Action type (`MINT_HOP0_AGENT_MANDATE`, `HELPDESK_MFA_RESET`, `IRONFORGE_BOUNDARY_WAIVER`, etc.).
    #[arg(long, default_value = "MINT_HOP0_AGENT_MANDATE")]
    pub action_type: String,

    /// Action assurance tier (`TIER_0_QUORUM`, `TIER_0_SINGLE_OOB`, or `TIER_1_STANDARD`).
    #[arg(long)]
    pub action_tier: Option<String>,

    /// Human requester DID.
    #[arg(long, default_value = "did:caplock:acme:eng-alice")]
    pub requester: String,

    /// Out-of-band hardware device attestation (`oob-ios-secure-enclave:<hex>`, `oob-fido2-screen-token:<hex>`, etc.).
    #[arg(long, default_value = "oob-ios-secure-enclave:9f3a88c1e0b24d77")]
    pub device_attestation: String,

    /// Relying party origin URL verifying this seal.
    #[arg(long, default_value = "https://caplock-pdp.acme.internal")]
    pub relying_party: String,

    /// Target SPIFFE workload URI or protected resource URI.
    #[arg(long, default_value = "spiffe://acme.prod/ns/agents/sa/orchestrator")]
    pub resource_uri: String,

    /// Optional Git repository URI (for IRONFORGE boundary waivers / build locks).
    #[arg(long)]
    pub repo_uri: Option<String>,

    /// Optional base Git anchor commit SHA.
    #[arg(long)]
    pub base_anchor_sha: Option<String>,

    /// Optional target Git commit SHA.
    #[arg(long)]
    pub target_commit_sha: Option<String>,

    /// Optional pinned BuildTrustBundle/v1 digest (`blake3:<64-hex>`).
    #[arg(long)]
    pub bundle_digest: Option<String>,

    /// WYSIWYS human-readable delta summary shown on the out-of-band approver screen.
    #[arg(long, default_value = "Approve Hop-0 bounded agent mandate")]
    pub summary: String,

    /// Allowed tool URI(s) (repeatable).
    #[arg(long)]
    pub allowed_tool: Vec<String>,

    /// Forbidden sink pattern(s) (repeatable).
    #[arg(long)]
    pub forbidden_sink: Vec<String>,

    /// Hard spend ceiling in USD.
    #[arg(long, default_value_t = 25.0)]
    pub max_spend_usd: f64,

    /// Maximum sub-agent delegation depth.
    #[arg(long, default_value_t = 3)]
    pub max_depth: u32,

    /// Maximum external tool/API invocations.
    #[arg(long, default_value_t = 150)]
    pub max_calls: u32,

    /// Mandate lifetime in seconds.
    #[arg(long, default_value_t = 3600)]
    pub ttl_sec: u64,

    /// Seal envelope validity window in seconds (`exp - iat`).
    #[arg(long, default_value_t = 300)]
    pub seal_ttl_sec: u64,

    /// Comma-separated participating signer DIDs (defaults to first M signers from keyset).
    #[arg(long)]
    pub signers: Option<String>,

    /// Comma-separated 1-based FROST participant indices (e.g. `1,2`).
    #[arg(long)]
    pub participants: Option<String>,

    /// Behavioral anomaly delta banner(s) surfaced to approvers (repeatable).
    #[arg(long)]
    pub delta: Vec<String>,

    /// Optional Rekor transparency log index attached after signing.
    #[arg(long)]
    pub rekor_log_index: Option<u64>,

    /// Output path for the signed IntentSeal/v1 JSON envelope.
    #[arg(long, short = 'o')]
    pub out: Option<PathBuf>,
}

/// Arguments for `caplock seal verify`.
#[derive(Debug, Args)]
pub struct SealVerifyArgs {
    /// Path to the IntentSeal/v1 JSON file to verify.
    pub seal: PathBuf,

    /// Path to keyset JSON produced by `caplock seal init`.
    #[arg(long)]
    pub keyset: Option<PathBuf>,

    /// 32-byte Ed25519 verifying key (64-hex or file path) used for FROST group or single signer.
    #[arg(long)]
    pub pubkey: Option<String>,

    /// Explicit 32-byte FROST group verifying key (64-hex or file path).
    #[arg(long)]
    pub frost_pubkey: Option<String>,

    /// Individual signer verifying key mapping in `DID=<64-hex>` format (repeatable).
    #[arg(long)]
    pub signer_key: Vec<String>,

    /// Expected `target.relying_party_origin` URL.
    #[arg(long)]
    pub expected_origin: Option<String>,

    /// Override Unix timestamp in seconds for deterministic verification.
    #[arg(long)]
    pub now: Option<u64>,

    /// Skip wall-clock `iat`/`exp` expiry check (useful for inspecting archived/fixture seals).
    #[arg(long)]
    pub skip_expiry: bool,

    /// Optional JSON state file tracking rolling 7-day approver prompt counts (<=5/wk `PromptRateGuard`).
    #[arg(long)]
    pub prompt_history: Option<PathBuf>,
}

/// Subcommands under `caplock token`.
#[derive(Debug, Subcommand)]
pub enum TokenCommand {
    /// Mint a Hop-0 `CapToken` bound to an IntentSeal/v1 and `BuildTrustBundle` `agent_checksum`.
    Mint(TokenMintArgs),
    /// Offline-attenuate a `CapToken` with strictly monotonic child caveats.
    Attenuate(TokenAttenuateArgs),
    /// Verify a `CapToken` chain offline with microsecond timing readout.
    Verify(TokenVerifyArgs),
}

/// Arguments for `caplock token mint`.
#[derive(Debug, Args)]
pub struct TokenMintArgs {
    /// 32-byte Ed25519 root authority signing seed (64-hex or file path).
    #[arg(long)]
    pub root_key: String,

    /// Optional signed IntentSeal/v1 JSON file whose constraints seed this Hop-0 token (requires `--seal-pubkey` or `--seal-keyset`).
    #[arg(long)]
    pub seal: Option<PathBuf>,

    /// 32-byte Ed25519/FROST verifying key (64-hex or file path) authenticating `--seal`.
    #[arg(long)]
    pub seal_pubkey: Option<String>,

    /// Keyset JSON from `caplock seal init` authenticating `--seal`.
    #[arg(long)]
    pub seal_keyset: Option<PathBuf>,

    /// Skip wall-clock expiry check when verifying `--seal` (useful for archived/fixture seals).
    #[arg(long)]
    pub skip_seal_expiry: bool,

    /// Optional BuildTrustBundle/v1 DSSE JSON to extract pinned `agent_checksum`.
    #[arg(long)]
    pub bundle: Option<PathBuf>,

    /// 32-byte Ed25519 verifying key (64-hex or file path) authenticating --bundle.
    #[arg(long)]
    pub bundle_pubkey: Option<String>,

    /// Explicit workload `agent_checksum` (`blake3:<64-hex>`, auto-derived if --bundle is given).
    #[arg(long)]
    pub agent_checksum: Option<String>,

    /// Hop-0 actor SPIFFE workload URI.
    #[arg(long, default_value = "spiffe://acme.prod/ns/agents/sa/orchestrator")]
    pub spiffe_id: String,

    /// Human requester DID (overridden by --seal if provided).
    #[arg(long, default_value = "did:caplock:acme:eng-alice")]
    pub sub: String,

    /// Root `IntentSeal` ID (overridden by --seal if provided).
    #[arg(long)]
    pub root_seal_id: Option<String>,

    /// Explicit 16-char lowercase hex `epoch_prefix` (derived from `tenant_id` + `seal_id` if omitted).
    #[arg(long)]
    pub epoch_prefix: Option<String>,

    /// 16-bit tenant ID used when deriving `epoch_prefix`.
    #[arg(long, default_value_t = 1)]
    pub tenant_id: u16,

    /// Ephemeral 32-byte Ed25519 verifying key (64-hex or path) delegated to Hop-0 for offline attenuation.
    #[arg(long, conflicts_with = "next_seed")]
    pub next_key: Option<String>,

    /// Convenience: 32-byte Ed25519 signing seed whose verifying key becomes Hop-0 `next_key`.
    #[arg(long, conflicts_with = "next_key")]
    pub next_seed: Option<String>,

    /// Allowed tool URI(s) (repeatable; overrides/supplements when --seal is omitted).
    #[arg(long)]
    pub allowed_tool: Vec<String>,

    /// Forbidden sink pattern(s) (repeatable).
    #[arg(long)]
    pub forbidden_sink: Vec<String>,

    /// Maximum spend ceiling in USD.
    #[arg(long)]
    pub max_spend_usd: Option<f64>,

    /// Maximum sub-agent delegation depth.
    #[arg(long)]
    pub max_depth: Option<u32>,

    /// Target URI prefix restriction.
    #[arg(long)]
    pub target_prefix: Option<String>,

    /// Optional context class lock (`privileged` or `untrusted`).
    #[arg(long)]
    pub context_class: Option<String>,

    /// Token validity TTL in seconds (default 3600 when --seal is omitted).
    #[arg(long, default_value_t = 3600)]
    pub ttl_sec: u64,

    /// Output path for writing the encoded base64url `CapToken`.
    #[arg(long, short = 'o')]
    pub out: Option<PathBuf>,
}

/// Arguments for `caplock token attenuate`.
#[derive(Debug, Args)]
pub struct TokenAttenuateArgs {
    /// Parent `CapToken` (base64url string or path to token file).
    #[arg(long)]
    pub token: String,

    /// 32-byte Ed25519 signing seed (64-hex or path) matching parent tip's `next_key`.
    #[arg(long)]
    pub holder_key: String,

    /// Child agent SPIFFE workload URI.
    #[arg(long)]
    pub child_spiffe_id: String,

    /// Pinned child `agent_checksum` (defaults to parent active checksum if omitted).
    #[arg(long)]
    pub child_checksum: Option<String>,

    /// Child ephemeral verifying key for further delegation (sealed leaf `[0; 32]` if omitted).
    #[arg(long, conflicts_with = "next_seed")]
    pub next_key: Option<String>,

    /// Convenience: 32-byte Ed25519 seed whose verifying key becomes child `next_key`.
    #[arg(long, conflicts_with = "next_key")]
    pub next_seed: Option<String>,

    /// Monotonically narrower allowed tool URI(s) (must be a subset of parent).
    #[arg(long)]
    pub allowed_tool: Vec<String>,

    /// Additional forbidden sink pattern(s) (unioned with parent).
    #[arg(long)]
    pub forbidden_sink: Vec<String>,

    /// Monotonically lower spend ceiling in USD.
    #[arg(long)]
    pub max_spend_usd: Option<f64>,

    /// Monotonically lower max delegation depth.
    #[arg(long)]
    pub max_depth: Option<u32>,

    /// Monotonically earlier expiration Unix timestamp (seconds).
    #[arg(long)]
    pub expires_at: Option<u64>,

    /// Monotonically narrower target URI prefix.
    #[arg(long)]
    pub target_prefix: Option<String>,

    /// Monotonically lock context class (`privileged` or `untrusted`).
    #[arg(long)]
    pub context_class: Option<String>,

    /// Output path for writing the attenuated base64url `CapToken`.
    #[arg(long, short = 'o')]
    pub out: Option<PathBuf>,
}

/// Arguments for `caplock token verify`.
#[derive(Debug, Args)]
pub struct TokenVerifyArgs {
    /// `CapToken` to verify (base64url string or path to token file).
    #[arg(long)]
    pub token: String,

    /// 32-byte Ed25519 root authority verifying key (64-hex or file path).
    #[arg(long)]
    pub root_pubkey: String,

    /// Optional tool name to authorize against effective caveats.
    #[arg(long)]
    pub tool: Option<String>,

    /// Target resource URI checked against `TargetPrefix` and `ForbiddenSinks`.
    #[arg(long, default_value = "mcp://default")]
    pub target_uri: String,

    /// Active workload `agent_checksum` (defaults to tip's checksum when inspecting chain).
    #[arg(long)]
    pub agent_checksum: Option<String>,

    /// Requested cumulative spend in USD to test against `MaxSpendMicroUsd`.
    #[arg(long, default_value_t = 0.0)]
    pub spend_usd: f64,

    /// Active execution context class (`privileged` or `untrusted`).
    #[arg(long, default_value = "privileged")]
    pub context_class: String,

    /// Override Unix timestamp in seconds for expiration checks.
    #[arg(long)]
    pub now: Option<u64>,

    /// Number of hot verifier iterations for steady-state microsecond timing benchmark.
    #[arg(long, default_value_t = 1)]
    pub bench_iters: u32,
}

/// Subcommands under `caplock ebdp`.
#[derive(Debug, Subcommand)]
pub enum EbdpCommand {
    /// Mint a signed single-use EBDP/v1 execution-bound canonical call-hash permit.
    Mint(Box<EbdpMintArgs>),
    /// Strictly verify an EBDP/v1 permit against live call arguments and replay guard.
    Verify(EbdpVerifyArgs),
}

/// Arguments for `caplock ebdp mint`.
#[derive(Debug, Args)]
pub struct EbdpMintArgs {
    /// 32-byte Ed25519 PDP signing seed (64-hex or file path).
    #[arg(long)]
    pub pdp_key: String,

    /// Target endpoint or MCP server URI bound into `call_digest`.
    #[arg(long)]
    pub target_uri: String,

    /// Canonical tool or operation name bound into `call_digest`.
    #[arg(long)]
    pub tool: String,

    /// Structured JSON call arguments (inline JSON or `@path/to/args.json`).
    #[arg(long, default_value = "{}")]
    pub args: String,

    /// Governing `CapToken` (base64url or file) to auto-populate `ibct_digest`, `agent_checksum`, and `epoch_prefix`.
    #[arg(long)]
    pub token: Option<String>,

    /// Explicit `ibct_digest` (`blake3:<64-hex>`) if `--token` is not provided.
    #[arg(long)]
    pub ibct_digest: Option<String>,

    /// Explicit `agent_checksum` (`blake3:<64-hex>`) if `--token` is not provided.
    #[arg(long)]
    pub agent_checksum: Option<String>,

    /// Explicit 16-hex `epoch_prefix` if `--token` is not provided.
    #[arg(long)]
    pub epoch_prefix: Option<String>,

    /// Pinned MCP tool manifest BLAKE3 digest (`blake3:<64-hex>`).
    #[arg(long)]
    pub manifest_hash: Option<String>,

    /// Optional BuildTrustBundle/v1 DSSE JSON to extract pinned `--manifest-hash` for `--mcp-server`.
    #[arg(long)]
    pub bundle: Option<PathBuf>,

    /// 32-byte Ed25519 verifying key authenticating `--bundle`.
    #[arg(long)]
    pub bundle_pubkey: Option<String>,

    /// Logical MCP server URI inside `--bundle` (defaults to `--target-uri`).
    #[arg(long)]
    pub mcp_server: Option<String>,

    /// Confidentiality taint bitmask (hex, decimal, or comma-separated names like `PII,PROD_DB`).
    #[arg(long, default_value = "0x00000000")]
    pub taint_c: String,

    /// Integrity taint bitmask (hex, decimal, or names like `ROOT`, `SIGNED`, `UNTRUSTED`).
    #[arg(long, default_value = "ROOT")]
    pub taint_i: String,

    /// Optional registered declassifier ID recorded in `taint_state`.
    #[arg(long)]
    pub declassifier: Option<String>,

    /// Monotonic tenant epoch counter.
    #[arg(long, default_value_t = 1)]
    pub tenant_epoch: u32,

    /// Monotonic agent step sequence number.
    #[arg(long, default_value_t = 1)]
    pub step_seq: u64,

    /// Short-lived permit TTL in seconds (default 30 s).
    #[arg(long, default_value_t = 30)]
    pub ttl_sec: u64,

    /// Optional FROST PDP quorum policy hash (`blake3:<64-hex>`).
    #[arg(
        long,
        default_value = "blake3:f00d123400000000000000000000000000000000000000000000000000000001"
    )]
    pub policy_hash: String,

    /// Output path for writing the signed EBDP/v1 JSON permit.
    #[arg(long, short = 'o')]
    pub out: Option<PathBuf>,
}

/// Arguments for `caplock ebdp verify`.
#[derive(Debug, Args)]
pub struct EbdpVerifyArgs {
    /// EBDP/v1 permit (JSON file path, inline JSON, or base64url-encoded JSON).
    #[arg(long)]
    pub permit: String,

    /// 32-byte Ed25519 PDP verifying key (64-hex or file path).
    #[arg(long)]
    pub pdp_pubkey: String,

    /// Expected target endpoint or MCP server URI.
    #[arg(long)]
    pub target_uri: String,

    /// Expected tool or operation name.
    #[arg(long)]
    pub tool: String,

    /// Live call arguments JSON (inline JSON or `@path/to/args.json`).
    #[arg(long, default_value = "{}")]
    pub args: String,

    /// Active workload `agent_checksum`.
    #[arg(long)]
    pub agent_checksum: String,

    /// Expected pinned MCP manifest BLAKE3 hash.
    #[arg(long)]
    pub manifest_hash: String,

    /// Override Unix timestamp in seconds for expiry check.
    #[arg(long)]
    pub now: Option<u64>,

    /// Immediately attempt a second verification against `EbdpReplayGuard` to confirm single-use replay rejection.
    #[arg(long)]
    pub test_replay: bool,
}

/// Subcommands under `caplock lineage`.
#[derive(Debug, Subcommand)]
pub enum LineageCommand {
    /// Encode a 16-byte X-Caplock-Lineage (LineageTaint/v1) hex, W3C baggage, and env value with 12-bit MAC.
    Encode(LineageEncodeArgs),
    /// Decode and strictly verify the 12-bit SipHash-2-4 MAC of an X-Caplock-Lineage tag or W3C baggage header.
    Inspect(LineageInspectArgs),
}

/// Arguments for `caplock lineage encode`.
#[derive(Debug, Args)]
pub struct LineageEncodeArgs {
    /// 16-byte SipHash-2-4 session key (32-hex or file path).
    #[arg(long)]
    pub key: String,

    /// 8-byte big-endian `epoch_prefix` (16 lowercase hex chars).
    #[arg(long)]
    pub epoch_prefix: String,

    /// Confidentiality taint mask (hex `0x...`, decimal, or names like `PII,IAM_CREDS,PROD_DB`).
    #[arg(long, default_value = "0x00000000")]
    pub taint_c: String,

    /// Integrity taint mask (hex `0x...`, decimal, or names like `ROOT,UNTRUSTED`).
    #[arg(long, default_value = "ROOT")]
    pub taint_i: String,

    /// 4-bit capability flags (hex `0x0b`, decimal, or names like `OOB_SEAL,EBDP_OK,CANARY_ON`).
    #[arg(long, default_value = "0x00")]
    pub flags: String,
}

/// Arguments for `caplock lineage inspect`.
#[derive(Debug, Args)]
pub struct LineageInspectArgs {
    /// 32-char lowercase hex tag, full `X-Caplock-Lineage: ...`, W3C `baggage` value, or `CAPLOCK_LINEAGE=...`.
    pub value: String,

    /// 16-byte SipHash-2-4 session key (32-hex or file path) for 12-bit MAC verification.
    #[arg(long)]
    pub key: String,
}

/// Arguments for `caplock revoke`.
#[derive(Debug, Args)]
pub struct RevokeArgs {
    /// Live CAPLOCK control Unix Domain Socket path (`KillSignal/v1` listener).
    #[arg(long, env = "CAPLOCK_CONTROL_SOCK", default_value = caplock_epoch::DEFAULT_CAPLOCK_CONTROL_SOCK)]
    pub control_sock: PathBuf,

    /// 16-char lowercase hex `epoch_prefix` subtree root to revoke immediately.
    #[arg(long)]
    pub epoch_prefix: String,

    /// Target compromised agent SPIFFE workload URI.
    #[arg(long)]
    pub spiffe_id: String,

    /// 32-byte Ed25519 signing seed (64-hex or file path) authenticating the KillSignal/v1 frame.
    #[arg(long)]
    pub key: String,

    /// Issuing source SPIFFE workload URI.
    #[arg(long, default_value = "spiffe://caplock.local/ns/sec/sa/caplock-cli")]
    pub source_spiffe_id: String,

    /// Kill trigger reason (`AIRLOCK_MINCUT`, `JIT_LLM_EXEC`, `CHEAT_CANARY`, `ACTPLANE_TAINT_EXFIL`, `BACKPRESSURE_FLOOD`).
    #[arg(long, default_value = "AIRLOCK_MINCUT")]
    pub reason: String,

    /// Optional explicit `UUIDv7` `causal_cut_id` (generated automatically if omitted).
    #[arg(long)]
    pub causal_cut_id: Option<String>,

    /// Optional backing OCSF SHA-256 digest (`sha256:<64-hex>`).
    #[arg(long)]
    pub ocsf_sha256: Option<String>,

    /// UDS connect/read/write timeout in milliseconds.
    #[arg(long, default_value_t = 2_000)]
    pub timeout_ms: u64,
}

/// Arguments for `caplock audit-mcp`.
#[derive(Debug, Args)]
pub struct AuditMcpArgs {
    /// Live HTTP / Streamable-HTTP MCP server endpoint URL to probe.
    #[arg(long, conflicts_with = "config", required_unless_present = "config")]
    pub url: Option<String>,

    /// Local MCP client configuration JSON (`mcpServers`) or captured `tools/list` JSON file.
    #[arg(long, conflicts_with = "url", required_unless_present = "url")]
    pub config: Option<PathBuf>,

    /// Optional logical MCP server URI override (e.g., `mcp://github-readonly`) when auditing `--url`.
    #[arg(long)]
    pub server_uri: Option<String>,

    /// Optional signed BuildTrustBundle/v1 DSSE JSON to check manifest pinning and rug-pull drift.
    #[arg(long)]
    pub bundle: Option<PathBuf>,

    /// 32-byte Ed25519 verifying key (64-hex or path) authenticating `--bundle`.
    #[arg(long)]
    pub bundle_pubkey: Option<String>,

    /// Return a non-zero exit code when HIGH or CRITICAL findings are detected (for CI gates).
    #[arg(long)]
    pub fail_on_findings: bool,
}

/// Arguments for `caplock demo`.
#[derive(Debug, Args)]
pub struct DemoArgs {
    /// Number of child agent lineages to derive and revoke in Defense 7 (default 1,000).
    #[arg(long, default_value_t = 1_000)]
    pub subtree_nodes: usize,
}

/// Benchmark suite selector for `caplock bench --suite`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum BenchSuiteArg {
    /// Run all 12 benchmarks (`crypto`, `taint`, `epoch`, and `proxy`).
    All,
    /// Run `CapToken` cold/hot, `EBDP/v1` single & batch-32, and 1k receipt-chain benchmarks.
    Crypto,
    /// Run 16-byte `X-Caplock-Lineage` and `TaintPdp` evaluation benchmarks.
    Taint,
    /// Run 10k-node `EpochTree` lookup and 8 KiB `CHeaT` 1,000-canary scan benchmarks.
    Epoch,
    /// Run atomic `VelocityLimiter` and live loopback HTTP/1.1 API and MCP proxy benchmarks.
    Proxy,
}

/// Arguments for `caplock bench`.
#[derive(Debug, Args)]
pub struct BenchArgs {
    /// Benchmark suite selection (`all`, `crypto`, `taint`, `epoch`, `proxy`).
    #[arg(long, value_enum, default_value_t = BenchSuiteArg::All)]
    pub suite: BenchSuiteArg,

    /// Measured iterations per micro-benchmark.
    #[arg(long, default_value_t = 5_000)]
    pub iters: usize,

    /// Warmup iterations before timing.
    #[arg(long, default_value_t = 500)]
    pub warmup: usize,

    /// Measured HTTP requests for each live loopback proxy route.
    #[arg(long, default_value_t = 500)]
    pub proxy_iters: usize,

    /// Concurrent worker count metadata for benchmark configuration.
    #[arg(long, default_value_t = 8)]
    pub concurrency: usize,

    /// Active prefix nodes seeded in `EpochTree`.
    #[arg(long, default_value_t = 10_000)]
    pub epoch_nodes: usize,

    /// Planted `CHeaT` canaries for the payload scan benchmark.
    #[arg(long, default_value_t = 1_000)]
    pub canaries: usize,

    /// Benign JSON payload size in bytes for the `CHeaT` scan benchmark.
    #[arg(long, default_value_t = 8_192)]
    pub payload_bytes: usize,
}

/// Subcommands under `caplock policy`.
#[derive(Debug, Subcommand)]
pub enum PolicyCommand {
    /// Validate a declarative `caplock.toml` policy file (and optional `IntentSeal/v1` reload seal).
    Validate(PolicyValidateArgs),
}

/// Arguments for `caplock policy validate`.
#[derive(Debug, Args)]
pub struct PolicyValidateArgs {
    /// Path to the declarative `caplock.toml` policy file to validate.
    pub policy: PathBuf,

    /// Optional `IntentSeal/v1` (`CAPLOCK_POLICY_UPDATE`) JSON file binding this policy digest.
    #[arg(long)]
    pub seal: Option<PathBuf>,

    /// 32-byte Ed25519 or FROST verifying key (64-hex or path) authenticating `--seal`.
    #[arg(long)]
    pub pubkey: Option<String>,

    /// Expected `target.resource_uri` proxy SPIFFE ID (defaults to `proxy.proxy_spiffe_id` in policy).
    #[arg(long)]
    pub proxy_spiffe_id: Option<String>,

    /// Expected `target.relying_party_origin` URL.
    #[arg(long)]
    pub expected_origin: Option<String>,

    /// Skip wall-clock expiry check when verifying `--seal` (useful for archived fixtures).
    #[arg(long)]
    pub skip_expiry: bool,

    /// Optional signed BuildTrustBundle/v1 DSSE JSON used to cross-verify `CAISSON` C7 declassifier `wasm_blake3` pins.
    #[arg(long)]
    pub bundle: Option<PathBuf>,

    /// 32-byte Ed25519 verifying key (64-hex or path) authenticating `--bundle` DSSE signatures.
    #[arg(long)]
    pub bundle_pubkey: Option<String>,
}

/// Subcommands under `caplock receipt`.
#[derive(Debug, Subcommand)]
pub enum ReceiptCommand {
    /// Verify Ed25519 signatures and BLAKE3 hash-chain continuity of an `ActionReceipt/v1` NDJSON log.
    Verify(ReceiptVerifyArgs),
}

/// Arguments for `caplock receipt verify`.
#[derive(Debug, Args)]
pub struct ReceiptVerifyArgs {
    /// Path to the `ActionReceipt/v1` NDJSON audit log file (`<LOG_NDJSON>`).
    pub path: PathBuf,

    /// 32-byte Ed25519 verifying key (64-hex or file path) authenticating receipt signatures.
    #[arg(long)]
    pub pubkey: String,

    /// Optional expected final tail digest (`blake3:<64-hex>`) to detect silent tail truncation.
    #[arg(long)]
    pub expected_tail_digest: Option<String>,

    /// Optional expected `chain_seq` of the first chained record (defaults to `0`).
    #[arg(long)]
    pub start_seq: Option<u64>,

    /// Optional expected `prev_receipt_digest` (`blake3:<64-hex>`) of the first chained record.
    #[arg(long)]
    pub start_prev_digest: Option<String>,

    /// Allow legacy v0.1/v0.2 unchained receipts before any chained sequence begins (signatures still verified).
    #[arg(long)]
    pub allow_unchained: bool,

    /// Enable strict `in-toto` DSSE v1.0 envelope payload, `ocsf_sha256`, and DSSE signature verification.
    #[arg(long)]
    pub verify_dsse: bool,

    /// Optional output path for writing a zero-JS Dark/Light HTML+SVG forensic audit ledger report.
    #[arg(long)]
    pub html_out: Option<PathBuf>,
}

/// Starter policy preset for `caplock init --preset`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum InitPresetArg {
    /// Strict autonomous coding/tool-using AI agent policy (`coding-agent`).
    #[value(name = "ai-agent", alias = "coding-agent")]
    AiAgent,
    /// Hardened MCP server gateway policy (`strict-mcp`).
    #[value(name = "mcp-host", alias = "strict-mcp")]
    McpHost,
    /// Kubernetes / cloud sidecar egress & IMDS defense policy (`enterprise-soc2`).
    #[value(name = "k8s-egress", alias = "enterprise-soc2")]
    K8sEgress,
    /// Air-gapped local developer workstation policy (`airgapped-llm`).
    #[value(name = "zero-trust-dev", alias = "airgapped-llm")]
    ZeroTrustDev,
}

/// Arguments for `caplock init`.
#[derive(Debug, Args)]
pub struct InitArgs {
    /// Starter policy preset (`ai-agent`, `mcp-host`, `k8s-egress`, or `zero-trust-dev`).
    #[arg(long, value_enum, default_value_t = InitPresetArg::AiAgent)]
    pub preset: InitPresetArg,

    /// Output path for the generated `caplock.toml` file (defaults to `./caplock.toml`).
    #[arg(long, short = 'o')]
    pub out: Option<PathBuf>,

    /// Overwrite an existing output file if present.
    #[arg(long)]
    pub force: bool,

    /// Print the generated `caplock.toml` to stdout without writing a file.
    #[arg(long)]
    pub stdout: bool,
}

/// Arguments for `caplock mcp`.
#[derive(Debug, Args)]
pub struct McpArgs {
    /// Workspace root directory confining all file reads performed by MCP tools (defaults to cwd).
    #[arg(long)]
    pub workspace: Option<PathBuf>,
}

/// Arguments for `caplock report`.
#[derive(Debug, Args)]
pub struct ReportArgs {
    /// Render a self-contained zero-JS Dark/Light HTML+SVG report.
    #[arg(long)]
    pub html: bool,

    /// Optional declarative `caplock.toml` policy file to summarize in the report.
    #[arg(long)]
    pub policy: Option<PathBuf>,

    /// Optional `ActionReceipt/v1` NDJSON audit log to visualize and verify.
    #[arg(long)]
    pub receipts: Option<PathBuf>,

    /// 32-byte Ed25519 verifying key (64-hex or file path) authenticating `--receipts`.
    #[arg(long)]
    pub pubkey: Option<String>,

    /// Optional local MCP config JSON file to audit and include in the report.
    #[arg(long)]
    pub mcp_config: Option<PathBuf>,

    /// Output path for writing the generated HTML or JSON report (prints to stdout if omitted).
    #[arg(long, short = 'o')]
    pub out: Option<PathBuf>,

    /// Optional custom report title.
    #[arg(long)]
    pub title: Option<String>,

    /// Allow legacy v0.1/v0.2 unchained receipts when verifying `--receipts`.
    #[arg(long)]
    pub allow_unchained: bool,

    /// Enable strict `in-toto` DSSE v1.0 verification when verifying `--receipts`.
    #[arg(long)]
    pub verify_dsse: bool,
}
