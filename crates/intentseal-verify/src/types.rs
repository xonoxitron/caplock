//! Canonical `IntentSeal/v1` wire data structures matching `docs/protocols/EBDP_AND_TAINT.md` §1.

use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

/// Canonical wire schema identifier for `IntentSeal/v1` envelopes.
pub const INTENTSEAL_SCHEMA_V1: &str = "intentseal/v1";

/// NUL-terminated ASCII domain separator prepended to `IntentSeal/v1` JCS signing bytes.
pub const INTENTSEAL_DOMAIN_SEP: &[u8] = b"intentseal/v1\0";

/// Security tier classifying the required out-of-band approval and quorum strength.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ActionTier {
    /// Highest-assurance tier requiring out-of-band verification and `M >= 2` quorum.
    #[serde(rename = "TIER_0_QUORUM")]
    Tier0Quorum,
    /// Single-approver Tier-0 ceremony requiring out-of-band device separation.
    #[serde(rename = "TIER_0_SINGLE_OOB")]
    Tier0SingleOob,
    /// Standard authorization tier for lower-blast-radius operations.
    #[serde(rename = "TIER_1_STANDARD")]
    Tier1Standard,
}

/// Specific governance or authorization action covered by an `IntentSeal/v1` envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ActionType {
    /// Mint a Hop-0 root capability mandate for an autonomous agent tree.
    #[serde(rename = "MINT_HOP0_AGENT_MANDATE")]
    MintHop0AgentMandate,
    /// Approve an out-of-band Helpdesk MFA or credential recovery operation.
    #[serde(rename = "HELPDESK_MFA_RESET")]
    HelpdeskMfaReset,
    /// Authorize a privileged backup vault modification or deletion.
    #[serde(rename = "BACKUP_VAULT_OP")]
    BackupVaultOp,
    /// Ratify an `IRONFORGE` cumulative `N`-PR security boundary expansion waiver.
    #[serde(rename = "IRONFORGE_BOUNDARY_WAIVER")]
    IronforgeBoundaryWaiver,
    /// Authorize an `IRONFORGE` locked build/CI control-file edit.
    #[serde(rename = "IRONFORGE_BUILD_FILE_EDIT")]
    IronforgeBuildFileEdit,
    /// Sign a human-anchored `IRONFORGE` specification lock (`proof.lock`).
    #[serde(rename = "IRONFORGE_SPEC_LOCK")]
    IronforgeSpecLock,
    /// Authorize a split-custody `CAPLOCK` PDP policy update.
    #[serde(rename = "CAPLOCK_POLICY_UPDATE")]
    CaplockPolicyUpdate,
}

/// Identity and hardware attestation of the human requester initiating the seal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Requester {
    /// Decentralized identifier (DID) of the requesting human principal.
    pub sub: String,
    /// Hardware device attestation token (must be out-of-band for Tier-0 actions).
    pub device_attestation: String,
}

/// Target resource, relying party origin, optional repository metadata, and constraint digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Target {
    /// Origin URL of the relying party verifying this seal.
    pub relying_party_origin: String,
    /// SPIFFE URI or resource URI targeted by the sealed intent.
    pub resource_uri: String,
    /// Optional Git repository URI (used for `IRONFORGE` waivers/build locks).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_uri: Option<String>,
    /// Optional base Git anchor commit SHA.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_anchor_sha: Option<String>,
    /// Optional target Git commit SHA.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_commit_sha: Option<String>,
    /// Optional `blake3:<64-hex>` digest of the pinned `BuildTrustBundle/v1`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_trust_bundle_digest: Option<String>,
    /// Canonical `blake3:<64-hex>` digest over RFC 8785 JCS of [`Constraints`].
    #[serde(alias = "constraints_digest")]
    pub constraint_digest: String,
}

/// Explicit WYSIWYS execution ceilings and capability boundaries bound into the seal.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Constraints {
    /// Human-readable What-You-See-Is-What-You-Sign summary displayed on the OOB device.
    pub delta_summary_wysiwys: String,
    /// Explicit allowlist of permitted tool URIs or operations.
    #[serde(default)]
    pub allowed_tools: Vec<String>,
    /// Explicit denylist of forbidden sinks or wildcard sink patterns.
    #[serde(default)]
    pub forbidden_sinks: Vec<String>,
    /// Maximum sub-agent delegation depth permitted under this mandate.
    pub max_delegation_depth: u32,
    /// Hard monetary spend ceiling in USD (finite, non-negative).
    pub max_spend_usd: f64,
    /// Hard upper bound on external tool/API invocations.
    pub max_external_calls: u32,
    /// Maximum mandate time-to-live in seconds.
    pub ttl_sec: u64,
}

/// Cryptographic signature scheme used by the approving quorum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum QuorumScheme {
    /// Single Ed25519 signature (`ed25519:base64url:<86-char>`).
    #[serde(rename = "ED25519_SINGLE")]
    Ed25519Single,
    /// RFC 9591 FROST `M`-of-`N` threshold Ed25519-SHA512 signature (`frost-ed25519:base64url:<86-char>`).
    #[serde(rename = "FROST_ED25519_SHA512")]
    FrostEd25519Sha512,
    /// Multi-signature threshold Ed25519 (`ed25519-multisig:base64url:...,base64url:...`).
    #[serde(rename = "ED25519_THRESHOLD_MULTISIG")]
    Ed25519ThresholdMultisig,
}

/// Quorum metadata declaring scheme, threshold `M`, participant pool `N`, signers, and OOB flag.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Quorum {
    /// Cryptographic signing scheme.
    pub scheme: QuorumScheme,
    /// Minimum number of signers required (`M`).
    pub threshold_m: u16,
    /// Total number of authorized participants (`N`).
    pub participants_n: u16,
    /// Ordered, strictly unique list of participating signer DIDs.
    pub signers: Vec<String>,
    /// Whether signing occurred on a physically separate out-of-band Tier-0 device.
    pub oob_verified: bool,
}

/// Complete `IntentSeal/v1` wire envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IntentSealV1 {
    /// Wire schema identifier; MUST equal `"intentseal/v1"`.
    pub schema: String,
    /// Unique identifier for this seal (`UUIDv7` recommended).
    pub seal_id: String,
    /// Action assurance tier.
    pub action_tier: ActionTier,
    /// Action type authorized by this seal.
    pub action_type: ActionType,
    /// Human requester and OOB device attestation metadata.
    pub requester: Requester,
    /// Target resource, relying party, and canonical `constraint_digest`.
    pub target: Target,
    /// Execution ceilings and tool scope constraints.
    pub constraints: Constraints,
    /// Behavioral anomaly delta banners surfaced to approvers prior to signing.
    #[serde(default)]
    pub behavioral_deltas: Vec<String>,
    /// Quorum parameters and participating signer list.
    pub quorum: Quorum,
    /// Unpadded base64url CSPRNG nonce (`"base64url:<>=16B>"`).
    pub nonce: String,
    /// Issued-at Unix timestamp in seconds.
    pub iat: u64,
    /// Expiration Unix timestamp in seconds.
    pub exp: u64,
    /// Scheme-prefixed cryptographic signature over `b"intentseal/v1\0" || JCS`.
    pub sig: String,
    /// Optional transparency-log index attached post-signing without invalidating `sig`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rekor_log_index: Option<u64>,
}

/// Verified summary returned by [`crate::verify_intent_seal`] upon full invariant and signature verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSeal {
    /// Unique seal identifier.
    pub seal_id: String,
    /// Verified action tier.
    pub action_tier: ActionTier,
    /// Verified action type.
    pub action_type: ActionType,
    /// Verified quorum scheme.
    pub scheme: QuorumScheme,
    /// Verified participating signer DIDs.
    pub signers: Vec<String>,
    /// Verified `blake3:<64-hex>` constraint digest.
    pub constraint_digest: String,
    /// Hex-encoded BLAKE3 digest of `b"intentseal/v1\0" || JCS(envelope without sig/rekor_log_index)`.
    pub signing_input_blake3: String,
    /// Optional Rekor transparency log index attached to the envelope.
    pub rekor_log_index: Option<u64>,
}
