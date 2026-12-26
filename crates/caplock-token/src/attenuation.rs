//! Cryptographic Biscuit-style Monotonic Capability Attenuation Tokens (`CapToken`).
//!
//! Multi-block Ed25519-chained tokens where each delegation hop signs over the BLAKE3 digest
//! of the preceding block and can ONLY monotonically narrow caveats (allowed tools subset,
//! forbidden sinks superset, lower spend cap, lower delegation depth, earlier expiration,
//! narrower target URI prefix, and monotonic context-class lock). Verification is offline
//! with zero `IdP` round-trips and runs in `< 0.1 ms`.

use std::collections::{BTreeSet, HashSet};
use std::hash::{BuildHasher, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use arc_swap::ArcSwapOption;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use dashmap::DashMap;
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use intentseal_verify::{IntentSealV1, VerifiedSeal};
use parking_lot::Mutex;
use rand::rngs::OsRng;
use rand::RngCore as _;
use serde::{Deserialize, Serialize};

use crate::batch_verify::verify_ed25519_batch_strict;
use crate::error::TokenError;
use crate::spiffe::SpiffeId;

/// Fast zero-SipHash [`BuildHasher`] for pre-whitened 256-bit cryptographic BLAKE3 digests.
///
/// Extracts a 64-bit little-endian slice directly from the 32-byte digest with zero `unsafe` code.
#[derive(Debug, Clone, Default)]
pub(crate) struct DigestBuildHasher;

#[derive(Default)]
pub(crate) struct DigestHasher {
    acc: u64,
}

impl BuildHasher for DigestBuildHasher {
    type Hasher = DigestHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        DigestHasher { acc: 0 }
    }
}

impl Hasher for DigestHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.acc
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        if let Some(chunk) = bytes.get(..8) {
            if let Ok(arr) = <[u8; 8]>::try_from(chunk) {
                self.acc ^= u64::from_le_bytes(arr);
                return;
            }
        }
        for &b in bytes {
            self.acc = self.acc.rotate_left(8) ^ u64::from(b);
        }
    }
}

/// Fast zero-overhead [`BuildHasher`] for pre-whitened `u64` keys (random-seeded `SipHash-1-3`
/// or 256-bit BLAKE3 slices) stored in [`CapTokenVerifier`].
#[derive(Debug, Clone, Default)]
struct IdentityU64BuildHasher;

#[derive(Default)]
struct IdentityU64Hasher {
    acc: u64,
}

impl BuildHasher for IdentityU64BuildHasher {
    type Hasher = IdentityU64Hasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        IdentityU64Hasher { acc: 0 }
    }
}

impl Hasher for IdentityU64Hasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.acc
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.acc = i;
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        if let Some(chunk) = bytes.get(..8) {
            if let Ok(arr) = <[u8; 8]>::try_from(chunk) {
                self.acc ^= u64::from_le_bytes(arr);
                return;
            }
        }
        for &b in bytes {
            self.acc = self.acc.rotate_left(8) ^ u64::from(b);
        }
    }
}

/// Fast non-cryptographic [`BuildHasher`] used exclusively for trusted, Ed25519-verified caveat
/// string sets (`len > 8`) inside [`CompiledCapToken`].
#[derive(Debug, Clone, Default)]
struct FxBuildHasher;

#[derive(Default)]
struct FxHasher {
    hash: u64,
}

const FX_K: u64 = 0x517c_c1b7_2722_0a95;

impl BuildHasher for FxBuildHasher {
    type Hasher = FxHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        FxHasher { hash: 0 }
    }
}

impl FxHasher {
    #[inline]
    fn add_to_hash(&mut self, word: u64) {
        self.hash = (self.hash.rotate_left(5) ^ word).wrapping_mul(FX_K);
    }
}

impl Hasher for FxHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.hash
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let mut chunks = bytes.chunks_exact(8);
        for chunk in &mut chunks {
            if let Ok(arr) = <&[u8; 8]>::try_from(chunk) {
                self.add_to_hash(u64::from_ne_bytes(*arr));
            }
        }
        let rem = chunks.remainder();
        if rem.len() >= 4 {
            if let Ok(arr) = <&[u8; 4]>::try_from(&rem[..4]) {
                self.add_to_hash(u64::from(u32::from_ne_bytes(*arr)));
            }
            for &b in &rem[4..] {
                self.add_to_hash(u64::from(b));
            }
        } else {
            for &b in rem {
                self.add_to_hash(u64::from(b));
            }
        }
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.add_to_hash(u64::try_from(i).unwrap_or(u64::MAX));
    }
}

/// Zero-SipHash hybrid string set populated once at [`CompiledCapToken`] compile time.
///
/// Uses a contiguous slice with length-first scan for small sets (`len <= 8`, ~8-15 ns, zero
/// hashing) and an `FxBuildHasher` [`HashSet`] for larger trusted sets (`len > 8`).
#[derive(Debug, Clone, PartialEq, Eq)]
enum CompiledStringSet {
    Empty,
    Small(Box<[Box<str>]>),
    Large(HashSet<Box<str>, FxBuildHasher>),
}

impl CompiledStringSet {
    fn from_sorted_iter<I>(iter: I, len: usize) -> Self
    where
        I: IntoIterator<Item = Box<str>>,
    {
        if len == 0 {
            Self::Empty
        } else if len <= 8 {
            let mut items = Vec::with_capacity(len);
            items.extend(iter);
            Self::Small(items.into_boxed_slice())
        } else {
            let mut set = HashSet::with_capacity_and_hasher(len, FxBuildHasher);
            set.extend(iter);
            Self::Large(set)
        }
    }

    #[inline]
    const fn is_empty(&self) -> bool {
        matches!(self, Self::Empty)
    }

    #[inline]
    fn contains(&self, needle: &str) -> bool {
        match self {
            Self::Empty => false,
            Self::Small(items) => {
                let nlen = needle.len();
                for item in items {
                    if item.len() == nlen && item.as_ref() == needle {
                        return true;
                    }
                }
                false
            }
            Self::Large(set) => set.contains(needle),
        }
    }
}

/// Domain separator for structured [`CapToken`] cache entries inside [`CapTokenVerifier`].
const STRUCT_CAPCACHE_DOMAIN: &[u8] = b"caplock.struct_capcache.v1\0";

/// Number of wait-free L1 front-cache slots in [`CapTokenVerifier`] (power of two).
const RAW_L1_SLOTS: usize = 16;

/// Odd full-avalanche lane multipliers for the 4-lane universal `u64` raw-header cache hash.
const HASH_LANE_M0: u64 = 0x9E37_79B1_85EB_CA87;
const HASH_LANE_M1: u64 = 0xC2B2_AE3D_27D4_EB4F;
const HASH_LANE_M2: u64 = 0x1656_67B1_9E37_79F9;
const HASH_LANE_M3: u64 = 0x85EB_CA77_C2B2_AE63;

#[inline]
const fn splitmix64(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

#[inline]
const fn load_4xu64_le(arr: &[u8; 32]) -> [u64; 4] {
    [
        u64::from_le_bytes([
            arr[0], arr[1], arr[2], arr[3], arr[4], arr[5], arr[6], arr[7],
        ]),
        u64::from_le_bytes([
            arr[8], arr[9], arr[10], arr[11], arr[12], arr[13], arr[14], arr[15],
        ]),
        u64::from_le_bytes([
            arr[16], arr[17], arr[18], arr[19], arr[20], arr[21], arr[22], arr[23],
        ]),
        u64::from_le_bytes([
            arr[24], arr[25], arr[26], arr[27], arr[28], arr[29], arr[30], arr[31],
        ]),
    ]
}

/// Domain separator for Hop-0 authority blocks in [`CapToken`].
pub const CAPTOKEN_AUTHORITY_DOMAIN: &[u8] = b"caplock.captoken.authority.v1\0";

/// Domain separator for Hop-`k` (`k >= 1`) attenuation blocks in [`CapToken`].
pub const CAPTOKEN_BLOCK_DOMAIN: &[u8] = b"caplock.captoken.block.v1\0";

/// Execution context class declared in a capability block (enforcing Hard Context Split).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ContextClass {
    /// Privileged planner permitted clean secrets (`C != 0`, NEVER `I_UNTRUSTED`).
    #[serde(rename = "PRIVILEGED_PLANNER_CLEAN_ONLY")]
    PrivilegedPlannerCleanOnly,
    /// Zero-secret worker permitted untrusted inputs (`C == 0`, `I_UNTRUSTED`).
    #[serde(rename = "UNTRUSTED_WORKER_ZERO_SECRET")]
    UntrustedWorkerZeroSecret,
}

/// Deterministic Datalog-style monotonic caveat predicate attached to a [`CapToken`] block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Caveat {
    /// Requested tool MUST belong to this allowlist (narrowed monotonically via set intersection).
    AllowedTools(BTreeSet<String>),
    /// Requested tool or sink MUST NOT match any entry or `prefix:*` wildcard (narrowed via union).
    ForbiddenSinks(BTreeSet<String>),
    /// Cumulative spend in micro-USD (`1 USD = 1_000_000 micro-USD`) MUST be `<= limit` (`min`).
    MaxSpendMicroUsd(u64),
    /// Maximum allowed delegation hop depth (`min`; total attenuation blocks MUST be `<= limit`).
    MaxDelegationDepth(u32),
    /// Token MUST NOT be used after this Unix timestamp in seconds (`min`).
    ExpiresAt(u64),
    /// Target URI MUST start with this exact prefix (child prefixes MUST start with parent prefix).
    TargetPrefix(String),
    /// Locks execution to a context class (cannot revert from `UntrustedWorkerZeroSecret`).
    RequireContextClass(ContextClass),
    /// Pins the active workload `agent_checksum` required to present this hop.
    RequireAgentChecksum(String),
}

impl Caveat {
    /// Converts a non-negative USD float into a [`Caveat::MaxSpendMicroUsd`] ceiling.
    ///
    /// # Errors
    /// Returns [`TokenError::NonMonotonicAttenuation`] if `usd` is negative, non-finite, or overflows.
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss
    )]
    pub fn max_spend_usd(usd: f64) -> Result<Self, TokenError> {
        if !usd.is_finite() || usd < 0.0 {
            return Err(TokenError::NonMonotonicAttenuation(
                "max_spend_usd must be finite and non-negative".to_string(),
            ));
        }
        if usd == 0.0 {
            return Ok(Self::MaxSpendMicroUsd(0));
        }
        let scaled = (usd * 1_000_000.0).round();
        // `u64::MAX as f64` rounds up to 2^64 (18446744073709551616.0), so any value >= it
        // overflows u64 and must be rejected rather than saturating silently.
        if !scaled.is_finite() || scaled >= (u64::MAX as f64) {
            return Err(TokenError::NonMonotonicAttenuation(
                "max_spend_usd overflows u64 micro-USD".to_string(),
            ));
        }
        Ok(Self::MaxSpendMicroUsd(scaled as u64))
    }
}

/// Hop-0 root authority block signed by the CAPLOCK authority key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityBlock {
    /// Unique identifier for this capability token.
    pub token_id: String,
    /// Human principal DID from the Hop-0 `IntentSeal/v1`.
    pub sub: String,
    /// Verified Hop-0 `IntentSeal/v1` `seal_id`.
    pub root_seal_id: String,
    /// 64-bit lineage epoch prefix bound to this delegation tree.
    pub epoch_prefix: u64,
    /// Hop-0 orchestrator SPIFFE workload identity.
    pub actor_spiffe_id: SpiffeId,
    /// Pinned Hop-0 `agent_checksum`.
    pub agent_checksum: String,
    /// Root Datalog caveats establishing the absolute upper bound of authority.
    pub caveats: Vec<Caveat>,
    /// Ephemeral Ed25519 public key held by Hop-0 to sign Hop-1 offline attenuations.
    pub next_key: [u8; 32],
    /// Issued-at Unix timestamp in seconds.
    pub iat: u64,
    /// Absolute authority expiration Unix timestamp in seconds.
    pub exp: u64,
    /// 64-byte Ed25519 signature by the root authority over the canonical authority digest.
    #[serde(with = "sig_hex")]
    pub sig: [u8; 64],
}

/// Offline-appended Hop-`k` (`k >= 1`) attenuation block signed by the preceding hop's `next_key`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttenuationBlock {
    /// 1-based delegation hop index (`1, 2, ...`).
    pub hop_index: u32,
    /// BLAKE3 digest binding this block to the preceding block's digest and signature.
    pub prev_block_digest: [u8; 32],
    /// Child agent SPIFFE workload identity for this hop.
    pub actor_spiffe_id: SpiffeId,
    /// Pinned child `agent_checksum`.
    pub agent_checksum: String,
    /// Strictly narrowing caveats appended at this hop.
    pub caveats: Vec<Caveat>,
    /// Ephemeral Ed25519 public key for further delegation (`[0u8; 32]` seals against delegation).
    pub next_key: [u8; 32],
    /// 64-byte Ed25519 signature by previous block's `next_key` over canonical block digest.
    #[serde(with = "sig_hex")]
    pub sig: [u8; 64],
}

/// Cryptographic Biscuit-style multi-block Monotonic Capability Attenuation Token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapToken {
    /// Hop-0 root authority block.
    pub authority: AuthorityBlock,
    /// Ordered chain of offline-appended monotonic attenuation blocks.
    pub blocks: Vec<AttenuationBlock>,
}

/// Effective folded bounds derived from evaluating an authority block and all attenuation hops.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveCaveats {
    /// Intersection of all `AllowedTools` caveats (`None` if no allowlist caveat was declared).
    pub allowed_tools: Option<BTreeSet<String>>,
    /// Union of all `ForbiddenSinks` caveats.
    pub forbidden_sinks: BTreeSet<String>,
    /// Minimum of all `MaxSpendMicroUsd` caveats.
    pub max_spend_microusd: Option<u64>,
    /// Minimum of all `MaxDelegationDepth` caveats.
    pub max_delegation_depth: Option<u32>,
    /// Minimum of authority `exp` and all `ExpiresAt` caveats.
    pub effective_exp: u64,
    /// Narrowest (longest) `TargetPrefix` caveat.
    pub target_prefix: Option<String>,
    /// Effective monotonically locked context class, if constrained.
    pub required_context_class: Option<ContextClass>,
    /// Active (tip) hop's required `agent_checksum`.
    pub active_agent_checksum: String,
    /// Active (tip) hop's SPIFFE workload ID.
    pub active_spiffe_id: SpiffeId,
    /// Current delegation depth (`blocks.len() as u32`).
    pub current_depth: u32,
}

/// Pre-verified, pre-folded, immutable capability summary stored in [`CapTokenVerifier`].
///
/// Eliminates repeated `Base64URL` decoding, JSON parsing, Ed25519 `verify_strict` checks,
/// multi-hop caveat folding, and `ibct_digest` re-hashing on hot L7 proxy paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledCapToken {
    /// Unique identifier for this capability token from the Hop-0 authority block.
    pub token_id: Arc<str>,
    /// Human principal DID from the Hop-0 `IntentSeal/v1`.
    pub sub: Arc<str>,
    /// Verified Hop-0 `IntentSeal/v1` `seal_id`.
    pub root_seal_id: Arc<str>,
    /// 64-bit lineage epoch prefix bound to this delegation tree.
    pub epoch_prefix: u64,
    /// Active (tip) hop's verified SPIFFE workload identity.
    pub active_spiffe_id: SpiffeId,
    /// Active (tip) hop's pinned `agent_checksum` (incorporating any `RequireAgentChecksum`).
    pub active_agent_checksum: Arc<str>,
    /// Precomputed canonical `ibct_digest` (`"blake3:<64-hex>"`) binding this token into `EBDP/v1`.
    pub ibct_digest: Arc<str>,
    /// Issued-at Unix timestamp in seconds from the Hop-0 authority block.
    pub iat: u64,
    /// Effective expiration Unix timestamp in seconds (minimum of authority `exp` and `ExpiresAt`).
    pub effective_exp: u64,
    /// Effective minimum spend cap in micro-USD, if constrained.
    pub max_spend_microusd: Option<u64>,
    /// Effective minimum delegation depth limit, if constrained.
    pub max_delegation_depth: Option<u32>,
    /// Current delegation depth (`blocks.len() as u32`).
    pub current_depth: u32,
    /// Narrowest (longest) `TargetPrefix` caveat, if constrained.
    pub target_prefix: Option<Arc<str>>,
    /// Effective monotonically locked context class, if constrained.
    pub required_context_class: Option<ContextClass>,
    /// Pre-intersected allowlist (`None` = unconstrained). `HashSet` gives `O(1)` lookup.
    pub allowed_tools: Option<HashSet<String>>,
    /// Pre-split forbidden sinks without a trailing `*` wildcard for `O(1)` exact lookups.
    pub forbidden_exact: HashSet<String>,
    /// Pre-split forbidden sink prefixes (the prefix before trailing `*`) for fast slice scanning.
    pub forbidden_prefixes: Box<[String]>,
    /// Zero-SipHash hybrid allowlist populated at compile time (`None` = unconstrained).
    allowed_tools_fast: Option<CompiledStringSet>,
    /// Zero-SipHash hybrid exact forbidden-sink set populated at compile time.
    forbidden_exact_fast: CompiledStringSet,
}

impl CompiledCapToken {
    /// Returns `true` if `target_uri` matches any pre-folded exact or prefix forbidden sink.
    ///
    /// Uses the internal zero-SipHash hybrid exact-match fast path plus prefix scan so L7 proxies
    /// avoid `RandomState` `SipHash` lookups on hot paths.
    #[must_use]
    #[inline]
    pub fn is_target_forbidden(&self, target_uri: &str) -> bool {
        if self.forbidden_exact_fast.contains(target_uri) {
            return true;
        }
        for prefix in &self.forbidden_prefixes {
            if target_uri.starts_with(prefix.as_str()) {
                return true;
            }
        }
        false
    }

    /// Evaluates all pre-folded capability bounds against `query` in a single zero-allocation pass.
    ///
    /// Produces an [`AuthorizationDecision`] identical to cold [`CapToken::verify_and_authorize`].
    ///
    /// # Errors
    /// Returns [`TokenError::AgentChecksumMismatch`] if `query.active_agent_checksum` differs from
    /// [`Self::active_agent_checksum`], or [`TokenError::CaveatDenied`] if tool allowlist,
    /// forbidden sinks, validity window, delegation depth, context class, target prefix, or spend
    /// ceiling deny `query`.
    pub fn authorize(
        &self,
        query: &AuthorizationQuery<'_>,
    ) -> Result<AuthorizationDecision<'_>, TokenError> {
        if let Some(ref allowed) = self.allowed_tools_fast {
            if !allowed.contains(query.tool_name) {
                return Err(TokenError::CaveatDenied(format!(
                    "tool `{}` is not in effective allowed_tools set",
                    query.tool_name
                )));
            }
        }
        if !self.forbidden_exact_fast.is_empty() {
            if self.forbidden_exact_fast.contains(query.tool_name) {
                return Err(TokenError::CaveatDenied(format!(
                    "tool `{}` / target `{}` matched forbidden sink `{}`",
                    query.tool_name, query.target_uri, query.tool_name
                )));
            }
            if self.forbidden_exact_fast.contains(query.target_uri) {
                return Err(TokenError::CaveatDenied(format!(
                    "tool `{}` / target `{}` matched forbidden sink `{}`",
                    query.tool_name, query.target_uri, query.target_uri
                )));
            }
        }
        for prefix in &self.forbidden_prefixes {
            if query.tool_name.starts_with(prefix.as_str())
                || query.target_uri.starts_with(prefix.as_str())
            {
                return Err(TokenError::CaveatDenied(format!(
                    "tool `{}` / target `{}` matched forbidden sink `{prefix}*`",
                    query.tool_name, query.target_uri
                )));
            }
        }
        verify_final_query_bounds(
            self.iat,
            self.effective_exp,
            self.max_delegation_depth,
            self.current_depth,
            &self.active_agent_checksum,
            self.required_context_class,
            self.target_prefix.as_deref(),
            self.max_spend_microusd,
            query,
        )?;
        Ok(AuthorizationDecision {
            active_spiffe_id: &self.active_spiffe_id,
            active_agent_checksum: &self.active_agent_checksum,
            effective_exp: self.effective_exp,
            max_spend_microusd: self.max_spend_microusd,
            current_depth: self.current_depth,
        })
    }
}

/// Zero-allocation authorization receipt returned by [`CapToken::verify_and_authorize`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthorizationDecision<'a> {
    /// Active (tip) hop's verified SPIFFE workload identity.
    pub active_spiffe_id: &'a SpiffeId,
    /// Active (tip) hop's pinned `agent_checksum`.
    pub active_agent_checksum: &'a str,
    /// Effective expiration Unix timestamp in seconds.
    pub effective_exp: u64,
    /// Effective minimum spend cap in micro-USD, if constrained.
    pub max_spend_microusd: Option<u64>,
    /// Current delegation depth (`blocks.len() as u32`).
    pub current_depth: u32,
}

/// Live tool/API invocation query checked against a [`CapToken`] by the offline evaluator.
#[derive(Debug, Clone)]
pub struct AuthorizationQuery<'a> {
    /// Tool or operation being invoked (e.g., `"mcp://code-search/query"`).
    pub tool_name: &'a str,
    /// Target resource URI (e.g., `"https://api.github.com/repos/acme/payments-api/pulls/42"`).
    pub target_uri: &'a str,
    /// Cumulative/requested spend in micro-USD.
    pub requested_spend_microusd: u64,
    /// Current Unix timestamp in seconds.
    pub now_unix_sec: u64,
    /// Observed `agent_checksum` of the calling workload.
    pub active_agent_checksum: &'a str,
    /// Active execution context class of the calling workload.
    pub active_context_class: ContextClass,
}

/// Parameters for minting a Hop-0 [`CapToken`].
#[derive(Debug, Clone)]
pub struct MintAuthorityParams {
    /// Unique token identifier.
    pub token_id: String,
    /// Human principal DID.
    pub sub: String,
    /// Verified Hop-0 `IntentSeal/v1` `seal_id`.
    pub root_seal_id: String,
    /// 64-bit lineage epoch prefix.
    pub epoch_prefix: u64,
    /// Hop-0 orchestrator SPIFFE ID.
    pub actor_spiffe_id: SpiffeId,
    /// Pinned Hop-0 `agent_checksum`.
    pub agent_checksum: String,
    /// Root Datalog caveats.
    pub caveats: Vec<Caveat>,
    /// Ephemeral Ed25519 verifying key delegated to Hop-0 holder for offline attenuation.
    pub next_key: [u8; 32],
    /// Issued-at Unix timestamp in seconds.
    pub iat: u64,
    /// Expiration Unix timestamp in seconds.
    pub exp: u64,
}

impl CapToken {
    /// Mints a signed Hop-0 root [`CapToken`] using `root_signing_seed`.
    ///
    /// # Errors
    /// Returns [`TokenError::InvalidCapTokenChain`] if `exp <= iat`.
    pub fn mint(
        params: MintAuthorityParams,
        root_signing_seed: &[u8; 32],
    ) -> Result<Self, TokenError> {
        if params.exp <= params.iat {
            return Err(TokenError::InvalidCapTokenChain(
                "authority block requires exp > iat".to_string(),
            ));
        }
        let mut authority = AuthorityBlock {
            token_id: params.token_id,
            sub: params.sub,
            root_seal_id: params.root_seal_id,
            epoch_prefix: params.epoch_prefix,
            actor_spiffe_id: params.actor_spiffe_id,
            agent_checksum: params.agent_checksum,
            caveats: params.caveats,
            next_key: params.next_key,
            iat: params.iat,
            exp: params.exp,
            sig: [0u8; 64],
        };
        let digest = hash_authority_payload(&authority);
        let sk = SigningKey::from_bytes(root_signing_seed);
        authority.sig = sk.sign(&digest).to_bytes();

        Ok(Self {
            authority,
            blocks: Vec::new(),
        })
    }

    /// Mints a Hop-0 [`CapToken`] directly from a verified [`IntentSealV1`] and [`VerifiedSeal`].
    ///
    /// Translates `allowed_tools`, `forbidden_sinks`, `max_spend_usd`, `max_delegation_depth`,
    /// and `ttl_sec` into root Datalog [`Caveat`]s.
    ///
    /// # Errors
    /// Returns [`TokenError`] if `max_spend_usd` or timestamps are invalid.
    #[allow(clippy::too_many_arguments)]
    pub fn mint_from_intent_seal(
        verified: &VerifiedSeal,
        seal: &IntentSealV1,
        token_id: impl Into<String>,
        epoch_prefix: u64,
        actor_spiffe_id: SpiffeId,
        agent_checksum: impl Into<String>,
        next_key: [u8; 32],
        root_signing_seed: &[u8; 32],
    ) -> Result<Self, TokenError> {
        if verified.seal_id != seal.seal_id {
            return Err(TokenError::InvalidCapTokenChain(
                "VerifiedSeal does not match the provided IntentSealV1".to_string(),
            ));
        }
        let mut caveats = Vec::new();
        if !seal.constraints.allowed_tools.is_empty() {
            caveats.push(Caveat::AllowedTools(
                seal.constraints.allowed_tools.iter().cloned().collect(),
            ));
        }
        if !seal.constraints.forbidden_sinks.is_empty() {
            caveats.push(Caveat::ForbiddenSinks(
                seal.constraints.forbidden_sinks.iter().cloned().collect(),
            ));
        }
        caveats.push(Caveat::max_spend_usd(seal.constraints.max_spend_usd)?);
        caveats.push(Caveat::MaxDelegationDepth(
            seal.constraints.max_delegation_depth,
        ));
        let exp = seal.iat.saturating_add(seal.constraints.ttl_sec);
        caveats.push(Caveat::ExpiresAt(exp));

        Self::mint(
            MintAuthorityParams {
                token_id: token_id.into(),
                sub: seal.requester.sub.clone(),
                root_seal_id: verified.seal_id.clone(),
                epoch_prefix,
                actor_spiffe_id,
                agent_checksum: agent_checksum.into(),
                caveats,
                next_key,
                iat: seal.iat,
                exp,
            },
            root_signing_seed,
        )
    }

    /// Offline-appends a monotonically narrowed [`AttenuationBlock`] signed by `holder_signing_seed`.
    ///
    /// Performs zero network or `IdP` calls. Rejects any caveat that attempts to widen parent
    /// privileges, exceed `max_delegation_depth`, or sign with a key not matching the tip `next_key`.
    ///
    /// # Errors
    /// Returns [`TokenError::InvalidCapTokenChain`] if `holder_signing_seed` does not match the
    /// current tip's `next_key` (or the token is sealed), or [`TokenError::NonMonotonicAttenuation`]
    /// if any caveat widens parent bounds or exceeds delegation depth.
    pub fn attenuate(
        &self,
        holder_signing_seed: &[u8; 32],
        child_spiffe_id: SpiffeId,
        child_agent_checksum: impl Into<String>,
        additional_caveats: Vec<Caveat>,
        child_next_key: [u8; 32],
    ) -> Result<Self, TokenError> {
        let expected_tip_key = self.tip_next_key();
        if expected_tip_key == [0u8; 32] {
            return Err(TokenError::InvalidCapTokenChain(
                "token tip is sealed (next_key is zero) and cannot be attenuated further"
                    .to_string(),
            ));
        }
        let holder_sk = SigningKey::from_bytes(holder_signing_seed);
        if holder_sk.verifying_key().to_bytes() != expected_tip_key {
            return Err(TokenError::InvalidCapTokenChain(
                "holder_signing_seed does not match current tip next_key".to_string(),
            ));
        }

        // Compute current effective caveats and enforce strict monotonicity BEFORE signing.
        let (mut effective, mut pinned_checksum) = self.fold_effective_caveats_with_pin()?;
        let next_hop_index = self
            .blocks
            .len()
            .checked_add(1)
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| {
                TokenError::NonMonotonicAttenuation("delegation chain overflow".to_string())
            })?;
        if let Some(max_d) = effective.max_delegation_depth {
            if next_hop_index > max_d {
                return Err(TokenError::NonMonotonicAttenuation(format!(
                    "hop {next_hop_index} exceeds max_delegation_depth ({max_d})"
                )));
            }
        }
        for caveat in &additional_caveats {
            apply_caveat_monotonically(&mut effective, &mut pinned_checksum, caveat, true)?;
        }

        let prev_block_digest = self.tip_block_digest();
        let mut block = AttenuationBlock {
            hop_index: next_hop_index,
            prev_block_digest,
            actor_spiffe_id: child_spiffe_id,
            agent_checksum: child_agent_checksum.into(),
            caveats: additional_caveats,
            next_key: child_next_key,
            sig: [0u8; 64],
        };
        let digest = hash_attenuation_payload(&block);
        block.sig = holder_sk.sign(&digest).to_bytes();

        let mut next = self.clone();
        next.blocks.push(block);
        Ok(next)
    }

    /// Computes the canonical `ibct_digest` (`"blake3:<64-hex>"`) binding this token into `EBDP/v1`.
    #[must_use]
    pub fn ibct_digest(&self) -> String {
        let mut h = blake3::Hasher::new();
        h.update(&hash_authority_payload(&self.authority));
        h.update(&self.authority.sig);
        for blk in &self.blocks {
            h.update(&hash_attenuation_payload(blk));
            h.update(&blk.sig);
        }
        format!("blake3:{}", hex::encode(h.finalize().as_bytes()))
    }

    /// Encodes the token as unpadded `Base64URL` JSON for L7 header transport.
    ///
    /// # Errors
    /// Returns [`TokenError::Canonicalization`] if serialization fails.
    pub fn encode_base64url(&self) -> Result<String, TokenError> {
        let bytes = serde_json::to_vec(self)
            .map_err(|e| TokenError::Canonicalization(format!("CapToken encode error: {e}")))?;
        Ok(URL_SAFE_NO_PAD.encode(bytes))
    }

    /// Decodes a [`CapToken`] from unpadded `Base64URL` JSON.
    ///
    /// # Errors
    /// Returns [`TokenError::InvalidCapTokenChain`] if `Base64URL` or JSON decoding fails.
    pub fn decode_base64url(encoded: &str) -> Result<Self, TokenError> {
        let bytes = URL_SAFE_NO_PAD
            .decode(encoded.as_bytes())
            .map_err(|_| TokenError::InvalidCapTokenChain("invalid base64url token".to_string()))?;
        serde_json::from_slice(&bytes)
            .map_err(|e| TokenError::InvalidCapTokenChain(format!("invalid CapToken JSON: {e}")))
    }

    /// Verifies the full cryptographic Ed25519 + BLAKE3 chain offline and returns folded
    /// [`EffectiveCaveats`].
    ///
    /// # Errors
    /// Returns [`TokenError::InvalidCapTokenChain`] or [`TokenError::NonMonotonicAttenuation`].
    pub fn verify_chain(
        &self,
        root_verifying_key: &[u8; 32],
    ) -> Result<EffectiveCaveats, TokenError> {
        self.verify_signatures_and_links(root_verifying_key)?;
        self.fold_effective_caveats()
    }

    /// Runs complete offline cryptographic chain verification (`verify_strict` on every block)
    /// plus zero-clone deterministic Datalog caveat evaluation for `query`.
    ///
    /// # Errors
    /// Returns [`TokenError::InvalidCapTokenChain`], [`TokenError::NonMonotonicAttenuation`],
    /// [`TokenError::AgentChecksumMismatch`], or [`TokenError::CaveatDenied`].
    pub fn verify_and_authorize(
        &self,
        root_verifying_key: &[u8; 32],
        query: &AuthorizationQuery<'_>,
    ) -> Result<AuthorizationDecision<'_>, TokenError> {
        self.verify_signatures_and_links(root_verifying_key)?;
        self.evaluate_caveats_for_query(query)
    }

    /// Runs full offline cryptographic chain verification (`verify_strict` on every block),
    /// computes `ibct_digest` in the same single pass, and folds all monotonic caveats into an
    /// immutable [`CompiledCapToken`] for repeated zero-allocation [`CompiledCapToken::authorize`]
    /// calls.
    ///
    /// # Errors
    /// Returns [`TokenError::InvalidCapTokenChain`] or [`TokenError::NonMonotonicAttenuation`].
    pub fn verify_and_compile(
        &self,
        root_verifying_key: &[u8; 32],
    ) -> Result<CompiledCapToken, TokenError> {
        let ibct_digest = self.verify_signatures_and_links_with_ibct(root_verifying_key)?;
        self.compile_verified(ibct_digest)
    }

    fn verify_signatures_and_links(&self, root_verifying_key: &[u8; 32]) -> Result<(), TokenError> {
        let _ = self.verify_signatures_and_links_inner::<false>(root_verifying_key)?;
        Ok(())
    }

    fn verify_signatures_and_links_with_ibct(
        &self,
        root_verifying_key: &[u8; 32],
    ) -> Result<String, TokenError> {
        self.verify_signatures_and_links_inner::<true>(root_verifying_key)
    }

    fn verify_signatures_and_links_inner<const COMPUTE_IBCT: bool>(
        &self,
        root_verifying_key: &[u8; 32],
    ) -> Result<String, TokenError> {
        if self.authority.exp <= self.authority.iat {
            return Err(TokenError::InvalidCapTokenChain(
                "authority block has exp <= iat".to_string(),
            ));
        }

        let root_vk = VerifyingKey::from_bytes(root_verifying_key).map_err(|_| {
            TokenError::InvalidCapTokenChain("invalid root Ed25519 verifying key".to_string())
        })?;
        let auth_digest = hash_authority_payload(&self.authority);
        let auth_sig = Signature::from_bytes(&self.authority.sig);

        // Single-block fast path: direct strict verify with zero batch overhead.
        if self.blocks.is_empty() {
            root_vk
                .verify_strict(&auth_digest, &auth_sig)
                .map_err(|_| {
                    TokenError::InvalidCapTokenChain(
                        "authority Ed25519 signature invalid".to_string(),
                    )
                })?;
            return Ok(if COMPUTE_IBCT {
                let mut h = blake3::Hasher::new();
                h.update(&auth_digest);
                h.update(&self.authority.sig);
                format!("blake3:{}", hex::encode(h.finalize().as_bytes()))
            } else {
                String::new()
            });
        }

        // Multi-hop path: validate ALL structural invariants first, then verify all
        // `1 + self.blocks.len()` block signatures in one strict cofactorless batch call.
        let total = self.blocks.len().checked_add(1).ok_or_else(|| {
            TokenError::InvalidCapTokenChain("delegation chain overflow".to_string())
        })?;
        let mut ibct_hasher = if COMPUTE_IBCT {
            let mut h = blake3::Hasher::new();
            h.update(&auth_digest);
            h.update(&self.authority.sig);
            Some(h)
        } else {
            None
        };

        if total <= 8 {
            self.verify_multihop_batch_stack(
                total,
                auth_digest,
                auth_sig,
                root_vk,
                &mut ibct_hasher,
            )?;
        } else {
            self.verify_multihop_batch_heap(
                total,
                auth_digest,
                auth_sig,
                root_vk,
                &mut ibct_hasher,
            )?;
        }

        Ok(ibct_hasher.map_or_else(String::new, |h| {
            format!("blake3:{}", hex::encode(h.finalize().as_bytes()))
        }))
    }

    fn verify_multihop_batch_stack(
        &self,
        total: usize,
        auth_digest: [u8; 32],
        auth_sig: Signature,
        root_vk: VerifyingKey,
        ibct_hasher: &mut Option<blake3::Hasher>,
    ) -> Result<(), TokenError> {
        let mut prev_digest = hash_digest_with_sig(&auth_digest, &self.authority.sig);
        let mut expected_signer_key = self.authority.next_key;
        let mut digests = [[0_u8; 32]; 8];
        let mut sigs = [auth_sig; 8];
        let mut vks = [root_vk; 8];
        digests[0] = auth_digest;

        for (idx, blk) in self.blocks.iter().enumerate() {
            let expected_hop = idx
                .checked_add(1)
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| {
                    TokenError::InvalidCapTokenChain("delegation chain overflow".to_string())
                })?;
            let (blk_digest, hop_vk) =
                validate_hop_structure(blk, expected_hop, &prev_digest, &expected_signer_key)?;
            if let Some(ref mut h) = *ibct_hasher {
                h.update(&blk_digest);
                h.update(&blk.sig);
            }
            if idx + 1 < self.blocks.len() {
                prev_digest = hash_digest_with_sig(&blk_digest, &blk.sig);
            }
            expected_signer_key = blk.next_key;
            digests[idx + 1] = blk_digest;
            sigs[idx + 1] = Signature::from_bytes(&blk.sig);
            vks[idx + 1] = hop_vk;
        }

        let mut msg_refs: [&[u8]; 8] = [&[]; 8];
        for (slot, digest) in msg_refs.iter_mut().zip(digests.iter()).take(total) {
            *slot = digest.as_slice();
        }
        verify_ed25519_batch_strict(&msg_refs[..total], &sigs[..total], &vks[..total])
            .map_err(map_chain_batch_verify_error)
    }

    fn verify_multihop_batch_heap(
        &self,
        total: usize,
        auth_digest: [u8; 32],
        auth_sig: Signature,
        root_vk: VerifyingKey,
        ibct_hasher: &mut Option<blake3::Hasher>,
    ) -> Result<(), TokenError> {
        let mut prev_digest = hash_digest_with_sig(&auth_digest, &self.authority.sig);
        let mut expected_signer_key = self.authority.next_key;
        let mut digests = Vec::with_capacity(total);
        let mut sigs = Vec::with_capacity(total);
        let mut vks = Vec::with_capacity(total);
        digests.push(auth_digest);
        sigs.push(auth_sig);
        vks.push(root_vk);

        for (idx, blk) in self.blocks.iter().enumerate() {
            let expected_hop = idx
                .checked_add(1)
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| {
                    TokenError::InvalidCapTokenChain("delegation chain overflow".to_string())
                })?;
            let (blk_digest, hop_vk) =
                validate_hop_structure(blk, expected_hop, &prev_digest, &expected_signer_key)?;
            if let Some(ref mut h) = *ibct_hasher {
                h.update(&blk_digest);
                h.update(&blk.sig);
            }
            if idx + 1 < self.blocks.len() {
                prev_digest = hash_digest_with_sig(&blk_digest, &blk.sig);
            }
            expected_signer_key = blk.next_key;
            digests.push(blk_digest);
            sigs.push(Signature::from_bytes(&blk.sig));
            vks.push(hop_vk);
        }

        let msg_refs: Vec<&[u8]> = digests.iter().map(<[u8; 32]>::as_slice).collect();
        verify_ed25519_batch_strict(&msg_refs, &sigs, &vks).map_err(map_chain_batch_verify_error)
    }

    fn compile_verified(&self, ibct_digest: String) -> Result<CompiledCapToken, TokenError> {
        let eff = self.fold_effective_caveats()?;
        let (allowed_tools, allowed_tools_fast) = match eff.allowed_tools {
            Some(set) => {
                let fast = CompiledStringSet::from_sorted_iter(
                    set.iter().map(|s| Box::<str>::from(s.as_str())),
                    set.len(),
                );
                let compat: HashSet<String> = set.into_iter().collect();
                (Some(compat), Some(fast))
            }
            None => (None, None),
        };
        let mut forbidden_exact_sorted: Vec<Box<str>> = Vec::new();
        let mut forbidden_exact = HashSet::new();
        let mut forbidden_prefixes_vec = Vec::new();
        for sink in eff.forbidden_sinks {
            if let Some(prefix) = sink.strip_suffix('*') {
                forbidden_prefixes_vec.push(prefix.to_string());
            } else {
                forbidden_exact_sorted.push(Box::<str>::from(sink.as_str()));
                forbidden_exact.insert(sink);
            }
        }
        let exact_len = forbidden_exact_sorted.len();
        let forbidden_exact_fast =
            CompiledStringSet::from_sorted_iter(forbidden_exact_sorted, exact_len);
        Ok(CompiledCapToken {
            token_id: Arc::from(self.authority.token_id.as_str()),
            sub: Arc::from(self.authority.sub.as_str()),
            root_seal_id: Arc::from(self.authority.root_seal_id.as_str()),
            epoch_prefix: self.authority.epoch_prefix,
            active_spiffe_id: eff.active_spiffe_id,
            active_agent_checksum: Arc::from(eff.active_agent_checksum.as_str()),
            ibct_digest: Arc::from(ibct_digest),
            iat: self.authority.iat,
            effective_exp: eff.effective_exp,
            max_spend_microusd: eff.max_spend_microusd,
            max_delegation_depth: eff.max_delegation_depth,
            current_depth: eff.current_depth,
            target_prefix: eff.target_prefix.map(Arc::<str>::from),
            required_context_class: eff.required_context_class,
            allowed_tools,
            forbidden_exact,
            forbidden_prefixes: forbidden_prefixes_vec.into_boxed_slice(),
            allowed_tools_fast,
            forbidden_exact_fast,
        })
    }

    /// Evaluates all Datalog caveats and monotonic attenuation invariants WITHOUT re-verifying
    /// cryptographic signatures. Used internally by [`CapTokenVerifier`] after verifying the
    /// immutable BLAKE3 chain digest under `root_verifying_key`.
    pub(crate) fn evaluate_caveats_for_query(
        &self,
        query: &AuthorizationQuery<'_>,
    ) -> Result<AuthorizationDecision<'_>, TokenError> {
        let current_depth = u32::try_from(self.blocks.len()).map_err(|_| {
            TokenError::NonMonotonicAttenuation("delegation depth overflow".to_string())
        })?;
        let active_spiffe_id = self
            .blocks
            .last()
            .map_or(&self.authority.actor_spiffe_id, |b| &b.actor_spiffe_id);
        let mut active_agent_checksum: &str = self
            .blocks
            .last()
            .map_or(self.authority.agent_checksum.as_str(), |b| {
                b.agent_checksum.as_str()
            });

        let mut prev_allowed: Option<&BTreeSet<String>> = None;
        let mut extra_authority_allowed: Option<Vec<&BTreeSet<String>>> = None;
        let mut max_spend_microusd: Option<u64> = None;
        let mut max_delegation_depth: Option<u32> = None;
        let mut effective_exp: u64 = self.authority.exp;
        let mut target_prefix: Option<&str> = None;
        let mut required_context_class: Option<ContextClass> = None;
        let mut pinned_agent_checksum: Option<&str> = None;

        evaluate_block_caveats_borrowed(
            &self.authority.caveats,
            false,
            query,
            &mut prev_allowed,
            &mut extra_authority_allowed,
            &mut max_spend_microusd,
            &mut max_delegation_depth,
            &mut effective_exp,
            &mut target_prefix,
            &mut required_context_class,
            &mut pinned_agent_checksum,
            &mut active_agent_checksum,
        )?;

        for (idx, blk) in self.blocks.iter().enumerate() {
            let hop = idx
                .checked_add(1)
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| {
                    TokenError::NonMonotonicAttenuation("delegation depth overflow".to_string())
                })?;
            if let Some(max_d) = max_delegation_depth {
                if hop > max_d {
                    return Err(TokenError::NonMonotonicAttenuation(format!(
                        "attenuation hop {hop} exceeds parent max_delegation_depth ({max_d})"
                    )));
                }
            }
            evaluate_block_caveats_borrowed(
                &blk.caveats,
                true,
                query,
                &mut prev_allowed,
                &mut extra_authority_allowed,
                &mut max_spend_microusd,
                &mut max_delegation_depth,
                &mut effective_exp,
                &mut target_prefix,
                &mut required_context_class,
                &mut pinned_agent_checksum,
                &mut active_agent_checksum,
            )?;
        }

        verify_final_query_bounds(
            self.authority.iat,
            effective_exp,
            max_delegation_depth,
            current_depth,
            active_agent_checksum,
            required_context_class,
            target_prefix,
            max_spend_microusd,
            query,
        )?;

        Ok(AuthorizationDecision {
            active_spiffe_id,
            active_agent_checksum,
            effective_exp,
            max_spend_microusd,
            current_depth,
        })
    }

    fn chain_cache_key(&self, root_verifying_key: &[u8; 32]) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(STRUCT_CAPCACHE_DOMAIN);
        h.update(root_verifying_key);
        h.update(&hash_authority_payload(&self.authority));
        h.update(&self.authority.sig);
        for blk in &self.blocks {
            h.update(&hash_attenuation_payload(blk));
            h.update(&blk.sig);
        }
        *h.finalize().as_bytes()
    }

    fn tip_next_key(&self) -> [u8; 32] {
        self.blocks
            .last()
            .map_or(self.authority.next_key, |b| b.next_key)
    }

    fn tip_block_digest(&self) -> [u8; 32] {
        if let Some(last) = self.blocks.last() {
            let digest = hash_attenuation_payload(last);
            hash_digest_with_sig(&digest, &last.sig)
        } else {
            let digest = hash_authority_payload(&self.authority);
            hash_digest_with_sig(&digest, &self.authority.sig)
        }
    }

    fn fold_effective_caveats(&self) -> Result<EffectiveCaveats, TokenError> {
        self.fold_effective_caveats_with_pin().map(|(eff, _)| eff)
    }

    fn fold_effective_caveats_with_pin(
        &self,
    ) -> Result<(EffectiveCaveats, Option<String>), TokenError> {
        let active_agent_checksum = self.blocks.last().map_or_else(
            || self.authority.agent_checksum.clone(),
            |b| b.agent_checksum.clone(),
        );
        let active_spiffe_id = self.blocks.last().map_or_else(
            || self.authority.actor_spiffe_id.clone(),
            |b| b.actor_spiffe_id.clone(),
        );
        let current_depth = u32::try_from(self.blocks.len()).map_err(|_| {
            TokenError::NonMonotonicAttenuation("delegation depth overflow".to_string())
        })?;

        let mut eff = EffectiveCaveats {
            allowed_tools: None,
            forbidden_sinks: BTreeSet::new(),
            max_spend_microusd: None,
            max_delegation_depth: None,
            effective_exp: self.authority.exp,
            target_prefix: None,
            required_context_class: None,
            active_agent_checksum,
            active_spiffe_id,
            current_depth,
        };
        let mut pinned_checksum: Option<String> = None;

        for caveat in &self.authority.caveats {
            apply_caveat_monotonically(&mut eff, &mut pinned_checksum, caveat, false)?;
        }

        for (idx, blk) in self.blocks.iter().enumerate() {
            let hop = idx
                .checked_add(1)
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| {
                    TokenError::NonMonotonicAttenuation("delegation depth overflow".to_string())
                })?;
            if let Some(max_d) = eff.max_delegation_depth {
                if hop > max_d {
                    return Err(TokenError::NonMonotonicAttenuation(format!(
                        "attenuation hop {hop} exceeds parent max_delegation_depth ({max_d})"
                    )));
                }
            }
            for caveat in &blk.caveats {
                apply_caveat_monotonically(&mut eff, &mut pinned_checksum, caveat, true)?;
            }
        }

        Ok((eff, pinned_checksum))
    }
}

#[allow(clippy::too_many_arguments)]
fn evaluate_block_caveats_borrowed<'a>(
    caveats: &'a [Caveat],
    enforce_child_narrowing: bool,
    query: &AuthorizationQuery<'_>,
    prev_allowed: &mut Option<&'a BTreeSet<String>>,
    extra_authority_allowed: &mut Option<Vec<&'a BTreeSet<String>>>,
    max_spend_microusd: &mut Option<u64>,
    max_delegation_depth: &mut Option<u32>,
    effective_exp: &mut u64,
    target_prefix: &mut Option<&'a str>,
    required_context_class: &mut Option<ContextClass>,
    pinned_agent_checksum: &mut Option<&'a str>,
    active_agent_checksum: &mut &'a str,
) -> Result<(), TokenError> {
    for caveat in caveats {
        match caveat {
            Caveat::AllowedTools(tools) => {
                eval_allowed_tools_borrowed(
                    tools,
                    enforce_child_narrowing,
                    query.tool_name,
                    prev_allowed,
                    extra_authority_allowed,
                )?;
            }
            Caveat::ForbiddenSinks(sinks) => {
                for forbidden in sinks {
                    if sink_matches(forbidden, query.tool_name)
                        || sink_matches(forbidden, query.target_uri)
                    {
                        return Err(TokenError::CaveatDenied(format!(
                            "tool `{}` / target `{}` matched forbidden sink `{forbidden}`",
                            query.tool_name, query.target_uri
                        )));
                    }
                }
            }
            Caveat::MaxSpendMicroUsd(cap) => {
                narrow_u64_cap(
                    max_spend_microusd,
                    *cap,
                    enforce_child_narrowing,
                    "MaxSpendMicroUsd",
                )?;
            }
            Caveat::MaxDelegationDepth(depth) => {
                if let Some(current) = *max_delegation_depth {
                    if enforce_child_narrowing && *depth > current {
                        return Err(TokenError::NonMonotonicAttenuation(format!(
                            "child MaxDelegationDepth ({depth}) exceeds parent depth ({current})"
                        )));
                    }
                    *max_delegation_depth = Some(current.min(*depth));
                } else {
                    *max_delegation_depth = Some(*depth);
                }
            }
            Caveat::ExpiresAt(exp) => {
                if enforce_child_narrowing && *exp > *effective_exp {
                    return Err(TokenError::NonMonotonicAttenuation(format!(
                        "child ExpiresAt ({exp}) exceeds parent expiration ({effective_exp})"
                    )));
                }
                *effective_exp = (*effective_exp).min(*exp);
            }
            Caveat::TargetPrefix(prefix) => {
                if let Some(current) = *target_prefix {
                    if !prefix.starts_with(current) {
                        return Err(TokenError::NonMonotonicAttenuation(format!(
                            "child TargetPrefix `{prefix}` does not narrow parent prefix `{current}`"
                        )));
                    }
                }
                *target_prefix = Some(prefix.as_str());
            }
            Caveat::RequireContextClass(class) => {
                if let Some(current) = *required_context_class {
                    if current == ContextClass::UntrustedWorkerZeroSecret
                        && *class == ContextClass::PrivilegedPlannerCleanOnly
                    {
                        return Err(TokenError::NonMonotonicAttenuation(
                            "cannot upgrade UNTRUSTED_WORKER_ZERO_SECRET back to PRIVILEGED_PLANNER_CLEAN_ONLY"
                                .to_string(),
                        ));
                    }
                }
                *required_context_class = Some(*class);
            }
            Caveat::RequireAgentChecksum(checksum) => {
                if let Some(existing) = *pinned_agent_checksum {
                    if existing != checksum.as_str() {
                        return Err(TokenError::NonMonotonicAttenuation(format!(
                            "cannot override RequireAgentChecksum `{existing}` with `{checksum}`"
                        )));
                    }
                }
                *pinned_agent_checksum = Some(checksum.as_str());
                *active_agent_checksum = checksum.as_str();
            }
        }
    }
    Ok(())
}

fn eval_allowed_tools_borrowed<'a>(
    tools: &'a BTreeSet<String>,
    enforce_child_narrowing: bool,
    tool_name: &str,
    prev_allowed: &mut Option<&'a BTreeSet<String>>,
    extra_authority_allowed: &mut Option<Vec<&'a BTreeSet<String>>>,
) -> Result<(), TokenError> {
    if enforce_child_narrowing {
        if let Some(parent) = *prev_allowed {
            let subset_of_parent = tools.is_subset(parent)
                && extra_authority_allowed
                    .as_ref()
                    .is_none_or(|extras| extras.iter().all(|s| tools.is_subset(s)));
            if !subset_of_parent {
                return Err(TokenError::NonMonotonicAttenuation(
                    "child AllowedTools must be a subset of parent AllowedTools".to_string(),
                ));
            }
            *extra_authority_allowed = None;
        }
        *prev_allowed = Some(tools);
    } else if prev_allowed.is_none() {
        *prev_allowed = Some(tools);
    } else {
        extra_authority_allowed
            .get_or_insert_with(Vec::new)
            .push(tools);
    }
    if !tools.contains(tool_name) {
        return Err(TokenError::CaveatDenied(format!(
            "tool `{tool_name}` is not in effective allowed_tools set"
        )));
    }
    Ok(())
}

fn narrow_u64_cap(
    slot: &mut Option<u64>,
    cap: u64,
    enforce_child_narrowing: bool,
    label: &str,
) -> Result<(), TokenError> {
    if let Some(current) = *slot {
        if enforce_child_narrowing && cap > current {
            return Err(TokenError::NonMonotonicAttenuation(format!(
                "child {label} ({cap}) exceeds parent cap ({current})"
            )));
        }
        *slot = Some(current.min(cap));
    } else {
        *slot = Some(cap);
    }
    Ok(())
}

fn apply_caveat_monotonically(
    eff: &mut EffectiveCaveats,
    pinned_agent_checksum: &mut Option<String>,
    caveat: &Caveat,
    enforce_child_narrowing: bool,
) -> Result<(), TokenError> {
    match caveat {
        Caveat::AllowedTools(tools) => {
            if let Some(ref mut current) = eff.allowed_tools {
                if enforce_child_narrowing && !tools.is_subset(current) {
                    return Err(TokenError::NonMonotonicAttenuation(
                        "child AllowedTools must be a subset of parent AllowedTools".to_string(),
                    ));
                }
                current.retain(|t| tools.contains(t));
            } else {
                eff.allowed_tools = Some(tools.clone());
            }
        }
        Caveat::ForbiddenSinks(sinks) => {
            eff.forbidden_sinks.extend(sinks.iter().cloned());
        }
        Caveat::MaxSpendMicroUsd(cap) => {
            if let Some(current) = eff.max_spend_microusd {
                if enforce_child_narrowing && *cap > current {
                    return Err(TokenError::NonMonotonicAttenuation(format!(
                        "child MaxSpendMicroUsd ({cap}) exceeds parent cap ({current})"
                    )));
                }
                eff.max_spend_microusd = Some(current.min(*cap));
            } else {
                eff.max_spend_microusd = Some(*cap);
            }
        }
        Caveat::MaxDelegationDepth(depth) => {
            if let Some(current) = eff.max_delegation_depth {
                if enforce_child_narrowing && *depth > current {
                    return Err(TokenError::NonMonotonicAttenuation(format!(
                        "child MaxDelegationDepth ({depth}) exceeds parent depth ({current})"
                    )));
                }
                eff.max_delegation_depth = Some(current.min(*depth));
            } else {
                eff.max_delegation_depth = Some(*depth);
            }
        }
        Caveat::ExpiresAt(exp) => {
            if enforce_child_narrowing && *exp > eff.effective_exp {
                return Err(TokenError::NonMonotonicAttenuation(format!(
                    "child ExpiresAt ({exp}) exceeds parent expiration ({})",
                    eff.effective_exp
                )));
            }
            eff.effective_exp = eff.effective_exp.min(*exp);
        }
        Caveat::TargetPrefix(prefix) => {
            if let Some(ref current) = eff.target_prefix {
                if !prefix.starts_with(current.as_str()) {
                    return Err(TokenError::NonMonotonicAttenuation(format!(
                        "child TargetPrefix `{prefix}` does not narrow parent prefix `{current}`"
                    )));
                }
            }
            eff.target_prefix = Some(prefix.clone());
        }
        Caveat::RequireContextClass(class) => {
            if let Some(current) = eff.required_context_class {
                if current == ContextClass::UntrustedWorkerZeroSecret
                    && *class == ContextClass::PrivilegedPlannerCleanOnly
                {
                    return Err(TokenError::NonMonotonicAttenuation(
                        "cannot upgrade UNTRUSTED_WORKER_ZERO_SECRET back to PRIVILEGED_PLANNER_CLEAN_ONLY"
                            .to_string(),
                    ));
                }
            }
            eff.required_context_class = Some(*class);
        }
        Caveat::RequireAgentChecksum(checksum) => {
            if let Some(ref existing) = *pinned_agent_checksum {
                if existing != checksum {
                    return Err(TokenError::NonMonotonicAttenuation(format!(
                        "cannot override RequireAgentChecksum `{existing}` with `{checksum}`"
                    )));
                }
            }
            *pinned_agent_checksum = Some(checksum.clone());
            eff.active_agent_checksum.clone_from(checksum);
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn verify_final_query_bounds(
    iat: u64,
    effective_exp: u64,
    max_delegation_depth: Option<u32>,
    current_depth: u32,
    active_agent_checksum: &str,
    required_context_class: Option<ContextClass>,
    target_prefix: Option<&str>,
    max_spend_microusd: Option<u64>,
    query: &AuthorizationQuery<'_>,
) -> Result<(), TokenError> {
    if query.now_unix_sec < iat || query.now_unix_sec > effective_exp {
        return Err(TokenError::CaveatDenied(format!(
            "token outside valid time window ({iat}..={effective_exp}) at {}",
            query.now_unix_sec
        )));
    }
    if let Some(max_d) = max_delegation_depth {
        if current_depth > max_d {
            return Err(TokenError::CaveatDenied(format!(
                "delegation depth {current_depth} exceeds limit {max_d}"
            )));
        }
    }
    if query.active_agent_checksum != active_agent_checksum {
        return Err(TokenError::AgentChecksumMismatch {
            expected: active_agent_checksum.to_string(),
            observed: query.active_agent_checksum.to_string(),
        });
    }
    if let Some(req_class) = required_context_class {
        if query.active_context_class != req_class {
            return Err(TokenError::CaveatDenied(format!(
                "active context class `{:?}` does not satisfy required `{req_class:?}`",
                query.active_context_class
            )));
        }
    }
    if let Some(prefix) = target_prefix {
        if !query.target_uri.starts_with(prefix) {
            return Err(TokenError::CaveatDenied(format!(
                "target_uri `{}` does not match required prefix `{prefix}`",
                query.target_uri
            )));
        }
    }
    if let Some(max_spend) = max_spend_microusd {
        if query.requested_spend_microusd > max_spend {
            return Err(TokenError::CaveatDenied(format!(
                "requested spend {} micro-USD exceeds cap {max_spend}",
                query.requested_spend_microusd
            )));
        }
    }
    Ok(())
}

fn sink_matches(pattern: &str, candidate: &str) -> bool {
    if pattern == candidate {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        return candidate.starts_with(prefix);
    }
    false
}

fn hash_digest_with_sig(payload_digest: &[u8; 32], sig: &[u8; 64]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(payload_digest);
    h.update(sig);
    *h.finalize().as_bytes()
}

fn hash_len_str(h: &mut blake3::Hasher, s: &str) {
    let len = u32::try_from(s.len()).unwrap_or(u32::MAX);
    h.update(&len.to_be_bytes());
    h.update(s.as_bytes());
}

fn hash_caveats(h: &mut blake3::Hasher, caveats: &[Caveat]) {
    let count = u32::try_from(caveats.len()).unwrap_or(u32::MAX);
    h.update(&count.to_be_bytes());
    for caveat in caveats {
        match caveat {
            Caveat::AllowedTools(set) => {
                h.update(&[0x01]);
                let n = u32::try_from(set.len()).unwrap_or(u32::MAX);
                h.update(&n.to_be_bytes());
                for item in set {
                    hash_len_str(h, item);
                }
            }
            Caveat::ForbiddenSinks(set) => {
                h.update(&[0x02]);
                let n = u32::try_from(set.len()).unwrap_or(u32::MAX);
                h.update(&n.to_be_bytes());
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

fn hash_authority_payload(auth: &AuthorityBlock) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(CAPTOKEN_AUTHORITY_DOMAIN);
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
    *h.finalize().as_bytes()
}

fn hash_attenuation_payload(blk: &AttenuationBlock) -> [u8; 32] {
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

fn validate_hop_structure(
    blk: &AttenuationBlock,
    expected_hop: u32,
    prev_digest: &[u8; 32],
    expected_signer_key: &[u8; 32],
) -> Result<([u8; 32], VerifyingKey), TokenError> {
    if blk.hop_index != expected_hop {
        return Err(TokenError::InvalidCapTokenChain(format!(
            "expected hop_index {expected_hop}, got {}",
            blk.hop_index
        )));
    }
    if blk.prev_block_digest != *prev_digest {
        return Err(TokenError::InvalidCapTokenChain(format!(
            "broken BLAKE3 block link at hop {expected_hop}"
        )));
    }
    if *expected_signer_key == [0u8; 32] {
        return Err(TokenError::InvalidCapTokenChain(format!(
            "hop {expected_hop} follows a sealed block"
        )));
    }
    let hop_vk = VerifyingKey::from_bytes(expected_signer_key).map_err(|_| {
        TokenError::InvalidCapTokenChain(format!("invalid next_key at hop {expected_hop}"))
    })?;
    Ok((hash_attenuation_payload(blk), hop_vk))
}

fn map_chain_batch_verify_error(fail_idx: usize) -> TokenError {
    if fail_idx == 0 {
        TokenError::InvalidCapTokenChain("authority Ed25519 signature invalid".to_string())
    } else {
        TokenError::InvalidCapTokenChain(format!("invalid Ed25519 signature at hop {fail_idx}"))
    }
}

#[derive(Debug)]
struct RawL1Entry {
    slot: u64,
    epoch: u64,
    root_key: [u8; 32],
    raw_token: Arc<str>,
    compiled: Arc<CompiledCapToken>,
}

#[derive(Debug, Clone)]
enum CapCacheEntry {
    Raw {
        root_key: [u8; 32],
        raw_token: Arc<str>,
        compiled: Arc<CompiledCapToken>,
    },
    Structured {
        digest: [u8; 32],
        compiled: Arc<CompiledCapToken>,
    },
}

/// High-throughput offline [`CapToken`] verifier for L7 proxies (`caplock-proxy`).
///
/// Stores pre-verified, pre-folded [`CompiledCapToken`] records inside a 16-slot wait-free
/// [`ArcSwapOption`] L1 front-cache backed by a two-generation bounded cache (`current` +
/// `previous` [`DashMap`]s) that rotates smoothly at `max_cached_chains / 2` and promotes warm
/// hits from `previous` into `current` for zero thundering-herd eviction cliffs.
///
/// Raw header lookups index the cache with a per-instance `OsRng`-seeded 4-lane universal `u64`
/// block hash and verify **exact byte-for-byte equality** on `(root_verifying_key, raw_base64url)`,
/// combining `HashDoS` resistance with zero collision risk and sub-microsecond hot verification.
///
/// Live Datalog caveats (`tool_name`, `target_uri`, `now_unix_sec`, `requested_spend_microusd`,
/// `agent_checksum`, `context_class`) are ALWAYS evaluated fresh on every request via
/// [`CompiledCapToken::authorize`].
#[derive(Debug)]
pub struct CapTokenVerifier {
    max_cached_chains: usize,
    raw_hash_seed: [u64; 4],
    l1_raw: [ArcSwapOption<RawL1Entry>; RAW_L1_SLOTS],
    generations: [DashMap<u64, CapCacheEntry, IdentityU64BuildHasher>; 2],
    active_gen: AtomicU64,
    rotate_gate: Mutex<()>,
}

impl Default for CapTokenVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl CapTokenVerifier {
    /// Creates a verifier with default capacity (`16,384` compiled token chains across two
    /// generations).
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(16_384)
    }

    /// Creates a verifier with an explicit maximum cached chain count across both generations.
    #[must_use]
    pub fn with_capacity(max_cached_chains: usize) -> Self {
        let mut rng = OsRng;
        let raw_hash_seed = [
            rng.next_u64(),
            rng.next_u64(),
            rng.next_u64(),
            rng.next_u64(),
        ];
        Self {
            max_cached_chains: max_cached_chains.max(1),
            raw_hash_seed,
            l1_raw: core::array::from_fn(|_| ArcSwapOption::empty()),
            generations: [
                DashMap::with_hasher(IdentityU64BuildHasher),
                DashMap::with_hasher(IdentityU64BuildHasher),
            ],
            active_gen: AtomicU64::new(0),
            rotate_gate: Mutex::new(()),
        }
    }

    /// Raw-wire fast path for L7 proxies: verifies and compiles a `Base64URL`-encoded
    /// `X-Caplock-Token` header, caching the pre-folded [`CompiledCapToken`] in a 16-slot
    /// wait-free L1 front-cache backed by a two-generation [`DashMap`], indexed by a per-instance
    /// `OsRng`-seeded 4-lane universal `u64` block hash and verified by exact
    /// `(root_verifying_key, raw_base64url)` byte equality.
    ///
    /// On cache hit, returns `Arc::clone` immediately with zero `Base64URL` decoding, zero JSON
    /// parsing, zero Ed25519 verification, and zero caveat folding.
    ///
    /// # Errors
    /// Returns [`TokenError`] if `Base64URL`/JSON decoding, Ed25519 `verify_strict`, block
    /// linkage, or monotonic caveat folding fails.
    pub fn verify_raw_header(
        &self,
        raw_base64url: &str,
        root_verifying_key: &[u8; 32],
    ) -> Result<Arc<CompiledCapToken>, TokenError> {
        let slot = self.raw_header_cache_slot(raw_base64url, root_verifying_key);
        let cur_epoch = self.active_gen.load(Ordering::Acquire);
        let l1_idx = usize::try_from(slot & 15).unwrap_or(0);
        if let Some(entry) = self.l1_raw[l1_idx].load().as_deref() {
            if entry.epoch == cur_epoch
                && entry.slot == slot
                && entry.root_key == *root_verifying_key
                && entry.raw_token.as_ref() == raw_base64url
            {
                return Ok(Arc::clone(&entry.compiled));
            }
        }
        if let Some(cached) =
            self.lookup_raw_cached(slot, l1_idx, raw_base64url, root_verifying_key)
        {
            return Ok(cached);
        }
        let token = CapToken::decode_base64url(raw_base64url)?;
        let ibct_digest = token.verify_signatures_and_links_with_ibct(root_verifying_key)?;
        let compiled = Arc::new(token.compile_verified(ibct_digest)?);
        let raw_token: Arc<str> = Arc::from(raw_base64url);
        let inserted_epoch = self.insert_cached(
            slot,
            CapCacheEntry::Raw {
                root_key: *root_verifying_key,
                raw_token: Arc::clone(&raw_token),
                compiled: Arc::clone(&compiled),
            },
        );
        self.populate_l1(
            l1_idx,
            slot,
            inserted_epoch,
            root_verifying_key,
            raw_token,
            Arc::clone(&compiled),
        );
        Ok(compiled)
    }

    /// Verifies `token` under `root_verifying_key` (consulting the two-generation compiled-token
    /// cache) and runs fresh deterministic Datalog caveat evaluation for `query`.
    ///
    /// # Errors
    /// Returns [`TokenError`] on any cryptographic, monotonic, or caveat violation.
    pub fn verify_and_authorize<'a>(
        &self,
        token: &'a CapToken,
        root_verifying_key: &[u8; 32],
        query: &AuthorizationQuery<'_>,
    ) -> Result<AuthorizationDecision<'a>, TokenError> {
        let digest = token.chain_cache_key(root_verifying_key);
        let slot = self.structured_cache_slot(&digest);
        let compiled = if let Some(cached) = self.lookup_structured_cached(slot, &digest) {
            cached
        } else {
            let ibct_digest = token.verify_signatures_and_links_with_ibct(root_verifying_key)?;
            let compiled = Arc::new(token.compile_verified(ibct_digest)?);
            let _ = self.insert_cached(
                slot,
                CapCacheEntry::Structured {
                    digest,
                    compiled: Arc::clone(&compiled),
                },
            );
            compiled
        };
        let decision = compiled.authorize(query)?;
        let active_spiffe_id = token
            .blocks
            .last()
            .map_or(&token.authority.actor_spiffe_id, |b| &b.actor_spiffe_id);
        let tip_checksum = token
            .blocks
            .last()
            .map_or(token.authority.agent_checksum.as_str(), |b| {
                b.agent_checksum.as_str()
            });
        let active_agent_checksum = if tip_checksum == decision.active_agent_checksum {
            tip_checksum
        } else {
            find_pinned_checksum_in_token(token).unwrap_or(tip_checksum)
        };
        Ok(AuthorizationDecision {
            active_spiffe_id,
            active_agent_checksum,
            effective_exp: decision.effective_exp,
            max_spend_microusd: decision.max_spend_microusd,
            current_depth: decision.current_depth,
        })
    }

    /// Returns the total number of cached entries across both generations (`current + previous`).
    #[must_use]
    pub fn cached_chain_count(&self) -> usize {
        self.generations[0].len() + self.generations[1].len()
    }

    /// Returns `(current_generation_len, previous_generation_len)` for observability and testing.
    #[must_use]
    pub fn generation_counts(&self) -> (usize, usize) {
        let cur = usize::try_from(self.active_gen.load(Ordering::Acquire) & 1).unwrap_or(0);
        (self.generations[cur].len(), self.generations[cur ^ 1].len())
    }

    #[inline]
    fn raw_header_cache_slot(&self, raw_base64url: &str, root_verifying_key: &[u8; 32]) -> u64 {
        let bytes = raw_base64url.as_bytes();
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let [k0, k1, k2, k3] = load_4xu64_le(root_verifying_key);

        let mut s0 = splitmix64(self.raw_hash_seed[0] ^ k0 ^ len);
        let mut s1 = splitmix64(self.raw_hash_seed[1] ^ k1);
        let mut s2 = splitmix64(self.raw_hash_seed[2] ^ k2);
        let mut s3 = splitmix64(self.raw_hash_seed[3] ^ k3);

        let mut chunks = bytes.chunks_exact(32);
        for chunk in &mut chunks {
            if let Ok(arr) = <&[u8; 32]>::try_from(chunk) {
                let [w0, w1, w2, w3] = load_4xu64_le(arr);
                s0 = (s0 ^ w0).wrapping_mul(HASH_LANE_M0).rotate_left(31);
                s1 = (s1 ^ w1).wrapping_mul(HASH_LANE_M1).rotate_left(29);
                s2 = (s2 ^ w2).wrapping_mul(HASH_LANE_M2).rotate_left(27);
                s3 = (s3 ^ w3).wrapping_mul(HASH_LANE_M3).rotate_left(23);
            }
        }

        let rem = chunks.remainder();
        let mut rem_chunks = rem.chunks_exact(8);
        if let Some(c) = rem_chunks.next() {
            if let Ok(arr) = <&[u8; 8]>::try_from(c) {
                s0 = (s0 ^ u64::from_le_bytes(*arr))
                    .wrapping_mul(HASH_LANE_M0)
                    .rotate_left(31);
            }
        }
        if let Some(c) = rem_chunks.next() {
            if let Ok(arr) = <&[u8; 8]>::try_from(c) {
                s1 = (s1 ^ u64::from_le_bytes(*arr))
                    .wrapping_mul(HASH_LANE_M1)
                    .rotate_left(29);
            }
        }
        if let Some(c) = rem_chunks.next() {
            if let Ok(arr) = <&[u8; 8]>::try_from(c) {
                s2 = (s2 ^ u64::from_le_bytes(*arr))
                    .wrapping_mul(HASH_LANE_M2)
                    .rotate_left(27);
            }
        }
        let tail = rem_chunks.remainder();
        if !tail.is_empty() {
            let mut tail_buf = [0_u8; 8];
            tail_buf[..tail.len()].copy_from_slice(tail);
            let tw = u64::from_le_bytes(tail_buf);
            s3 = (s3 ^ tw).wrapping_mul(HASH_LANE_M3).rotate_left(23);
        }

        let folded = splitmix64(s0 ^ s1.rotate_left(17))
            ^ splitmix64(s2.rotate_left(33) ^ s3.rotate_left(49))
            ^ len.wrapping_mul(HASH_LANE_M0);
        splitmix64(folded)
    }

    #[inline]
    fn structured_cache_slot(&self, digest: &[u8; 32]) -> u64 {
        let mut lo = [0_u8; 8];
        lo.copy_from_slice(&digest[..8]);
        u64::from_le_bytes(lo) ^ self.raw_hash_seed[0]
    }

    #[inline]
    fn populate_l1(
        &self,
        l1_idx: usize,
        slot: u64,
        epoch: u64,
        root_verifying_key: &[u8; 32],
        raw_token: Arc<str>,
        compiled: Arc<CompiledCapToken>,
    ) {
        self.l1_raw[l1_idx].store(Some(Arc::new(RawL1Entry {
            slot,
            epoch,
            root_key: *root_verifying_key,
            raw_token,
            compiled,
        })));
    }

    fn lookup_raw_cached(
        &self,
        slot: u64,
        l1_idx: usize,
        raw_base64url: &str,
        root_verifying_key: &[u8; 32],
    ) -> Option<Arc<CompiledCapToken>> {
        let cur_epoch = self.active_gen.load(Ordering::Acquire);
        let cur_idx = usize::try_from(cur_epoch & 1).unwrap_or(0);
        let cur_hit = self.generations[cur_idx].get(&slot).and_then(|entry| {
            if let CapCacheEntry::Raw {
                root_key,
                raw_token,
                compiled,
            } = entry.value()
            {
                if root_key == root_verifying_key && raw_token.as_ref() == raw_base64url {
                    return Some((Arc::clone(raw_token), Arc::clone(compiled)));
                }
            }
            None
        });
        if let Some((raw_token, compiled)) = cur_hit {
            self.populate_l1(
                l1_idx,
                slot,
                cur_epoch,
                root_verifying_key,
                raw_token,
                Arc::clone(&compiled),
            );
            return Some(compiled);
        }
        if self.max_cached_chains < 2 {
            return None;
        }
        let prev_idx = cur_idx ^ 1;
        // Clone Arcs and drop shard guard before promotion so concurrent rotation cannot deadlock.
        let promoted = self.generations[prev_idx].get(&slot).and_then(|entry| {
            if let CapCacheEntry::Raw {
                root_key,
                raw_token,
                compiled,
            } = entry.value()
            {
                if root_key == root_verifying_key && raw_token.as_ref() == raw_base64url {
                    return Some((Arc::clone(raw_token), Arc::clone(compiled)));
                }
            }
            None
        });
        if let Some((raw_token, compiled)) = promoted {
            let inserted_epoch = self.insert_cached(
                slot,
                CapCacheEntry::Raw {
                    root_key: *root_verifying_key,
                    raw_token: Arc::clone(&raw_token),
                    compiled: Arc::clone(&compiled),
                },
            );
            self.populate_l1(
                l1_idx,
                slot,
                inserted_epoch,
                root_verifying_key,
                raw_token,
                Arc::clone(&compiled),
            );
            return Some(compiled);
        }
        None
    }

    fn lookup_structured_cached(
        &self,
        slot: u64,
        digest: &[u8; 32],
    ) -> Option<Arc<CompiledCapToken>> {
        let cur_idx = usize::try_from(self.active_gen.load(Ordering::Acquire) & 1).unwrap_or(0);
        if let Some(entry) = self.generations[cur_idx].get(&slot) {
            if let CapCacheEntry::Structured {
                digest: stored,
                compiled,
            } = entry.value()
            {
                if stored == digest {
                    return Some(Arc::clone(compiled));
                }
            }
        }
        if self.max_cached_chains < 2 {
            return None;
        }
        let prev_idx = cur_idx ^ 1;
        let promoted = self.generations[prev_idx].get(&slot).and_then(|entry| {
            if let CapCacheEntry::Structured {
                digest: stored,
                compiled,
            } = entry.value()
            {
                if stored == digest {
                    return Some(Arc::clone(compiled));
                }
            }
            None
        });
        if let Some(compiled) = promoted {
            let _ = self.insert_cached(
                slot,
                CapCacheEntry::Structured {
                    digest: *digest,
                    compiled: Arc::clone(&compiled),
                },
            );
            return Some(compiled);
        }
        None
    }

    fn insert_cached(&self, slot: u64, entry: CapCacheEntry) -> u64 {
        if self.max_cached_chains < 2 {
            let _gate = self.rotate_gate.lock();
            let mut cur_epoch = self.active_gen.load(Ordering::Acquire);
            let cur_idx = usize::try_from(cur_epoch & 1).unwrap_or(0);
            if self.generations[cur_idx].len() >= self.max_cached_chains {
                self.generations[cur_idx].clear();
                // Advance epoch by 2 so `cur_idx` stays unchanged while invalidating all L1 slots.
                cur_epoch = cur_epoch.wrapping_add(2);
                self.active_gen.store(cur_epoch, Ordering::Release);
            }
            self.generations[cur_idx].insert(slot, entry);
            return cur_epoch;
        }

        let gen_limit = self.max_cached_chains / 2;
        let cur_epoch = self.active_gen.load(Ordering::Acquire);
        let cur_idx = usize::try_from(cur_epoch & 1).unwrap_or(0);
        if self.generations[cur_idx].len() >= gen_limit {
            let _gate = self.rotate_gate.lock();
            let mut active_epoch = self.active_gen.load(Ordering::Acquire);
            let active = usize::try_from(active_epoch & 1).unwrap_or(0);
            if self.generations[active].len() >= gen_limit {
                let next_epoch = active_epoch.wrapping_add(1);
                let next = usize::try_from(next_epoch & 1).unwrap_or(0);
                self.generations[next].clear();
                self.active_gen.store(next_epoch, Ordering::Release);
                active_epoch = next_epoch;
            }
            let target = usize::try_from(active_epoch & 1).unwrap_or(0);
            self.generations[target].insert(slot, entry);
            return active_epoch;
        }
        self.generations[cur_idx].insert(slot, entry);
        cur_epoch
    }
}

fn find_pinned_checksum_in_token(token: &CapToken) -> Option<&str> {
    for blk in token.blocks.iter().rev() {
        for caveat in blk.caveats.iter().rev() {
            if let Caveat::RequireAgentChecksum(chk) = caveat {
                return Some(chk.as_str());
            }
        }
    }
    for caveat in token.authority.caveats.iter().rev() {
        if let Caveat::RequireAgentChecksum(chk) = caveat {
            return Some(chk.as_str());
        }
    }
    None
}

mod sig_hex {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8; 64], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 64], D::Error> {
        let hex_str = String::deserialize(d)?;
        let mut out = [0u8; 64];
        hex::decode_to_slice(&hex_str, &mut out).map_err(serde::de::Error::custom)?;
        Ok(out)
    }
}
