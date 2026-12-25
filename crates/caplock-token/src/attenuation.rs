//! Cryptographic Biscuit-style Monotonic Capability Attenuation Tokens (`CapToken`).
//!
//! Multi-block Ed25519-chained tokens where each delegation hop signs over the BLAKE3 digest
//! of the preceding block and can ONLY monotonically narrow caveats (allowed tools subset,
//! forbidden sinks superset, lower spend cap, lower delegation depth, earlier expiration,
//! narrower target URI prefix, and monotonic context-class lock). Verification is offline
//! with zero `IdP` round-trips and runs in `< 0.1 ms`.

use std::collections::BTreeSet;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use dashmap::DashSet;
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use intentseal_verify::{IntentSealV1, VerifiedSeal};
use serde::{Deserialize, Serialize};

use crate::error::TokenError;
use crate::spiffe::SpiffeId;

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

    fn verify_signatures_and_links(&self, root_verifying_key: &[u8; 32]) -> Result<(), TokenError> {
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
        root_vk
            .verify_strict(&auth_digest, &auth_sig)
            .map_err(|_| {
                TokenError::InvalidCapTokenChain("authority Ed25519 signature invalid".to_string())
            })?;

        let mut prev_digest = hash_digest_with_sig(&auth_digest, &self.authority.sig);
        let mut expected_signer_key = self.authority.next_key;

        for (idx, blk) in self.blocks.iter().enumerate() {
            let expected_hop = idx
                .checked_add(1)
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| {
                    TokenError::InvalidCapTokenChain("delegation chain overflow".to_string())
                })?;
            if blk.hop_index != expected_hop {
                return Err(TokenError::InvalidCapTokenChain(format!(
                    "expected hop_index {expected_hop}, got {}",
                    blk.hop_index
                )));
            }
            if blk.prev_block_digest != prev_digest {
                return Err(TokenError::InvalidCapTokenChain(format!(
                    "broken BLAKE3 block link at hop {expected_hop}"
                )));
            }
            if expected_signer_key == [0u8; 32] {
                return Err(TokenError::InvalidCapTokenChain(format!(
                    "hop {expected_hop} follows a sealed block"
                )));
            }
            let hop_vk = VerifyingKey::from_bytes(&expected_signer_key).map_err(|_| {
                TokenError::InvalidCapTokenChain(format!("invalid next_key at hop {expected_hop}"))
            })?;
            let blk_digest = hash_attenuation_payload(blk);
            let blk_sig = Signature::from_bytes(&blk.sig);
            hop_vk.verify_strict(&blk_digest, &blk_sig).map_err(|_| {
                TokenError::InvalidCapTokenChain(format!(
                    "invalid Ed25519 signature at hop {expected_hop}"
                ))
            })?;

            prev_digest = hash_digest_with_sig(&blk_digest, &blk.sig);
            expected_signer_key = blk.next_key;
        }

        Ok(())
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

/// High-throughput offline [`CapToken`] verifier for L7 proxies (`caplock-proxy`).
///
/// Caches immutable cryptographic chain verification proofs keyed by the full 256-bit BLAKE3
/// commitment `BLAKE3(root_verifying_key || authority_payload || authority_sig || blocks...)`
/// while ALWAYS re-evaluating live Datalog caveats (`tool_name`, `target_uri`, `now_unix_sec`,
/// `requested_spend_microusd`, `agent_checksum`, `context_class`) on every invocation.
#[derive(Debug)]
pub struct CapTokenVerifier {
    max_cached_chains: usize,
    verified_chains: DashSet<[u8; 32]>,
}

impl Default for CapTokenVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl CapTokenVerifier {
    /// Creates a verifier with default capacity (`16,384` verified token chains).
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(16_384)
    }

    /// Creates a verifier with an explicit maximum cached chain count.
    #[must_use]
    pub fn with_capacity(max_cached_chains: usize) -> Self {
        Self {
            max_cached_chains: max_cached_chains.max(1),
            verified_chains: DashSet::new(),
        }
    }

    /// Verifies `token` under `root_verifying_key` (consulting the BLAKE3 commitment cache) and
    /// runs fresh deterministic Datalog caveat evaluation for `query`.
    ///
    /// # Errors
    /// Returns [`TokenError`] on any cryptographic, monotonic, or caveat violation.
    pub fn verify_and_authorize<'a>(
        &self,
        token: &'a CapToken,
        root_verifying_key: &[u8; 32],
        query: &AuthorizationQuery<'_>,
    ) -> Result<AuthorizationDecision<'a>, TokenError> {
        let key = token.chain_cache_key(root_verifying_key);
        if !self.verified_chains.contains(&key) {
            token.verify_signatures_and_links(root_verifying_key)?;
            if self.verified_chains.len() >= self.max_cached_chains {
                self.verified_chains.clear();
            }
            self.verified_chains.insert(key);
        }
        token.evaluate_caveats_for_query(query)
    }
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
