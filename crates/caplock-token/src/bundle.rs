//! `BuildTrustBundle/v1` (`in-toto` Statement v1 + DSSE v1.0 PAE) verifier,
//! deterministic `agent_checksum` derivation, and pinned MCP manifest registry.

use std::collections::{BTreeMap, BTreeSet};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use intentseal_verify::canonicalize_jcs;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use subtle::ConstantTimeEq as _;

use crate::error::TokenError;

/// Canonical `in-toto` Statement v1 `_type` URI.
pub const IN_TOTO_STATEMENT_V1: &str = "https://in-toto.io/Statement/v1";

/// Canonical `BuildTrustBundle/v1` `predicateType` URI.
pub const BUILD_TRUST_BUNDLE_PREDICATE_V1: &str = "https://ironforge.dev/BuildTrustBundle/v1";

/// Canonical DSSE v1.0 `payloadType` for `in-toto` statements.
pub const DSSE_IN_TOTO_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";

/// Domain separation prefix string used when computing `agent_checksum` BLAKE3 digests.
pub const AGENT_CHECKSUM_DOMAIN_V1: &str = "caplock.checksum.v1";

/// NUL-terminated domain separator bytes prepended to `agent_checksum` BLAKE3 inputs.
pub const AGENT_CHECKSUM_DOMAIN_SEP: &[u8] = b"caplock.checksum.v1\0";

/// Canonical URI prefix for `CAISSON`-compiled C7 WASI declassifiers pinned inside
/// `CaplockHandoff::pinned_mcp_manifests` (rolls seamlessly into `mcp_root` and `agent_checksum`).
pub const CAISSON_DECLASSIFIER_URI_PREFIX: &str = "caisson://declassifier/";

/// Validates `declassifier_id` (`1..=128` bytes, strictly `[a-zA-Z0-9._-]+`, no `".."`, not `"."`)
/// and returns its canonical `caisson://declassifier/<declassifier_id>` pin URI.
///
/// # Errors
/// Returns [`TokenError::UnpinnedMcpServer`] if `declassifier_id` is empty, oversized, or contains
/// unsafe path/delimiter characters.
pub fn caisson_declassifier_pin_uri(declassifier_id: &str) -> Result<String, TokenError> {
    let valid_chars = !declassifier_id.is_empty()
        && declassifier_id.len() <= 128
        && declassifier_id != "."
        && !declassifier_id.contains("..")
        && declassifier_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if !valid_chars {
        return Err(TokenError::UnpinnedMcpServer(format!(
            "{CAISSON_DECLASSIFIER_URI_PREFIX}{declassifier_id}"
        )));
    }
    Ok(format!(
        "{CAISSON_DECLASSIFIER_URI_PREFIX}{declassifier_id}"
    ))
}

/// Top-level `in-toto` v1 statement carrying an `IRONFORGE` `BuildTrustBundle/v1` predicate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildTrustBundleStatement {
    /// Statement schema URI; MUST equal [`IN_TOTO_STATEMENT_V1`].
    #[serde(rename = "_type")]
    pub statement_type: String,
    /// Predicate schema URI; MUST equal [`BUILD_TRUST_BUNDLE_PREDICATE_V1`].
    #[serde(rename = "predicateType")]
    pub predicate_type: String,
    /// Built artifact subjects with content digests (e.g., `sha256`).
    pub subject: Vec<Subject>,
    /// Complete cross-plane trust handoff predicate.
    pub predicate: BuildTrustBundlePredicate,
}

/// Artifact subject entry inside an `in-toto` v1 statement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Subject {
    /// Artifact name or OCI image reference.
    pub name: String,
    /// Algorithm-to-hex digest map (e.g., `"sha256" => "<64-hex>"`).
    pub digest: BTreeMap<String, String>,
}

/// Full `BuildTrustBundle/v1` predicate spanning `IRONFORGE`, `CAPLOCK`, `BULKHEAD`, and EU CRA.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildTrustBundlePredicate {
    /// Cognitive-SLSA build-plane provenance digests.
    pub cognitive_slsa: CognitiveSlsa,
    /// L7 `CAPLOCK` MCP manifest pins, Tier-0 EBDP sinks, and `IntentSeal` references.
    pub caplock_handoff: CaplockHandoff,
    /// Host/kernel `BULKHEAD` ELF build IDs, service edges, shared-daemon profile, and KEV map.
    pub bulkhead_handoff: BulkheadHandoff,
    /// Optional formal-verification `proof.lock` reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_lock: Option<ProofLockRef>,
    /// EU Cyber Resilience Act (EU CRA 2027) compliance dossier references.
    pub eu_cra_2027_dossier: EuCra2027Dossier,
}

/// Cognitive-SLSA build provenance fields emitted by `IRONFORGE` Plane B.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CognitiveSlsa {
    /// BLAKE3 digest of the Plane-A unified diff.
    pub plane_a_diff_digest: String,
    /// BLAKE3 Merkle root of `context.lock`.
    pub context_lock_root: String,
    /// BLAKE3 digest of Unicode-TR39-normalized prompt/rule files.
    pub tr39_prompt_digest: String,
    /// BLAKE3 digest of the `PkgGate` dependency lockfile.
    pub pkggate_lock_digest: String,
    /// Allowlisted model identifiers and weight digests permitted for this build.
    pub allowed_model_digests: Vec<String>,
    /// URI identifying the isolated Plane-B builder runner.
    pub plane_b_builder_id: String,
}

/// `IRONFORGE` -> `CAPLOCK` handoff pinning MCP tool manifests and Tier-0 EBDP sinks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaplockHandoff {
    /// Map of MCP server URI -> pinned `blake3:<64-hex>` digest of canonical `tools/list`.
    pub pinned_mcp_manifests: BTreeMap<String, String>,
    /// Tier-0 sinks requiring single-use `EBDP/v1` execution-bound permits.
    pub tier0_ebdp_sinks: Vec<String>,
    /// Rekor/transparency log references for `IntentSeal/v1` approvals.
    pub intentseal_refs: Vec<String>,
}

/// Multi-tenant shared daemon metadata consumed by `BULKHEAD` split-isolation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedDaemonProfile {
    /// Whether this binary operates as a shared multi-tenant daemon.
    pub is_multitenant: bool,
    /// Shared upstream connection pools that must not be severed on single-tenant cuts.
    pub immutable_pools: Vec<String>,
}

/// Expected static process-to-sink edge baseline exported to `BULKHEAD`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpectedServiceEdge {
    /// Executable path of the workload process.
    pub proc: String,
    /// Expected downstream network/file sink URIs.
    pub allow_sinks: Vec<String>,
}

/// Live RAM-KEV symbol reachability mapping entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KevSymbolEntry {
    /// Package URL (PURL) of the dependency.
    pub purl: String,
    /// Exported/reachable symbol entry points.
    pub entry_symbols: Vec<String>,
}

/// `IRONFORGE` -> `BULKHEAD` host/kernel handoff payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BulkheadHandoff {
    /// ELF GNU build IDs of compiled binaries.
    pub elf_build_ids: Vec<String>,
    /// Shared daemon split-isolation profile.
    pub shared_daemon_profile: SharedDaemonProfile,
    /// Expected static service edges from `IRONFORGE`'s Datalog ledger.
    pub expected_service_edges: Vec<ExpectedServiceEdge>,
    /// Reachable dependency symbols for RAM-KEV profiling.
    pub kev_symbol_map: Vec<KevSymbolEntry>,
    /// Optional OCI reference to compressed symbol digest map.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol_digest_map_oci: Option<String>,
}

/// Reference to an optional `proof.lock` adversarial/formal proof artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofLockRef {
    /// BLAKE3 digest of `proof.lock`.
    pub digest: String,
    /// Whether all proofs verified cleanly.
    pub verified: bool,
}

/// EU Cyber Resilience Act (EU-2024-2847) compliance artifact references.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EuCra2027Dossier {
    /// Regulation identifier (e.g., `"EU-2024-2847"`).
    pub regulation: String,
    /// `CycloneDX` SBOM reference URI.
    pub sbom_ref: String,
    /// SPDX-3.0-AI AI-BOM reference URI.
    pub aibom_ref: String,
    /// Continuous boundary delta status summary.
    pub continuous_boundary_delta: String,
    /// Transparency log entry UUID.
    pub rekor_uuid: String,
}

/// Standard `in-toto` DSSE v1.0 Envelope using RFC 4648 §4 standard padded Base64.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsseEnvelope {
    /// Payload media type (`"application/vnd.in-toto+json"`).
    #[serde(rename = "payloadType")]
    pub payload_type: String,
    /// Standard padded Base64 of RFC 8785 JCS bytes of [`BuildTrustBundleStatement`].
    pub payload: String,
    /// One or more detached Ed25519 signatures over DSSE v1.0 PAE.
    pub signatures: Vec<DsseSignature>,
}

/// Single signature entry inside a [`DsseEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsseSignature {
    /// Key identifier `"blake3:<64-hex-of-32B-ed25519-verifying-key>"`.
    pub keyid: String,
    /// Standard padded Base64 of the 64-byte Ed25519 signature over DSSE PAE.
    pub sig: String,
}

/// Verified `BuildTrustBundle/v1` with extracted `CAPLOCK` handoff pins and digests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedTrustBundle {
    /// Parsed and validated `in-toto` statement.
    pub statement: BuildTrustBundleStatement,
    /// Canonical `blake3:<64-hex>` digest of the raw JCS payload bytes.
    pub bundle_digest: String,
    /// Trusted `keyid` whose Ed25519 signature passed `verify_strict`.
    pub verified_keyid: String,
    /// Canonical `blake3:<64-hex>` digest of `JCS(caplock_handoff.pinned_mcp_manifests)`.
    pub mcp_root: String,
    /// Primary `sha256:<64-hex>` artifact digest from `subject[0]`.
    pub primary_artifact_digest: String,
}

impl VerifiedTrustBundle {
    /// Returns the pinned MCP manifest digest map (`mcp_server_uri -> blake3:<64-hex>`).
    #[must_use]
    pub fn pinned_mcp_manifests(&self) -> &BTreeMap<String, String> {
        &self
            .statement
            .predicate
            .caplock_handoff
            .pinned_mcp_manifests
    }

    /// Returns the Tier-0 sinks requiring single-use `EBDP/v1` permits.
    #[must_use]
    pub fn tier0_ebdp_sinks(&self) -> &[String] {
        &self.statement.predicate.caplock_handoff.tier0_ebdp_sinks
    }

    /// Derives the deterministic `agent_checksum` for a specific allowed model digest.
    ///
    /// # Errors
    /// Returns [`TokenError::InvalidTrustBundle`] if `model_id_digest` is not listed in
    /// `cognitive_slsa.allowed_model_digests`.
    pub fn agent_checksum_for_model(&self, model_id_digest: &str) -> Result<String, TokenError> {
        if model_id_digest.is_empty() || model_id_digest.contains('\0') {
            return Err(TokenError::InvalidTrustBundle(
                "model_id_digest must be non-empty and contain no NUL bytes".to_string(),
            ));
        }
        let slsa = &self.statement.predicate.cognitive_slsa;
        if slsa.tr39_prompt_digest.is_empty() || slsa.tr39_prompt_digest.contains('\0') {
            return Err(TokenError::InvalidTrustBundle(
                "cognitive_slsa.tr39_prompt_digest must be non-empty and contain no NUL bytes"
                    .to_string(),
            ));
        }
        if !slsa
            .allowed_model_digests
            .iter()
            .any(|m| m == model_id_digest)
        {
            return Err(TokenError::InvalidTrustBundle(format!(
                "model digest `{model_id_digest}` is not in cognitive_slsa.allowed_model_digests"
            )));
        }
        Ok(compute_agent_checksum(
            &slsa.tr39_prompt_digest,
            &self.mcp_root,
            model_id_digest,
            &self.primary_artifact_digest,
        ))
    }

    /// Derives the deterministic `agent_checksum` for the primary (`allowed_model_digests[0]`) model.
    ///
    /// # Errors
    /// Returns [`TokenError::InvalidTrustBundle`] if `allowed_model_digests` is empty.
    pub fn default_agent_checksum(&self) -> Result<String, TokenError> {
        let model = self
            .statement
            .predicate
            .cognitive_slsa
            .allowed_model_digests
            .first()
            .ok_or_else(|| {
                TokenError::InvalidTrustBundle(
                    "cognitive_slsa.allowed_model_digests is empty".to_string(),
                )
            })?;
        self.agent_checksum_for_model(model)
    }

    /// Builds a fail-closed [`McpManifestPinRegistry`] populated from this verified bundle.
    #[must_use]
    pub fn to_mcp_pin_registry(&self) -> McpManifestPinRegistry {
        McpManifestPinRegistry {
            pinned_manifests: self.pinned_mcp_manifests().clone(),
            tier0_ebdp_sinks: self.tier0_ebdp_sinks().iter().cloned().collect(),
            mcp_root: self.mcp_root.clone(),
        }
    }
}

/// Fail-closed runtime registry verifying live MCP `tools/list` digests and Tier-0 EBDP sinks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpManifestPinRegistry {
    pinned_manifests: BTreeMap<String, String>,
    tier0_ebdp_sinks: BTreeSet<String>,
    mcp_root: String,
}

impl McpManifestPinRegistry {
    /// Returns the `blake3:<64-hex>` Merkle root over all pinned MCP manifests.
    #[must_use]
    pub fn mcp_root(&self) -> &str {
        &self.mcp_root
    }

    /// Returns `true` if `sink_or_tool` matches any Tier-0 EBDP sink declared in the trust bundle.
    #[must_use]
    pub fn requires_tier0_ebdp(&self, sink_or_tool: &str) -> bool {
        self.tier0_ebdp_sinks.contains(sink_or_tool)
    }

    /// Verifies an observed `blake3:<64-hex>` digest against the pinned digest for `server_uri`.
    ///
    /// # Errors
    /// Returns [`TokenError::UnpinnedMcpServer`] if `server_uri` is not pinned, or
    /// [`TokenError::ManifestDrift`] if the live digest differs from the pinned digest.
    pub fn verify_live_manifest_digest(
        &self,
        server_uri: &str,
        observed_digest: &str,
    ) -> Result<(), TokenError> {
        let Some(expected) = self.pinned_manifests.get(server_uri) else {
            return Err(TokenError::UnpinnedMcpServer(server_uri.to_string()));
        };
        let matches: bool = expected.as_bytes().ct_eq(observed_digest.as_bytes()).into();
        if !matches {
            return Err(TokenError::ManifestDrift {
                server_uri: server_uri.to_string(),
                expected: expected.clone(),
                observed: observed_digest.to_string(),
            });
        }
        Ok(())
    }

    /// Canonicalizes a live MCP `tools/list` JSON response via RFC 8785 JCS, hashes with BLAKE3,
    /// and verifies it against the pinned digest for `server_uri`.
    ///
    /// # Errors
    /// Returns [`TokenError::Canonicalization`], [`TokenError::UnpinnedMcpServer`], or
    /// [`TokenError::ManifestDrift`].
    pub fn verify_live_manifest_json(
        &self,
        server_uri: &str,
        tools_list_json: &Value,
    ) -> Result<String, TokenError> {
        let jcs = intentseal_verify::canonicalize_jcs_value(tools_list_json)?;
        let observed = format!(
            "blake3:{}",
            hex::encode(blake3::hash(jcs.as_bytes()).as_bytes())
        );
        self.verify_live_manifest_digest(server_uri, &observed)?;
        Ok(observed)
    }

    /// Returns the pinned `"blake3:<64-lowercase-hex>"` digest for `caisson://declassifier/<declassifier_id>`,
    /// if registered in `caplock_handoff.pinned_mcp_manifests`.
    #[must_use]
    pub fn pinned_caisson_declassifier_digest(&self, declassifier_id: &str) -> Option<&str> {
        let pin_uri = caisson_declassifier_pin_uri(declassifier_id).ok()?;
        self.pinned_manifests.get(&pin_uri).map(String::as_str)
    }

    /// Verifies a `CAISSON` C7 WASI declassifier `.wasm` BLAKE3 digest against
    /// `caplock_handoff.pinned_mcp_manifests["caisson://declassifier/<declassifier_id>"]`
    /// using constant-time byte comparison (`subtle::ConstantTimeEq`).
    ///
    /// Fails closed if `declassifier_id` is unsafe/unpinned, if the pinned digest in the bundle is
    /// malformed, or if `observed_wasm_blake3` is not canonical `"blake3:<64-lowercase-hex>"` or
    /// differs from the pinned digest.
    ///
    /// # Errors
    /// Returns [`TokenError::UnpinnedMcpServer`] if `caisson://declassifier/<declassifier_id>` is
    /// not pinned (or `declassifier_id` is invalid), or [`TokenError::ManifestDrift`] on any
    /// malformed or mismatched digest.
    pub fn verify_caisson_declassifier_pin(
        &self,
        declassifier_id: &str,
        observed_wasm_blake3: &str,
    ) -> Result<(), TokenError> {
        let pin_uri = caisson_declassifier_pin_uri(declassifier_id)?;
        let Some(expected) = self.pinned_manifests.get(&pin_uri) else {
            return Err(TokenError::UnpinnedMcpServer(pin_uri));
        };
        if !caplock_taint::is_canonical_blake3_digest(expected)
            || !caplock_taint::is_canonical_blake3_digest(observed_wasm_blake3)
        {
            return Err(TokenError::ManifestDrift {
                server_uri: pin_uri,
                expected: expected.clone(),
                observed: observed_wasm_blake3.to_string(),
            });
        }
        let matches: bool = expected
            .as_bytes()
            .ct_eq(observed_wasm_blake3.as_bytes())
            .into();
        if !matches {
            return Err(TokenError::ManifestDrift {
                server_uri: pin_uri,
                expected: expected.clone(),
                observed: observed_wasm_blake3.to_string(),
            });
        }
        Ok(())
    }
}

/// Computes the exact DSSE v1.0 Pre-Authentication Encoding (PAE) byte vector:
/// `"DSSEv1 " || len(payloadType) || " " || payloadType || " " || len(payload) || " " || payload`.
#[must_use]
pub fn dsse_pae(payload_type: &str, raw_payload: &[u8]) -> Vec<u8> {
    let prefix = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        raw_payload.len()
    );
    let mut out = Vec::with_capacity(prefix.len() + raw_payload.len());
    out.extend_from_slice(prefix.as_bytes());
    out.extend_from_slice(raw_payload);
    out
}

/// Computes the canonical DSSE `keyid` (`"blake3:<64-hex>"`) from a 32-byte Ed25519 verifying key.
#[must_use]
pub fn compute_keyid(verifying_key: &[u8; 32]) -> String {
    format!(
        "blake3:{}",
        hex::encode(blake3::hash(verifying_key).as_bytes())
    )
}

/// Computes the canonical `build_trust_bundle_digest` (`"blake3:<64-hex>"`) over JCS of `statement`.
///
/// # Errors
/// Returns [`TokenError::Canonicalization`] if JCS encoding fails.
pub fn compute_bundle_digest(statement: &BuildTrustBundleStatement) -> Result<String, TokenError> {
    let jcs = canonicalize_jcs(statement)?;
    Ok(format!(
        "blake3:{}",
        hex::encode(blake3::hash(jcs.as_bytes()).as_bytes())
    ))
}

/// Computes the canonical `mcp_root` (`"blake3:<64-hex>"`) over JCS of `pinned_mcp_manifests`.
///
/// # Errors
/// Returns [`TokenError::Canonicalization`] if JCS encoding fails.
pub fn compute_mcp_root(
    pinned_mcp_manifests: &BTreeMap<String, String>,
) -> Result<String, TokenError> {
    let jcs = canonicalize_jcs(pinned_mcp_manifests)?;
    Ok(format!(
        "blake3:{}",
        hex::encode(blake3::hash(jcs.as_bytes()).as_bytes())
    ))
}

/// Deterministically derives `agent_checksum` per `docs/protocols/EBDP_AND_TAINT.md` §2.1:
/// `blake3(b"caplock.checksum.v1\0" || tr39_prompt_digest || "\0" || mcp_root || "\0" || model_id_digest || "\0" || artifact_digest)`.
#[must_use]
pub fn compute_agent_checksum(
    tr39_prompt_digest: &str,
    mcp_root: &str,
    model_id_digest: &str,
    artifact_digest: &str,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(AGENT_CHECKSUM_DOMAIN_SEP);
    hasher.update(tr39_prompt_digest.as_bytes());
    hasher.update(b"\0");
    hasher.update(mcp_root.as_bytes());
    hasher.update(b"\0");
    hasher.update(model_id_digest.as_bytes());
    hasher.update(b"\0");
    hasher.update(artifact_digest.as_bytes());
    format!("blake3:{}", hex::encode(hasher.finalize().as_bytes()))
}

/// Signs a [`BuildTrustBundleStatement`] into a standard DSSE v1.0 [`DsseEnvelope`].
///
/// # Errors
/// Returns [`TokenError::Canonicalization`] if JCS encoding fails.
pub fn sign_build_trust_bundle(
    statement: &BuildTrustBundleStatement,
    signing_seed: &[u8; 32],
) -> Result<DsseEnvelope, TokenError> {
    let raw_payload = canonicalize_jcs(statement)?.into_bytes();
    let pae = dsse_pae(DSSE_IN_TOTO_PAYLOAD_TYPE, &raw_payload);
    let sk = SigningKey::from_bytes(signing_seed);
    let keyid = compute_keyid(&sk.verifying_key().to_bytes());
    let sig = sk.sign(&pae);
    Ok(DsseEnvelope {
        payload_type: DSSE_IN_TOTO_PAYLOAD_TYPE.to_string(),
        payload: STANDARD.encode(&raw_payload),
        signatures: vec![DsseSignature {
            keyid,
            sig: STANDARD.encode(sig.to_bytes()),
        }],
    })
}

/// Strictly verifies a DSSE v1.0 [`DsseEnvelope`] carrying a [`BuildTrustBundleStatement`].
///
/// Requires `payloadType == "application/vnd.in-toto+json"`, at least one trusted signature in
/// `trusted_keys` (keyed by `keyid = "blake3:<64-hex>"`) passing `VerifyingKey::verify_strict`,
/// valid `in-toto` v1 / `BuildTrustBundle/v1` headers, and a non-empty `subject` with `sha256`.
///
/// # Errors
/// Returns [`TokenError::InvalidDsseEnvelope`] or [`TokenError::InvalidTrustBundle`].
pub fn verify_build_trust_bundle(
    envelope: &DsseEnvelope,
    trusted_keys: &BTreeMap<String, [u8; 32]>,
) -> Result<VerifiedTrustBundle, TokenError> {
    if envelope.payload_type != DSSE_IN_TOTO_PAYLOAD_TYPE {
        return Err(TokenError::InvalidDsseEnvelope(format!(
            "unexpected payloadType `{}`; expected `{DSSE_IN_TOTO_PAYLOAD_TYPE}`",
            envelope.payload_type
        )));
    }
    let raw_payload = STANDARD.decode(envelope.payload.as_bytes()).map_err(|_| {
        TokenError::InvalidDsseEnvelope("payload is not valid standard Base64".to_string())
    })?;
    let pae = dsse_pae(&envelope.payload_type, &raw_payload);
    let verified_keyid = verify_dsse_signatures(&envelope.signatures, &pae, trusted_keys)?;

    let statement: BuildTrustBundleStatement =
        serde_json::from_slice(&raw_payload).map_err(|e| {
            TokenError::InvalidTrustBundle(format!("failed to parse BuildTrustBundle JSON: {e}"))
        })?;
    let primary_artifact_digest = validate_trust_bundle_statement(&statement)?;

    let bundle_digest = format!(
        "blake3:{}",
        hex::encode(blake3::hash(&raw_payload).as_bytes())
    );
    let mcp_root = compute_mcp_root(&statement.predicate.caplock_handoff.pinned_mcp_manifests)?;

    Ok(VerifiedTrustBundle {
        statement,
        bundle_digest,
        verified_keyid,
        mcp_root,
        primary_artifact_digest,
    })
}

fn verify_dsse_signatures(
    signatures: &[DsseSignature],
    pae: &[u8],
    trusted_keys: &BTreeMap<String, [u8; 32]>,
) -> Result<String, TokenError> {
    if signatures.is_empty() {
        return Err(TokenError::InvalidDsseEnvelope(
            "DSSE envelope contains zero signatures".to_string(),
        ));
    }

    let mut seen_keyids = BTreeSet::new();
    for entry in signatures {
        if entry.keyid.is_empty() {
            return Err(TokenError::InvalidDsseEnvelope(
                "DSSE signature entry has empty keyid".to_string(),
            ));
        }
        if !seen_keyids.insert(entry.keyid.as_str()) {
            return Err(TokenError::InvalidDsseEnvelope(format!(
                "duplicate signer keyid `{}` in DSSE envelope",
                entry.keyid
            )));
        }
    }

    for entry in signatures {
        let Some(pk_bytes) = trusted_keys.get(&entry.keyid) else {
            continue;
        };
        let Ok(sig_raw) = STANDARD.decode(entry.sig.as_bytes()) else {
            continue;
        };
        let Ok(sig_arr): Result<[u8; 64], _> = sig_raw.try_into() else {
            continue;
        };
        let Ok(vk) = VerifyingKey::from_bytes(pk_bytes) else {
            continue;
        };
        if compute_keyid(pk_bytes) != entry.keyid {
            continue;
        }
        let sig = Signature::from_bytes(&sig_arr);
        if vk.verify_strict(pae, &sig).is_ok() {
            return Ok(entry.keyid.clone());
        }
    }

    Err(TokenError::InvalidDsseEnvelope(
        "no trusted signature verified under Ed25519 verify_strict".to_string(),
    ))
}

fn validate_trust_bundle_statement(
    statement: &BuildTrustBundleStatement,
) -> Result<String, TokenError> {
    if statement.statement_type != IN_TOTO_STATEMENT_V1 {
        return Err(TokenError::InvalidTrustBundle(format!(
            "invalid _type `{}`; expected `{IN_TOTO_STATEMENT_V1}`",
            statement.statement_type
        )));
    }
    if statement.predicate_type != BUILD_TRUST_BUNDLE_PREDICATE_V1 {
        return Err(TokenError::InvalidTrustBundle(format!(
            "invalid predicateType `{}`; expected `{BUILD_TRUST_BUNDLE_PREDICATE_V1}`",
            statement.predicate_type
        )));
    }
    let Some(first_subject) = statement.subject.first() else {
        return Err(TokenError::InvalidTrustBundle(
            "BuildTrustBundle subject list must not be empty".to_string(),
        ));
    };
    let Some(sha256_hex) = first_subject.digest.get("sha256") else {
        return Err(TokenError::InvalidTrustBundle(
            "subject[0].digest must contain `sha256`".to_string(),
        ));
    };
    let raw_sha256_hex = sha256_hex.strip_prefix("sha256:").unwrap_or(sha256_hex);
    if raw_sha256_hex.len() != 64
        || !raw_sha256_hex
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(TokenError::InvalidTrustBundle(format!(
            "subject[0].digest.sha256 must be 64 lowercase hex chars, got `{sha256_hex}`"
        )));
    }
    let tr39_prompt = &statement.predicate.cognitive_slsa.tr39_prompt_digest;
    if tr39_prompt.is_empty() || tr39_prompt.contains('\0') {
        return Err(TokenError::InvalidTrustBundle(
            "cognitive_slsa.tr39_prompt_digest must be non-empty and contain no NUL bytes"
                .to_string(),
        ));
    }
    Ok(format!("sha256:{raw_sha256_hex}"))
}
