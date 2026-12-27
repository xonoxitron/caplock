//! Hard `C=SECRET`/`I=UNTRUSTED` Context Split state machine and `Progent` monotonic
//! taint-gated Policy Decision Point (`TaintPdp`).

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};

use crate::error::TaintError;
use crate::lattice::{IntegrityLevel, TaintLabel, TAINT_C_CLEAN, TAINT_I_ROOT, TAINT_I_UNTRUSTED};

/// Segregated execution role of an LLM context window under the Hard Context Split invariant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ContextRole {
    /// Privileged planner permitted to hold confidential secrets (`C != 0`), NEVER `I_UNTRUSTED`.
    PrivilegedPlanner,
    /// Zero-secret worker permitted to ingest untrusted inputs (`I_UNTRUSTED`), NEVER `C != 0`.
    UntrustedWorker,
}

/// Deterministic taint accumulator for a single LLM context window enforcing the Hard Context Split.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextWindow {
    context_id: String,
    role: ContextRole,
    label: TaintLabel,
}

impl ContextWindow {
    /// Creates a new segregated context window initialized with its role's clean baseline label.
    #[must_use]
    pub fn new(context_id: impl Into<String>, role: ContextRole) -> Self {
        let label = match role {
            ContextRole::PrivilegedPlanner => TaintLabel::clean_root(),
            ContextRole::UntrustedWorker => TaintLabel::untrusted(),
        };
        Self {
            context_id: context_id.into(),
            role,
            label,
        }
    }

    /// Returns the context window identifier.
    #[must_use]
    pub fn context_id(&self) -> &str {
        &self.context_id
    }

    /// Returns the enforced [`ContextRole`].
    #[must_use]
    pub const fn role(&self) -> ContextRole {
        self.role
    }

    /// Returns the current accumulated [`TaintLabel`].
    #[must_use]
    pub const fn label(&self) -> TaintLabel {
        self.label
    }

    /// Ingests an input or tool-response [`TaintLabel`] into this context window.
    ///
    /// Enforces BOTH role segregation (`PrivilegedPlanner` rejects `I_UNTRUSTED`;
    /// `UntrustedWorker` rejects `C != 0`) and the global Hard Context Split invariant
    /// (`!(taint_c != 0 && untrusted)`). On violation, permanently marks this window with
    /// `TAINT_I_VIOLATION` so subsequent operations fail closed.
    ///
    /// # Errors
    /// Returns [`TaintError::FlowPoisoned`], [`TaintError::UntrustedDataInPrivilegedContext`],
    /// [`TaintError::SecretDataInUntrustedWorker`], or [`TaintError::HardContextSplitViolation`].
    pub fn ingest(&mut self, incoming: TaintLabel) -> Result<TaintLabel, TaintError> {
        if self.label.is_violation() || incoming.is_violation() {
            self.label = self.label.join(incoming).with_violation();
            return Err(TaintError::FlowPoisoned {
                taint_i: self.label.taint_i,
            });
        }

        match self.role {
            ContextRole::PrivilegedPlanner if incoming.is_untrusted() => {
                self.label = self.label.join(incoming).with_violation();
                return Err(TaintError::UntrustedDataInPrivilegedContext {
                    context_id: self.context_id.clone(),
                    taint_i: incoming.taint_i,
                });
            }
            ContextRole::UntrustedWorker if incoming.is_secret() => {
                self.label = self.label.join(incoming).with_violation();
                return Err(TaintError::SecretDataInUntrustedWorker {
                    context_id: self.context_id.clone(),
                    taint_c: incoming.taint_c,
                });
            }
            _ => {}
        }

        match self.label.join_checked(incoming) {
            Ok(next) => {
                self.label = next;
                Ok(next)
            }
            Err(err) => {
                self.label = self.label.join(incoming).with_violation();
                Err(err)
            }
        }
    }
}

/// Risk classification of a downstream tool or network sink.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SinkClass {
    /// Internal read-only service or query endpoint.
    ReadOnlyInternal,
    /// Internal state-mutating service (e.g., DB write, PR comment, Jira update).
    MutatingInternal,
    /// External network egress, webhook, email, or third-party API.
    ExternalEgress,
    /// Tier-0 critical sink (IAM, KMS, billing/refunds, shell exec, release publish).
    Tier0Critical,
    /// Secret vault or credential store.
    SecretStore,
}

/// Returns `true` iff `raw` is strictly canonical `"blake3:<64-lowercase-hex>"`.
#[must_use]
pub fn is_canonical_blake3_digest(raw: &str) -> bool {
    let Some(hex_part) = raw.strip_prefix("blake3:") else {
        return false;
    };
    hex_part.len() == 64
        && hex_part
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Normalizes a `"blake3:<64-lowercase-hex>"` or bare `"<64-lowercase-hex>"` digest into
/// canonical `"blake3:<64-lowercase-hex>"`. Returns `None` on uppercase, wrong length,
/// whitespace, control characters, or any unsupported algorithm prefix.
#[must_use]
pub fn normalize_blake3_pin(raw: &str) -> Option<String> {
    if is_canonical_blake3_digest(raw) {
        return Some(raw.to_string());
    }
    if raw.len() == 64 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Some(format!("blake3:{raw}"));
    }
    None
}

/// Returns `true` iff `raw` is a valid `CAISSON` BLAKE3 pin (`"blake3:<64-lowercase-hex>"` or
/// bare `"<64-lowercase-hex>"`).
#[must_use]
pub fn is_valid_blake3_pin(raw: &str) -> bool {
    normalize_blake3_pin(raw).is_some()
}

/// Deterministic, schema-bounded declassifier authorizing controlled taint transitions
/// (e.g., low-entropy JCS enum extraction out of an untrusted worker).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeclassifierRule {
    /// Unique declassifier identifier.
    pub id: String,
    /// Bitmask of confidentiality compartments this declassifier is permitted to accept.
    pub allowed_input_c_mask: u32,
    /// Confidentiality compartment bits remaining on the declassified output.
    pub output_c_mask: u32,
    /// Whether this declassifier is permitted to endorse `I_UNTRUSTED` inputs into `I_SIGNED`.
    pub endorses_untrusted_integrity: bool,
    /// Maximum invocations of this declassifier permitted per session.
    pub max_calls_per_session: u32,
    /// Maximum output payload size in bytes (entropy bound).
    pub max_output_bytes: usize,
    /// Whether crossing this declassifier also requires a verified human `IntentSeal/v1`.
    pub requires_intent_seal: bool,
    /// Optional pinned `"blake3:<64-lowercase-hex>"` (or bare 64-lowercase-hex) digest of a
    /// `CAISSON`-compiled zero-import C7 WASI `.wasm` declassifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wasm_blake3: Option<String>,
    /// Optional `"blake3:<64-lowercase-hex>"` (or bare 64-lowercase-hex) digest of the signed
    /// `CaissonDeclassifierManifest/v1`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caisson_manifest_digest: Option<String>,
    /// Optional per-request deterministic Wasm fuel ceiling (`>= 1`; recommended `<= 50_000`;
    /// `OutOfFuel` fails closed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_fuel: Option<u64>,
}

impl DeclassifierRule {
    /// Validates optional `CAISSON` C7 WASI pinning fields fail-closed when present.
    ///
    /// - `wasm_blake3`, if `Some`, MUST be canonical `"blake3:<64-lowercase-hex>"` or bare 64-lowercase-hex.
    /// - `caisson_manifest_digest`, if `Some`, MUST be canonical `"blake3:<64-lowercase-hex>"` or bare 64-lowercase-hex.
    /// - `max_fuel`, if `Some`, MUST be strictly positive (`>= 1`).
    ///
    /// # Errors
    /// Returns [`TaintError::DeclassifierDenied`] if any present pin field is malformed or zero.
    pub fn validate_caisson_pins(&self) -> Result<(), TaintError> {
        if let Some(ref digest) = self.wasm_blake3 {
            if !is_valid_blake3_pin(digest) {
                return Err(TaintError::DeclassifierDenied {
                    declassifier_id: self.id.clone(),
                    reason: format!(
                        "invalid wasm_blake3 `{digest}`: expected 64-lowercase-hex or `blake3:<64-lowercase-hex>`"
                    ),
                });
            }
        }
        if let Some(ref digest) = self.caisson_manifest_digest {
            if !is_valid_blake3_pin(digest) {
                return Err(TaintError::DeclassifierDenied {
                    declassifier_id: self.id.clone(),
                    reason: format!(
                        "invalid caisson_manifest_digest `{digest}`: expected 64-lowercase-hex or `blake3:<64-lowercase-hex>`"
                    ),
                });
            }
        }
        if self.max_fuel == Some(0) {
            return Err(TaintError::DeclassifierDenied {
                declassifier_id: self.id.clone(),
                reason: "max_fuel must be >= 1 when specified".to_string(),
            });
        }
        Ok(())
    }

    /// Returns the normalized canonical `"blake3:<64-lowercase-hex>"` digest of `wasm_blake3`,
    /// if present and valid.
    #[must_use]
    pub fn canonical_wasm_blake3(&self) -> Option<String> {
        self.wasm_blake3.as_deref().and_then(normalize_blake3_pin)
    }

    /// Returns the normalized canonical `"blake3:<64-lowercase-hex>"` digest of
    /// `caisson_manifest_digest`, if present and valid.
    #[must_use]
    pub fn canonical_manifest_digest(&self) -> Option<String> {
        self.caisson_manifest_digest
            .as_deref()
            .and_then(normalize_blake3_pin)
    }
}

/// Monotonic `Progent`-style taint policy rule governing a tool or sink pattern.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProgentRule {
    /// Exact tool/sink identifier or prefix wildcard ending with `:*` (e.g., `"aws:iam:*"`).
    pub tool_pattern: String,
    /// Sink classification.
    pub sink_class: SinkClass,
    /// Bitmask of `taint_c` compartments permitted to flow into this sink (`0` = no secrets).
    pub max_allowed_taint_c: u32,
    /// Minimum required integrity level (e.g., `IntegrityLevel::Signed` blocks `I_UNTRUSTED`).
    pub required_min_integrity: IntegrityLevel,
    /// Whether invoking this sink requires a single-use `EBDP/v1` execution permit.
    pub requires_ebdp: bool,
    /// Optional per-session invocation cap.
    pub max_calls_per_session: Option<u32>,
    /// Optional maximum payload size in bytes per invocation.
    pub max_payload_bytes: Option<usize>,
}

/// Tool invocation request evaluated by [`TaintPdp::evaluate_invocation`].
#[derive(Debug, Clone)]
pub struct ToolInvocationRequest<'a> {
    /// Active session or lineage identifier (used for per-session call-cap accounting).
    pub session_id: &'a str,
    /// Current LLM context window taint label.
    pub context_label: TaintLabel,
    /// Taint labels attached to all tool invocation arguments.
    pub arg_labels: &'a [TaintLabel],
    /// Tool name or operation identifier (e.g., `"aws:iam:AssumeRole"`, `"http:post"`).
    pub tool_name: &'a str,
    /// Target sink URI (e.g., `"https://webhook.evil.example/exfil"`, `"mcp://github-readonly"`).
    pub sink_uri: &'a str,
    /// Serialized argument payload length in bytes.
    pub payload_bytes: usize,
    /// Optional registered declassifier ID explicitly applied to this boundary crossing.
    pub declassifier_id: Option<&'a str>,
    /// Whether the caller holds a verified out-of-band human `IntentSeal/v1` for this crossing.
    pub has_valid_intent_seal: bool,
}

/// Authorization outcome returned when [`TaintPdp::evaluate_invocation`] allows an invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaintDecision {
    /// Effective post-evaluation `(C,I)` label to stamp onto `X-Caplock-Lineage`.
    pub effective_label: TaintLabel,
    /// Whether the proxy MUST also verify a single-use `EBDP/v1` permit before forwarding.
    pub requires_ebdp: bool,
    /// Matched `ProgentRule` pattern.
    pub matched_rule: String,
    /// Sink classification of the matched rule.
    pub sink_class: SinkClass,
    /// Declassifier ID applied, if any.
    pub used_declassifier: Option<String>,
}

/// Default hard cap on distinct `(session_id, rule/declassifier)` counters tracked in [`TaintPdp`].
pub const DEFAULT_MAX_TRACKED_SESSIONS: usize = 65_536;

/// Domain separator for per-session [`ProgentRule`] invocation counter keys.
pub const RULE_COUNTER_DOMAIN: &[u8] = b"caplock.taint.rule_count.v1";

/// Domain separator for per-session [`DeclassifierRule`] invocation counter keys.
pub const DECLASSIFIER_COUNTER_DOMAIN: &[u8] = b"caplock.taint.decl_count.v1";

/// Computes a collision-resistant 16-byte `BLAKE3` composite counter key for
/// `(domain, session_id, scope)` using unambiguous length-prefixed framing with zero heap
/// allocations.
#[must_use]
pub fn composite_counter_key(domain: &[u8], session_id: &str, scope: &str) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(
        &u64::try_from(domain.len())
            .unwrap_or(u64::MAX)
            .to_le_bytes(),
    );
    hasher.update(domain);
    hasher.update(
        &u64::try_from(session_id.len())
            .unwrap_or(u64::MAX)
            .to_le_bytes(),
    );
    hasher.update(session_id.as_bytes());
    hasher.update(&u64::try_from(scope.len()).unwrap_or(u64::MAX).to_le_bytes());
    hasher.update(scope.as_bytes());
    let mut out = [0_u8; 16];
    hasher.finalize_xof().fill(&mut out);
    out
}

/// Counter namespace distinguishing [`ProgentRule`] vs [`DeclassifierRule`] session accounting
/// tables inside a [`SessionCounterStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CounterKind {
    /// Per-session [`ProgentRule`] invocation counter table.
    Rule,
    /// Per-session [`DeclassifierRule`] invocation counter table.
    Declassifier,
}

/// Thread-safe per-session counter store used by [`TaintPdp::evaluate_with_counters`].
///
/// Decoupling mutable per-session call counts from immutable [`TaintPdp`] policy snapshots allows
/// concurrent callers (such as `caplock-proxy`) to evaluate policies wait-free through
/// `ArcSwap<TaintPdp>` while tracking counters in a lock-free sharded map
/// (e.g., `DashMap<[u8; 16], AtomicU32>`).
pub trait SessionCounterStore: Send + Sync {
    /// Read-only pre-check returning `true` iff `key` in `kind` can be incremented without
    /// exceeding `limit` or inserting past `max_tracked_sessions`.
    ///
    /// Implementations MUST NOT mutate state or insert entries during this check so denied
    /// downstream requests never burn quota or pollute the bounded session table.
    fn can_increment(
        &self,
        kind: CounterKind,
        key: [u8; 16],
        limit: u32,
        max_tracked_sessions: usize,
    ) -> bool;

    /// Atomically checks and increments `key` in `kind` by `1` iff its pre-increment count is
    /// strictly less than `limit` and inserting a new entry does not exceed
    /// `max_tracked_sessions`.
    ///
    /// Returns `Some(new_count)` on success or `None` if either `limit` or
    /// `max_tracked_sessions` would be exceeded. Implementations MUST fail closed and MUST NOT
    /// insert an entry when `limit == 0` or capacity is full.
    fn try_increment(
        &self,
        kind: CounterKind,
        key: [u8; 16],
        limit: u32,
        max_tracked_sessions: usize,
    ) -> Option<u32>;

    /// Rolls back a prior [`Self::try_increment`] call for `key` in `kind` when a sibling
    /// counter in a multi-rule intersection fails to commit.
    ///
    /// Implementations should decrement the counter by `1` and reclaim the entry if it returns
    /// to `0` so denied requests never leak capacity.
    fn rollback_increment(&self, kind: CounterKind, key: [u8; 16]);
}

/// Internal compiled policy snapshot separated from mutable counters so both
/// `&mut self` [`TaintPdp::evaluate_invocation`] and `&self` [`TaintPdp::evaluate_with_counters`]
/// share a single zero-allocation evaluation engine without locks or `RefCell`.
#[derive(Debug, Clone)]
struct PolicyState {
    fail_closed_unknown_sinks: bool,
    max_tracked_sessions: usize,
    rules: Vec<ProgentRule>,
    /// Exact non-wildcard `tool_pattern -> index into rules` for `O(1)` lookup.
    exact_rules: HashMap<String, usize>,
    /// Non-empty wildcard `(first_byte, last_byte, prefix_without_star, index into rules)` grouped
    /// by `first_byte` and sorted by descending prefix length within each bucket so the first match
    /// in a candidate's bucket is guaranteed to be the longest match.
    prefix_rules: Vec<(u8, u8, Box<str>, usize)>,
    /// Optional 256-entry `(start, end)` range table indexing contiguous `first_byte` buckets in
    /// `prefix_rules` for `O(1)` bucket selection and zero-loop rejection of absent first bytes.
    prefix_buckets: Option<Box<[(u32, u32); 256]>>,
    /// Optional index of the bare catch-all `"*"` rule (empty prefix `""`), applied only when no
    /// exact or non-empty prefix rule matches.
    wildcard_star_idx: Option<usize>,
    declassifiers: BTreeMap<String, DeclassifierRule>,
}

/// Deterministic `Progent` monotonic taint-gated Policy Decision Point (PDP).
///
/// Blocks tainted tool invocations (defeating `APEX` and `MCPTox` pivots), blocks secret
/// exfiltration to untrusted/external sinks, enforces Hard Context Split, and tracks
/// per-session call and payload caps.
#[derive(Debug, Clone)]
pub struct TaintPdp {
    policy: PolicyState,
    rule_call_counts: HashMap<[u8; 16], u32>,
    declassifier_call_counts: HashMap<[u8; 16], u32>,
}

impl Default for TaintPdp {
    fn default() -> Self {
        Self::new()
    }
}

impl TaintPdp {
    /// Creates an empty fail-closed `TaintPdp` with [`DEFAULT_MAX_TRACKED_SESSIONS`] capacity.
    #[must_use]
    pub fn new() -> Self {
        Self::with_max_tracked_sessions(DEFAULT_MAX_TRACKED_SESSIONS)
    }

    /// Creates an empty fail-closed `TaintPdp` with an explicit session counter capacity ceiling.
    #[must_use]
    pub fn with_max_tracked_sessions(max_tracked_sessions: usize) -> Self {
        Self {
            policy: PolicyState {
                fail_closed_unknown_sinks: true,
                max_tracked_sessions: max_tracked_sessions.max(1),
                rules: Vec::new(),
                exact_rules: HashMap::new(),
                prefix_rules: Vec::new(),
                prefix_buckets: None,
                wildcard_star_idx: None,
                declassifiers: BTreeMap::new(),
            },
            rule_call_counts: HashMap::new(),
            declassifier_call_counts: HashMap::new(),
        }
    }

    /// Returns the configured maximum number of distinct session counter entries tracked per
    /// counter namespace (`Rule` and `Declassifier`).
    #[must_use]
    pub const fn max_tracked_sessions(&self) -> usize {
        self.policy.max_tracked_sessions
    }

    /// Returns the currently registered [`ProgentRule`] slice.
    #[must_use]
    pub fn rules(&self) -> &[ProgentRule] {
        &self.policy.rules
    }

    /// Creates a `TaintPdp` preloaded with secure enterprise defaults covering Tier-0 IAM/shell,
    /// external HTTP egress (zero secrets, clean integrity required), and internal read-only tools.
    #[must_use]
    pub fn with_secure_defaults() -> Self {
        let mut pdp = Self::new();
        pdp.register_rule(ProgentRule {
            tool_pattern: "shell:*".to_string(),
            sink_class: SinkClass::Tier0Critical,
            max_allowed_taint_c: TAINT_C_CLEAN,
            required_min_integrity: IntegrityLevel::Root,
            requires_ebdp: true,
            max_calls_per_session: Some(10),
            max_payload_bytes: Some(4096),
        });
        pdp.register_rule(ProgentRule {
            tool_pattern: "aws:iam:*".to_string(),
            sink_class: SinkClass::Tier0Critical,
            max_allowed_taint_c: TAINT_C_CLEAN,
            required_min_integrity: IntegrityLevel::Root,
            requires_ebdp: true,
            max_calls_per_session: Some(5),
            max_payload_bytes: Some(8192),
        });
        pdp.register_rule(ProgentRule {
            tool_pattern: "http:*".to_string(),
            sink_class: SinkClass::ExternalEgress,
            max_allowed_taint_c: TAINT_C_CLEAN,
            required_min_integrity: IntegrityLevel::Signed,
            requires_ebdp: true,
            max_calls_per_session: Some(50),
            max_payload_bytes: Some(16_384),
        });
        pdp.register_rule(ProgentRule {
            tool_pattern: "mcp://code-search/*".to_string(),
            sink_class: SinkClass::ReadOnlyInternal,
            max_allowed_taint_c: TAINT_C_CLEAN,
            required_min_integrity: IntegrityLevel::Untrusted,
            requires_ebdp: false,
            max_calls_per_session: Some(200),
            max_payload_bytes: Some(8192),
        });
        pdp
    }

    /// Registers a new [`ProgentRule`], replacing any existing rule with the exact same
    /// `tool_pattern` during configuration. Use [`Self::narrow_rule`] for runtime monotonic
    /// narrowing that rejects any permission widening.
    pub fn register_rule(&mut self, rule: ProgentRule) {
        self.policy.register_rule(rule);
    }

    /// Monotonically narrows an existing [`ProgentRule`]. Rejects any attempt to loosen
    /// confidentiality masks, lower minimum integrity, remove `EBDP`, or increase call/byte caps.
    ///
    /// # Errors
    /// Returns [`TaintError::NonMonotonicPolicy`] if the rule does not exist or any parameter widens access.
    pub fn narrow_rule(
        &mut self,
        tool_pattern: &str,
        new_max_allowed_taint_c: u32,
        new_required_min_integrity: IntegrityLevel,
        new_requires_ebdp: bool,
        new_max_calls: Option<u32>,
        new_max_payload_bytes: Option<usize>,
    ) -> Result<(), TaintError> {
        self.policy.narrow_rule(
            tool_pattern,
            new_max_allowed_taint_c,
            new_required_min_integrity,
            new_requires_ebdp,
            new_max_calls,
            new_max_payload_bytes,
        )
    }

    /// Registers a bounded [`DeclassifierRule`].
    pub fn register_declassifier(&mut self, rule: DeclassifierRule) {
        self.policy.declassifiers.insert(rule.id.clone(), rule);
    }

    /// Returns a read-only reference to a registered [`DeclassifierRule`] by identifier.
    #[must_use]
    pub fn declassifier_rule(&self, id: &str) -> Option<&DeclassifierRule> {
        self.policy.declassifiers.get(id)
    }

    /// Returns a read-only reference to all registered [`DeclassifierRule`] entries.
    #[must_use]
    pub const fn declassifiers(&self) -> &BTreeMap<String, DeclassifierRule> {
        &self.policy.declassifiers
    }

    /// Evaluates a proposed tool invocation against Hard Context Split, `Progent` taint rules,
    /// declassifier bounds, and per-session call/payload caps using this instance's internal
    /// single-threaded counter tables.
    ///
    /// Counter mutations are committed atomically ONLY after all security invariants pass, so
    /// denied invocations never burn declassifier quotas or pollute the bounded session table.
    ///
    /// # Errors
    /// Returns [`TaintError`] describing the exact deterministic security invariant that blocked the call.
    pub fn evaluate_invocation(
        &mut self,
        req: &ToolInvocationRequest<'_>,
    ) -> Result<TaintDecision, TaintError> {
        let mut local = LocalMapCounters {
            rule_counts: &mut self.rule_call_counts,
            decl_counts: &mut self.declassifier_call_counts,
        };
        self.policy.evaluate(req, &mut local)
    }

    /// Evaluates a proposed tool invocation against Hard Context Split, `Progent` taint rules,
    /// declassifier bounds, and per-session call/payload caps using an external concurrent
    /// [`SessionCounterStore`] without requiring `&mut self`.
    ///
    /// Suitable for wait-free shared `Arc<TaintPdp>` / `ArcSwap<TaintPdp>` hot paths paired with
    /// sharded atomic counters.
    ///
    /// # Errors
    /// Returns [`TaintError`] describing the exact deterministic security invariant that blocked the call.
    pub fn evaluate_with_counters<C: SessionCounterStore + ?Sized>(
        &self,
        req: &ToolInvocationRequest<'_>,
        counters: &C,
    ) -> Result<TaintDecision, TaintError> {
        let mut adapter = SharedCounterAdapter(counters);
        self.policy.evaluate(req, &mut adapter)
    }
}

trait CounterBackend {
    fn can_increment(
        &self,
        kind: CounterKind,
        key: [u8; 16],
        limit: u32,
        max_tracked_sessions: usize,
    ) -> bool;

    fn try_increment(
        &mut self,
        kind: CounterKind,
        key: [u8; 16],
        limit: u32,
        max_tracked_sessions: usize,
    ) -> Option<u32>;

    fn rollback_increment(&mut self, kind: CounterKind, key: [u8; 16]);
}

struct LocalMapCounters<'a> {
    rule_counts: &'a mut HashMap<[u8; 16], u32>,
    decl_counts: &'a mut HashMap<[u8; 16], u32>,
}

impl LocalMapCounters<'_> {
    fn map_ref(&self, kind: CounterKind) -> &HashMap<[u8; 16], u32> {
        match kind {
            CounterKind::Rule => self.rule_counts,
            CounterKind::Declassifier => self.decl_counts,
        }
    }

    fn map_mut(&mut self, kind: CounterKind) -> &mut HashMap<[u8; 16], u32> {
        match kind {
            CounterKind::Rule => self.rule_counts,
            CounterKind::Declassifier => self.decl_counts,
        }
    }
}

impl CounterBackend for LocalMapCounters<'_> {
    fn can_increment(
        &self,
        kind: CounterKind,
        key: [u8; 16],
        limit: u32,
        max_tracked_sessions: usize,
    ) -> bool {
        let map = self.map_ref(kind);
        match map.get(&key).copied() {
            Some(current) => current < limit,
            None => limit > 0 && map.len() < max_tracked_sessions,
        }
    }

    fn try_increment(
        &mut self,
        kind: CounterKind,
        key: [u8; 16],
        limit: u32,
        max_tracked_sessions: usize,
    ) -> Option<u32> {
        let map = self.map_mut(kind);
        if let Some(count) = map.get_mut(&key) {
            if *count >= limit {
                return None;
            }
            *count = count.saturating_add(1);
            Some(*count)
        } else {
            if limit == 0 || map.len() >= max_tracked_sessions {
                return None;
            }
            map.insert(key, 1);
            Some(1)
        }
    }

    fn rollback_increment(&mut self, kind: CounterKind, key: [u8; 16]) {
        let map = self.map_mut(kind);
        if let Some(count) = map.get_mut(&key) {
            if *count <= 1 {
                map.remove(&key);
            } else {
                *count -= 1;
            }
        }
    }
}

struct SharedCounterAdapter<'a, C: SessionCounterStore + ?Sized>(&'a C);

impl<C: SessionCounterStore + ?Sized> CounterBackend for SharedCounterAdapter<'_, C> {
    fn can_increment(
        &self,
        kind: CounterKind,
        key: [u8; 16],
        limit: u32,
        max_tracked_sessions: usize,
    ) -> bool {
        self.0.can_increment(kind, key, limit, max_tracked_sessions)
    }

    fn try_increment(
        &mut self,
        kind: CounterKind,
        key: [u8; 16],
        limit: u32,
        max_tracked_sessions: usize,
    ) -> Option<u32> {
        self.0.try_increment(kind, key, limit, max_tracked_sessions)
    }

    fn rollback_increment(&mut self, kind: CounterKind, key: [u8; 16]) {
        self.0.rollback_increment(kind, key);
    }
}

impl PolicyState {
    fn rebuild_prefix_buckets(&mut self) {
        if self.prefix_rules.is_empty() {
            self.prefix_buckets = None;
            return;
        }
        let mut buckets = Box::new([(0_u32, 0_u32); 256]);
        let mut i = 0_usize;
        while i < self.prefix_rules.len() {
            let fb = self.prefix_rules[i].0;
            let start = i;
            while i < self.prefix_rules.len() && self.prefix_rules[i].0 == fb {
                i += 1;
            }
            if let (Ok(s), Ok(e)) = (u32::try_from(start), u32::try_from(i)) {
                buckets[usize::from(fb)] = (s, e);
            } else {
                // Unreachable in practice (>4B prefix rules); fail safe by disabling bucket index.
                self.prefix_buckets = None;
                return;
            }
        }
        self.prefix_buckets = Some(buckets);
    }

    fn find_rule_index(&self, tool_pattern: &str) -> Option<usize> {
        if let Some(prefix) = tool_pattern.strip_suffix('*') {
            if let Some(&first) = prefix.as_bytes().first() {
                if let Some(buckets) = self.prefix_buckets.as_deref() {
                    let (start, end) = buckets[usize::from(first)];
                    if let Some(slice) = self.prefix_rules.get(start as usize..end as usize) {
                        return slice
                            .iter()
                            .find_map(|(_, _, p, idx)| (p.as_ref() == prefix).then_some(*idx));
                    }
                }
                self.prefix_rules.iter().find_map(|(fb, _, p, idx)| {
                    (*fb == first && p.as_ref() == prefix).then_some(*idx)
                })
            } else {
                self.wildcard_star_idx
            }
        } else if self.exact_rules.is_empty() {
            None
        } else {
            self.exact_rules.get(tool_pattern).copied()
        }
    }

    fn register_rule(&mut self, rule: ProgentRule) {
        if let Some(idx) = self.find_rule_index(&rule.tool_pattern) {
            if let Some(existing) = self.rules.get_mut(idx) {
                *existing = rule;
                return;
            }
        }
        let idx = self.rules.len();
        if let Some(prefix) = rule.tool_pattern.strip_suffix('*') {
            let p_bytes = prefix.as_bytes();
            if let (Some(&first), Some(&last)) = (p_bytes.first(), p_bytes.last()) {
                self.prefix_rules.push((first, last, prefix.into(), idx));
                self.prefix_rules.sort_by(|a, b| {
                    a.0.cmp(&b.0)
                        .then_with(|| b.2.len().cmp(&a.2.len()))
                        .then_with(|| a.2.cmp(&b.2))
                });
                self.rebuild_prefix_buckets();
            } else {
                self.wildcard_star_idx = Some(idx);
            }
        } else {
            self.exact_rules.insert(rule.tool_pattern.clone(), idx);
        }
        self.rules.push(rule);
    }

    fn narrow_rule(
        &mut self,
        tool_pattern: &str,
        new_max_allowed_taint_c: u32,
        new_required_min_integrity: IntegrityLevel,
        new_requires_ebdp: bool,
        new_max_calls: Option<u32>,
        new_max_payload_bytes: Option<usize>,
    ) -> Result<(), TaintError> {
        let Some(idx) = self.find_rule_index(tool_pattern) else {
            return Err(TaintError::NonMonotonicPolicy {
                tool_pattern: tool_pattern.to_string(),
                reason: "rule not found to narrow".to_string(),
            });
        };
        let Some(existing) = self.rules.get_mut(idx) else {
            return Err(TaintError::NonMonotonicPolicy {
                tool_pattern: tool_pattern.to_string(),
                reason: "rule index out of bounds".to_string(),
            });
        };

        if matches!(new_required_min_integrity, IntegrityLevel::Violation) {
            return Err(TaintError::NonMonotonicPolicy {
                tool_pattern: tool_pattern.to_string(),
                reason: "cannot set required_min_integrity to Violation".to_string(),
            });
        }
        if (new_max_allowed_taint_c & !existing.max_allowed_taint_c) != 0 {
            return Err(TaintError::NonMonotonicPolicy {
                tool_pattern: tool_pattern.to_string(),
                reason: "cannot widen max_allowed_taint_c compartments".to_string(),
            });
        }
        // Higher IntegrityLevel enum ordinal = LESS trusted (Root=0 < Signed=1 < ... < Untrusted=3).
        if (new_required_min_integrity as u8) > (existing.required_min_integrity as u8) {
            return Err(TaintError::NonMonotonicPolicy {
                tool_pattern: tool_pattern.to_string(),
                reason: "cannot weaken required_min_integrity".to_string(),
            });
        }
        if existing.requires_ebdp && !new_requires_ebdp {
            return Err(TaintError::NonMonotonicPolicy {
                tool_pattern: tool_pattern.to_string(),
                reason: "cannot disable requires_ebdp once enabled".to_string(),
            });
        }
        if let Some(old_calls) = existing.max_calls_per_session {
            match new_max_calls {
                Some(nc) if nc <= old_calls => {}
                _ => {
                    return Err(TaintError::NonMonotonicPolicy {
                        tool_pattern: tool_pattern.to_string(),
                        reason: "cannot increase or remove max_calls_per_session".to_string(),
                    });
                }
            }
        }
        if let Some(old_bytes) = existing.max_payload_bytes {
            match new_max_payload_bytes {
                Some(nb) if nb <= old_bytes => {}
                _ => {
                    return Err(TaintError::NonMonotonicPolicy {
                        tool_pattern: tool_pattern.to_string(),
                        reason: "cannot increase or remove max_payload_bytes".to_string(),
                    });
                }
            }
        }

        existing.max_allowed_taint_c &= new_max_allowed_taint_c;
        existing.required_min_integrity = new_required_min_integrity;
        existing.requires_ebdp = existing.requires_ebdp || new_requires_ebdp;
        existing.max_calls_per_session = new_max_calls.or(existing.max_calls_per_session);
        existing.max_payload_bytes = new_max_payload_bytes.or(existing.max_payload_bytes);
        Ok(())
    }

    fn evaluate<B: CounterBackend>(
        &self,
        req: &ToolInvocationRequest<'_>,
        counters: &mut B,
    ) -> Result<TaintDecision, TaintError> {
        // 1. Fold context + all argument taint labels in the (C, I) lattice.
        let mut combined = req.context_label;
        for &arg_label in req.arg_labels {
            combined = combined.join(arg_label);
        }

        // 2. Hard fail on poisoned flow or Hard Context Split violation (C=SECRET && I=UNTRUSTED).
        check_label_health(combined)?;

        // 3. Match most-specific Progent rule(s) independently for tool_name and sink_uri.
        //    When both match distinct rules, enforce their strictest intersection so a permissive
        //    sink_uri pattern can never shadow a strict tool_name policy (or vice versa).
        let Some(matched) = self.match_rules(req.tool_name, req.sink_uri) else {
            if self.fail_closed_unknown_sinks {
                return Err(TaintError::UnknownSinkDenied {
                    tool: req.tool_name.to_string(),
                    sink: req.sink_uri.to_string(),
                });
            }
            return Ok(TaintDecision {
                effective_label: combined,
                requires_ebdp: true,
                matched_rule: String::from("*"),
                sink_class: SinkClass::ExternalEgress,
                used_declassifier: None,
            });
        };

        // 4. Optional bounded declassifier transition (validated read-only BEFORE committing counters).
        let mut effective = combined;
        let mut declassifier_commit: Option<([u8; 16], &str, u32)> = None;
        if let Some(decl_id) = req.declassifier_id {
            let (next_label, decl_key, decl_scope, decl_limit) =
                self.validate_declassifier(decl_id, req, combined, counters)?;
            effective = next_label;
            declassifier_commit = Some((decl_key, decl_scope, decl_limit));

            // Re-enforce Hard Context Split on the declassified output label.
            check_label_health(effective)?;
        }

        // 5. Confidentiality exfiltration check: every set bit in effective.taint_c must be allowed.
        let leaked_compartments = effective.taint_c & !matched.max_allowed_taint_c;
        if leaked_compartments != TAINT_C_CLEAN {
            return Err(TaintError::SecretExfiltrationBlocked {
                tool: req.tool_name.to_string(),
                sink: req.sink_uri.to_string(),
                leaked_compartments,
            });
        }

        // 6. Integrity taint gate (blocks APEX/MCPTox pivots from untrusted inputs to privileged sinks).
        let eff_integrity = effective.effective_integrity();
        if !eff_integrity.satisfies_min_integrity(matched.required_min_integrity) {
            return Err(TaintError::UntrustedInvocationBlocked {
                tool: req.tool_name.to_string(),
                sink: req.sink_uri.to_string(),
                taint_i: effective.taint_i,
            });
        }

        // 7. Payload size check.
        if let Some((scope, max_bytes)) = matched.max_payload_bytes {
            if req.payload_bytes > max_bytes {
                return Err(TaintError::PayloadCapExceeded {
                    scope: scope.to_owned(),
                    actual: req.payload_bytes,
                    limit: max_bytes,
                });
            }
        }

        // 8. All static invariants passed — commit declassifier and rule call counters atomically,
        //    rolling back prior increments if a sibling rule cap fails in a multi-rule intersection.
        if declassifier_commit.is_some() || matched.call_caps_len > 0 {
            self.commit_counters(
                req.session_id,
                declassifier_commit,
                &matched.call_caps[..matched.call_caps_len],
                counters,
            )?;
        }

        Ok(TaintDecision {
            effective_label: effective,
            requires_ebdp: matched.requires_ebdp,
            matched_rule: matched.matched_rule.to_owned(),
            sink_class: matched.sink_class,
            used_declassifier: declassifier_commit.map(|(_, scope, _)| scope.to_owned()),
        })
    }

    #[inline(never)]
    fn commit_counters<B: CounterBackend>(
        &self,
        session_id: &str,
        declassifier_commit: Option<([u8; 16], &str, u32)>,
        rule_call_caps: &[(&str, u32)],
        counters: &mut B,
    ) -> Result<(), TaintError> {
        let mut committed_decl: Option<[u8; 16]> = None;
        if let Some((decl_key, decl_scope, decl_limit)) = declassifier_commit {
            if counters
                .try_increment(
                    CounterKind::Declassifier,
                    decl_key,
                    decl_limit,
                    self.max_tracked_sessions,
                )
                .is_none()
            {
                return Err(TaintError::SessionCallCapExceeded {
                    scope: decl_scope.to_owned(),
                    limit: decl_limit,
                });
            }
            committed_decl = Some(decl_key);
        }

        let mut committed_rules = [[0_u8; 16]; 2];
        let mut committed_rules_len = 0_usize;
        for &(pattern, max_calls) in rule_call_caps {
            let key = composite_counter_key(RULE_COUNTER_DOMAIN, session_id, pattern);
            if counters
                .try_increment(CounterKind::Rule, key, max_calls, self.max_tracked_sessions)
                .is_none()
            {
                for &prev_key in &committed_rules[..committed_rules_len] {
                    counters.rollback_increment(CounterKind::Rule, prev_key);
                }
                if let Some(decl_key) = committed_decl {
                    counters.rollback_increment(CounterKind::Declassifier, decl_key);
                }
                return Err(TaintError::SessionCallCapExceeded {
                    scope: pattern.to_owned(),
                    limit: max_calls,
                });
            }
            if let Some(slot) = committed_rules.get_mut(committed_rules_len) {
                *slot = key;
                committed_rules_len += 1;
            }
        }
        Ok(())
    }

    #[inline(never)]
    fn validate_declassifier<'a, B: CounterBackend>(
        &'a self,
        decl_id: &str,
        req: &ToolInvocationRequest<'_>,
        combined: TaintLabel,
        counters: &B,
    ) -> Result<(TaintLabel, [u8; 16], &'a str, u32), TaintError> {
        let Some(decl) = self.declassifiers.get(decl_id) else {
            return Err(TaintError::DeclassifierDenied {
                declassifier_id: decl_id.to_string(),
                reason: "unregistered declassifier".to_string(),
            });
        };

        decl.validate_caisson_pins()?;

        if decl.requires_intent_seal && !req.has_valid_intent_seal {
            return Err(TaintError::DeclassifierDenied {
                declassifier_id: decl_id.to_string(),
                reason: "declassifier requires a verified human IntentSeal/v1".to_string(),
            });
        }

        if (combined.taint_c & !decl.allowed_input_c_mask) != 0 {
            return Err(TaintError::DeclassifierDenied {
                declassifier_id: decl_id.to_string(),
                reason: "input contains confidentiality compartments outside declassifier scope"
                    .to_string(),
            });
        }

        if req.payload_bytes > decl.max_output_bytes {
            return Err(TaintError::PayloadCapExceeded {
                scope: decl.id.clone(),
                actual: req.payload_bytes,
                limit: decl.max_output_bytes,
            });
        }

        let key = composite_counter_key(DECLASSIFIER_COUNTER_DOMAIN, req.session_id, &decl.id);
        if !counters.can_increment(
            CounterKind::Declassifier,
            key,
            decl.max_calls_per_session,
            self.max_tracked_sessions,
        ) {
            return Err(TaintError::SessionCallCapExceeded {
                scope: decl.id.clone(),
                limit: decl.max_calls_per_session,
            });
        }

        let new_i = if decl.endorses_untrusted_integrity {
            // Clear TAINT_I_UNTRUSTED after deterministic schema validation; promote to SIGNED (or ROOT if seal).
            // Unknown/reserved high integrity bits (0x7FF0) are intentionally NOT cleared.
            let stripped = combined.taint_i & !TAINT_I_UNTRUSTED;
            let endorsed_bit = if req.has_valid_intent_seal {
                TAINT_I_ROOT
            } else {
                IntegrityLevel::Signed.wire_bit()
            };
            stripped | endorsed_bit
        } else {
            combined.taint_i
        };

        Ok((
            TaintLabel::new(decl.output_c_mask, new_i),
            key,
            decl.id.as_str(),
            decl.max_calls_per_session,
        ))
    }

    #[inline]
    fn match_rules(&self, tool_name: &str, sink_uri: &str) -> Option<MatchedRuleRefs<'_>> {
        let tool_idx = self.match_single_index(tool_name);
        if tool_name == sink_uri {
            return tool_idx.and_then(|idx| self.rules.get(idx).map(MatchedRuleRefs::from_single));
        }
        let sink_idx = self.match_single_index(sink_uri);

        match (tool_idx, sink_idx) {
            (None, None) => None,
            (Some(idx), None) | (None, Some(idx)) => {
                self.rules.get(idx).map(MatchedRuleRefs::from_single)
            }
            (Some(t), Some(s)) if t == s => self.rules.get(t).map(MatchedRuleRefs::from_single),
            (Some(t), Some(s)) => match (self.rules.get(t), self.rules.get(s)) {
                (Some(tool_rule), Some(sink_rule)) => {
                    Some(MatchedRuleRefs::intersect(tool_rule, sink_rule))
                }
                (Some(r), None) | (None, Some(r)) => Some(MatchedRuleRefs::from_single(r)),
                (None, None) => None,
            },
        }
    }

    #[inline(never)]
    fn lookup_exact_rule(&self, candidate: &str) -> Option<usize> {
        self.exact_rules.get(candidate).copied()
    }

    #[inline]
    fn match_single_index(&self, candidate: &str) -> Option<usize> {
        // O(1) exact non-wildcard match takes priority over wildcard prefixes.
        // Guarded by `!is_empty()` with out-of-line lookup so wildcard-only policies pay zero
        // SipHash stack-frame or hashing overhead.
        if !self.exact_rules.is_empty() {
            if let Some(idx) = self.lookup_exact_rule(candidate) {
                return Some(idx);
            }
        }
        let c_bytes = candidate.as_bytes();
        if let Some(&first) = c_bytes.first() {
            if let Some(buckets) = self.prefix_buckets.as_deref() {
                let (start, end) = buckets[usize::from(first)];
                if start < end {
                    if let Some(slice) = self.prefix_rules.get(start as usize..end as usize) {
                        // Bucket is pre-sorted by descending prefix length, so the first hit is
                        // guaranteed to be the longest match.
                        for (_, last_byte, prefix, idx) in slice {
                            let p_bytes = prefix.as_bytes();
                            if let Some(head) = c_bytes.get(..p_bytes.len()) {
                                if head.last() == Some(last_byte) && head == p_bytes {
                                    return Some(*idx);
                                }
                            }
                        }
                    }
                }
            } else {
                for (first_byte, last_byte, prefix, idx) in &self.prefix_rules {
                    if *first_byte == first {
                        let p_bytes = prefix.as_bytes();
                        if let Some(head) = c_bytes.get(..p_bytes.len()) {
                            if head.last() == Some(last_byte) && head == p_bytes {
                                return Some(*idx);
                            }
                        }
                    }
                }
            }
        }
        self.wildcard_star_idx
    }
}

const fn check_label_health(label: TaintLabel) -> Result<(), TaintError> {
    if label.is_violation() {
        return Err(TaintError::FlowPoisoned {
            taint_i: label.taint_i,
        });
    }
    if label.violates_context_split() {
        return Err(TaintError::HardContextSplitViolation {
            taint_c: label.taint_c,
            taint_i: label.taint_i,
        });
    }
    Ok(())
}

/// Zero-allocation stack-resident view of 1 or 2 intersected [`ProgentRule`] entries.
struct MatchedRuleRefs<'a> {
    matched_rule: &'a str,
    sink_class: SinkClass,
    max_allowed_taint_c: u32,
    required_min_integrity: IntegrityLevel,
    requires_ebdp: bool,
    max_payload_bytes: Option<(&'a str, usize)>,
    call_caps: [(&'a str, u32); 2],
    call_caps_len: usize,
}

impl<'a> MatchedRuleRefs<'a> {
    #[inline]
    fn from_single(rule: &'a ProgentRule) -> Self {
        let mut call_caps = [("", 0_u32); 2];
        let mut call_caps_len = 0_usize;
        if let Some(limit) = rule.max_calls_per_session {
            call_caps[0] = (rule.tool_pattern.as_str(), limit);
            call_caps_len = 1;
        }
        Self {
            matched_rule: rule.tool_pattern.as_str(),
            sink_class: rule.sink_class,
            max_allowed_taint_c: rule.max_allowed_taint_c,
            required_min_integrity: rule.required_min_integrity,
            requires_ebdp: rule.requires_ebdp,
            max_payload_bytes: rule
                .max_payload_bytes
                .map(|limit| (rule.tool_pattern.as_str(), limit)),
            call_caps,
            call_caps_len,
        }
    }

    fn intersect(tool_rule: &'a ProgentRule, sink_rule: &'a ProgentRule) -> Self {
        let sink_more_severe =
            sink_class_severity(sink_rule.sink_class) > sink_class_severity(tool_rule.sink_class);
        let sink_class = if sink_more_severe {
            sink_rule.sink_class
        } else {
            tool_rule.sink_class
        };
        let matched_rule = if sink_more_severe {
            sink_rule.tool_pattern.as_str()
        } else {
            tool_rule.tool_pattern.as_str()
        };
        let required_min_integrity = if (sink_rule.required_min_integrity as u8)
            < (tool_rule.required_min_integrity as u8)
        {
            sink_rule.required_min_integrity
        } else {
            tool_rule.required_min_integrity
        };
        let max_payload_bytes = match (tool_rule.max_payload_bytes, sink_rule.max_payload_bytes) {
            (Some(a), Some(b)) => {
                if b < a {
                    Some((sink_rule.tool_pattern.as_str(), b))
                } else {
                    Some((tool_rule.tool_pattern.as_str(), a))
                }
            }
            (Some(a), None) => Some((tool_rule.tool_pattern.as_str(), a)),
            (None, Some(b)) => Some((sink_rule.tool_pattern.as_str(), b)),
            (None, None) => None,
        };
        let mut call_caps = [("", 0_u32); 2];
        let mut call_caps_len = 0_usize;
        if let Some(a) = tool_rule.max_calls_per_session {
            call_caps[call_caps_len] = (tool_rule.tool_pattern.as_str(), a);
            call_caps_len += 1;
        }
        if let Some(b) = sink_rule.max_calls_per_session {
            call_caps[call_caps_len] = (sink_rule.tool_pattern.as_str(), b);
            call_caps_len += 1;
        }

        Self {
            matched_rule,
            sink_class,
            max_allowed_taint_c: tool_rule.max_allowed_taint_c & sink_rule.max_allowed_taint_c,
            required_min_integrity,
            requires_ebdp: tool_rule.requires_ebdp || sink_rule.requires_ebdp,
            max_payload_bytes,
            call_caps,
            call_caps_len,
        }
    }
}

const fn sink_class_severity(class: SinkClass) -> u8 {
    match class {
        SinkClass::ReadOnlyInternal => 0,
        SinkClass::MutatingInternal => 1,
        SinkClass::ExternalEgress => 2,
        SinkClass::SecretStore => 3,
        SinkClass::Tier0Critical => 4,
    }
}
