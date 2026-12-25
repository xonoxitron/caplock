//! Hard `C=SECRET`/`I=UNTRUSTED` Context Split state machine and `Progent` monotonic
//! taint-gated Policy Decision Point (`TaintPdp`).

use std::collections::BTreeMap;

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

/// Deterministic `Progent` monotonic taint-gated Policy Decision Point (PDP).
///
/// Blocks tainted tool invocations (defeating `APEX` and `MCPTox` pivots), blocks secret
/// exfiltration to untrusted/external sinks, enforces Hard Context Split, and tracks
/// per-session call and payload caps.
#[derive(Debug, Clone)]
pub struct TaintPdp {
    fail_closed_unknown_sinks: bool,
    max_tracked_sessions: usize,
    rules: Vec<ProgentRule>,
    declassifiers: BTreeMap<String, DeclassifierRule>,
    rule_call_counts: BTreeMap<(String, String), u32>,
    declassifier_call_counts: BTreeMap<(String, String), u32>,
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
            fail_closed_unknown_sinks: true,
            max_tracked_sessions: max_tracked_sessions.max(1),
            rules: Vec::new(),
            declassifiers: BTreeMap::new(),
            rule_call_counts: BTreeMap::new(),
            declassifier_call_counts: BTreeMap::new(),
        }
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
        if let Some(existing) = self
            .rules
            .iter_mut()
            .find(|r| r.tool_pattern == rule.tool_pattern)
        {
            *existing = rule;
        } else {
            self.rules.push(rule);
        }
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
        let Some(existing) = self
            .rules
            .iter_mut()
            .find(|r| r.tool_pattern == tool_pattern)
        else {
            return Err(TaintError::NonMonotonicPolicy {
                tool_pattern: tool_pattern.to_string(),
                reason: "rule not found to narrow".to_string(),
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

    /// Registers a bounded [`DeclassifierRule`].
    pub fn register_declassifier(&mut self, rule: DeclassifierRule) {
        self.declassifiers.insert(rule.id.clone(), rule);
    }

    /// Evaluates a proposed tool invocation against Hard Context Split, `Progent` taint rules,
    /// declassifier bounds, and per-session call/payload caps.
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
        // 1. Fold context + all argument taint labels in the (C, I) lattice.
        let mut combined = req.context_label;
        for &arg_label in req.arg_labels {
            combined = combined.join(arg_label);
        }

        // 2. Hard fail on poisoned flow or Hard Context Split violation (C=SECRET && I=UNTRUSTED).
        if combined.is_violation() {
            return Err(TaintError::FlowPoisoned {
                taint_i: combined.taint_i,
            });
        }
        if combined.violates_context_split() {
            return Err(TaintError::HardContextSplitViolation {
                taint_c: combined.taint_c,
                taint_i: combined.taint_i,
            });
        }

        // 3. Match most-specific Progent rule(s) independently for tool_name and sink_uri.
        //    When both match distinct rules, enforce their strictest intersection so a permissive
        //    sink_uri pattern can never shadow a strict tool_name policy (or vice versa).
        let matched = self.match_rules(req.tool_name, req.sink_uri);
        let Some(matched) = matched else {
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
        let mut declassifier_commit_key: Option<(String, String)> = None;
        let mut used_declassifier = None;
        if let Some(decl_id) = req.declassifier_id {
            let (next_label, key) = self.validate_declassifier(decl_id, req, combined)?;
            effective = next_label;
            declassifier_commit_key = Some(key);
            used_declassifier = Some(decl_id.to_string());

            // Re-enforce Hard Context Split on the declassified output label.
            if effective.is_violation() {
                return Err(TaintError::FlowPoisoned {
                    taint_i: effective.taint_i,
                });
            }
            if effective.violates_context_split() {
                return Err(TaintError::HardContextSplitViolation {
                    taint_c: effective.taint_c,
                    taint_i: effective.taint_i,
                });
            }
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

        // 7. Payload size & per-session call caps (read-only validation first, then atomic commit).
        if let Some((scope, max_bytes)) = matched.max_payload_bytes {
            if req.payload_bytes > max_bytes {
                return Err(TaintError::PayloadCapExceeded {
                    scope,
                    actual: req.payload_bytes,
                    limit: max_bytes,
                });
            }
        }

        let rule_commit_keys = self.validate_rule_call_caps(req.session_id, &matched.call_caps)?;

        // 8. All invariants passed — commit declassifier and rule call counters atomically.
        if let Some(key) = declassifier_commit_key {
            let count = self.declassifier_call_counts.entry(key).or_insert(0);
            *count = count.saturating_add(1);
        }
        for key in rule_commit_keys {
            let count = self.rule_call_counts.entry(key).or_insert(0);
            *count = count.saturating_add(1);
        }

        Ok(TaintDecision {
            effective_label: effective,
            requires_ebdp: matched.requires_ebdp,
            matched_rule: matched.matched_rule,
            sink_class: matched.sink_class,
            used_declassifier,
        })
    }

    fn validate_rule_call_caps(
        &self,
        session_id: &str,
        call_caps: &[(String, u32)],
    ) -> Result<Vec<(String, String)>, TaintError> {
        let mut commit_keys = Vec::with_capacity(call_caps.len());
        let mut new_entries: usize = 0;
        for (pattern, max_calls) in call_caps {
            let key = (session_id.to_string(), pattern.clone());
            let existing = self.rule_call_counts.get(&key).copied();
            if existing.unwrap_or(0) >= *max_calls {
                return Err(TaintError::SessionCallCapExceeded {
                    scope: pattern.clone(),
                    limit: *max_calls,
                });
            }
            if existing.is_none() {
                new_entries += 1;
                if self.rule_call_counts.len() + new_entries > self.max_tracked_sessions {
                    return Err(TaintError::SessionCallCapExceeded {
                        scope: pattern.clone(),
                        limit: *max_calls,
                    });
                }
            }
            commit_keys.push(key);
        }
        Ok(commit_keys)
    }

    fn validate_declassifier(
        &self,
        decl_id: &str,
        req: &ToolInvocationRequest<'_>,
        combined: TaintLabel,
    ) -> Result<(TaintLabel, (String, String)), TaintError> {
        let Some(decl) = self.declassifiers.get(decl_id) else {
            return Err(TaintError::DeclassifierDenied {
                declassifier_id: decl_id.to_string(),
                reason: "unregistered declassifier".to_string(),
            });
        };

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

        let key = (req.session_id.to_string(), decl.id.clone());
        let existing = self.declassifier_call_counts.get(&key).copied();
        let current = existing.unwrap_or(0);
        if current >= decl.max_calls_per_session {
            return Err(TaintError::SessionCallCapExceeded {
                scope: decl.id.clone(),
                limit: decl.max_calls_per_session,
            });
        }
        if existing.is_none() && self.declassifier_call_counts.len() >= self.max_tracked_sessions {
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

        Ok((TaintLabel::new(decl.output_c_mask, new_i), key))
    }

    fn match_rules(&self, tool_name: &str, sink_uri: &str) -> Option<EffectiveMatchedRule> {
        let tool_rule = self.match_single(tool_name);
        let sink_rule = self.match_single(sink_uri);

        match (tool_rule, sink_rule) {
            (None, None) => None,
            (Some(r), None) | (None, Some(r)) => Some(EffectiveMatchedRule::from_single(r)),
            (Some(t), Some(s)) if t.tool_pattern == s.tool_pattern => {
                Some(EffectiveMatchedRule::from_single(t))
            }
            (Some(t), Some(s)) => Some(EffectiveMatchedRule::intersect(t, s)),
        }
    }

    fn match_single(&self, candidate: &str) -> Option<&ProgentRule> {
        // Exact non-wildcard match takes priority over wildcard prefixes; longest wildcard prefix wins.
        if let Some(exact) = self
            .rules
            .iter()
            .find(|r| !r.tool_pattern.ends_with('*') && r.tool_pattern == candidate)
        {
            return Some(exact);
        }

        self.rules
            .iter()
            .filter(|r| pattern_matches(&r.tool_pattern, candidate))
            .max_by_key(|r| r.tool_pattern.len())
    }
}

struct EffectiveMatchedRule {
    matched_rule: String,
    sink_class: SinkClass,
    max_allowed_taint_c: u32,
    required_min_integrity: IntegrityLevel,
    requires_ebdp: bool,
    max_payload_bytes: Option<(String, usize)>,
    call_caps: Vec<(String, u32)>,
}

impl EffectiveMatchedRule {
    fn from_single(rule: &ProgentRule) -> Self {
        let call_caps = rule
            .max_calls_per_session
            .map(|limit| vec![(rule.tool_pattern.clone(), limit)])
            .unwrap_or_default();
        Self {
            matched_rule: rule.tool_pattern.clone(),
            sink_class: rule.sink_class,
            max_allowed_taint_c: rule.max_allowed_taint_c,
            required_min_integrity: rule.required_min_integrity,
            requires_ebdp: rule.requires_ebdp,
            max_payload_bytes: rule
                .max_payload_bytes
                .map(|limit| (rule.tool_pattern.clone(), limit)),
            call_caps,
        }
    }

    fn intersect(tool_rule: &ProgentRule, sink_rule: &ProgentRule) -> Self {
        let sink_class = if sink_class_severity(sink_rule.sink_class)
            > sink_class_severity(tool_rule.sink_class)
        {
            sink_rule.sink_class
        } else {
            tool_rule.sink_class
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
                    Some((sink_rule.tool_pattern.clone(), b))
                } else {
                    Some((tool_rule.tool_pattern.clone(), a))
                }
            }
            (Some(a), None) => Some((tool_rule.tool_pattern.clone(), a)),
            (None, Some(b)) => Some((sink_rule.tool_pattern.clone(), b)),
            (None, None) => None,
        };
        let mut call_caps = Vec::new();
        if let Some(a) = tool_rule.max_calls_per_session {
            call_caps.push((tool_rule.tool_pattern.clone(), a));
        }
        if let Some(b) = sink_rule.max_calls_per_session {
            call_caps.push((sink_rule.tool_pattern.clone(), b));
        }
        let matched_rule = if sink_class_severity(sink_rule.sink_class)
            > sink_class_severity(tool_rule.sink_class)
        {
            sink_rule.tool_pattern.clone()
        } else {
            tool_rule.tool_pattern.clone()
        };

        Self {
            matched_rule,
            sink_class,
            max_allowed_taint_c: tool_rule.max_allowed_taint_c & sink_rule.max_allowed_taint_c,
            required_min_integrity,
            requires_ebdp: tool_rule.requires_ebdp || sink_rule.requires_ebdp,
            max_payload_bytes,
            call_caps,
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

fn pattern_matches(pattern: &str, candidate: &str) -> bool {
    if pattern == candidate {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        return candidate.starts_with(prefix);
    }
    false
}
