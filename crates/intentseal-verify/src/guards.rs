//! Anti-fatigue governance guards, OOB device attestation validation, and behavioral delta detection.
//!
//! All types in this module are `#![no_std]` + `alloc` compatible and strictly deterministic.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::error::IntentSealError;
use crate::types::IntentSealV1;

/// Hard upper bound on out-of-band Tier-0 human signing prompts per approver per week.
pub const MAX_WEEKLY_PROMPTS_PER_USER: u8 = 5;

/// Default rolling window duration in seconds (7 days = 604,800 seconds).
pub const DEFAULT_PROMPT_WINDOW_SECS: u64 = 7 * 24 * 60 * 60;

/// Minimum length (in hex characters) of OOB hardware attestation evidence.
pub const MIN_OOB_EVIDENCE_HEX_LEN: usize = 16;

/// Quota snapshot returned after a prompt check passes in [`PromptRateGuard`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PromptQuotaStatus {
    /// Number of Tier-0 prompts recorded for this approver in the active window (including current).
    pub used: usize,
    /// Configured maximum prompts permitted in the rolling window.
    pub limit: usize,
    /// Remaining Tier-0 prompt budget in the rolling window.
    pub remaining: usize,
}

/// Rolling-window Tier-0 human prompt ceiling guard defeating approval-fatigue attacks.
///
/// Enforces a default maximum of `5` Tier-0 prompts per approver DID per rolling 7-day window.
#[derive(Debug, Clone)]
pub struct PromptRateGuard {
    max_prompts_per_window: usize,
    window_secs: u64,
    history: BTreeMap<String, VecDeque<u64>>,
}

impl Default for PromptRateGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl PromptRateGuard {
    /// Creates a new `PromptRateGuard` enforcing the canonical `<= 5 / week` ceiling.
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(
            usize::from(MAX_WEEKLY_PROMPTS_PER_USER),
            DEFAULT_PROMPT_WINDOW_SECS,
        )
    }

    /// Creates a `PromptRateGuard` with custom window limits.
    #[must_use]
    pub fn with_limits(max_prompts_per_window: usize, window_secs: u64) -> Self {
        Self {
            max_prompts_per_window,
            window_secs,
            history: BTreeMap::new(),
        }
    }

    /// Checks whether `approver_did` is within budget at `now_unix_sec`, recording the prompt on success.
    ///
    /// Entries whose age `now_unix_sec - entry_ts` meets or exceeds `window_secs` are pruned prior
    /// to evaluation. If the clock moves backwards (`now_unix_sec < entry_ts`), recorded entries are
    /// conservatively retained inside the active window (fail-closed).
    ///
    /// # Errors
    /// Returns [`IntentSealError::PromptRateLimitExceeded`] if the approver has already reached
    /// the rolling ceiling (or if `max_prompts_per_window == 0`).
    pub fn check_and_record(
        &mut self,
        approver_did: &str,
        now_unix_sec: u64,
    ) -> Result<PromptQuotaStatus, IntentSealError> {
        if self.max_prompts_per_window == 0 {
            return Err(IntentSealError::PromptRateLimitExceeded {
                approver: approver_did.to_string(),
                used: 0,
                limit: 0,
            });
        }

        let window_secs = self.window_secs;
        let queue = self.history.entry(approver_did.to_string()).or_default();
        queue.retain(|&ts| !prompt_entry_expired(ts, now_unix_sec, window_secs));

        if queue.len() >= self.max_prompts_per_window {
            return Err(IntentSealError::PromptRateLimitExceeded {
                approver: approver_did.to_string(),
                used: queue.len(),
                limit: self.max_prompts_per_window,
            });
        }

        queue.push_back(now_unix_sec);
        let used = queue.len();
        Ok(PromptQuotaStatus {
            used,
            limit: self.max_prompts_per_window,
            remaining: self.max_prompts_per_window.saturating_sub(used),
        })
    }

    /// Returns the number of active Tier-0 prompts recorded for `approver_did` within the window.
    #[must_use]
    pub fn count_in_window(&self, approver_did: &str, now_unix_sec: u64) -> usize {
        self.history.get(approver_did).map_or(0, |queue| {
            queue
                .iter()
                .filter(|&&ts| !prompt_entry_expired(ts, now_unix_sec, self.window_secs))
                .count()
        })
    }

    /// Returns remaining prompt budget for `approver_did` at `now_unix_sec`.
    #[must_use]
    pub fn remaining(&self, approver_did: &str, now_unix_sec: u64) -> usize {
        self.max_prompts_per_window
            .saturating_sub(self.count_in_window(approver_did, now_unix_sec))
    }
}

/// Returns `true` iff a recorded prompt timestamp `entry_ts` has aged out of the rolling window.
///
/// Clock-backwards safe (`now < entry_ts` is never expired) and epoch-0 safe (`now < window_secs`
/// never saturates to `0` and evicts active entries). For a degenerate zero-second window,
/// same-timestamp bursts remain active (`elapsed == 0`) and expire once `now > entry_ts`.
const fn prompt_entry_expired(entry_ts: u64, now_unix_sec: u64, window_secs: u64) -> bool {
    if now_unix_sec < entry_ts {
        return false;
    }
    let elapsed = now_unix_sec - entry_ts;
    if window_secs == 0 {
        elapsed > 0
    } else {
        elapsed >= window_secs
    }
}

/// Recognized physically separate out-of-band Tier-0 hardware device attestation classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceAttestationKind {
    /// Apple iOS Secure Enclave out-of-band authenticator (`oob-ios-secure-enclave:<hex>`).
    IosSecureEnclave,
    /// Android `StrongBox` hardware keystore (`oob-android-strongbox:<hex>`).
    AndroidStrongBox,
    /// Dedicated screen-equipped FIDO2/CTAP2.1 hardware token (`oob-fido2-screen-token:<hex>`).
    Fido2ScreenToken,
    /// Biometric hardware security key (`oob-yubikey-bio:<hex>`).
    YubiKeyBio,
}

/// Parsed and validated out-of-band hardware device attestation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OobDeviceAttestation {
    /// Validated OOB hardware device class.
    pub kind: DeviceAttestationKind,
    /// Lowercase hexadecimal attestation evidence digest/handle.
    pub evidence_hex: String,
}

/// Parses and strictly validates an out-of-band Tier-0 device attestation string.
///
/// Rejects host-local / same-workstation attestations (e.g., `host-tpm:`, `local-touchid:`,
/// `workstation:`, `browser-webauthn:`) to prevent compromised-laptop "WYSIWYS Screen-Lie"
/// attacks.
///
/// # Errors
/// Returns [`IntentSealError::InvalidOobDeviceAttestation`] if the attestation is missing,
/// references a workstation-local authenticator, uses an unrecognized prefix, or contains
/// malformed/short hexadecimal evidence.
pub fn parse_oob_attestation(raw: &str) -> Result<OobDeviceAttestation, IntentSealError> {
    let Some((prefix, evidence)) = raw.split_once(':') else {
        return Err(IntentSealError::InvalidOobDeviceAttestation(
            "expected `<oob-device-kind>:<hex-evidence>` format".to_string(),
        ));
    };

    let kind = match prefix {
        "oob-ios-secure-enclave" => DeviceAttestationKind::IosSecureEnclave,
        "oob-android-strongbox" => DeviceAttestationKind::AndroidStrongBox,
        "oob-fido2-screen-token" => DeviceAttestationKind::Fido2ScreenToken,
        "oob-yubikey-bio" => DeviceAttestationKind::YubiKeyBio,
        "host-tpm" | "local-touchid" | "workstation" | "browser-webauthn" => {
            return Err(IntentSealError::InvalidOobDeviceAttestation(format!(
                "same-workstation attestation `{prefix}` is forbidden for Tier-0 out-of-band ceremonies"
            )));
        }
        other => {
            return Err(IntentSealError::InvalidOobDeviceAttestation(format!(
                "untrusted or non-OOB device attestation prefix `{other}`"
            )));
        }
    };

    if evidence.len() < MIN_OOB_EVIDENCE_HEX_LEN
        || evidence.len() % 2 != 0
        || !evidence
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(IntentSealError::InvalidOobDeviceAttestation(format!(
            "evidence must be even-length lowercase hex with at least {MIN_OOB_EVIDENCE_HEX_LEN} chars"
        )));
    }
    if evidence.bytes().all(|b| b == b'0') {
        return Err(IntentSealError::InvalidOobDeviceAttestation(
            "attestation evidence must not be all-zero".to_string(),
        ));
    }

    Ok(OobDeviceAttestation {
        kind,
        evidence_hex: evidence.to_string(),
    })
}

/// Validates an out-of-band device attestation string without requiring the caller to inspect fields.
///
/// # Errors
/// Returns [`IntentSealError::InvalidOobDeviceAttestation`] on failure.
pub fn validate_oob_attestation(raw: &str) -> Result<(), IntentSealError> {
    parse_oob_attestation(raw).map(|_| ())
}

/// High-signal behavioral anomaly flagged for WYSIWYS rendering on out-of-band approver screens.
#[derive(Debug, Clone, PartialEq)]
pub enum BehavioralDelta {
    /// First time this `agent_checksum` has been observed requesting approval.
    FirstSeenAgentChecksum {
        /// Newly observed `agent_checksum`.
        agent_checksum: String,
    },
    /// Requested `max_spend_usd` exceeds the configured multiplier (default `2.0x`) of team median.
    SpendCapSpike {
        /// Requested spend ceiling in USD.
        requested_usd: f64,
        /// Historical median spend ceiling in USD.
        median_usd: f64,
        /// Ratio `requested_usd / median_usd`.
        ratio: f64,
    },
    /// Relying party origin has never been approved before in this baseline.
    NewRelyingPartyOrigin {
        /// Newly observed relying party origin.
        origin: String,
    },
    /// Tool scope includes a tool never previously approved for this team/baseline.
    UnseenToolScope {
        /// Newly requested tool URI or identifier.
        tool: String,
    },
    /// Requested delegation depth exceeds the highest previously approved depth.
    DelegationDepthExpansion {
        /// Newly requested delegation depth.
        requested_depth: u32,
        /// Historical maximum delegation depth.
        baseline_max_depth: u32,
    },
    /// Requested external call ceiling exceeds `2x` historical median.
    ExternalCallSpike {
        /// Requested external call ceiling.
        requested_calls: u32,
        /// Historical median external call ceiling.
        median_calls: u32,
    },
}

impl BehavioralDelta {
    /// Formats this anomaly into a concise canonical WYSIWYS wire banner string.
    #[must_use]
    pub fn banner_code(&self) -> String {
        match self {
            Self::FirstSeenAgentChecksum { .. } => String::from("NEW_AGENT_CHECKSUM_FIRST_SEEN"),
            Self::SpendCapSpike { ratio, .. } => {
                // Format with one decimal place (e.g., 2.5 -> SPEND_CAP_2.5X_TEAM_MEDIAN).
                format!("SPEND_CAP_{ratio:.1}X_TEAM_MEDIAN")
            }
            Self::NewRelyingPartyOrigin { .. } => String::from("NEW_RELYING_PARTY_ORIGIN"),
            Self::UnseenToolScope { tool } => format!("NEW_TOOL_SCOPE:{tool}"),
            Self::DelegationDepthExpansion { .. } => String::from("DELEGATION_DEPTH_EXPANSION"),
            Self::ExternalCallSpike { .. } => String::from("EXTERNAL_CALL_CAP_SPIKE"),
        }
    }
}

/// Observation snapshot fed into [`BehavioralDeltaDetector::evaluate`].
#[derive(Debug, Clone)]
pub struct DeltaObservation<'a> {
    /// Optional `agent_checksum` bound to the requested mandate.
    pub agent_checksum: Option<&'a str>,
    /// Relying party origin from the target.
    pub relying_party_origin: &'a str,
    /// Requested tool allowlist.
    pub allowed_tools: &'a [String],
    /// Requested spend cap in USD.
    pub max_spend_usd: f64,
    /// Requested delegation depth.
    pub max_delegation_depth: u32,
    /// Requested maximum external calls.
    pub max_external_calls: u32,
}

/// Deterministic behavioral anomaly detector generating WYSIWYS delta banners for Tier-0 approvals.
///
/// Flags first-seen `agent_checksum`, spend-cap jumps `> 2.0x` historical median, unseen relying
/// parties, newly requested tools, delegation-depth expansions, and external-call spikes.
#[derive(Debug, Clone)]
pub struct BehavioralDeltaDetector {
    spend_spike_multiplier: f64,
    seen_agent_checksums: BTreeSet<String>,
    seen_relying_parties: BTreeSet<String>,
    seen_tools: BTreeSet<String>,
    historical_spend_caps_usd: Vec<f64>,
    historical_external_calls: Vec<u32>,
    max_seen_delegation_depth: Option<u32>,
}

impl Default for BehavioralDeltaDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl BehavioralDeltaDetector {
    /// Creates a new detector with the default `2.0x` median spend-cap spike threshold.
    #[must_use]
    pub fn new() -> Self {
        Self::with_spend_multiplier(2.0)
    }

    /// Creates a new detector with a custom median spend-cap spike threshold.
    ///
    /// Non-finite or non-positive (`<= 0.0`) multipliers safely fall back to the default `2.0x`.
    #[must_use]
    pub fn with_spend_multiplier(spend_spike_multiplier: f64) -> Self {
        let safe_multiplier = if spend_spike_multiplier.is_finite() && spend_spike_multiplier > 0.0
        {
            spend_spike_multiplier
        } else {
            2.0
        };
        Self {
            spend_spike_multiplier: safe_multiplier,
            seen_agent_checksums: BTreeSet::new(),
            seen_relying_parties: BTreeSet::new(),
            seen_tools: BTreeSet::new(),
            historical_spend_caps_usd: Vec::new(),
            historical_external_calls: Vec::new(),
            max_seen_delegation_depth: None,
        }
    }

    /// Records a previously approved baseline observation so subsequent anomalies can be detected.
    pub fn record_approved(&mut self, obs: &DeltaObservation<'_>) {
        if let Some(checksum) = obs.agent_checksum {
            self.seen_agent_checksums.insert(checksum.to_string());
        }
        self.seen_relying_parties
            .insert(obs.relying_party_origin.to_string());
        for tool in obs.allowed_tools {
            self.seen_tools.insert(tool.clone());
        }
        if obs.max_spend_usd.is_finite() && obs.max_spend_usd >= 0.0 {
            let normalized = if obs.max_spend_usd == 0.0 {
                0.0
            } else {
                obs.max_spend_usd
            };
            self.historical_spend_caps_usd.push(normalized);
        }
        self.historical_external_calls.push(obs.max_external_calls);
        self.max_seen_delegation_depth = Some(
            self.max_seen_delegation_depth
                .map_or(obs.max_delegation_depth, |cur| {
                    cur.max(obs.max_delegation_depth)
                }),
        );
    }

    /// Evaluates a candidate observation against historical baselines and returns detected anomalies.
    #[must_use]
    pub fn evaluate(&self, obs: &DeltaObservation<'_>) -> Vec<BehavioralDelta> {
        let mut deltas = Vec::new();

        if let Some(checksum) = obs.agent_checksum {
            if !self.seen_agent_checksums.contains(checksum) {
                deltas.push(BehavioralDelta::FirstSeenAgentChecksum {
                    agent_checksum: checksum.to_string(),
                });
            }
        }

        if obs.max_spend_usd.is_finite() && obs.max_spend_usd >= 0.0 {
            if let Some(median) = self.median_spend_usd() {
                if median > 0.0 {
                    let ratio = obs.max_spend_usd / median;
                    if ratio > self.spend_spike_multiplier {
                        deltas.push(BehavioralDelta::SpendCapSpike {
                            requested_usd: obs.max_spend_usd,
                            median_usd: median,
                            ratio,
                        });
                    }
                }
            }
        }

        if !self.seen_relying_parties.is_empty()
            && !self.seen_relying_parties.contains(obs.relying_party_origin)
        {
            deltas.push(BehavioralDelta::NewRelyingPartyOrigin {
                origin: obs.relying_party_origin.to_string(),
            });
        }

        if !self.seen_tools.is_empty() {
            let mut reported_tools = BTreeSet::new();
            for tool in obs.allowed_tools {
                if !self.seen_tools.contains(tool) && reported_tools.insert(tool.as_str()) {
                    deltas.push(BehavioralDelta::UnseenToolScope { tool: tool.clone() });
                }
            }
        }

        if let Some(baseline_max) = self.max_seen_delegation_depth {
            if obs.max_delegation_depth > baseline_max {
                deltas.push(BehavioralDelta::DelegationDepthExpansion {
                    requested_depth: obs.max_delegation_depth,
                    baseline_max_depth: baseline_max,
                });
            }
        }

        if let Some(median_calls) = self.median_external_calls() {
            if median_calls > 0 && obs.max_external_calls > median_calls.saturating_mul(2) {
                deltas.push(BehavioralDelta::ExternalCallSpike {
                    requested_calls: obs.max_external_calls,
                    median_calls,
                });
            }
        }

        deltas
    }

    /// Convenience helper evaluating an [`IntentSealV1`] and optional `agent_checksum`.
    #[must_use]
    pub fn evaluate_seal(
        &self,
        seal: &IntentSealV1,
        agent_checksum: Option<&str>,
    ) -> Vec<BehavioralDelta> {
        let obs = DeltaObservation {
            agent_checksum,
            relying_party_origin: &seal.target.relying_party_origin,
            allowed_tools: &seal.constraints.allowed_tools,
            max_spend_usd: seal.constraints.max_spend_usd,
            max_delegation_depth: seal.constraints.max_delegation_depth,
            max_external_calls: seal.constraints.max_external_calls,
        };
        self.evaluate(&obs)
    }

    /// Returns the median historical spend cap in USD, if any observations have been recorded.
    #[must_use]
    pub fn median_spend_usd(&self) -> Option<f64> {
        if self.historical_spend_caps_usd.is_empty() {
            return None;
        }
        let mut sorted = self.historical_spend_caps_usd.clone();
        sorted.sort_by(f64::total_cmp);
        let mid = sorted.len() / 2;
        if sorted.len() % 2 == 1 {
            Some(sorted[mid])
        } else {
            Some(f64::midpoint(sorted[mid - 1], sorted[mid]))
        }
    }

    /// Returns the median historical external call ceiling, if any observations have been recorded.
    #[must_use]
    pub fn median_external_calls(&self) -> Option<u32> {
        if self.historical_external_calls.is_empty() {
            return None;
        }
        let mut sorted = self.historical_external_calls.clone();
        sorted.sort_unstable();
        let mid = sorted.len() / 2;
        if sorted.len() % 2 == 1 {
            Some(sorted[mid])
        } else {
            Some(sorted[mid - 1].midpoint(sorted[mid]))
        }
    }
}
