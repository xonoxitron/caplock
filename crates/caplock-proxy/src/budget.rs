//! Atomic per-lineage USD, token, and request-loop spend circuit breaker (`SpendLedger`).
//!
//! Eliminates runaway agent loops and LLM-jacking by enforcing hard atomic ceilings per
//! 64-bit `epoch_prefix` lineage, intersecting proxy limits with each `CapToken`'s monotonic
//! `MaxSpendMicroUsd` caveat.

use std::sync::Arc;

use caplock_epoch::format_epoch_prefix;
use dashmap::DashMap;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use crate::error::ProxyError;

/// One US dollar expressed in integer micro-USD (`1 USD = 1_000_000 micro-USD`).
pub const MICROUSD_PER_USD: u64 = 1_000_000;

/// Default per-lineage spend cap (`$25.00`).
pub const DEFAULT_MAX_SPEND_MICROUSD: u64 = 25 * MICROUSD_PER_USD;

/// Default per-lineage request-loop ceiling.
pub const DEFAULT_MAX_REQUESTS_PER_LINEAGE: u64 = 500;

/// Default maximum distinct lineages tracked simultaneously in [`SpendLedger`] (anti-OOM guard).
pub const DEFAULT_MAX_TRACKED_LINEAGES: usize = 65_536;

/// Bitmask extracting the immutable 48-bit `[tenant16 | mandate32]` root from a 64-bit `epoch_prefix`.
pub const MANDATE_ROOT_MASK: u64 = !0xFFFF_u64;

/// Per-model token pricing expressed in integer micro-USD per `1,000` tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelPricing {
    /// Micro-USD charged per `1,000` prompt/input tokens.
    pub input_microusd_per_1k: u64,
    /// Micro-USD charged per `1,000` completion/output tokens.
    pub output_microusd_per_1k: u64,
}

impl Default for ModelPricing {
    fn default() -> Self {
        // Conservative frontier default: $5.00 / 1M input ($5,000 micro-USD / 1k),
        // $15.00 / 1M output ($15,000 micro-USD / 1k).
        Self {
            input_microusd_per_1k: 5_000,
            output_microusd_per_1k: 15_000,
        }
    }
}

impl ModelPricing {
    /// Computes deterministic integer micro-USD cost (rounding up to avoid free fractional leakage).
    #[must_use]
    pub const fn compute_microusd(self, input_tokens: u64, output_tokens: u64) -> u64 {
        let in_cost = input_tokens
            .saturating_mul(self.input_microusd_per_1k)
            .div_ceil(1_000);
        let out_cost = output_tokens
            .saturating_mul(self.output_microusd_per_1k)
            .div_ceil(1_000);
        in_cost.saturating_add(out_cost)
    }
}

/// Hard spend, token, and request-loop circuit-breaker ceiling for a lineage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpendLimit {
    /// Hard maximum cumulative spend in micro-USD (`1 USD = 1_000_000`).
    pub max_spend_microusd: u64,
    /// Optional hard maximum cumulative tokens (`input + output`).
    pub max_tokens: Option<u64>,
    /// Optional hard maximum cumulative inference requests (loop breaker).
    pub max_requests: Option<u64>,
}

impl Default for SpendLimit {
    fn default() -> Self {
        Self {
            max_spend_microusd: DEFAULT_MAX_SPEND_MICROUSD,
            max_tokens: None,
            max_requests: Some(DEFAULT_MAX_REQUESTS_PER_LINEAGE),
        }
    }
}

impl SpendLimit {
    /// Creates a [`SpendLimit`] from a finite non-negative USD float ceiling.
    ///
    /// # Errors
    /// Returns [`ProxyError::BadRequest`] if `max_spend_usd` is negative, non-finite, or overflows.
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss
    )]
    pub fn from_usd(max_spend_usd: f64) -> Result<Self, ProxyError> {
        if !max_spend_usd.is_finite() || max_spend_usd < 0.0 {
            return Err(ProxyError::BadRequest(
                "max_spend_usd must be finite and non-negative".to_string(),
            ));
        }
        let scaled = (max_spend_usd * 1_000_000.0).round();
        if scaled > (u64::MAX as f64) {
            return Err(ProxyError::BadRequest(
                "max_spend_usd overflows u64 micro-USD".to_string(),
            ));
        }
        Ok(Self {
            max_spend_microusd: scaled as u64,
            max_tokens: None,
            max_requests: Some(DEFAULT_MAX_REQUESTS_PER_LINEAGE),
        })
    }

    /// Sets an optional cumulative token ceiling.
    #[must_use]
    pub const fn with_max_tokens(mut self, max_tokens: u64) -> Self {
        self.max_tokens = Some(max_tokens);
        self
    }

    /// Sets an optional cumulative request-count ceiling.
    #[must_use]
    pub const fn with_max_requests(mut self, max_requests: u64) -> Self {
        self.max_requests = Some(max_requests);
        self
    }
}

/// Pre-flight atomic reservation held while an upstream LLM call is in flight.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpendReservation {
    /// Lineage `epoch_prefix` charged.
    pub epoch_prefix: u64,
    /// Reserved estimated spend in micro-USD.
    pub reserved_microusd: u64,
    /// Reserved estimated tokens.
    pub reserved_tokens: u64,
    /// Effective hard micro-USD ceiling applied to this reservation.
    pub effective_limit_microusd: u64,
}

/// Result returned when reconciling actual upstream token usage against a [`SpendReservation`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpendReconciliation {
    /// Actual billed cost for this request in micro-USD.
    pub request_microusd: u64,
    /// Actual billed tokens (`input + output`) for this request.
    pub request_tokens: u64,
    /// New cumulative lineage spend in micro-USD.
    pub cumulative_microusd: u64,
    /// New cumulative lineage tokens.
    pub cumulative_tokens: u64,
    /// `true` if actual upstream usage pushed cumulative spend above the effective limit.
    pub breached_limit: bool,
}

/// Observable point-in-time accounting snapshot for a single lineage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineageSpendSnapshot {
    /// 16-character lowercase hex `epoch_prefix`.
    pub epoch_prefix: String,
    /// Cumulative settled + in-flight reserved micro-USD.
    pub spent_microusd: u64,
    /// Cumulative tokens accounted.
    pub tokens_used: u64,
    /// Cumulative inference requests processed.
    pub requests_count: u64,
    /// Active spend limit for this lineage.
    pub limit: SpendLimit,
}

#[derive(Debug)]
struct LineageAccount {
    spent_microusd: u64,
    tokens_used: u64,
    requests_count: u64,
    custom_limit: Option<SpendLimit>,
}

impl LineageAccount {
    const fn new() -> Self {
        Self {
            spent_microusd: 0,
            tokens_used: 0,
            requests_count: 0,
            custom_limit: None,
        }
    }
}

/// Thread-safe, atomic per-lineage USD/token/request spend ledger.
///
/// Enforces hard limits simultaneously on both the exact 64-bit child `epoch_prefix` AND its
/// immutable 48-bit `[tenant16 | mandate32]` root so rotating 16-bit branch suffixes cannot
/// multiply a Hop-0 mandate spend cap. Enforces a fail-closed maximum cardinality cap to prevent
/// unbounded memory growth on long-running proxies.
#[derive(Debug)]
pub struct SpendLedger {
    default_limit: SpendLimit,
    default_pricing: ModelPricing,
    max_lineages: usize,
    model_pricing: DashMap<String, ModelPricing>,
    accounts: DashMap<u64, Arc<Mutex<LineageAccount>>>,
    mandate_accounts: DashMap<u64, Arc<Mutex<LineageAccount>>>,
    capacity_gate: Mutex<()>,
}

impl Default for SpendLedger {
    fn default() -> Self {
        Self::new(SpendLimit::default())
    }
}

impl SpendLedger {
    /// Creates a new [`SpendLedger`] with the supplied default lineage [`SpendLimit`] and
    /// [`DEFAULT_MAX_TRACKED_LINEAGES`] capacity ceiling.
    #[must_use]
    pub fn new(default_limit: SpendLimit) -> Self {
        Self::with_max_lineages(default_limit, DEFAULT_MAX_TRACKED_LINEAGES)
    }

    /// Creates a new [`SpendLedger`] with an explicit maximum tracked lineage capacity ceiling.
    #[must_use]
    pub fn with_max_lineages(default_limit: SpendLimit, max_lineages: usize) -> Self {
        let ledger = Self {
            default_limit,
            default_pricing: ModelPricing::default(),
            max_lineages: max_lineages.max(1),
            model_pricing: DashMap::new(),
            accounts: DashMap::new(),
            mandate_accounts: DashMap::new(),
            capacity_gate: Mutex::new(()),
        };
        // Seed common model price schedules (micro-USD per 1,000 tokens).
        ledger.set_model_pricing(
            "claude-opus-5.5",
            ModelPricing {
                input_microusd_per_1k: 15_000,
                output_microusd_per_1k: 75_000,
            },
        );
        ledger.set_model_pricing(
            "claude-sonnet-4.5",
            ModelPricing {
                input_microusd_per_1k: 3_000,
                output_microusd_per_1k: 15_000,
            },
        );
        ledger.set_model_pricing(
            "gpt-5",
            ModelPricing {
                input_microusd_per_1k: 5_000,
                output_microusd_per_1k: 15_000,
            },
        );
        ledger.set_model_pricing(
            "gpt-4o-mini",
            ModelPricing {
                input_microusd_per_1k: 150,
                output_microusd_per_1k: 600,
            },
        );
        ledger
    }

    /// Returns the default lineage [`SpendLimit`].
    #[must_use]
    pub const fn default_limit(&self) -> SpendLimit {
        self.default_limit
    }

    /// Registers or updates deterministic token pricing for `model_name`.
    pub fn set_model_pricing(&self, model_name: impl Into<String>, pricing: ModelPricing) {
        self.model_pricing.insert(model_name.into(), pricing);
    }

    /// Returns the [`ModelPricing`] configured for `model_name`, or the conservative default.
    #[must_use]
    pub fn pricing_for_model(&self, model_name: &str) -> ModelPricing {
        self.model_pricing
            .get(model_name)
            .map_or(self.default_pricing, |p| *p)
    }

    /// Configures a dedicated [`SpendLimit`] for `epoch_prefix`.
    pub fn set_lineage_limit(&self, epoch_prefix: u64, limit: SpendLimit) {
        if let Ok(bucket) = self.get_or_insert_bucket(&self.accounts, epoch_prefix) {
            bucket.lock().custom_limit = Some(limit);
        }
    }

    /// Atomically verifies both `epoch_prefix` AND its 48-bit `[tenant16 | mandate32]` root have
    /// sufficient remaining budget under both the ledger ceiling and optional
    /// `cap_token_max_microusd` (taking the stricter minimum), and reserves `estimated_microusd` +
    /// `estimated_tokens`.
    ///
    /// # Errors
    /// Returns [`ProxyError::SpendCapExceeded`] if spend, token, request-loop, or ledger
    /// tracked-lineage capacity limits are breached.
    pub fn check_and_reserve(
        &self,
        epoch_prefix: u64,
        estimated_microusd: u64,
        estimated_tokens: u64,
        cap_token_max_microusd: Option<u64>,
    ) -> Result<SpendReservation, ProxyError> {
        let mandate_root = epoch_prefix & MANDATE_ROOT_MASK;
        let mandate_bucket = self.get_or_insert_bucket(&self.mandate_accounts, mandate_root)?;

        // Check 48-bit mandate root FIRST before allocating a child account entry so rejected
        // branch probes cannot poison `accounts` capacity.
        // Deterministic lock order (mandate_bucket -> child_bucket) eliminates deadlock risk.
        let mut mandate_guard = mandate_bucket.lock();
        let mandate_limit = mandate_guard.custom_limit.unwrap_or(self.default_limit);
        let mandate_effective_limit = cap_token_max_microusd
            .map_or(mandate_limit.max_spend_microusd, |c| {
                c.min(mandate_limit.max_spend_microusd)
            });
        check_account_bounds(
            &mandate_guard,
            mandate_limit,
            mandate_effective_limit,
            epoch_prefix,
            estimated_microusd,
            estimated_tokens,
        )?;

        let child_bucket = self.get_or_insert_bucket(&self.accounts, epoch_prefix)?;
        let mut child_guard = child_bucket.lock();

        let child_limit = child_guard.custom_limit.unwrap_or(self.default_limit);
        let effective_limit = mandate_effective_limit.min(child_limit.max_spend_microusd);

        check_account_bounds(
            &mandate_guard,
            mandate_limit,
            effective_limit,
            epoch_prefix,
            estimated_microusd,
            estimated_tokens,
        )?;
        check_account_bounds(
            &child_guard,
            child_limit,
            effective_limit,
            epoch_prefix,
            estimated_microusd,
            estimated_tokens,
        )?;

        mandate_guard.spent_microusd = mandate_guard
            .spent_microusd
            .saturating_add(estimated_microusd);
        mandate_guard.tokens_used = mandate_guard.tokens_used.saturating_add(estimated_tokens);
        mandate_guard.requests_count = mandate_guard.requests_count.saturating_add(1);

        child_guard.spent_microusd = child_guard
            .spent_microusd
            .saturating_add(estimated_microusd);
        child_guard.tokens_used = child_guard.tokens_used.saturating_add(estimated_tokens);
        child_guard.requests_count = child_guard.requests_count.saturating_add(1);

        Ok(SpendReservation {
            epoch_prefix,
            reserved_microusd: estimated_microusd,
            reserved_tokens: estimated_tokens,
            effective_limit_microusd: effective_limit,
        })
    }

    /// Reconciles an earlier [`SpendReservation`] with exact upstream usage reported in the response.
    #[must_use]
    pub fn reconcile(
        &self,
        reservation: SpendReservation,
        actual_microusd: u64,
        actual_tokens: u64,
    ) -> SpendReconciliation {
        let mandate_root = reservation.epoch_prefix & MANDATE_ROOT_MASK;
        let mandate_breached = self.mandate_accounts.get(&mandate_root).is_some_and(|b| {
            let mut g = b.lock();
            g.spent_microusd = g
                .spent_microusd
                .saturating_sub(reservation.reserved_microusd)
                .saturating_add(actual_microusd);
            g.tokens_used = g
                .tokens_used
                .saturating_sub(reservation.reserved_tokens)
                .saturating_add(actual_tokens);
            g.spent_microusd > reservation.effective_limit_microusd
        });

        let (cumulative_microusd, cumulative_tokens, child_breached) = self
            .accounts
            .get(&reservation.epoch_prefix)
            .map_or((actual_microusd, actual_tokens, false), |b| {
                let mut g = b.lock();
                g.spent_microusd = g
                    .spent_microusd
                    .saturating_sub(reservation.reserved_microusd)
                    .saturating_add(actual_microusd);
                g.tokens_used = g
                    .tokens_used
                    .saturating_sub(reservation.reserved_tokens)
                    .saturating_add(actual_tokens);
                (
                    g.spent_microusd,
                    g.tokens_used,
                    g.spent_microusd > reservation.effective_limit_microusd,
                )
            });

        SpendReconciliation {
            request_microusd: actual_microusd,
            request_tokens: actual_tokens,
            cumulative_microusd,
            cumulative_tokens,
            breached_limit: child_breached || mandate_breached,
        }
    }

    /// Releases a [`SpendReservation`] if the upstream call failed before incurring any billing.
    pub fn release_reservation(&self, reservation: SpendReservation) {
        let mandate_root = reservation.epoch_prefix & MANDATE_ROOT_MASK;
        if let Some(bucket) = self.mandate_accounts.get(&mandate_root) {
            let mut guard = bucket.lock();
            guard.spent_microusd = guard
                .spent_microusd
                .saturating_sub(reservation.reserved_microusd);
            guard.tokens_used = guard
                .tokens_used
                .saturating_sub(reservation.reserved_tokens);
            guard.requests_count = guard.requests_count.saturating_sub(1);
        }
        if let Some(bucket) = self.accounts.get(&reservation.epoch_prefix) {
            let mut guard = bucket.lock();
            guard.spent_microusd = guard
                .spent_microusd
                .saturating_sub(reservation.reserved_microusd);
            guard.tokens_used = guard
                .tokens_used
                .saturating_sub(reservation.reserved_tokens);
            guard.requests_count = guard.requests_count.saturating_sub(1);
        }
    }

    /// Returns a point-in-time [`LineageSpendSnapshot`] for the 48-bit mandate root containing
    /// `epoch_prefix`, if tracked.
    #[must_use]
    pub fn mandate_snapshot(&self, epoch_prefix: u64) -> Option<LineageSpendSnapshot> {
        let root = epoch_prefix & MANDATE_ROOT_MASK;
        let bucket = self.mandate_accounts.get(&root)?;
        let guard = bucket.lock();
        Some(LineageSpendSnapshot {
            epoch_prefix: format_epoch_prefix(root),
            spent_microusd: guard.spent_microusd,
            tokens_used: guard.tokens_used,
            requests_count: guard.requests_count,
            limit: guard.custom_limit.unwrap_or(self.default_limit),
        })
    }

    /// Returns a point-in-time [`LineageSpendSnapshot`] for `epoch_prefix`, if tracked.
    #[must_use]
    pub fn snapshot(&self, epoch_prefix: u64) -> Option<LineageSpendSnapshot> {
        let bucket = self.accounts.get(&epoch_prefix)?;
        let guard = bucket.lock();
        Some(LineageSpendSnapshot {
            epoch_prefix: format_epoch_prefix(epoch_prefix),
            spent_microusd: guard.spent_microusd,
            tokens_used: guard.tokens_used,
            requests_count: guard.requests_count,
            limit: guard.custom_limit.unwrap_or(self.default_limit),
        })
    }

    /// Returns snapshots for all tracked lineages sorted by `epoch_prefix`.
    #[must_use]
    pub fn all_snapshots(&self) -> Vec<LineageSpendSnapshot> {
        let mut out: Vec<LineageSpendSnapshot> = self
            .accounts
            .iter()
            .map(|entry| {
                let prefix = *entry.key();
                let guard = entry.value().lock();
                LineageSpendSnapshot {
                    epoch_prefix: format_epoch_prefix(prefix),
                    spent_microusd: guard.spent_microusd,
                    tokens_used: guard.tokens_used,
                    requests_count: guard.requests_count,
                    limit: guard.custom_limit.unwrap_or(self.default_limit),
                }
            })
            .collect();
        out.sort_by(|a, b| a.epoch_prefix.cmp(&b.epoch_prefix));
        out
    }

    /// Returns the total spend in micro-USD across all tracked lineages.
    #[must_use]
    pub fn total_spend_microusd(&self) -> u64 {
        self.accounts.iter().fold(0_u64, |acc, e| {
            acc.saturating_add(e.value().lock().spent_microusd)
        })
    }

    fn get_or_insert_bucket(
        &self,
        map: &DashMap<u64, Arc<Mutex<LineageAccount>>>,
        key: u64,
    ) -> Result<Arc<Mutex<LineageAccount>>, ProxyError> {
        if let Some(existing) = map.get(&key) {
            return Ok(Arc::clone(existing.value()));
        }
        let _cap = self.capacity_gate.lock();
        if let Some(existing) = map.get(&key) {
            return Ok(Arc::clone(existing.value()));
        }
        if map.len() >= self.max_lineages {
            return Err(ProxyError::SpendCapExceeded {
                epoch_prefix: format_epoch_prefix(key),
                attempted_microusd: 0,
                limit_microusd: 0,
            });
        }
        let bucket = Arc::new(Mutex::new(LineageAccount::new()));
        map.insert(key, Arc::clone(&bucket));
        Ok(bucket)
    }
}

fn check_account_bounds(
    guard: &LineageAccount,
    limit: SpendLimit,
    effective_limit: u64,
    epoch_prefix: u64,
    estimated_microusd: u64,
    estimated_tokens: u64,
) -> Result<(), ProxyError> {
    let next_spend = guard.spent_microusd.saturating_add(estimated_microusd);
    if next_spend > effective_limit {
        return Err(ProxyError::SpendCapExceeded {
            epoch_prefix: format_epoch_prefix(epoch_prefix),
            attempted_microusd: next_spend,
            limit_microusd: effective_limit,
        });
    }
    if let Some(max_tokens) = limit.max_tokens {
        let next_tokens = guard.tokens_used.saturating_add(estimated_tokens);
        if next_tokens > max_tokens {
            return Err(ProxyError::SpendCapExceeded {
                epoch_prefix: format_epoch_prefix(epoch_prefix),
                attempted_microusd: next_spend,
                limit_microusd: effective_limit,
            });
        }
    }
    if let Some(max_requests) = limit.max_requests {
        let next_requests = guard.requests_count.saturating_add(1);
        if next_requests > max_requests {
            return Err(ProxyError::SpendCapExceeded {
                epoch_prefix: format_epoch_prefix(epoch_prefix),
                attempted_microusd: next_spend,
                limit_microusd: effective_limit,
            });
        }
    }
    Ok(())
}

/// Estimates `(input_tokens, output_tokens)` from an OpenAI/Anthropic JSON request payload.
#[must_use]
pub fn estimate_llm_tokens(request_json: &serde_json::Value, raw_body_len: usize) -> (u64, u64) {
    let input_tokens = u64::try_from(raw_body_len)
        .unwrap_or(u64::MAX)
        .div_ceil(4)
        .max(1);
    let output_tokens = request_json
        .get("max_completion_tokens")
        .or_else(|| request_json.get("max_tokens"))
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(256);
    (input_tokens, output_tokens)
}

/// Extracts `(input_tokens, output_tokens, optional_explicit_cost_microusd)` from an upstream LLM
/// response JSON object (supports `OpenAI` `prompt_tokens`/`completion_tokens`, Anthropic
/// `input_tokens`/`output_tokens`, and optional `cost_microusd`).
#[must_use]
pub fn extract_llm_usage(response_json: &serde_json::Value) -> Option<(u64, u64, Option<u64>)> {
    let usage = response_json.get("usage")?;
    let input = usage
        .get("prompt_tokens")
        .or_else(|| usage.get("input_tokens"))
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let output = usage
        .get("completion_tokens")
        .or_else(|| usage.get("output_tokens"))
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let explicit_cost = usage
        .get("cost_microusd")
        .and_then(serde_json::Value::as_u64);
    if input == 0 && output == 0 && explicit_cost.is_none() {
        return None;
    }
    Some((input, output, explicit_cost))
}
