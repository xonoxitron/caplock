//! Atomic per-lineage USD, token, and request-loop spend circuit breaker (`SpendLedger`).
//!
//! Eliminates runaway agent loops and LLM-jacking by enforcing hard atomic ceilings per
//! 64-bit `epoch_prefix` lineage, intersecting proxy limits with each `CapToken`'s monotonic
//! `MaxSpendMicroUsd` caveat.

use std::hash::{BuildHasher, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use arc_swap::ArcSwap;
use caplock_epoch::format_epoch_prefix;
use dashmap::DashMap;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use crate::error::ProxyError;

/// Fast multiplicative `u64` hasher for internal `epoch_prefix` `DashMap` shards.
#[derive(Debug, Default, Clone, Copy)]
struct U64FxBuildHasher;

struct U64FxHasher(u64);

impl Hasher for U64FxHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let mut h = self.0;
        for &b in bytes {
            h = h.rotate_left(5) ^ u64::from(b);
            h = h.wrapping_mul(0x517c_c1b7_2722_0a95);
        }
        self.0 = h;
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.0 = i.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    }
}

impl BuildHasher for U64FxBuildHasher {
    type Hasher = U64FxHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        U64FxHasher(0)
    }
}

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
#[serde(deny_unknown_fields)]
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
    #[allow(clippy::cast_possible_truncation)]
    pub const fn compute_microusd(self, input_tokens: u64, output_tokens: u64) -> u64 {
        let in_cost =
            ((input_tokens as u128) * (self.input_microusd_per_1k as u128)).div_ceil(1_000);
        let out_cost =
            ((output_tokens as u128) * (self.output_microusd_per_1k as u128)).div_ceil(1_000);
        let total = in_cost.saturating_add(out_cost);
        if total > u64::MAX as u128 {
            u64::MAX
        } else {
            total as u64
        }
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
        // `u64::MAX as f64` rounds up to 2^64 (`18446744073709551616.0`), so `>=` rejects exact 2^64 overflow.
        if !scaled.is_finite() || scaled >= (u64::MAX as f64) {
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
    default_limit: ArcSwap<SpendLimit>,
    default_pricing: ModelPricing,
    max_lineages: usize,
    model_pricing: DashMap<String, ModelPricing>,
    accounts: DashMap<u64, Arc<Mutex<LineageAccount>>, U64FxBuildHasher>,
    mandate_accounts: DashMap<u64, Arc<Mutex<LineageAccount>>, U64FxBuildHasher>,
    capacity_gate: Mutex<()>,
    global_spend_microusd: AtomicU64,
    global_tokens_used: AtomicU64,
    global_requests: AtomicU64,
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
            default_limit: ArcSwap::from_pointee(default_limit),
            default_pricing: ModelPricing::default(),
            max_lineages: max_lineages.max(1),
            model_pricing: DashMap::new(),
            accounts: DashMap::with_hasher(U64FxBuildHasher),
            mandate_accounts: DashMap::with_hasher(U64FxBuildHasher),
            capacity_gate: Mutex::new(()),
            global_spend_microusd: AtomicU64::new(0),
            global_tokens_used: AtomicU64::new(0),
            global_requests: AtomicU64::new(0),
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
    pub fn default_limit(&self) -> SpendLimit {
        **self.default_limit.load()
    }

    /// Atomically updates the default lineage [`SpendLimit`] (used by live `caplock.toml` hot-reload).
    pub fn set_default_limit(&self, limit: SpendLimit) {
        self.default_limit.store(Arc::new(limit));
    }

    /// Returns the lock-free O(1) global total LLM tokens tracked across all lineages.
    #[must_use]
    pub fn total_tokens_used(&self) -> u64 {
        self.global_tokens_used.load(Ordering::Relaxed)
    }

    /// Returns the lock-free O(1) global total LLM requests tracked across all lineages.
    #[must_use]
    pub fn total_requests(&self) -> u64 {
        self.global_requests.load(Ordering::Relaxed)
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
        let default_limit = self.default_limit();
        let mandate_root = epoch_prefix & MANDATE_ROOT_MASK;

        // Pre-validate brand-new mandate roots against default_limit BEFORE inserting so rejected
        // over-budget probes cannot exhaust `mandate_accounts` capacity.
        let mandate_bucket =
            if let Some(existing) = self.get_bucket(&self.mandate_accounts, mandate_root) {
                existing
            } else {
                let preview_limit = cap_token_max_microusd
                    .map_or(default_limit.max_spend_microusd, |c| {
                        c.min(default_limit.max_spend_microusd)
                    });
                check_account_bounds(
                    &LineageAccount::new(),
                    default_limit,
                    preview_limit,
                    epoch_prefix,
                    estimated_microusd,
                    estimated_tokens,
                )?;
                self.get_or_insert_bucket(&self.mandate_accounts, mandate_root)?
            };

        // Check 48-bit mandate root FIRST before allocating a child account entry so rejected
        // branch probes cannot poison `accounts` capacity.
        // Strict lock order (mandate_guard -> capacity_gate / child_guard -> DashMap shard leaf)
        // eliminates all deadlock cycles.
        let mut mandate_guard = mandate_bucket.lock();
        let mandate_limit = mandate_guard.custom_limit.unwrap_or(default_limit);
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

        let child_limit = child_guard.custom_limit.unwrap_or(default_limit);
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

        let prev_child_spend = child_guard.spent_microusd;
        let prev_child_tokens = child_guard.tokens_used;
        child_guard.spent_microusd = prev_child_spend.saturating_add(estimated_microusd);
        child_guard.tokens_used = prev_child_tokens.saturating_add(estimated_tokens);
        child_guard.requests_count = child_guard.requests_count.saturating_add(1);

        atomic_saturating_add(
            &self.global_spend_microusd,
            child_guard.spent_microusd.saturating_sub(prev_child_spend),
        );
        atomic_saturating_add(
            &self.global_tokens_used,
            child_guard.tokens_used.saturating_sub(prev_child_tokens),
        );
        self.global_requests.fetch_add(1, Ordering::Relaxed);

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
        // Clone both Arcs and drop DashMap shard guards BEFORE acquiring mutexes in strict
        // canonical order (`mandate_guard -> child_guard`) for atomicity and deadlock freedom.
        let mandate_bucket = self.get_bucket(&self.mandate_accounts, mandate_root);
        let child_bucket = self.get_bucket(&self.accounts, reservation.epoch_prefix);

        let mut mandate_guard = mandate_bucket.as_ref().map(|b| b.lock());
        let mut child_guard = child_bucket.as_ref().map(|b| b.lock());

        let mandate_breached = mandate_guard.as_deref_mut().is_some_and(|g| {
            let base = g
                .spent_microusd
                .saturating_sub(reservation.reserved_microusd);
            let (next_spend, overflowed) = match base.checked_add(actual_microusd) {
                Some(v) => (v, false),
                None => (u64::MAX, true),
            };
            g.spent_microusd = next_spend;
            g.tokens_used = g
                .tokens_used
                .saturating_sub(reservation.reserved_tokens)
                .saturating_add(actual_tokens);
            overflowed || g.spent_microusd > reservation.effective_limit_microusd
        });

        let (cumulative_microusd, cumulative_tokens, child_breached) = child_guard
            .as_deref_mut()
            .map_or((actual_microusd, actual_tokens, false), |g| {
                let prev_spend = g.spent_microusd;
                let prev_tokens = g.tokens_used;
                let base = prev_spend.saturating_sub(reservation.reserved_microusd);
                let (next_spend, overflowed) = match base.checked_add(actual_microusd) {
                    Some(v) => (v, false),
                    None => (u64::MAX, true),
                };
                g.spent_microusd = next_spend;
                g.tokens_used = prev_tokens
                    .saturating_sub(reservation.reserved_tokens)
                    .saturating_add(actual_tokens);
                atomic_apply_delta(&self.global_spend_microusd, prev_spend, g.spent_microusd);
                atomic_apply_delta(&self.global_tokens_used, prev_tokens, g.tokens_used);
                (
                    g.spent_microusd,
                    g.tokens_used,
                    overflowed || g.spent_microusd > reservation.effective_limit_microusd,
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
        let mandate_bucket = self.get_bucket(&self.mandate_accounts, mandate_root);
        let child_bucket = self.get_bucket(&self.accounts, reservation.epoch_prefix);

        let mut mandate_guard = mandate_bucket.as_ref().map(|b| b.lock());
        let mut child_guard = child_bucket.as_ref().map(|b| b.lock());

        if let Some(guard) = mandate_guard.as_deref_mut() {
            guard.spent_microusd = guard
                .spent_microusd
                .saturating_sub(reservation.reserved_microusd);
            guard.tokens_used = guard
                .tokens_used
                .saturating_sub(reservation.reserved_tokens);
            guard.requests_count = guard.requests_count.saturating_sub(1);
        }
        if let Some(guard) = child_guard.as_deref_mut() {
            let prev_spend = guard.spent_microusd;
            let prev_tokens = guard.tokens_used;
            let prev_reqs = guard.requests_count;
            guard.spent_microusd = prev_spend.saturating_sub(reservation.reserved_microusd);
            guard.tokens_used = prev_tokens.saturating_sub(reservation.reserved_tokens);
            guard.requests_count = prev_reqs.saturating_sub(1);
            atomic_apply_delta(
                &self.global_spend_microusd,
                prev_spend,
                guard.spent_microusd,
            );
            atomic_apply_delta(&self.global_tokens_used, prev_tokens, guard.tokens_used);
            atomic_apply_delta(&self.global_requests, prev_reqs, guard.requests_count);
        }
    }

    /// Returns a point-in-time [`LineageSpendSnapshot`] for the 48-bit mandate root containing
    /// `epoch_prefix`, if tracked.
    #[must_use]
    pub fn mandate_snapshot(&self, epoch_prefix: u64) -> Option<LineageSpendSnapshot> {
        let root = epoch_prefix & MANDATE_ROOT_MASK;
        let bucket = self.get_bucket(&self.mandate_accounts, root)?;
        let guard = bucket.lock();
        let default_limit = self.default_limit();
        Some(LineageSpendSnapshot {
            epoch_prefix: format_epoch_prefix(root),
            spent_microusd: guard.spent_microusd,
            tokens_used: guard.tokens_used,
            requests_count: guard.requests_count,
            limit: guard.custom_limit.unwrap_or(default_limit),
        })
    }

    /// Returns a point-in-time [`LineageSpendSnapshot`] for `epoch_prefix`, if tracked.
    #[must_use]
    pub fn snapshot(&self, epoch_prefix: u64) -> Option<LineageSpendSnapshot> {
        let bucket = self.get_bucket(&self.accounts, epoch_prefix)?;
        let guard = bucket.lock();
        let default_limit = self.default_limit();
        Some(LineageSpendSnapshot {
            epoch_prefix: format_epoch_prefix(epoch_prefix),
            spent_microusd: guard.spent_microusd,
            tokens_used: guard.tokens_used,
            requests_count: guard.requests_count,
            limit: guard.custom_limit.unwrap_or(default_limit),
        })
    }

    /// Returns snapshots for all tracked lineages sorted by `epoch_prefix`.
    #[must_use]
    pub fn all_snapshots(&self) -> Vec<LineageSpendSnapshot> {
        let default_limit = self.default_limit();
        let entries: Vec<(u64, Arc<Mutex<LineageAccount>>)> = self
            .accounts
            .iter()
            .map(|entry| (*entry.key(), Arc::clone(entry.value())))
            .collect();
        let mut out: Vec<LineageSpendSnapshot> = entries
            .into_iter()
            .map(|(prefix, bucket)| {
                let guard = bucket.lock();
                LineageSpendSnapshot {
                    epoch_prefix: format_epoch_prefix(prefix),
                    spent_microusd: guard.spent_microusd,
                    tokens_used: guard.tokens_used,
                    requests_count: guard.requests_count,
                    limit: guard.custom_limit.unwrap_or(default_limit),
                }
            })
            .collect();
        out.sort_by(|a, b| a.epoch_prefix.cmp(&b.epoch_prefix));
        out
    }

    /// Returns the lock-free O(1) total spend in micro-USD across all tracked lineages.
    #[must_use]
    pub fn total_spend_microusd(&self) -> u64 {
        self.global_spend_microusd.load(Ordering::Relaxed)
    }

    #[allow(clippy::unused_self)]
    fn get_bucket(
        &self,
        map: &DashMap<u64, Arc<Mutex<LineageAccount>>, U64FxBuildHasher>,
        key: u64,
    ) -> Option<Arc<Mutex<LineageAccount>>> {
        map.get(&key).map(|existing| Arc::clone(existing.value()))
    }

    fn get_or_insert_bucket(
        &self,
        map: &DashMap<u64, Arc<Mutex<LineageAccount>>, U64FxBuildHasher>,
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

fn atomic_saturating_add(counter: &AtomicU64, delta: u64) {
    if delta == 0 {
        return;
    }
    let mut cur = counter.load(Ordering::Relaxed);
    while let Err(actual) = counter.compare_exchange_weak(
        cur,
        cur.saturating_add(delta),
        Ordering::Relaxed,
        Ordering::Relaxed,
    ) {
        cur = actual;
    }
}

fn atomic_apply_delta(counter: &AtomicU64, prev: u64, next: u64) {
    if next > prev {
        atomic_saturating_add(counter, next - prev);
    } else if prev > next {
        let diff = prev - next;
        let mut cur = counter.load(Ordering::Relaxed);
        while let Err(actual) = counter.compare_exchange_weak(
            cur,
            cur.saturating_sub(diff),
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            cur = actual;
        }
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
    let Some(next_spend) = guard.spent_microusd.checked_add(estimated_microusd) else {
        return Err(ProxyError::SpendCapExceeded {
            epoch_prefix: format_epoch_prefix(epoch_prefix),
            attempted_microusd: u64::MAX,
            limit_microusd: effective_limit,
        });
    };
    if next_spend > effective_limit {
        return Err(ProxyError::SpendCapExceeded {
            epoch_prefix: format_epoch_prefix(epoch_prefix),
            attempted_microusd: next_spend,
            limit_microusd: effective_limit,
        });
    }
    if let Some(max_tokens) = limit.max_tokens {
        let Some(next_tokens) = guard.tokens_used.checked_add(estimated_tokens) else {
            return Err(ProxyError::SpendCapExceeded {
                epoch_prefix: format_epoch_prefix(epoch_prefix),
                attempted_microusd: next_spend,
                limit_microusd: effective_limit,
            });
        };
        if next_tokens > max_tokens {
            return Err(ProxyError::SpendCapExceeded {
                epoch_prefix: format_epoch_prefix(epoch_prefix),
                attempted_microusd: next_spend,
                limit_microusd: effective_limit,
            });
        }
    }
    if let Some(max_requests) = limit.max_requests {
        let Some(next_requests) = guard.requests_count.checked_add(1) else {
            return Err(ProxyError::SpendCapExceeded {
                epoch_prefix: format_epoch_prefix(epoch_prefix),
                attempted_microusd: next_spend,
                limit_microusd: effective_limit,
            });
        };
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
        .filter(|&n| n > 0)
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn concurrent_64_multi_branch_calls_against_ten_cent_cap_never_overspend() {
        let cap_microusd = 100_000_u64; // $0.10
        let ledger = Arc::new(SpendLedger::new(
            SpendLimit::from_usd(0.10).expect("ten cent limit"),
        ));
        let mandate_root = 0x0194_b8f2_7c41_0000_u64;

        let mut set = tokio::task::JoinSet::new();
        for i in 0..64_u64 {
            let l = Arc::clone(&ledger);
            let ep = mandate_root | ((i % 8) + 1);
            set.spawn(async move {
                let res = l.check_and_reserve(ep, 20_000, 100, Some(cap_microusd))?;
                tokio::task::yield_now().await;
                let rec = l.reconcile(res, 20_000, 100);
                assert!(!rec.breached_limit);
                Ok::<(), ProxyError>(())
            });
        }

        let mut ok = 0_usize;
        let mut rejected = 0_usize;
        while let Some(joined) = set.join_next().await {
            match joined.expect("task join") {
                Ok(()) => ok += 1,
                Err(err) => {
                    assert_eq!(err.error_code(), "SPEND_CAP_EXCEEDED");
                    rejected += 1;
                }
            }
        }

        assert_eq!(ok, 5, "exactly 5 x $0.02 = $0.10 may commit");
        assert_eq!(rejected, 59, "remaining 59 calls must fail closed");
        let mandate = ledger.mandate_snapshot(mandate_root).expect("mandate snap");
        assert_eq!(mandate.spent_microusd, cap_microusd);
        assert_eq!(ledger.total_spend_microusd(), cap_microusd);
    }

    #[tokio::test]
    async fn concurrent_reserve_reconcile_refund_release_and_snapshots_no_deadlock_or_overspend() {
        let cap_microusd = 100_000_u64;
        let ledger = Arc::new(SpendLedger::new(SpendLimit::from_usd(0.10).expect("limit")));

        let mut set = tokio::task::JoinSet::new();
        for worker in 0..32_u64 {
            let l = Arc::clone(&ledger);
            set.spawn(async move {
                let root = 0x0194_b8f2_0000_0000_u64 | ((worker % 4) << 16);
                let ep = root | ((worker % 7) + 1);
                for step in 0..20_u64 {
                    match l.check_and_reserve(ep, 15_000, 50, Some(cap_microusd)) {
                        Ok(res) => {
                            tokio::task::yield_now().await;
                            if (worker + step) % 3 == 0 {
                                l.release_reservation(res);
                            } else if (worker + step) % 2 == 0 {
                                // Refund unused portion (actual < reserved)
                                let _ = l.reconcile(res, 5_000, 25);
                            } else {
                                let _ = l.reconcile(res, 15_000, 50);
                            }
                        }
                        Err(e) => assert_eq!(e.error_code(), "SPEND_CAP_EXCEEDED"),
                    }
                    let _ = l.snapshot(ep);
                    let _ = l.mandate_snapshot(ep);
                    if step % 5 == 0 {
                        let _ = l.all_snapshots();
                        let _ = l.total_spend_microusd();
                    }
                }
            });
        }

        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while let Some(res) = set.join_next().await {
                res.expect("worker task");
            }
        })
        .await
        .expect("concurrent ledger hammer must not deadlock");

        for bucket in 0..4_u64 {
            let root = 0x0194_b8f2_0000_0000_u64 | (bucket << 16);
            if let Some(m) = ledger.mandate_snapshot(root) {
                assert!(
                    m.spent_microusd <= cap_microusd,
                    "mandate {bucket} overspent: {} > {cap_microusd}",
                    m.spent_microusd
                );
            }
        }
    }

    #[test]
    fn spend_ledger_65536_exact_session_cap_boundary_and_rejected_probes_do_not_consume_slots() {
        let limit = SpendLimit {
            max_spend_microusd: 1_000,
            max_tokens: None,
            max_requests: Some(10),
        };
        let ledger = SpendLedger::new(limit);

        // Over-budget probes on fresh mandate roots MUST NOT pollute the 65,536 session cap!
        for probe in 0..100_u64 {
            let ep = (0xABCD_0000_u64 + probe) << 16 | 1;
            let err = ledger
                .check_and_reserve(ep, 5_000, 10, None)
                .expect_err("over-budget probe must fail");
            assert_eq!(err.error_code(), "SPEND_CAP_EXCEEDED");
        }
        assert_eq!(ledger.all_snapshots(), Vec::new());

        // Fill exact 65,536 distinct mandate roots -> all 65,536 succeed!
        for i in 0..DEFAULT_MAX_TRACKED_LINEAGES {
            let ep = ((i as u64) << 16) | 1;
            let res = ledger
                .check_and_reserve(ep, 10, 1, None)
                .expect("within 65,536 tracked lineage cap");
            let _ = ledger.reconcile(res, 10, 1);
        }
        assert_eq!(ledger.all_snapshots().len(), DEFAULT_MAX_TRACKED_LINEAGES);

        // 65,537th distinct mandate root MUST fail closed!
        let overflow_ep = ((DEFAULT_MAX_TRACKED_LINEAGES as u64) << 16) | 1;
        let err = ledger
            .check_and_reserve(overflow_ep, 10, 1, None)
            .expect_err("65,537th lineage must fail closed");
        assert_eq!(err.error_code(), "SPEND_CAP_EXCEEDED");
    }

    #[test]
    fn spend_ledger_u64_max_overflow_fails_closed_and_pricing_uses_u128() {
        let max_limit = SpendLimit {
            max_spend_microusd: u64::MAX,
            max_tokens: Some(u64::MAX),
            max_requests: Some(u64::MAX),
        };
        let ledger = SpendLedger::new(max_limit);
        let ep = 0x0194_0001_0001_0001_u64;

        let r1 = ledger
            .check_and_reserve(ep, u64::MAX - 5, 100, None)
            .expect("reserve near u64::MAX");
        let err = ledger
            .check_and_reserve(ep, 10, 1, None)
            .expect_err("u64::MAX spend addition overflow must fail closed");
        assert_eq!(err.error_code(), "SPEND_CAP_EXCEEDED");

        // Reconcile pushing past u64::MAX must saturate AND mark breached_limit = true!
        let r2 = ledger
            .check_and_reserve(ep, 5, u64::MAX - 105, None)
            .expect("exact u64::MAX spend fits");
        let tok_err = ledger
            .check_and_reserve(ep, 0, 10, None)
            .expect_err("u64::MAX token addition overflow must fail closed");
        assert_eq!(tok_err.error_code(), "SPEND_CAP_EXCEEDED");

        let rec = ledger.reconcile(r2, 100, 10);
        assert_eq!(rec.cumulative_microusd, u64::MAX);
        assert!(rec.breached_limit);
        let _ = ledger.reconcile(r1, u64::MAX - 5, 100);

        // ModelPricing::compute_microusd uses u128 so large token * rate does not truncate 1000x
        let pricing = ModelPricing {
            input_microusd_per_1k: 5_000,
            output_microusd_per_1k: 15_000,
        };
        assert_eq!(pricing.compute_microusd(u64::MAX, 0), u64::MAX);
        assert_eq!(
            pricing.compute_microusd(1_000_000_000_000_000_000, 0),
            5_000_000_000_000_000_000
        );
    }

    #[test]
    fn spend_limit_zero_cap_and_from_usd_validation() {
        let zero = SpendLimit::from_usd(0.0).expect("0.0 USD cap");
        assert_eq!(zero.max_spend_microusd, 0);
        let ledger = SpendLedger::new(zero);
        let ep = 0x0194_0002_0001_0001_u64;
        assert!(ledger.check_and_reserve(ep, 1, 1, None).is_err());
        let ok = ledger
            .check_and_reserve(ep, 0, 1, None)
            .expect("zero cost allowed");
        let _ = ledger.reconcile(ok, 0, 1);

        assert!(SpendLimit::from_usd(-0.000_001).is_err());
        assert!(SpendLimit::from_usd(f64::NAN).is_err());
        assert!(SpendLimit::from_usd(f64::INFINITY).is_err());
        assert!(SpendLimit::from_usd(f64::NEG_INFINITY).is_err());
        // Exact 2^64 micro-USD boundary in f64 must be rejected rather than silently saturating
        assert!(SpendLimit::from_usd(2.0_f64.powi(64) / 1_000_000.0).is_err());
    }

    #[test]
    fn estimate_tokens_and_extract_usage_handle_malformed_inputs() {
        let (in_tok, out_tok) = estimate_llm_tokens(&json!({ "max_tokens": 0 }), 12);
        assert_eq!(in_tok, 3);
        assert_eq!(out_tok, 256, "max_tokens=0 must not undercut estimate to 0");

        let (_, out_neg) = estimate_llm_tokens(&json!({ "max_tokens": -100 }), 8);
        assert_eq!(out_neg, 256);

        let (_, out_str) = estimate_llm_tokens(&json!({ "max_completion_tokens": "999" }), 8);
        assert_eq!(out_str, 256);

        assert_eq!(
            extract_llm_usage(
                &json!({ "usage": { "prompt_tokens": -5, "completion_tokens": "bad" } })
            ),
            None
        );
        assert_eq!(
            extract_llm_usage(&json!({ "usage": { "input_tokens": 10, "output_tokens": 20 } })),
            Some((10, 20, None))
        );
        assert_eq!(
            extract_llm_usage(&json!({ "usage": { "cost_microusd": 12345 } })),
            Some((0, 0, Some(12345)))
        );
    }
}
