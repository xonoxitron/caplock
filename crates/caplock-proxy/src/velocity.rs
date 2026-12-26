//! Lock-free atomic GCRA sliding-window per-agent and per-tenant velocity circuit breaker.
//!
//! Stops runaway autonomous agent request floods and micro-USD/sec spend-rate spikes in
//! sub-100ns steady-state latency BEFORE exhausting total mandate budgets or overwhelming
//! downstream MCP/LLM upstreams.
//!
//! Key security & performance properties:
//! - **Exact GCRA continuous sliding window:** Eliminates fixed-window boundary double-burst bugs
//!   using `u128` intermediate nanosecond math and lock-free `compare_exchange_weak` CAS loops
//!   (zero mutexes, explicit CAS loops).
//! - **Dual-scope anti-branch-rotation:** Enforces limits simultaneously on the immutable 48-bit
//!   agent mandate root (`epoch_prefix & MANDATE_ROOT_MASK`) and 16-bit tenant ID
//!   (`(epoch_prefix >> 48) as u16`) so rotating 16-bit branch suffixes cannot bypass limits.
//! - **Full rollback atomicity:** If a later check (spend or tenant) rejects after an earlier
//!   check advanced `tat_ns`, the earlier `tat_ns` is atomically rolled back via CAS so denied
//!   requests never burn valid burst budget.
//! - **Zero `Arc` refcount bounce:** Stores `VelocitySlot` directly by value inside sharded
//!   `DashMap<u64, VelocitySlot, U64FxBuildHasher>` tables with fail-closed capacity enforcement
//!   and lazy stale-slot eviction.

use std::hash::{BuildHasher, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use arc_swap::ArcSwap;
use caplock_epoch::format_epoch_prefix;
use dashmap::DashMap;
use serde::{Deserialize, Serialize};

use crate::budget::MANDATE_ROOT_MASK;
use crate::error::ProxyError;

/// Default maximum number of tracked agent or tenant velocity buckets before fail-closed
/// capacity protection engages (anti-OOM guard).
pub const DEFAULT_MAX_VELOCITY_BUCKETS: usize = 65_536;

const NANOS_PER_SEC: u128 = 1_000_000_000;
const NANOS_PER_MS: u128 = 1_000_000;

/// Fast multiplicative `u64` hasher for internal `DashMap` shards.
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

/// Scope at which a velocity circuit-breaker ceiling tripped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VelocityScope {
    /// Immutable 48-bit agent mandate root (`epoch_prefix & MANDATE_ROOT_MASK`).
    Agent,
    /// 16-bit tenant identifier (`(epoch_prefix >> 48) as u16`).
    Tenant,
}

impl VelocityScope {
    /// Returns the canonical lowercase label (`"agent"` or `"tenant"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Agent => "agent",
            Self::Tenant => "tenant",
        }
    }
}

/// Dimension of velocity limit enforced by [`VelocityLimiter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VelocityLimitKind {
    /// Request arrival rate (requests per second).
    Requests,
    /// Inference spend velocity (micro-USD per second).
    Spend,
}

impl VelocityLimitKind {
    /// Returns the canonical lowercase label (`"requests"` or `"spend"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Requests => "requests",
            Self::Spend => "spend",
        }
    }
}

/// Structured outcome of a single atomic [`VelocityLimiter::check_detailed_at`] evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VelocityCheckResult {
    /// `true` iff the request and spend cost were admitted within all configured ceilings.
    pub allowed: bool,
    /// Scope that rejected the request, when `allowed == false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<VelocityScope>,
    /// Limit dimension that rejected the request, when `allowed == false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<VelocityLimitKind>,
    /// Minimum backoff in milliseconds before retrying (`0` when allowed, `>= 1` when denied).
    pub retry_after_ms: u64,
}

impl VelocityCheckResult {
    #[inline]
    const fn allowed() -> Self {
        Self {
            allowed: true,
            scope: None,
            kind: None,
            retry_after_ms: 0,
        }
    }

    #[inline]
    const fn denied(scope: VelocityScope, kind: VelocityLimitKind, retry_after_ms: u64) -> Self {
        Self {
            allowed: false,
            scope: Some(scope),
            kind: Some(kind),
            retry_after_ms: if retry_after_ms == 0 {
                1
            } else {
                retry_after_ms
            },
        }
    }
}

/// Declarative per-agent and per-tenant sliding-window rate & spend-rate policy.
///
/// Disabled by default (`enabled: false`) for full backwards compatibility with v0.1/v0.2 configs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct VelocityPolicy {
    /// Enables sliding-window velocity enforcement when `true`.
    #[serde(default)]
    pub enabled: bool,
    /// Sustained requests/sec limit per 48-bit agent mandate root.
    #[serde(default)]
    pub agent_max_requests_per_sec: Option<u64>,
    /// Maximum request burst per 48-bit agent mandate root (defaults to `agent_max_requests_per_sec`).
    #[serde(default)]
    pub agent_burst_requests: Option<u64>,
    /// Sustained micro-USD/sec spend limit per 48-bit agent mandate root.
    #[serde(default)]
    pub agent_max_spend_microusd_per_sec: Option<u64>,
    /// Maximum micro-USD spend burst per 48-bit agent mandate root (defaults to rate/sec).
    #[serde(default)]
    pub agent_burst_spend_microusd: Option<u64>,
    /// Sustained requests/sec limit per 16-bit tenant ID.
    #[serde(default)]
    pub tenant_max_requests_per_sec: Option<u64>,
    /// Maximum request burst per 16-bit tenant ID (defaults to `tenant_max_requests_per_sec`).
    #[serde(default)]
    pub tenant_burst_requests: Option<u64>,
    /// Sustained micro-USD/sec spend limit per 16-bit tenant ID.
    #[serde(default)]
    pub tenant_max_spend_microusd_per_sec: Option<u64>,
    /// Maximum micro-USD spend burst per 16-bit tenant ID (defaults to rate/sec).
    #[serde(default)]
    pub tenant_burst_spend_microusd: Option<u64>,
}

impl VelocityPolicy {
    /// Validates this [`VelocityPolicy`] fail-closed.
    ///
    /// When `self.enabled` is `true`, every configured `Some(value)` field MUST be `>= 1`;
    /// any `Some(0)` is rejected as [`ProxyError::BadRequest`].
    ///
    /// # Errors
    /// Returns [`ProxyError::BadRequest`] if `enabled == true` and any configured limit or burst
    /// is zero.
    pub fn validate(&self) -> Result<(), ProxyError> {
        if !self.enabled {
            return Ok(());
        }
        let checks = [
            (
                "agent_max_requests_per_sec",
                self.agent_max_requests_per_sec,
            ),
            ("agent_burst_requests", self.agent_burst_requests),
            (
                "agent_max_spend_microusd_per_sec",
                self.agent_max_spend_microusd_per_sec,
            ),
            (
                "agent_burst_spend_microusd",
                self.agent_burst_spend_microusd,
            ),
            (
                "tenant_max_requests_per_sec",
                self.tenant_max_requests_per_sec,
            ),
            ("tenant_burst_requests", self.tenant_burst_requests),
            (
                "tenant_max_spend_microusd_per_sec",
                self.tenant_max_spend_microusd_per_sec,
            ),
            (
                "tenant_burst_spend_microusd",
                self.tenant_burst_spend_microusd,
            ),
        ];
        for (name, val) in checks {
            if val == Some(0) {
                return Err(ProxyError::BadRequest(format!(
                    "velocity.{name} must be >= 1 when velocity enforcement is enabled"
                )));
            }
        }
        Ok(())
    }
}

/// Inline lock-free GCRA state stored directly by value in `DashMap` shards (zero `Arc` bounce).
#[derive(Debug)]
#[allow(clippy::struct_field_names)]
struct VelocitySlot {
    req_tat_ns: AtomicU64,
    spend_tat_ns: AtomicU64,
}

impl VelocitySlot {
    #[inline]
    const fn new() -> Self {
        Self {
            req_tat_ns: AtomicU64::new(0),
            spend_tat_ns: AtomicU64::new(0),
        }
    }

    #[inline]
    fn is_active_at(&self, now_ns: u64) -> bool {
        self.req_tat_ns.load(Ordering::Relaxed) > now_ns
            || self.spend_tat_ns.load(Ordering::Relaxed) > now_ns
    }
}

/// Precompiled per-unit GCRA parameters eliminating runtime `u128` software divisions.
#[derive(Debug, Clone, Copy)]
struct CompiledRate {
    rate_per_sec: u64,
    burst: u64,
    /// Precomputed `ceil(1e9 / rate_per_sec)` for unit requests (`cost == 1`).
    unit_inc_ns: u128,
    /// Precomputed GCRA burst tolerance `delay_tolerance_ns`.
    delay_tolerance_ns: u128,
    /// Fast exact integer multiplier when `1e9 % rate == 0` (`ns_per_unit = 1e9 / rate`).
    exact_mul_ns: u64,
    /// Fast exact integer divisor when `rate % 1e9 == 0` (`units_per_ns = rate / 1e9`).
    exact_div_units: u64,
}

impl CompiledRate {
    const fn compile(rate_per_sec: u64, burst: u64, unit_request_mode: bool) -> Self {
        if rate_per_sec == 0 || burst == 0 {
            return Self {
                rate_per_sec,
                burst,
                unit_inc_ns: 0,
                delay_tolerance_ns: 0,
                exact_mul_ns: 0,
                exact_div_units: 0,
            };
        }
        let rate_u128 = rate_per_sec as u128;
        let burst_u128 = burst as u128;
        let unit_inc_ns = NANOS_PER_SEC.div_ceil(rate_u128);
        let delay_tolerance_ns = if unit_request_mode {
            burst_u128.saturating_mul(unit_inc_ns)
        } else {
            (burst_u128 * NANOS_PER_SEC).div_ceil(rate_u128)
        };
        let exact_mul_ns = if (1_000_000_000_u64 % rate_per_sec) == 0 {
            1_000_000_000_u64 / rate_per_sec
        } else {
            0
        };
        let exact_div_units =
            if rate_per_sec >= 1_000_000_000_u64 && (rate_per_sec % 1_000_000_000_u64) == 0 {
                rate_per_sec / 1_000_000_000_u64
            } else {
                0
            };
        Self {
            rate_per_sec,
            burst,
            unit_inc_ns,
            delay_tolerance_ns,
            exact_mul_ns,
            exact_div_units,
        }
    }

    #[inline]
    const fn increment_ns_for_cost(&self, cost: u64) -> u128 {
        if cost == 1 {
            return self.unit_inc_ns;
        }
        if self.exact_mul_ns > 0 {
            return (cost as u128) * (self.exact_mul_ns as u128);
        }
        if self.exact_div_units > 0 {
            return cost.div_ceil(self.exact_div_units) as u128;
        }
        ((cost as u128) * NANOS_PER_SEC).div_ceil(self.rate_per_sec as u128)
    }
}

/// Precompiled immutable policy snapshot stored inside `ArcSwap` for wait-free hot reads.
#[derive(Debug, Clone, Copy)]
struct CompiledVelocityPolicy {
    raw: VelocityPolicy,
    agent_req: Option<CompiledRate>,
    agent_spend: Option<CompiledRate>,
    tenant_req: Option<CompiledRate>,
    tenant_spend: Option<CompiledRate>,
}

impl CompiledVelocityPolicy {
    const fn compile(raw: VelocityPolicy) -> Self {
        let agent_req = match raw.agent_max_requests_per_sec {
            Some(rate) => Some(CompiledRate::compile(
                rate,
                match raw.agent_burst_requests {
                    Some(b) => b,
                    None => rate,
                },
                true,
            )),
            None => None,
        };
        let agent_spend = match raw.agent_max_spend_microusd_per_sec {
            Some(rate) => Some(CompiledRate::compile(
                rate,
                match raw.agent_burst_spend_microusd {
                    Some(b) => b,
                    None => rate,
                },
                false,
            )),
            None => None,
        };
        let tenant_req = match raw.tenant_max_requests_per_sec {
            Some(rate) => Some(CompiledRate::compile(
                rate,
                match raw.tenant_burst_requests {
                    Some(b) => b,
                    None => rate,
                },
                true,
            )),
            None => None,
        };
        let tenant_spend = match raw.tenant_max_spend_microusd_per_sec {
            Some(rate) => Some(CompiledRate::compile(
                rate,
                match raw.tenant_burst_spend_microusd {
                    Some(b) => b,
                    None => rate,
                },
                false,
            )),
            None => None,
        };
        Self {
            raw,
            agent_req,
            agent_spend,
            tenant_req,
            tenant_spend,
        }
    }
}

/// Per-scope rollback record of exact nanosecond increments committed during a single check.
#[derive(Debug, Clone, Copy, Default)]
struct ScopeAdvances {
    req_inc_ns: u64,
    spend_inc_ns: u64,
}

/// Lock-free atomic GCRA sliding-window velocity circuit breaker with zero-drop hot-reload.
#[derive(Debug)]
pub struct VelocityLimiter {
    policy: ArcSwap<CompiledVelocityPolicy>,
    started: Instant,
    max_buckets: usize,
    agent_slots: DashMap<u64, VelocitySlot, U64FxBuildHasher>,
    tenant_slots: DashMap<u64, VelocitySlot, U64FxBuildHasher>,
}

impl Default for VelocityLimiter {
    fn default() -> Self {
        Self::disabled()
    }
}

impl VelocityLimiter {
    /// Creates a [`VelocityLimiter`] with the default bucket cap ([`DEFAULT_MAX_VELOCITY_BUCKETS`]).
    #[must_use]
    pub fn new(policy: VelocityPolicy) -> Self {
        Self::with_max_buckets(policy, DEFAULT_MAX_VELOCITY_BUCKETS)
    }

    /// Creates a [`VelocityLimiter`] with an explicit fail-closed maximum bucket cardinality per scope.
    #[must_use]
    pub fn with_max_buckets(policy: VelocityPolicy, max_buckets: usize) -> Self {
        Self {
            policy: ArcSwap::from_pointee(CompiledVelocityPolicy::compile(policy)),
            started: Instant::now(),
            max_buckets: max_buckets.max(1),
            agent_slots: DashMap::with_hasher(U64FxBuildHasher),
            tenant_slots: DashMap::with_hasher(U64FxBuildHasher),
        }
    }

    /// Creates a disabled [`VelocityLimiter`] (`enabled: false`, ~2 ns no-op fast path).
    #[must_use]
    pub fn disabled() -> Self {
        Self::new(VelocityPolicy::default())
    }

    /// Atomically swaps the active [`VelocityPolicy`] with zero dropped in-flight checks.
    pub fn update_policy(&self, policy: VelocityPolicy) {
        self.policy
            .store(Arc::new(CompiledVelocityPolicy::compile(policy)));
    }

    /// Returns a copy of the currently active [`VelocityPolicy`].
    #[must_use]
    pub fn policy(&self) -> VelocityPolicy {
        self.policy.load().raw
    }

    /// Returns `true` iff velocity circuit-breaker enforcement is currently enabled.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.policy.load().raw.enabled
    }

    /// Returns monotonic elapsed nanoseconds since this [`VelocityLimiter`] was constructed.
    #[must_use]
    pub fn now_monotonic_ns(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }

    /// Returns the number of currently tracked 48-bit agent mandate-root buckets.
    #[must_use]
    pub fn active_agent_buckets(&self) -> usize {
        self.agent_slots.len()
    }

    /// Returns the number of currently tracked 16-bit tenant buckets.
    #[must_use]
    pub fn active_tenant_buckets(&self) -> usize {
        self.tenant_slots.len()
    }

    /// Atomically checks request-rate and optional spend-rate limits for `epoch_prefix` at the
    /// current monotonic timestamp.
    ///
    /// # Errors
    /// Returns [`ProxyError::VelocityLimitExceeded`] (HTTP `429`) if either agent or tenant
    /// velocity ceilings are exceeded, rolling back any earlier scope advance atomically.
    #[inline]
    pub fn check_request_and_spend(
        &self,
        epoch_prefix: u64,
        spend_microusd: u64,
    ) -> Result<(), ProxyError> {
        let policy = self.policy.load();
        if !policy.raw.enabled {
            return Ok(());
        }
        let now_ns = self.now_monotonic_ns();
        let res = self.check_detailed_with_policy(&policy, epoch_prefix, spend_microusd, now_ns);
        Self::result_to_proxy_error(res, epoch_prefix)
    }

    /// Deterministic clock-injected variant of [`Self::check_request_and_spend`].
    ///
    /// # Errors
    /// Returns [`ProxyError::VelocityLimitExceeded`] (HTTP `429`) if either agent or tenant
    /// velocity ceilings are exceeded.
    #[inline]
    pub fn check_request_and_spend_at(
        &self,
        epoch_prefix: u64,
        spend_microusd: u64,
        now_ns: u64,
    ) -> Result<(), ProxyError> {
        let res = self.check_detailed_at(epoch_prefix, spend_microusd, now_ns);
        Self::result_to_proxy_error(res, epoch_prefix)
    }

    /// Deterministic clock-injected evaluation returning structured [`VelocityCheckResult`].
    #[must_use]
    #[inline]
    pub fn check_detailed_at(
        &self,
        epoch_prefix: u64,
        spend_microusd: u64,
        now_ns: u64,
    ) -> VelocityCheckResult {
        let policy = self.policy.load();
        if !policy.raw.enabled {
            return VelocityCheckResult::allowed();
        }
        self.check_detailed_with_policy(&policy, epoch_prefix, spend_microusd, now_ns)
    }

    fn result_to_proxy_error(
        res: VelocityCheckResult,
        epoch_prefix: u64,
    ) -> Result<(), ProxyError> {
        if res.allowed {
            return Ok(());
        }
        let scope = res.scope.map_or("agent", VelocityScope::as_str);
        let kind = res.kind.map_or("requests", VelocityLimitKind::as_str);
        Err(ProxyError::VelocityLimitExceeded {
            scope,
            kind,
            epoch_prefix: format_epoch_prefix(epoch_prefix),
            retry_after_ms: res.retry_after_ms.max(1),
        })
    }

    fn check_detailed_with_policy(
        &self,
        policy: &CompiledVelocityPolicy,
        epoch_prefix: u64,
        spend_microusd: u64,
        now_ns: u64,
    ) -> VelocityCheckResult {
        let agent_key = epoch_prefix & MANDATE_ROOT_MASK;
        let tenant_key = u64::from((epoch_prefix >> 48) as u16);

        let agent_check_req = policy.agent_req;
        let agent_check_spend = if spend_microusd > 0 {
            policy.agent_spend
        } else {
            None
        };

        let agent_advances = if agent_check_req.is_some() || agent_check_spend.is_some() {
            match self.check_scope(
                &self.agent_slots,
                agent_key,
                agent_check_req,
                agent_check_spend,
                spend_microusd,
                now_ns,
            ) {
                Ok(adv) => adv,
                Err((kind, retry_after_ms)) => {
                    return VelocityCheckResult::denied(VelocityScope::Agent, kind, retry_after_ms);
                }
            }
        } else {
            ScopeAdvances::default()
        };

        let tenant_check_req = policy.tenant_req;
        let tenant_check_spend = if spend_microusd > 0 {
            policy.tenant_spend
        } else {
            None
        };

        if tenant_check_req.is_some() || tenant_check_spend.is_some() {
            if let Err((kind, retry_after_ms)) = self.check_scope(
                &self.tenant_slots,
                tenant_key,
                tenant_check_req,
                tenant_check_spend,
                spend_microusd,
                now_ns,
            ) {
                // Full rollback atomicity: undo agent advances so denied calls never burn burst.
                Self::rollback_scope(&self.agent_slots, agent_key, agent_advances);
                return VelocityCheckResult::denied(VelocityScope::Tenant, kind, retry_after_ms);
            }
        }

        VelocityCheckResult::allowed()
    }

    fn check_scope(
        &self,
        slots: &DashMap<u64, VelocitySlot, U64FxBuildHasher>,
        key: u64,
        req_rate: Option<CompiledRate>,
        spend_rate: Option<CompiledRate>,
        spend_microusd: u64,
        now_ns: u64,
    ) -> Result<ScopeAdvances, (VelocityLimitKind, u64)> {
        // Fast path: existing bucket (read-only shard lock, zero Arc refcount bounce).
        if let Some(slot) = slots.get(&key) {
            return apply_slot_checks(&slot, req_rate, spend_rate, spend_microusd, now_ns);
        }

        // Slow path: new bucket -> enforce fail-closed capacity guard with lazy stale eviction.
        if slots.len() >= self.max_buckets {
            slots.retain(|_, slot| slot.is_active_at(now_ns));
            if slots.len() >= self.max_buckets {
                let kind = if req_rate.is_some() {
                    VelocityLimitKind::Requests
                } else {
                    VelocityLimitKind::Spend
                };
                return Err((kind, 1_000));
            }
        }

        // Hold entry guard while updating initial TAT so a concurrent `retain` cannot evict
        // the freshly inserted slot before its TAT advances past `now_ns`.
        let entry = slots.entry(key).or_insert_with(VelocitySlot::new);
        apply_slot_checks(&entry, req_rate, spend_rate, spend_microusd, now_ns)
    }

    fn rollback_scope(
        slots: &DashMap<u64, VelocitySlot, U64FxBuildHasher>,
        key: u64,
        advances: ScopeAdvances,
    ) {
        if advances.req_inc_ns == 0 && advances.spend_inc_ns == 0 {
            return;
        }
        if let Some(slot) = slots.get(&key) {
            if advances.spend_inc_ns > 0 {
                rollback_gcra(&slot.spend_tat_ns, advances.spend_inc_ns);
            }
            if advances.req_inc_ns > 0 {
                rollback_gcra(&slot.req_tat_ns, advances.req_inc_ns);
            }
        }
    }
}

#[inline]
fn apply_slot_checks(
    slot: &VelocitySlot,
    req_rate: Option<CompiledRate>,
    spend_rate: Option<CompiledRate>,
    spend_microusd: u64,
    now_ns: u64,
) -> Result<ScopeAdvances, (VelocityLimitKind, u64)> {
    let mut advances = ScopeAdvances::default();

    if let Some(compiled) = req_rate {
        match try_advance_gcra(&slot.req_tat_ns, 1, compiled, now_ns) {
            Ok(inc_ns) => advances.req_inc_ns = inc_ns,
            Err(retry_ms) => return Err((VelocityLimitKind::Requests, retry_ms)),
        }
    }

    if let Some(compiled) = spend_rate {
        if spend_microusd > 0 {
            match try_advance_gcra(&slot.spend_tat_ns, spend_microusd, compiled, now_ns) {
                Ok(inc_ns) => advances.spend_inc_ns = inc_ns,
                Err(retry_ms) => {
                    // Roll back the request advance immediately on spend rejection!
                    if advances.req_inc_ns > 0 {
                        rollback_gcra(&slot.req_tat_ns, advances.req_inc_ns);
                    }
                    return Err((VelocityLimitKind::Spend, retry_ms));
                }
            }
        }
    }

    Ok(advances)
}

/// Attempts a lock-free GCRA advance on `tat_atom` using a `compare_exchange_weak` CAS loop.
///
/// Returns `Ok(committed_increment_ns)` on admission, or `Err(retry_after_ms >= 1)` on denial.
/// Clock-backwards safe: `base = cur_tat.max(now_ns)` never underflows and fails closed when
/// burst capacity is exhausted.
#[inline]
fn try_advance_gcra(
    tat_atom: &AtomicU64,
    cost: u64,
    compiled: CompiledRate,
    now_ns: u64,
) -> Result<u64, u64> {
    if cost == 0 {
        return Ok(0);
    }
    // Fail closed if misconfigured with zero rate or zero burst.
    if compiled.rate_per_sec == 0 || compiled.burst == 0 {
        return Err(1_000);
    }

    let increment_ns = compiled.increment_ns_for_cost(cost);
    let delay_tolerance_ns = compiled.delay_tolerance_ns;

    if cost > compiled.burst || increment_ns > delay_tolerance_ns {
        let excess_ns = increment_ns.saturating_sub(delay_tolerance_ns);
        let retry_ms = u64::try_from(excess_ns.div_ceil(NANOS_PER_MS).max(1)).unwrap_or(u64::MAX);
        return Err(retry_ms);
    }

    let Ok(inc_u64) = u64::try_from(increment_ns) else {
        return Err(1_000);
    };

    let now_u128 = u128::from(now_ns);
    let mut cur_tat = tat_atom.load(Ordering::Acquire);
    loop {
        let base = u128::from(cur_tat.max(now_ns));
        let new_tat_u128 = base.saturating_add(increment_ns);
        let allow_at = new_tat_u128.saturating_sub(delay_tolerance_ns);
        if now_u128 < allow_at {
            let wait_ns = allow_at.saturating_sub(now_u128);
            let retry_ms = u64::try_from(wait_ns.div_ceil(NANOS_PER_MS).max(1)).unwrap_or(u64::MAX);
            return Err(retry_ms);
        }
        let Ok(new_tat) = u64::try_from(new_tat_u128) else {
            return Err(1_000);
        };
        match tat_atom.compare_exchange_weak(cur_tat, new_tat, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => return Ok(inc_u64),
            Err(observed) => cur_tat = observed,
        }
    }
}

/// Atomically rolls back a previously committed nanosecond increment via CAS.
#[inline]
fn rollback_gcra(tat_atom: &AtomicU64, inc_ns: u64) {
    if inc_ns == 0 {
        return;
    }
    let mut cur = tat_atom.load(Ordering::Acquire);
    loop {
        let next = cur.saturating_sub(inc_ns);
        match tat_atom.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return,
            Err(observed) => cur = observed,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn disabled_limiter_is_noop_and_policy_validation_rejects_zeros() {
        let limiter = VelocityLimiter::disabled();
        assert!(!limiter.is_enabled());
        for _ in 0..100 {
            limiter
                .check_request_and_spend(0x0001_0000_0001_0001, 9_999_999)
                .expect("disabled limiter always allows");
        }
        assert_eq!(limiter.active_agent_buckets(), 0);
        assert_eq!(limiter.active_tenant_buckets(), 0);

        // Disabled policy with zero values is tolerated until enabled
        let mut pol = VelocityPolicy {
            enabled: false,
            agent_max_requests_per_sec: Some(0),
            ..VelocityPolicy::default()
        };
        pol.validate().expect("disabled policy passes validation");

        // Enabling rejects any Some(0) field
        pol.enabled = true;
        assert!(pol.validate().is_err());

        for bad in [
            VelocityPolicy {
                enabled: true,
                agent_burst_requests: Some(0),
                ..VelocityPolicy::default()
            },
            VelocityPolicy {
                enabled: true,
                agent_max_spend_microusd_per_sec: Some(0),
                ..VelocityPolicy::default()
            },
            VelocityPolicy {
                enabled: true,
                agent_burst_spend_microusd: Some(0),
                ..VelocityPolicy::default()
            },
            VelocityPolicy {
                enabled: true,
                tenant_max_requests_per_sec: Some(0),
                ..VelocityPolicy::default()
            },
            VelocityPolicy {
                enabled: true,
                tenant_burst_requests: Some(0),
                ..VelocityPolicy::default()
            },
            VelocityPolicy {
                enabled: true,
                tenant_max_spend_microusd_per_sec: Some(0),
                ..VelocityPolicy::default()
            },
            VelocityPolicy {
                enabled: true,
                tenant_burst_spend_microusd: Some(0),
                ..VelocityPolicy::default()
            },
        ] {
            assert!(bad.validate().is_err(), "must reject zero field: {bad:?}");
        }
    }

    #[test]
    fn anti_branch_rotation_and_tenant_failure_rollback_preserve_valid_burst() {
        let policy = VelocityPolicy {
            enabled: true,
            agent_max_requests_per_sec: Some(5),
            agent_burst_requests: Some(2),
            tenant_max_requests_per_sec: Some(5),
            tenant_burst_requests: Some(2),
            ..VelocityPolicy::default()
        };
        let limiter = VelocityLimiter::new(policy);
        let now = 10_000_000_000_u64;

        // Same 48-bit mandate root (`0x002a_aaaa_bbbb_xxxx`), rotating 16-bit branch suffixes!
        limiter
            .check_request_and_spend_at(0x002a_aaaa_bbbb_0001, 0, now)
            .expect("branch 1 allowed");
        limiter
            .check_request_and_spend_at(0x002a_aaaa_bbbb_0002, 0, now)
            .expect("branch 2 allowed");
        let err = limiter
            .check_request_and_spend_at(0x002a_aaaa_bbbb_0003, 0, now)
            .expect_err("3rd branch must trip 48-bit agent velocity burst=2");
        assert_eq!(err.error_code(), "VELOCITY_LIMIT_EXCEEDED");
        assert_eq!(err.http_status(), axum::http::StatusCode::TOO_MANY_REQUESTS);

        // Now test rollback atomicity: Tenant 0x002a already consumed its 2-request tenant burst.
        // A SECOND independent agent under the same tenant (`0x002a_cccc_dddd_0001`) gets rejected
        // by TENANT scope, and its own AGENT burst MUST be rolled back cleanly!
        let res = limiter.check_detailed_at(0x002a_cccc_dddd_0001, 0, now);
        assert!(!res.allowed);
        assert_eq!(res.scope, Some(VelocityScope::Tenant));
        assert_eq!(res.kind, Some(VelocityLimitKind::Requests));
        assert!(res.retry_after_ms >= 1);

        // Increase tenant ceiling via hot-reload; the second agent MUST still have its FULL burst=2!
        limiter.update_policy(VelocityPolicy {
            enabled: true,
            agent_max_requests_per_sec: Some(5),
            agent_burst_requests: Some(2),
            tenant_max_requests_per_sec: Some(100),
            tenant_burst_requests: Some(100),
            ..VelocityPolicy::default()
        });
        limiter
            .check_request_and_spend_at(0x002a_cccc_dddd_0001, 0, now)
            .expect("agent 2 req 1 succeeds because prior tenant rejection rolled back");
        limiter
            .check_request_and_spend_at(0x002a_cccc_dddd_0001, 0, now)
            .expect("agent 2 req 2 succeeds (full burst preserved)");
        assert!(limiter
            .check_request_and_spend_at(0x002a_cccc_dddd_0001, 0, now)
            .is_err());
    }

    #[test]
    fn spend_rejection_rolls_back_agent_request_advance() {
        let policy = VelocityPolicy {
            enabled: true,
            agent_max_requests_per_sec: Some(10),
            agent_burst_requests: Some(1),
            agent_max_spend_microusd_per_sec: Some(100_000),
            agent_burst_spend_microusd: Some(100_000),
            ..VelocityPolicy::default()
        };
        let limiter = VelocityLimiter::new(policy);
        let ep = 0x0001_1234_5678_0001;
        let now = 5_000_000_000_u64;

        // Oversized spend fails spend check and MUST roll back the request burst=1 advance!
        let denied = limiter.check_detailed_at(ep, 250_000, now);
        assert!(!denied.allowed);
        assert_eq!(denied.scope, Some(VelocityScope::Agent));
        assert_eq!(denied.kind, Some(VelocityLimitKind::Spend));
        assert!(denied.retry_after_ms >= 1);

        // Valid spend at the exact same timestamp MUST succeed!
        limiter
            .check_request_and_spend_at(ep, 50_000, now)
            .expect("request burst was rolled back cleanly");
    }

    #[test]
    fn capacity_guard_evicts_stale_slots_and_fails_closed_when_all_active() {
        let policy = VelocityPolicy {
            enabled: true,
            agent_max_requests_per_sec: Some(10),
            agent_burst_requests: Some(2),
            ..VelocityPolicy::default()
        };
        let limiter = VelocityLimiter::with_max_buckets(policy, 2);

        // Fill both buckets at t = 1s (TAT advances to 1.1s)
        limiter
            .check_request_and_spend_at(0x0001_0000_0001_0000, 0, 1_000_000_000)
            .expect("bucket 1");
        limiter
            .check_request_and_spend_at(0x0001_0000_0002_0000, 0, 1_000_000_000)
            .expect("bucket 2");

        // 3rd bucket at t = 1.05s (both existing buckets still active) -> fails closed!
        let err = limiter
            .check_request_and_spend_at(0x0001_0000_0003_0000, 0, 1_050_000_000)
            .expect_err("must fail closed when capacity full of active buckets");
        assert_eq!(err.error_code(), "VELOCITY_LIMIT_EXCEEDED");

        // Advance time to t = 2.0s (both prior buckets stale: now_ns >= tat_ns) -> lazy eviction frees slots!
        limiter
            .check_request_and_spend_at(0x0001_0000_0003_0000, 0, 2_000_000_000)
            .expect("stale buckets evicted, 3rd bucket admitted");
        assert_eq!(limiter.active_agent_buckets(), 1);
    }

    #[test]
    fn clock_backwards_never_underflows_and_fails_closed() {
        let policy = VelocityPolicy {
            enabled: true,
            agent_max_requests_per_sec: Some(2),
            agent_burst_requests: Some(1),
            ..VelocityPolicy::default()
        };
        let limiter = VelocityLimiter::new(policy);
        let ep = 0x0007_0000_0001_0001;

        limiter
            .check_request_and_spend_at(ep, 0, 5_000_000_000)
            .expect("first request at t=5s");

        // Step clock backwards to t=1s (4s before TAT): must fail closed with retry_after_ms >= 1
        let res = limiter.check_detailed_at(ep, 0, 1_000_000_000);
        assert!(!res.allowed);
        assert!(res.retry_after_ms >= 4_000);

        // Even at t=0: zero underflow
        let res_zero = limiter.check_detailed_at(ep, 0, 0);
        assert!(!res_zero.allowed);
        assert!(res_zero.retry_after_ms >= 5_000);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrency_stress_128_tasks_and_zero_drop_hot_reload() {
        let policy = VelocityPolicy {
            enabled: true,
            agent_max_requests_per_sec: Some(10),
            agent_burst_requests: Some(25),
            tenant_max_requests_per_sec: Some(10),
            tenant_burst_requests: Some(25),
            ..VelocityPolicy::default()
        };
        let limiter = Arc::new(VelocityLimiter::new(policy));
        let admitted = Arc::new(AtomicUsize::new(0));
        let fixed_now_ns = 1_000_000_000_u64;
        let ep = 0x0009_0001_0002_0003_u64;

        let mut handles = Vec::with_capacity(128);
        for task_id in 0..128_u64 {
            let lim = Arc::clone(&limiter);
            let ok_cnt = Arc::clone(&admitted);
            handles.push(tokio::spawn(async move {
                // Vary branch suffix across tasks under same 48-bit mandate root
                let branch_ep = (ep & MANDATE_ROOT_MASK) | (task_id & 0xFFFF);
                if lim
                    .check_request_and_spend_at(branch_ep, 0, fixed_now_ns)
                    .is_ok()
                {
                    ok_cnt.fetch_add(1, Ordering::Relaxed);
                }
            }));
        }
        for h in handles {
            h.await.expect("task join");
        }
        assert_eq!(
            admitted.load(Ordering::Relaxed),
            25,
            "exact burst=25 must hold under 128-way concurrent contention"
        );

        // Hot-reload while 64 concurrent tasks hammer the limiter
        let reloader_lim = Arc::clone(&limiter);
        let reloader = tokio::spawn(async move {
            for step in 0..32_u64 {
                reloader_lim.update_policy(VelocityPolicy {
                    enabled: true,
                    agent_max_requests_per_sec: Some(1_000_000 + step),
                    agent_burst_requests: Some(1_000_000 + step),
                    ..VelocityPolicy::default()
                });
                tokio::task::yield_now().await;
            }
        });
        let mut readers = Vec::with_capacity(64);
        for i in 0..64_u64 {
            let lim = Arc::clone(&limiter);
            readers.push(tokio::spawn(async move {
                for j in 0..20_u64 {
                    let _ = lim.check_request_and_spend(0x000A_0000_0000_0000 | (i << 16) | j, 0);
                }
            }));
        }
        reloader.await.expect("reloader join");
        for r in readers {
            r.await.expect("reader join");
        }
        assert!(limiter.is_enabled());
        assert!(limiter.policy().agent_max_requests_per_sec >= Some(1_000_000));
    }

    proptest! {
        #[test]
        fn proptest_gcra_exact_burst_sustained_rate_and_monotonicity(
            rate in 1_u64..=500,
            burst in 1_u64..=40,
            window_secs in 1_u64..=5,
            step_ms in 1_u64..=100,
        ) {
            let policy = VelocityPolicy {
                enabled: true,
                agent_max_requests_per_sec: Some(rate),
                agent_burst_requests: Some(burst),
                ..VelocityPolicy::default()
            };
            let limiter = VelocityLimiter::new(policy);
            let ep = 0x0001_0002_0003_0004_u64;

            // Exact burst at t = 0: exactly `burst` requests allowed, (burst+1)-th denied!
            for i in 0..burst {
                let res = limiter.check_detailed_at(ep, 0, 0);
                prop_assert!(res.allowed, "burst request {} of {} must be allowed", i + 1, burst);
            }
            let over = limiter.check_detailed_at(ep, 0, 0);
            prop_assert!(!over.allowed);
            prop_assert!(over.retry_after_ms >= 1);

            // Sustained window: total admitted over [0, window_secs] MUST NEVER exceed burst + rate * window_secs
            let limiter2 = VelocityLimiter::new(policy);
            let mut admitted = 0_u64;
            let total_ms = window_secs * 1_000;
            let mut t_ms = 0_u64;
            while t_ms <= total_ms {
                let now_ns = t_ms * 1_000_000;
                // Attempt multiple requests per tick until denied
                for _ in 0..=(burst + 2) {
                    if limiter2.check_detailed_at(ep, 0, now_ns).allowed {
                        admitted += 1;
                    } else {
                        break;
                    }
                }
                t_ms += step_ms;
            }
            let theoretical_max = burst + rate * window_secs;
            prop_assert!(
                admitted <= theoretical_max,
                "admitted {admitted} exceeded GCRA bound {theoretical_max} (rate={rate}, burst={burst}, W={window_secs}s)"
            );
        }

        #[test]
        fn proptest_gcra_spend_burst_and_tenant_rollback(
            rate_microusd in 1_000_u64..=10_000_000,
            burst_mult in 1_u64..=4,
            call_cost in 1_u64..=5_000_000,
            t0_ns in 0_u64..=10_000_000_000,
        ) {
            let burst_microusd = rate_microusd.saturating_mul(burst_mult);
            let policy = VelocityPolicy {
                enabled: true,
                agent_max_spend_microusd_per_sec: Some(rate_microusd),
                agent_burst_spend_microusd: Some(burst_microusd),
                ..VelocityPolicy::default()
            };
            let limiter = VelocityLimiter::new(policy);
            let ep = 0x0010_aaaa_bbbb_0001_u64;

            let first = limiter.check_detailed_at(ep, call_cost, t0_ns);
            if call_cost <= burst_microusd {
                prop_assert!(first.allowed, "idle call_cost {call_cost} <= burst {burst_microusd} must succeed");
            } else {
                prop_assert!(!first.allowed, "call_cost {call_cost} > burst {burst_microusd} must fail");
                prop_assert!(first.retry_after_ms >= 1);
            }

            // Clock backwards from t0_ns never panics or underflows
            let back_ns = t0_ns.saturating_sub(500_000_000);
            let back_res = limiter.check_detailed_at(ep, call_cost, back_ns);
            if !back_res.allowed {
                prop_assert!(back_res.retry_after_ms >= 1);
            }
        }

        #[test]
        fn proptest_gcra_tenant_rejection_never_burns_agent_burst(
            agent_burst in 1_u64..=12,
            tenant_burst in 1_u64..=6,
            rate in 1_u64..=100,
        ) {
            let policy = VelocityPolicy {
                enabled: true,
                agent_max_requests_per_sec: Some(rate),
                agent_burst_requests: Some(agent_burst),
                tenant_max_requests_per_sec: Some(rate),
                tenant_burst_requests: Some(tenant_burst),
                ..VelocityPolicy::default()
            };
            let limiter = VelocityLimiter::new(policy);
            let now = 2_000_000_000_u64;

            // Exhaust tenant burst using agent A
            let agent_a = 0x0042_0000_0001_0001_u64;
            for _ in 0..tenant_burst {
                let _ = limiter.check_detailed_at(agent_a, 0, now);
            }
            // If agent_burst < tenant_burst, exhaust remaining tenant burst using distinct agents
            for extra in 0..tenant_burst {
                let extra_agent = 0x0042_1000_0000_0000_u64 | ((extra + 2) << 16);
                let _ = limiter.check_detailed_at(extra_agent, 0, now);
            }

            // Fresh agent B under the same exhausted tenant MUST be denied by Tenant scope,
            // and repeated rejections MUST NOT consume agent B's burst!
            let agent_b = 0x0042_ffff_0001_0001_u64;
            for _ in 0..=(agent_burst + 2) {
                let denied = limiter.check_detailed_at(agent_b, 0, now);
                prop_assert!(!denied.allowed);
                prop_assert_eq!(denied.scope, Some(VelocityScope::Tenant));
            }

            // Lift tenant limit via atomic hot-reload: agent B must still enjoy its FULL `agent_burst`!
            limiter.update_policy(VelocityPolicy {
                enabled: true,
                agent_max_requests_per_sec: Some(rate),
                agent_burst_requests: Some(agent_burst),
                tenant_max_requests_per_sec: None,
                tenant_burst_requests: None,
                ..VelocityPolicy::default()
            });
            for i in 0..agent_burst {
                let ok = limiter.check_detailed_at(agent_b, 0, now);
                prop_assert!(ok.allowed, "agent B req {} of {} must succeed after rollback", i + 1, agent_burst);
            }
            prop_assert!(!limiter.check_detailed_at(agent_b, 0, now).allowed);
        }
    }
}
