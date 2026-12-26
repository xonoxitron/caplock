//! Tiered CAP Lease Enforcer defeating network-partition and stale-revocation attacks.
//!
//! Tracks the last cryptographically verified Epoch-Tree heartbeat timestamp (`last_heartbeat_ms`)
//! and enforces deterministic fail-closed bounds per operation criticality tier:
//! - [`LeaseTier::Tier0`] (IAM, KMS, Prod DB write, Release, Spend > threshold): **HARD FAIL-CLOSED**
//!   whenever heartbeat age exceeds `2,000 ms` (`2 s`).
//! - [`LeaseTier::Tier1`] (Standard API/MCP write): fail-closed whenever heartbeat age exceeds
//!   `10,000 ms` (`10 s`).
//! - [`LeaseTier::Tier2`] (Read-only public/non-sensitive): configurable grace window (`<= 60,000 ms`).

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;

use arc_swap::ArcSwap;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use crate::epoch_tree::{EpochRevocationFrameV1, DEFAULT_HEARTBEAT_FUTURE_SKEW_MS};
use crate::error::EpochError;

/// Hard maximum permitted Epoch-Tree heartbeat staleness (ms) for Tier-0 critical mutations.
pub const TIER0_MAX_LEASE_STALE_MS: u64 = 2_000;

/// Maximum permitted Epoch-Tree heartbeat staleness (ms) for Tier-1 standard mutations.
pub const TIER1_MAX_LEASE_STALE_MS: u64 = 10_000;

/// Hard upper bound on configurable Epoch-Tree heartbeat grace window (ms) for Tier-2 reads.
pub const TIER2_MAX_LEASE_STALE_MS: u64 = 60_000;

/// Operation criticality tier governed by the Tiered CAP Lease Policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum LeaseTier {
    /// Tier-0 critical mutations: IAM, KMS, Prod DB writes, releases, high-value spend (`<= 2s`).
    #[serde(rename = "TIER_0")]
    Tier0,
    /// Tier-1 standard API/MCP write operations (`<= 10s`).
    #[serde(rename = "TIER_1")]
    Tier1,
    /// Tier-2 read-only public or non-sensitive operations (configurable `<= 60s`).
    #[serde(rename = "TIER_2")]
    Tier2,
}

/// Validated staleness thresholds for the three CAP lease tiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapLeasePolicy {
    /// Maximum heartbeat age (ms) for [`LeaseTier::Tier0`] (`1..=2_000`).
    pub tier0_max_stale_ms: u64,
    /// Maximum heartbeat age (ms) for [`LeaseTier::Tier1`] (`1..=10_000`).
    pub tier1_max_stale_ms: u64,
    /// Maximum heartbeat age (ms) for [`LeaseTier::Tier2`] (`1..=60_000`).
    pub tier2_max_stale_ms: u64,
}

impl Default for CapLeasePolicy {
    fn default() -> Self {
        Self {
            tier0_max_stale_ms: TIER0_MAX_LEASE_STALE_MS,
            tier1_max_stale_ms: TIER1_MAX_LEASE_STALE_MS,
            tier2_max_stale_ms: TIER2_MAX_LEASE_STALE_MS,
        }
    }
}

impl CapLeasePolicy {
    /// Constructs and validates a [`CapLeasePolicy`] enforcing hard architectural ceilings
    /// (`Tier0 <= 2,000 ms`, `Tier1 <= 10,000 ms`, `Tier2 <= 60,000 ms`, and monotonic ordering).
    ///
    /// # Errors
    /// Returns [`EpochError::InvalidLeasePolicy`] if any tier exceeds its hard ceiling or is zero.
    pub fn new(
        tier0_max_stale_ms: u64,
        tier1_max_stale_ms: u64,
        tier2_max_stale_ms: u64,
    ) -> Result<Self, EpochError> {
        if tier0_max_stale_ms == 0 || tier0_max_stale_ms > TIER0_MAX_LEASE_STALE_MS {
            return Err(EpochError::InvalidLeasePolicy(format!(
                "tier0_max_stale_ms ({tier0_max_stale_ms}) must be in 1..={TIER0_MAX_LEASE_STALE_MS}"
            )));
        }
        if tier1_max_stale_ms == 0 || tier1_max_stale_ms > TIER1_MAX_LEASE_STALE_MS {
            return Err(EpochError::InvalidLeasePolicy(format!(
                "tier1_max_stale_ms ({tier1_max_stale_ms}) must be in 1..={TIER1_MAX_LEASE_STALE_MS}"
            )));
        }
        if tier2_max_stale_ms == 0 || tier2_max_stale_ms > TIER2_MAX_LEASE_STALE_MS {
            return Err(EpochError::InvalidLeasePolicy(format!(
                "tier2_max_stale_ms ({tier2_max_stale_ms}) must be in 1..={TIER2_MAX_LEASE_STALE_MS}"
            )));
        }
        if tier0_max_stale_ms > tier1_max_stale_ms || tier1_max_stale_ms > tier2_max_stale_ms {
            return Err(EpochError::InvalidLeasePolicy(
                "lease windows must satisfy tier0 <= tier1 <= tier2".to_string(),
            ));
        }
        Ok(Self {
            tier0_max_stale_ms,
            tier1_max_stale_ms,
            tier2_max_stale_ms,
        })
    }

    /// Creates a policy with standard Tier-0 (`2s`) and Tier-1 (`10s`) bounds and a custom
    /// Tier-2 grace window (`10_000..=60_000 ms`).
    ///
    /// # Errors
    /// Returns [`EpochError::InvalidLeasePolicy`] if `tier2_grace_ms` is out of bounds.
    pub fn with_tier2_grace_ms(tier2_grace_ms: u64) -> Result<Self, EpochError> {
        Self::new(
            TIER0_MAX_LEASE_STALE_MS,
            TIER1_MAX_LEASE_STALE_MS,
            tier2_grace_ms,
        )
    }

    /// Returns the configured maximum staleness in milliseconds for `tier`.
    #[must_use]
    pub const fn max_stale_ms(&self, tier: LeaseTier) -> u64 {
        match tier {
            LeaseTier::Tier0 => self.tier0_max_stale_ms,
            LeaseTier::Tier1 => self.tier1_max_stale_ms,
            LeaseTier::Tier2 => self.tier2_max_stale_ms,
        }
    }
}

/// Snapshot of a successful Tiered CAP Lease check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaseGrant {
    /// Evaluated tier.
    pub tier: LeaseTier,
    /// Last verified Epoch-Tree heartbeat timestamp in Unix milliseconds.
    pub last_heartbeat_ms: u64,
    /// Computed heartbeat staleness (`now_ms.saturating_sub(last_heartbeat_ms)`).
    pub heartbeat_age_ms: u64,
    /// Maximum staleness allowed for `tier`.
    pub max_stale_ms: u64,
    /// Remaining lease budget in milliseconds before fail-closed triggers.
    pub remaining_ms: u64,
    /// `true` when operating in degraded partition grace mode (`heartbeat_age_ms > tier0_max_stale_ms`).
    pub partition_degraded: bool,
}

/// Observable telemetry snapshot of the [`CapLeaseEnforcer`] state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaseSnapshot {
    /// Most recent verified heartbeat timestamp in Unix milliseconds (`None` before bootstrap).
    pub last_heartbeat_ms: Option<u64>,
    /// Most recent monotonic tenant epoch observed in verified heartbeats.
    pub last_tenant_epoch: u32,
    /// Total verified heartbeats accepted.
    pub heartbeats_accepted: u64,
    /// Active policy thresholds.
    pub policy: CapLeasePolicy,
}

/// Lock-free Tiered CAP Lease Enforcer protecting proxy operations during control-plane partitions.
///
/// Read operations (`check_lease`, `last_heartbeat_ms`, `heartbeat_age_ms`, `policy`, `snapshot`)
/// are 100% wait-free using `Acquire`/`Release` atomics and [`ArcSwap`]. Rare heartbeat ingestion
/// is serialized via an internal write mutex.
#[derive(Debug)]
pub struct CapLeaseEnforcer {
    policy: ArcSwap<CapLeasePolicy>,
    has_heartbeat: AtomicBool,
    last_heartbeat_ms: AtomicU64,
    last_tenant_epoch: AtomicU32,
    heartbeats_accepted: AtomicU64,
    write_gate: Mutex<()>,
}

impl Default for CapLeaseEnforcer {
    fn default() -> Self {
        Self::new()
    }
}

impl CapLeaseEnforcer {
    /// Creates a [`CapLeaseEnforcer`] with canonical defaults (`Tier0 <= 2s`, `Tier1 <= 10s`, `Tier2 <= 60s`).
    #[must_use]
    pub fn new() -> Self {
        Self::with_policy(CapLeasePolicy::default())
    }

    /// Creates a [`CapLeaseEnforcer`] with a validated [`CapLeasePolicy`].
    #[must_use]
    pub fn with_policy(policy: CapLeasePolicy) -> Self {
        Self {
            policy: ArcSwap::from_pointee(policy),
            has_heartbeat: AtomicBool::new(false),
            last_heartbeat_ms: AtomicU64::new(0),
            last_tenant_epoch: AtomicU32::new(0),
            heartbeats_accepted: AtomicU64::new(0),
            write_gate: Mutex::new(()),
        }
    }

    /// Returns the active [`CapLeasePolicy`] via wait-free [`ArcSwap`] load.
    #[must_use]
    pub fn policy(&self) -> CapLeasePolicy {
        **self.policy.load()
    }

    /// Atomically replaces the active [`CapLeasePolicy`] (e.g., on `caplock.toml` hot-reload).
    pub fn set_policy(&self, policy: CapLeasePolicy) {
        self.policy.store(Arc::new(policy));
    }

    /// Records a verified Epoch-Tree heartbeat timestamp monotonically (older replays are ignored).
    pub fn record_heartbeat_ms(&self, heartbeat_ts_ms: u64) {
        let _guard = self.write_gate.lock();
        let has = self.has_heartbeat.load(Ordering::Relaxed);
        let prev = self.last_heartbeat_ms.load(Ordering::Relaxed);
        if !has || heartbeat_ts_ms >= prev {
            self.last_heartbeat_ms
                .store(heartbeat_ts_ms, Ordering::Release);
            let accepted = self
                .heartbeats_accepted
                .load(Ordering::Relaxed)
                .saturating_add(1);
            self.heartbeats_accepted.store(accepted, Ordering::Release);
            if !has {
                self.has_heartbeat.store(true, Ordering::Release);
            }
        }
    }

    /// Verifies a signed 92-byte [`EpochRevocationFrameV1`] heartbeat against `verifying_key` and
    /// `now_ms`, then advances the local CAP lease clock monotonically.
    ///
    /// Rejects frames with invalid signatures or timestamps further in the future than
    /// `DEFAULT_HEARTBEAT_FUTURE_SKEW_MS` (`5s`) to prevent future-dated heartbeat poisoning.
    ///
    /// # Errors
    /// Returns [`EpochError`] on signature failure or excessive future clock skew.
    pub fn record_verified_heartbeat_frame(
        &self,
        frame: &EpochRevocationFrameV1,
        verifying_key: &[u8; 32],
        now_ms: u64,
    ) -> Result<LeaseSnapshot, EpochError> {
        frame.verify(verifying_key)?;
        self.record_verified_frame_timestamp(
            frame.timestamp_ms,
            frame.tenant_epoch,
            now_ms,
            DEFAULT_HEARTBEAT_FUTURE_SKEW_MS,
        )
    }

    /// Records a timestamp and `tenant_epoch` from an already-verified frame after enforcing
    /// `max_future_skew_ms`.
    ///
    /// Accepted timestamps within `max_future_skew_ms` ahead of `now_ms` are clamped to `now_ms`
    /// so peer clock skew can never artificially extend local lease windows past `max_stale_ms`.
    ///
    /// # Errors
    /// Returns [`EpochError::FutureHeartbeatTimestamp`] if `heartbeat_ts_ms > now_ms + max_future_skew_ms`.
    pub fn record_verified_frame_timestamp(
        &self,
        heartbeat_ts_ms: u64,
        tenant_epoch: u32,
        now_ms: u64,
        max_future_skew_ms: u64,
    ) -> Result<LeaseSnapshot, EpochError> {
        if heartbeat_ts_ms > now_ms.saturating_add(max_future_skew_ms) {
            return Err(EpochError::FutureHeartbeatTimestamp {
                heartbeat_ms: heartbeat_ts_ms,
                now_ms,
            });
        }
        let effective_hb = heartbeat_ts_ms.min(now_ms);
        let _guard = self.write_gate.lock();
        let has = self.has_heartbeat.load(Ordering::Relaxed);
        let mut last_hb = self.last_heartbeat_ms.load(Ordering::Relaxed);
        let mut accepted = self.heartbeats_accepted.load(Ordering::Relaxed);
        let mut last_epoch = self.last_tenant_epoch.load(Ordering::Relaxed);

        if !has || effective_hb >= last_hb {
            last_hb = effective_hb;
            accepted = accepted.saturating_add(1);
            self.last_heartbeat_ms.store(last_hb, Ordering::Release);
            self.heartbeats_accepted.store(accepted, Ordering::Release);
        }
        if tenant_epoch > last_epoch {
            last_epoch = tenant_epoch;
            self.last_tenant_epoch.store(last_epoch, Ordering::Release);
        }
        if !has {
            self.has_heartbeat.store(true, Ordering::Release);
        }
        Ok(LeaseSnapshot {
            last_heartbeat_ms: Some(last_hb),
            last_tenant_epoch: last_epoch,
            heartbeats_accepted: accepted,
            policy: **self.policy.load(),
        })
    }

    /// Enforces the Tiered CAP Lease Policy for `tier` at wall-clock time `now_ms` (100% lock-free).
    ///
    /// - `Tier0`: fails closed when heartbeat age `> tier0_max_stale_ms` (`2,000 ms`).
    /// - `Tier1`: fails closed when heartbeat age `> tier1_max_stale_ms` (`10,000 ms`).
    /// - `Tier2`: fails closed when heartbeat age `> tier2_max_stale_ms` (`<= 60,000 ms`).
    /// - Any tier fails closed before the first verified heartbeat is recorded.
    /// - Clock-backwards (`now_ms < last_heartbeat_ms`): fails closed immediately with
    ///   `age_ms = u64::MAX` so NTP rollbacks or future-poisoned heartbeats can never underflow
    ///   or unfairly extend a lease window.
    ///
    /// # Errors
    /// Returns [`EpochError::NoHeartbeatReceived`] or [`EpochError::LeaseExpired`].
    #[inline]
    pub fn check_lease(&self, tier: LeaseTier, now_ms: u64) -> Result<LeaseGrant, EpochError> {
        if !self.has_heartbeat.load(Ordering::Acquire) {
            return Err(EpochError::NoHeartbeatReceived { tier });
        }
        let last_hb = self.last_heartbeat_ms.load(Ordering::Acquire);
        let policy = self.policy.load();
        let max_stale_ms = policy.max_stale_ms(tier);
        let Some(age_ms) = now_ms.checked_sub(last_hb) else {
            return Err(EpochError::LeaseExpired {
                tier,
                age_ms: u64::MAX,
                max_stale_ms,
            });
        };
        if age_ms > max_stale_ms {
            return Err(EpochError::LeaseExpired {
                tier,
                age_ms,
                max_stale_ms,
            });
        }
        Ok(LeaseGrant {
            tier,
            last_heartbeat_ms: last_hb,
            heartbeat_age_ms: age_ms,
            max_stale_ms,
            remaining_ms: max_stale_ms.saturating_sub(age_ms),
            partition_degraded: age_ms > policy.tier0_max_stale_ms,
        })
    }

    /// Returns the last recorded heartbeat timestamp in Unix milliseconds, if any (wait-free).
    #[inline]
    #[must_use]
    pub fn last_heartbeat_ms(&self) -> Option<u64> {
        if !self.has_heartbeat.load(Ordering::Acquire) {
            return None;
        }
        Some(self.last_heartbeat_ms.load(Ordering::Acquire))
    }

    /// Computes current heartbeat age in milliseconds against `now_ms`, if a heartbeat exists
    /// (wait-free; suitable for Prometheus `caplock_lease_age_ms`).
    ///
    /// Returns `Some(u64::MAX)` if `now_ms < last_heartbeat_ms` (clock moved backwards).
    #[inline]
    #[must_use]
    pub fn heartbeat_age_ms(&self, now_ms: u64) -> Option<u64> {
        self.last_heartbeat_ms()
            .map(|hb| now_ms.checked_sub(hb).unwrap_or(u64::MAX))
    }

    /// Returns a point-in-time [`LeaseSnapshot`] of the enforcer state (wait-free).
    #[must_use]
    pub fn snapshot(&self) -> LeaseSnapshot {
        let has = self.has_heartbeat.load(Ordering::Acquire);
        let last_heartbeat_ms = has.then(|| self.last_heartbeat_ms.load(Ordering::Acquire));
        LeaseSnapshot {
            last_heartbeat_ms,
            last_tenant_epoch: self.last_tenant_epoch.load(Ordering::Acquire),
            heartbeats_accepted: self.heartbeats_accepted.load(Ordering::Acquire),
            policy: **self.policy.load(),
        }
    }
}
