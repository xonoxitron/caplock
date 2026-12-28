//! Zero-dependency lock-free Prometheus Text Exposition Format (`0.0.4`) telemetry registry.
//!
//! All label dimensions are strictly compile-time bounded enums (zero unbounded labels such as
//! `trace_id`, `epoch_prefix`, or `spiffe_id`) to guarantee constant O(1) memory and eliminate
//! cardinality explosion attacks.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use crate::receipts::ReceiptDecision;

/// Content-Type header for Prometheus Text Exposition Format `0.0.4`.
pub const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Finite histogram bucket upper bounds (in microseconds) for `caplock_pdp_latency_microseconds`.
pub const LATENCY_BUCKET_BOUNDS_US: [u64; 12] = [
    5, 10, 25, 50, 100, 250, 500, 1_000, 2_500, 5_000, 10_000, 50_000,
];

const NUM_ROUTES: usize = 5;
const NUM_STATUS_CLASSES: usize = 3;
const NUM_DECISIONS: usize = 3;
const NUM_REASONS: usize = 34;
const NUM_LATENCY_SLOTS: usize = LATENCY_BUCKET_BOUNDS_US.len() + 1;
const BAD_REQUEST_REASON_INDEX: usize = 24;

const VELOCITY_TRIP_LABELS: [(&str, &str); 4] = [
    ("agent", "requests"),
    ("agent", "spend"),
    ("tenant", "requests"),
    ("tenant", "spend"),
];
const EPOCH_SYNC_OUTCOME_LABELS: [&str; 3] = ["applied", "duplicate", "rejected"];

const ROUTE_LABELS: [&str; NUM_ROUTES] = ["mcp", "llm", "api", "forward", "uds"];
const STATUS_LABELS: [&str; NUM_STATUS_CLASSES] = ["2xx", "4xx", "5xx"];
const DECISION_LABELS: [&str; NUM_DECISIONS] = ["ALLOW", "DENY", "SHADOW_FINDING"];
const REASON_LABELS: [&str; NUM_REASONS] = [
    "ALLOW",
    "OBSERVE_SHADOW_PASSTHROUGH",
    "PAYLOAD_TOO_LARGE",
    "POLICY_RELOADED",
    "POLICY_RELOAD_DENIED",
    "KILL_SIGNAL_APPLIED",
    "KILL_SIGNAL_REJECTED",
    "SSE_REVOKED_ABORT",
    "REVOKED_EPOCH",
    "LEASE_EXPIRED",
    "MISSING_CAPTOKEN",
    "INVALID_CAPTOKEN",
    "AGENT_CHECKSUM_MISMATCH",
    "MANIFEST_DRIFT",
    "UNPINNED_MCP_SERVER",
    "EBDP_REQUIRED",
    "EBDP_REPLAY",
    "EBDP_SUBSTITUTION",
    "EBDP_INVALID",
    "TAINT_VIOLATION",
    "CHEAT_CANARY_HIT",
    "SPEND_CAP_EXCEEDED",
    "STATIC_KEY_LEAKED",
    "MISSING_VAULT_CREDENTIAL",
    "BAD_REQUEST",
    "UPSTREAM_NOT_CONFIGURED",
    "UPSTREAM_FAILURE",
    "CANONICALIZATION_ERROR",
    "CRYPTO_ERROR",
    "UDS_ERROR",
    "IO_ERROR",
    "VELOCITY_LIMIT_EXCEEDED",
    "SSRF_BLOCKED",
    "AUDIT_PERSISTENCE_FAILURE",
];

/// Lock-free atomic Prometheus metrics registry embedded in [`crate::ProxyState`].
#[derive(Debug)]
pub struct ProxyMetrics {
    requests: [AtomicU64; NUM_ROUTES * NUM_STATUS_CLASSES],
    decisions: [AtomicU64; NUM_DECISIONS * NUM_REASONS],
    latency_buckets: [AtomicU64; NUM_LATENCY_SLOTS],
    latency_sum_us: AtomicU64,
    latency_count: AtomicU64,
    policy_reload_epoch: AtomicU64,
    sse_streams_active: AtomicU64,
    velocity_trips: [AtomicU64; 4],
    epoch_sync_frames: [AtomicU64; 3],
    receipt_write_errors: AtomicU64,
    c7_wasm_executions: AtomicU64,
}

impl Default for ProxyMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl ProxyMetrics {
    /// Creates a zero-initialized lock-free [`ProxyMetrics`] registry.
    #[must_use]
    pub fn new() -> Self {
        Self {
            requests: std::array::from_fn(|_| AtomicU64::new(0)),
            decisions: std::array::from_fn(|_| AtomicU64::new(0)),
            latency_buckets: std::array::from_fn(|_| AtomicU64::new(0)),
            latency_sum_us: AtomicU64::new(0),
            latency_count: AtomicU64::new(0),
            policy_reload_epoch: AtomicU64::new(0),
            sse_streams_active: AtomicU64::new(0),
            velocity_trips: std::array::from_fn(|_| AtomicU64::new(0)),
            epoch_sync_frames: std::array::from_fn(|_| AtomicU64::new(0)),
            receipt_write_errors: AtomicU64::new(0),
            c7_wasm_executions: AtomicU64::new(0),
        }
    }

    /// Synchronizes the Prometheus `caplock_receipt_write_errors_total` counter from the receipt logger.
    pub fn set_receipt_write_errors_total(&self, count: u64) {
        self.receipt_write_errors.store(count, Ordering::Relaxed);
    }

    /// Increments the Prometheus `caplock_c7_wasm_executions_total` counter for verified in-process C7 runs.
    pub fn record_c7_wasm_execution(&self) {
        self.c7_wasm_executions.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a single velocity circuit-breaker trip for `(scope, kind)` where `scope` is
    /// `"agent"` or `"tenant"` and `kind` is `"requests"` or `"spend"`.
    pub fn record_velocity_trip(&self, scope: &str, kind: &str) {
        let scope_idx = usize::from(scope == "tenant");
        let kind_idx = usize::from(kind == "spend");
        self.velocity_trips[scope_idx * 2 + kind_idx].fetch_add(1, Ordering::Relaxed);
    }

    /// Records counts of signed `EpochRevocationFrame/v1` gossip sync frames processed by outcome.
    pub fn record_epoch_sync_frames(&self, applied: u64, duplicate: u64, rejected: u64) {
        if applied > 0 {
            self.epoch_sync_frames[0].fetch_add(applied, Ordering::Relaxed);
        }
        if duplicate > 0 {
            self.epoch_sync_frames[1].fetch_add(duplicate, Ordering::Relaxed);
        }
        if rejected > 0 {
            self.epoch_sync_frames[2].fetch_add(rejected, Ordering::Relaxed);
        }
    }

    /// Records a single L7/UDS decision, status class, and enforcement latency in microseconds.
    pub fn record_decision(
        &self,
        route_kind: &str,
        http_status: u16,
        decision: ReceiptDecision,
        reason_code: &str,
        latency_us: u64,
    ) {
        let route_idx = route_index(route_kind);
        let status_idx = status_class_index(http_status);
        self.requests[route_idx * NUM_STATUS_CLASSES + status_idx].fetch_add(1, Ordering::Relaxed);

        let dec_idx = decision_index(decision);
        let rsn_idx = reason_index(reason_code);
        self.decisions[dec_idx * NUM_REASONS + rsn_idx].fetch_add(1, Ordering::Relaxed);

        self.observe_latency_us(latency_us);
    }

    /// Observes a single PDP decision latency sample in microseconds.
    pub fn observe_latency_us(&self, latency_us: u64) {
        let mut slot = LATENCY_BUCKET_BOUNDS_US.len();
        for (idx, &bound) in LATENCY_BUCKET_BOUNDS_US.iter().enumerate() {
            if latency_us <= bound {
                slot = idx;
                break;
            }
        }
        self.latency_buckets[slot].fetch_add(1, Ordering::Relaxed);
        self.latency_sum_us.fetch_add(latency_us, Ordering::Relaxed);
        self.latency_count.fetch_add(1, Ordering::Relaxed);
    }

    /// Increments the monotonic policy hot-reload generation counter and returns the new epoch.
    pub fn bump_policy_reload_epoch(&self) -> u64 {
        self.policy_reload_epoch.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// Returns the current policy hot-reload generation counter.
    #[must_use]
    pub fn policy_reload_epoch(&self) -> u64 {
        self.policy_reload_epoch.load(Ordering::Acquire)
    }

    /// Returns the current count of active SSE / Streamable-HTTP streams.
    #[must_use]
    pub fn sse_streams_active(&self) -> u64 {
        self.sse_streams_active.load(Ordering::Acquire)
    }

    /// Increments `caplock_sse_streams_active` and returns an RAII guard that decrements it on drop.
    #[must_use]
    pub fn track_sse_stream(self: &Arc<Self>) -> SseStreamGuard {
        self.sse_streams_active.fetch_add(1, Ordering::AcqRel);
        SseStreamGuard {
            metrics: Arc::clone(self),
        }
    }

    /// Renders all CAPLOCK metrics in strict Prometheus Text Exposition Format `0.0.4`.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn render_prometheus(
        &self,
        spend_microusd_total: u64,
        revoked_epochs_active: usize,
        lease_age_ms: Option<u64>,
        canaries_armed: usize,
    ) -> String {
        let mut out = String::with_capacity(2_048);

        out.push_str(
            "# HELP caplock_requests_total Total L7 and UDS requests processed by CAPLOCK.\n",
        );
        out.push_str("# TYPE caplock_requests_total counter\n");
        for (r_idx, route) in ROUTE_LABELS.iter().enumerate() {
            for (s_idx, status) in STATUS_LABELS.iter().enumerate() {
                let count =
                    self.requests[r_idx * NUM_STATUS_CLASSES + s_idx].load(Ordering::Relaxed);
                if count > 0 {
                    let _ = writeln!(
                        out,
                        "caplock_requests_total{{route_kind=\"{route}\",status_class=\"{status}\"}} {count}"
                    );
                }
            }
        }

        out.push_str("# HELP caplock_decisions_total Deterministic enforcement decisions by decision and reason code.\n");
        out.push_str("# TYPE caplock_decisions_total counter\n");
        for (d_idx, dec) in DECISION_LABELS.iter().enumerate() {
            for (rsn_idx, rsn) in REASON_LABELS.iter().enumerate() {
                let count = self.decisions[d_idx * NUM_REASONS + rsn_idx].load(Ordering::Relaxed);
                if count > 0 {
                    let _ = writeln!(
                        out,
                        "caplock_decisions_total{{decision=\"{dec}\",reason=\"{rsn}\"}} {count}"
                    );
                }
            }
        }

        out.push_str("# HELP caplock_pdp_latency_microseconds Deterministic enforcement pipeline latency in microseconds.\n");
        out.push_str("# TYPE caplock_pdp_latency_microseconds histogram\n");
        let mut cumulative = 0_u64;
        for (idx, &bound) in LATENCY_BUCKET_BOUNDS_US.iter().enumerate() {
            cumulative =
                cumulative.saturating_add(self.latency_buckets[idx].load(Ordering::Relaxed));
            let _ = writeln!(
                out,
                "caplock_pdp_latency_microseconds_bucket{{le=\"{bound}\"}} {cumulative}"
            );
        }
        cumulative = cumulative.saturating_add(
            self.latency_buckets[LATENCY_BUCKET_BOUNDS_US.len()].load(Ordering::Relaxed),
        );
        let _ = writeln!(
            out,
            "caplock_pdp_latency_microseconds_bucket{{le=\"+Inf\"}} {cumulative}"
        );
        let sum_us = self.latency_sum_us.load(Ordering::Relaxed);
        let total_count = self.latency_count.load(Ordering::Relaxed);
        let _ = writeln!(out, "caplock_pdp_latency_microseconds_sum {sum_us}");
        let _ = writeln!(out, "caplock_pdp_latency_microseconds_count {total_count}");

        out.push_str("# HELP caplock_spend_microusd_total Cumulative LLM spend tracked across all lineages in micro-USD.\n");
        out.push_str("# TYPE caplock_spend_microusd_total counter\n");
        let _ = writeln!(out, "caplock_spend_microusd_total {spend_microusd_total}");

        out.push_str("# HELP caplock_revoked_epochs_active Number of active revoked prefix nodes in EpochTree.\n");
        out.push_str("# TYPE caplock_revoked_epochs_active gauge\n");
        let _ = writeln!(out, "caplock_revoked_epochs_active {revoked_epochs_active}");

        out.push_str("# HELP caplock_lease_age_ms Milliseconds elapsed since the last verified CAP Lease heartbeat (-1 if unbootstrapped).\n");
        out.push_str("# TYPE caplock_lease_age_ms gauge\n");
        match lease_age_ms {
            Some(age) => {
                let _ = writeln!(out, "caplock_lease_age_ms {age}");
            }
            None => {
                out.push_str("caplock_lease_age_ms -1\n");
            }
        }

        out.push_str("# HELP caplock_canaries_armed Number of passive CHeaT honeytoken canaries currently armed.\n");
        out.push_str("# TYPE caplock_canaries_armed gauge\n");
        let _ = writeln!(out, "caplock_canaries_armed {canaries_armed}");

        out.push_str("# HELP caplock_policy_reload_epoch Monotonic counter incremented on every verified policy hot-reload.\n");
        out.push_str("# TYPE caplock_policy_reload_epoch gauge\n");
        let _ = writeln!(
            out,
            "caplock_policy_reload_epoch {}",
            self.policy_reload_epoch.load(Ordering::Acquire)
        );

        out.push_str("# HELP caplock_sse_streams_active Number of currently active SSE / MCP Streamable-HTTP streams.\n");
        out.push_str("# TYPE caplock_sse_streams_active gauge\n");
        let _ = writeln!(
            out,
            "caplock_sse_streams_active {}",
            self.sse_streams_active.load(Ordering::Acquire)
        );

        out.push_str("# HELP caplock_velocity_trips_total Velocity circuit breaker trips by scope and limit kind.\n");
        out.push_str("# TYPE caplock_velocity_trips_total counter\n");
        for (idx, &(scope, kind)) in VELOCITY_TRIP_LABELS.iter().enumerate() {
            let count = self.velocity_trips[idx].load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "caplock_velocity_trips_total{{scope=\"{scope}\",kind=\"{kind}\"}} {count}"
            );
        }

        out.push_str("# HELP caplock_epoch_sync_frames_total Signed EpochRevocationFrame/v1 gossip sync frames processed by outcome.\n");
        out.push_str("# TYPE caplock_epoch_sync_frames_total counter\n");
        for (idx, &outcome) in EPOCH_SYNC_OUTCOME_LABELS.iter().enumerate() {
            let count = self.epoch_sync_frames[idx].load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "caplock_epoch_sync_frames_total{{outcome=\"{outcome}\"}} {count}"
            );
        }

        out.push_str("# HELP caplock_receipt_write_errors_total Total failed audit receipt journal persistence attempts.\n");
        out.push_str("# TYPE caplock_receipt_write_errors_total counter\n");
        let _ = writeln!(
            out,
            "caplock_receipt_write_errors_total {}",
            self.receipt_write_errors.load(Ordering::Relaxed)
        );

        out.push_str("# HELP caplock_c7_wasm_executions_total Total verified in-process CAISSON C7 Wasm declassifier executions.\n");
        out.push_str("# TYPE caplock_c7_wasm_executions_total counter\n");
        let _ = writeln!(
            out,
            "caplock_c7_wasm_executions_total {}",
            self.c7_wasm_executions.load(Ordering::Relaxed)
        );

        out
    }
}

/// RAII guard decrementing `caplock_sse_streams_active` whenever an active SSE stream terminates.
#[derive(Debug)]
pub struct SseStreamGuard {
    metrics: Arc<ProxyMetrics>,
}

impl Drop for SseStreamGuard {
    fn drop(&mut self) {
        self.metrics
            .sse_streams_active
            .fetch_sub(1, Ordering::AcqRel);
    }
}

fn route_index(route_kind: &str) -> usize {
    match route_kind {
        "mcp" => 0,
        "llm" => 1,
        "forward" => 3,
        "uds" => 4,
        _ => 2,
    }
}

const fn status_class_index(http_status: u16) -> usize {
    if http_status < 400 {
        0
    } else if http_status < 500 {
        1
    } else {
        2
    }
}

const fn decision_index(decision: ReceiptDecision) -> usize {
    match decision {
        ReceiptDecision::Allow => 0,
        ReceiptDecision::Deny => 1,
        ReceiptDecision::ShadowFinding => 2,
    }
}

fn reason_index(reason_code: &str) -> usize {
    REASON_LABELS
        .iter()
        .position(|&label| label == reason_code)
        .unwrap_or(BAD_REQUEST_REASON_INDEX) // BAD_REQUEST fallback (never panics, strictly bounded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prometheus_exposition_renders_all_nine_metrics_and_cumulative_buckets() {
        let metrics = Arc::new(ProxyMetrics::new());
        metrics.record_decision("mcp", 200, ReceiptDecision::Allow, "ALLOW", 18);
        metrics.record_decision("llm", 429, ReceiptDecision::Deny, "SPEND_CAP_EXCEEDED", 120);
        metrics.record_decision(
            "api",
            502,
            ReceiptDecision::Deny,
            "UPSTREAM_FAILURE",
            75_000,
        );
        let _epoch = metrics.bump_policy_reload_epoch();

        let rendered = {
            let _guard = metrics.track_sse_stream();
            assert_eq!(metrics.sse_streams_active(), 1);
            metrics.render_prometheus(125_000, 42, Some(150), 3)
        };
        assert_eq!(metrics.sse_streams_active(), 0);

        assert!(
            rendered.contains("caplock_requests_total{route_kind=\"mcp\",status_class=\"2xx\"} 1")
        );
        assert!(
            rendered.contains("caplock_requests_total{route_kind=\"llm\",status_class=\"4xx\"} 1")
        );
        assert!(
            rendered.contains("caplock_requests_total{route_kind=\"api\",status_class=\"5xx\"} 1")
        );
        assert!(rendered.contains("caplock_decisions_total{decision=\"ALLOW\",reason=\"ALLOW\"} 1"));
        assert!(rendered.contains(
            "caplock_decisions_total{decision=\"DENY\",reason=\"SPEND_CAP_EXCEEDED\"} 1"
        ));
        assert!(rendered.contains("caplock_pdp_latency_microseconds_bucket{le=\"10\"} 0"));
        assert!(rendered.contains("caplock_pdp_latency_microseconds_bucket{le=\"25\"} 1"));
        assert!(rendered.contains("caplock_pdp_latency_microseconds_bucket{le=\"250\"} 2"));
        assert!(rendered.contains("caplock_pdp_latency_microseconds_bucket{le=\"+Inf\"} 3"));
        assert!(rendered.contains("caplock_pdp_latency_microseconds_sum 75138"));
        assert!(rendered.contains("caplock_pdp_latency_microseconds_count 3"));
        assert!(rendered.contains("caplock_spend_microusd_total 125000"));
        assert!(rendered.contains("caplock_revoked_epochs_active 42"));
        assert!(rendered.contains("caplock_lease_age_ms 150"));
        assert!(rendered.contains("caplock_canaries_armed 3"));
        assert!(rendered.contains("caplock_policy_reload_epoch 1"));
        assert!(rendered.contains("caplock_sse_streams_active 1"));
    }

    #[test]
    fn prometheus_renders_velocity_trips_and_epoch_sync_frame_counters() {
        let metrics = ProxyMetrics::new();
        metrics.record_decision(
            "api",
            429,
            ReceiptDecision::Deny,
            "VELOCITY_LIMIT_EXCEEDED",
            9,
        );
        metrics.record_velocity_trip("agent", "requests");
        metrics.record_velocity_trip("agent", "spend");
        metrics.record_velocity_trip("tenant", "requests");
        metrics.record_velocity_trip("tenant", "spend");
        metrics.record_velocity_trip("tenant", "spend");
        metrics.record_epoch_sync_frames(5, 2, 1);

        let rendered = metrics.render_prometheus(0, 0, None, 0);
        assert!(rendered.contains(
            "caplock_decisions_total{decision=\"DENY\",reason=\"VELOCITY_LIMIT_EXCEEDED\"} 1"
        ));
        assert!(
            rendered.contains("caplock_velocity_trips_total{scope=\"agent\",kind=\"requests\"} 1")
        );
        assert!(rendered.contains("caplock_velocity_trips_total{scope=\"agent\",kind=\"spend\"} 1"));
        assert!(
            rendered.contains("caplock_velocity_trips_total{scope=\"tenant\",kind=\"requests\"} 1")
        );
        assert!(
            rendered.contains("caplock_velocity_trips_total{scope=\"tenant\",kind=\"spend\"} 2")
        );
        assert!(rendered.contains("caplock_epoch_sync_frames_total{outcome=\"applied\"} 5"));
        assert!(rendered.contains("caplock_epoch_sync_frames_total{outcome=\"duplicate\"} 2"));
        assert!(rendered.contains("caplock_epoch_sync_frames_total{outcome=\"rejected\"} 1"));
    }
}
