//! Distributed multi-sidecar signed Epoch-Tree gossip sync journal and batch verifier.
//!
//! Provides [`EpochSyncLog`] (a bounded monotonic journal of verified 92-byte
//! [`EpochRevocationFrameV1`] wire frames with `BLAKE3` deduplication) and
//! [`verify_and_apply_sync_batch`] (strict Ed25519 verification, future-skew gating,
//! replay deduplication, monotonic [`EpochTree`] + [`CapLeaseEnforcer`] application, and
//! local [`EpochGossipHub`] fanout).

use std::collections::{HashSet, VecDeque};

use ed25519_dalek::{Signature, VerifyingKey};
use parking_lot::Mutex;

use crate::cap_lease::CapLeaseEnforcer;
use crate::epoch_tree::{
    EpochFrameCommand, EpochGossipHub, EpochRevocationFrameV1, EpochTree,
    DEFAULT_HEARTBEAT_FUTURE_SKEW_MS, EPOCH_REVOCATION_FRAME_BYTES, EPOCH_REVOCATION_HEADER_BYTES,
    FRAME_FLAG_TIER0_FAIL_CLOSED,
};
use crate::error::EpochError;

/// Maximum number of 92-byte signed revocation frames accepted in a single sync batch (anti-DoS).
pub const MAX_EPOCH_SYNC_BATCH: usize = 256;

/// Default bounded frame retention capacity for [`EpochSyncLog`].
pub const DEFAULT_EPOCH_SYNC_LOG_CAPACITY: usize = 16_384;

/// Wire schema identifier for `GET /_caplock/epochs/root` responses.
pub const EPOCH_ROOT_SCHEMA_V1: &str = "caplock.epoch_root/v1";

/// Wire schema identifier for `POST /_caplock/epochs/sync` requests and responses.
pub const EPOCH_SYNC_SCHEMA_V1: &str = "caplock.epoch_sync/v1";

#[derive(Debug)]
struct EpochSyncLogState {
    capacity: usize,
    cursor: u64,
    entries: VecDeque<(u64, [u8; 32], [u8; EPOCH_REVOCATION_FRAME_BYTES])>,
    seen: HashSet<[u8; 32]>,
}

/// Bounded, deduplicated monotonic journal of verified 92-byte `EpochRevocationFrame/v1` wire frames.
///
/// Each newly recorded unique frame advances a monotonic `u64` cursor (`1, 2, ...`) and is
/// deduplicated by its 32-byte `BLAKE3(wire)` digest. When the journal reaches its configured
/// capacity, the oldest frame is evicted from both the ring buffer and deduplication set.
#[derive(Debug)]
pub struct EpochSyncLog {
    state: Mutex<EpochSyncLogState>,
}

impl Default for EpochSyncLog {
    fn default() -> Self {
        Self::new()
    }
}

impl EpochSyncLog {
    /// Creates a new [`EpochSyncLog`] with [`DEFAULT_EPOCH_SYNC_LOG_CAPACITY`] (`16,384` frames).
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_EPOCH_SYNC_LOG_CAPACITY)
    }

    /// Creates a new [`EpochSyncLog`] retaining at most `capacity.max(1)` unique frames.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            state: Mutex::new(EpochSyncLogState {
                capacity: cap,
                cursor: 0,
                entries: VecDeque::with_capacity(cap.min(256)),
                seen: HashSet::with_capacity(cap.min(256)),
            }),
        }
    }

    /// Records a 92-byte signed wire frame if not already present in the journal.
    ///
    /// Returns `Some(new_cursor)` if the frame was newly recorded, or `None` if an identical
    /// frame (by `BLAKE3(wire)`) is already retained.
    #[must_use]
    pub fn record_frame(&self, wire: [u8; EPOCH_REVOCATION_FRAME_BYTES]) -> Option<u64> {
        let digest = *blake3::hash(&wire).as_bytes();
        let mut state = self.state.lock();
        if state.seen.contains(&digest) {
            return None;
        }
        while state.entries.len() >= state.capacity {
            if let Some((_, old_digest, _)) = state.entries.pop_front() {
                state.seen.remove(&old_digest);
            } else {
                break;
            }
        }
        state.cursor = state.cursor.saturating_add(1);
        let new_cursor = state.cursor;
        state.seen.insert(digest);
        state.entries.push_back((new_cursor, digest, wire));
        Some(new_cursor)
    }

    /// Returns the current monotonic cursor (`0` before any frame is recorded).
    #[must_use]
    pub fn cursor(&self) -> u64 {
        self.state.lock().cursor
    }

    /// Returns the number of frames currently retained in the bounded journal.
    #[must_use]
    pub fn len(&self) -> usize {
        self.state.lock().entries.len()
    }

    /// Returns `true` if no frames are currently retained in the journal.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.state.lock().entries.is_empty()
    }

    /// Returns `true` if an identical 92-byte wire frame (`BLAKE3(wire)`) is currently retained.
    #[must_use]
    pub fn contains_frame(&self, wire: &[u8; EPOCH_REVOCATION_FRAME_BYTES]) -> bool {
        let digest = *blake3::hash(wire).as_bytes();
        self.state.lock().seen.contains(&digest)
    }

    /// Returns up to `max_frames` retained wire frames with sequence number strictly greater than
    /// `since_cursor`, ordered oldest-first, paired with the journal's current monotonic cursor.
    #[must_use]
    pub fn frames_since(
        &self,
        since_cursor: u64,
        max_frames: usize,
    ) -> (Vec<[u8; EPOCH_REVOCATION_FRAME_BYTES]>, u64) {
        let state = self.state.lock();
        let current_cursor = state.cursor;
        if max_frames == 0 || since_cursor >= current_cursor || state.entries.is_empty() {
            return (Vec::new(), current_cursor);
        }
        let start = state
            .entries
            .partition_point(|(seq, _, _)| *seq <= since_cursor);
        let available = state.entries.len().saturating_sub(start);
        let take = available.min(max_frames);
        let mut out = Vec::with_capacity(take);
        for (_, _, wire) in state.entries.iter().skip(start).take(take) {
            out.push(*wire);
        }
        (out, current_cursor)
    }
}

/// Summary counters returned by [`verify_and_apply_sync_batch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpochSyncBatchOutcome {
    /// Number of newly verified frames applied to `tree` and recorded in `sync_log`.
    pub applied_count: usize,
    /// Number of duplicate frames already present in `sync_log` (skipped with zero crypto).
    pub duplicate_count: usize,
    /// Number of malformed, future-skewed, or cryptographically invalid frames rejected.
    pub rejected_count: usize,
    /// Monotonic [`EpochSyncLog`] cursor after processing the batch.
    pub last_cursor: u64,
}

/// Returns `true` iff the 32-byte little-endian compressed Edwards25519 point has a canonical
/// `y`-coordinate strictly less than the field prime `p = 2^255 - 19`.
#[inline]
fn has_canonical_ed25519_y(key_bytes: &[u8; 32]) -> bool {
    if (key_bytes[31] & 0x7F) != 0x7F {
        return true;
    }
    if key_bytes[1..31].iter().any(|&b| b != 0xFF) {
        return true;
    }
    key_bytes[0] < 0xED
}

/// Strictly verifies a batch of raw 92-byte `EpochRevocationFrame/v1` frames against
/// `trusted_pubkeys` and applies all valid new frames into `tree`, optional `lease`,
/// `sync_log`, and optional local `gossip_hub`.
///
/// - Rejects batches larger than [`MAX_EPOCH_SYNC_BATCH`] (`256`) with
///   [`EpochError::SyncBatchTooLarge`].
/// - Rejects empty, non-canonical (`y >= 2^255 - 19`), off-curve, or weak small-order
///   `trusted_pubkeys` with [`EpochError::InvalidVerifyingKey`], parsing trusted keys once per batch.
/// - Deduplicates already-seen frames via [`EpochSyncLog::contains_frame`] with zero signature work.
/// - Rejects individual malformed headers, future timestamps exceeding
///   [`DEFAULT_HEARTBEAT_FUTURE_SKEW_MS`], and invalid Ed25519 signatures (incrementing
///   `rejected_count` without aborting valid frames in the same batch).
///
/// # Errors
/// Returns [`EpochError::SyncBatchTooLarge`] or [`EpochError::InvalidVerifyingKey`] on invalid
/// batch-level parameters.
pub fn verify_and_apply_sync_batch(
    raw_frames: &[[u8; EPOCH_REVOCATION_FRAME_BYTES]],
    trusted_pubkeys: &[[u8; 32]],
    tree: &EpochTree,
    lease: Option<&CapLeaseEnforcer>,
    sync_log: &EpochSyncLog,
    gossip_hub: Option<&EpochGossipHub>,
    now_ms: u64,
) -> Result<EpochSyncBatchOutcome, EpochError> {
    if raw_frames.len() > MAX_EPOCH_SYNC_BATCH {
        return Err(EpochError::SyncBatchTooLarge {
            size: raw_frames.len(),
            max: MAX_EPOCH_SYNC_BATCH,
        });
    }
    if trusted_pubkeys.is_empty() {
        return Err(EpochError::InvalidVerifyingKey(
            "trusted_pubkeys must not be empty".to_string(),
        ));
    }

    let mut trusted_vks = Vec::with_capacity(trusted_pubkeys.len());
    for key_bytes in trusted_pubkeys {
        if !has_canonical_ed25519_y(key_bytes) {
            return Err(EpochError::InvalidVerifyingKey(
                "non-canonical Ed25519 verifying key encoding (y >= 2^255 - 19)".to_string(),
            ));
        }
        let vk = VerifyingKey::from_bytes(key_bytes).map_err(|_| {
            EpochError::InvalidVerifyingKey("invalid trusted gossip verifying key".to_string())
        })?;
        if vk.is_weak() {
            return Err(EpochError::InvalidVerifyingKey(
                "weak small-order trusted gossip verifying key rejected".to_string(),
            ));
        }
        trusted_vks.push(vk);
    }

    let max_allowed_ts = now_ms.saturating_add(DEFAULT_HEARTBEAT_FUTURE_SKEW_MS);
    let mut applied_count = 0_usize;
    let mut duplicate_count = 0_usize;
    let mut rejected_count = 0_usize;

    for wire in raw_frames {
        if sync_log.contains_frame(wire) {
            duplicate_count += 1;
            continue;
        }

        let Ok(frame) = EpochRevocationFrameV1::decode_unverified(wire) else {
            rejected_count += 1;
            continue;
        };

        if frame.timestamp_ms > max_allowed_ts {
            rejected_count += 1;
            continue;
        }

        let sig = Signature::from_bytes(&frame.signature);
        let header = &wire[..EPOCH_REVOCATION_HEADER_BYTES];
        let verified = trusted_vks
            .iter()
            .any(|vk| vk.verify_strict(header, &sig).is_ok());
        if !verified {
            rejected_count += 1;
            continue;
        }

        if tree.apply_verified_frame(&frame).is_err() {
            rejected_count += 1;
            continue;
        }

        if let Some(enforcer) = lease {
            if frame.command == EpochFrameCommand::LeaseHeartbeat
                || (frame.flags & FRAME_FLAG_TIER0_FAIL_CLOSED) != 0
            {
                let _ = enforcer.record_verified_frame_timestamp(
                    frame.timestamp_ms,
                    frame.tenant_epoch,
                    now_ms,
                    DEFAULT_HEARTBEAT_FUTURE_SKEW_MS,
                );
            }
        }

        if sync_log.record_frame(*wire).is_some() {
            if let Some(hub) = gossip_hub {
                let _ = hub.publish_raw(*wire);
            }
            applied_count += 1;
        } else {
            duplicate_count += 1;
        }
    }

    Ok(EpochSyncBatchOutcome {
        applied_count,
        duplicate_count,
        rejected_count,
        last_cursor: sync_log.cursor(),
    })
}
