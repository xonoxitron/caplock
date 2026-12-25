//! Hierarchical Sparse Epoch-Tree `<50 ms` subtree revocation engine, 92-byte binary
//! `EpochRevocationFrame/v1` codec with strict Ed25519 verification, and async gossip hub.
//!
//! # Bit-Prefix Delegation Model (`1,000:1` NHI Trees)
//! Every agent lineage carries a 64-bit big-endian `epoch_prefix`:
//! - Bits `63..48` (`prefix_bit_len = 16`): `tenant_epoch_low16`
//! - Bits `47..16` (`prefix_bit_len = 48`): first 4 bytes of `BLAKE3(root_seal_id)`
//! - Bits `15..0` (`prefix_bit_len = 49..=64`): hierarchical sub-agent delegation branch
//!
//! Revoking ANY parent prefix `(epoch_prefix, prefix_bit_len)` immediately invalidates every
//! descendant lineage in `O(1)` time (bounded solely by the set of active prefix bit lengths,
//! typically `1..=4`, accelerated via an atomic 64-bit active-level mask and Roaring Bitmaps).

use std::collections::hash_map::Entry;
use std::collections::HashMap;
use std::hash::{BuildHasher, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};

use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use parking_lot::RwLock;
use roaring::RoaringBitmap;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

use crate::cap_lease::CapLeaseEnforcer;
use crate::error::EpochError;

/// Fixed wire size in bytes of a signed `EpochRevocationFrame/v1` gossip frame.
pub const EPOCH_REVOCATION_FRAME_BYTES: usize = 92;

/// Fixed byte length of the big-endian header signed by Ed25519 (`&frame[0..28]`).
pub const EPOCH_REVOCATION_HEADER_BYTES: usize = 28;

/// Wire protocol version encoded in the high nibble of byte `0` of `EpochRevocationFrame/v1`.
pub const EPOCH_FRAME_VERSION_V1: u8 = 1;

/// Flag bit `0x01`: Enforce Tier-0 fail-closed CAP lease on receiving proxies.
pub const FRAME_FLAG_TIER0_FAIL_CLOSED: u8 = 0x01;

/// Flag bit `0x02`: Propagate containment trigger to node-local `BULKHEAD`.
pub const FRAME_FLAG_PROPAGATE_BULKHEAD: u8 = 0x02;

/// Default bounded capacity of the in-process [`EpochGossipHub`] broadcast channel.
pub const DEFAULT_GOSSIP_CHANNEL_CAPACITY: usize = 4_096;

/// Default maximum permitted future clock skew (ms) when applying a gossip heartbeat frame.
pub const DEFAULT_HEARTBEAT_FUTURE_SKEW_MS: u64 = 5_000;

/// Exact ASCII character length of a formatted 64-bit `epoch_prefix` hex string.
pub const EPOCH_PREFIX_HEX_LEN: usize = 16;

/// Computes the 64-bit MSB bitmask for `prefix_bit_len` in `1..=64`.
///
/// # Errors
/// Returns [`EpochError::InvalidPrefixBitLen`] if `prefix_bit_len` is `0` or `> 64`.
pub const fn prefix_bitmask(prefix_bit_len: u8) -> Result<u64, EpochError> {
    if prefix_bit_len == 0 || prefix_bit_len > 64 {
        return Err(EpochError::InvalidPrefixBitLen(prefix_bit_len));
    }
    if prefix_bit_len == 64 {
        Ok(u64::MAX)
    } else {
        Ok(!0_u64 << (64 - prefix_bit_len))
    }
}

/// Masks `epoch_prefix` to its top `prefix_bit_len` most-significant bits (`1..=64`).
///
/// # Errors
/// Returns [`EpochError::InvalidPrefixBitLen`] if `prefix_bit_len` is outside `1..=64`.
pub const fn mask_epoch_prefix(epoch_prefix: u64, prefix_bit_len: u8) -> Result<u64, EpochError> {
    if prefix_bit_len == 0 || prefix_bit_len > 64 {
        return Err(EpochError::InvalidPrefixBitLen(prefix_bit_len));
    }
    let mask = if prefix_bit_len == 64 {
        u64::MAX
    } else {
        !0_u64 << (64 - prefix_bit_len)
    };
    Ok(epoch_prefix & mask)
}

/// Returns `true` if `candidate` falls inside the subtree rooted at `(revoked_prefix, prefix_bit_len)`.
///
/// # Errors
/// Returns [`EpochError::InvalidPrefixBitLen`] if `prefix_bit_len` is outside `1..=64`.
pub const fn prefix_contains(
    revoked_prefix: u64,
    prefix_bit_len: u8,
    candidate: u64,
) -> Result<bool, EpochError> {
    if prefix_bit_len == 0 || prefix_bit_len > 64 {
        return Err(EpochError::InvalidPrefixBitLen(prefix_bit_len));
    }
    let mask = if prefix_bit_len == 64 {
        u64::MAX
    } else {
        !0_u64 << (64 - prefix_bit_len)
    };
    Ok((candidate & mask) == (revoked_prefix & mask))
}

/// Formats a 64-bit `epoch_prefix` into its canonical 16-character lowercase big-endian hex string.
#[must_use]
pub fn format_epoch_prefix(epoch_prefix: u64) -> String {
    format!("{epoch_prefix:016x}")
}

/// Parses a strict 16-character lowercase hexadecimal `epoch_prefix` string into a `u64`.
///
/// Rejects uppercase characters, `0x` prefixes, whitespace, and any length other than 16.
///
/// # Errors
/// Returns [`EpochError::InvalidEpochPrefixHex`] on malformed input.
pub fn parse_epoch_prefix_hex(s: &str) -> Result<u64, EpochError> {
    if s.len() != EPOCH_PREFIX_HEX_LEN || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(EpochError::InvalidEpochPrefixHex(s.to_string()));
    }
    let mut raw = [0_u8; 8];
    hex::decode_to_slice(s, &mut raw)
        .map_err(|_| EpochError::InvalidEpochPrefixHex(s.to_string()))?;
    Ok(u64::from_be_bytes(raw))
}

/// Derives a child 64-bit `epoch_prefix` under a parent prefix by setting the lower `64 - parent_bit_len`
/// bits to `child_suffix`.
///
/// Useful for constructing `1,000:1` hierarchical non-human delegation trees.
///
/// # Errors
/// Returns [`EpochError::InvalidPrefixBitLen`] if `parent_bit_len` is not in `1..=63`.
pub const fn derive_child_epoch_prefix(
    parent_prefix: u64,
    parent_bit_len: u8,
    child_suffix: u64,
) -> Result<u64, EpochError> {
    if parent_bit_len == 0 || parent_bit_len >= 64 {
        return Err(EpochError::InvalidPrefixBitLen(parent_bit_len));
    }
    let parent_mask = !0_u64 << (64 - parent_bit_len);
    let child_mask = !parent_mask;
    Ok((parent_prefix & parent_mask) | (child_suffix & child_mask))
}

/// Command nibble encoded in the low 4 bits of byte `0` of [`EpochRevocationFrameV1`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum EpochFrameCommand {
    /// `1`: Revoke a bit-prefix subtree (`epoch_prefix` masked to `prefix_bit_len`).
    RevokePrefix = 1,
    /// `2`: Signed Epoch-Tree liveness heartbeat advancing the Tiered CAP Lease clock.
    LeaseHeartbeat = 2,
    /// `3`: Revoke an entire 16-bit tenant (`tenant_id`) and advance `tenant_epoch`.
    RevokeTenant = 3,
}

impl EpochFrameCommand {
    /// Decodes a 4-bit wire command code into an [`EpochFrameCommand`].
    ///
    /// # Errors
    /// Returns [`EpochError::UnknownFrameCommand`] if the value is unrecognized.
    pub const fn from_wire(code: u8) -> Result<Self, EpochError> {
        match code {
            1 => Ok(Self::RevokePrefix),
            2 => Ok(Self::LeaseHeartbeat),
            3 => Ok(Self::RevokeTenant),
            other => Err(EpochError::UnknownFrameCommand(other)),
        }
    }

    /// Returns the 4-bit wire code (`1..=3`).
    #[must_use]
    pub const fn as_wire(self) -> u8 {
        self as u8
    }
}

/// Reason code encoded in byte `1` of [`EpochRevocationFrameV1`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum RevocationReasonCode {
    /// `0`: Control-plane lease heartbeat (valid only with [`EpochFrameCommand::LeaseHeartbeat`]).
    Heartbeat = 0,
    /// `1`: `BULKHEAD` Airlock Dinic min-cut containment.
    AirlockMincut = 1,
    /// `2`: Host JIT-LLM execution / beacon sniffer trip.
    JitLlmExec = 2,
    /// `3`: Passive `CHeaT` honeytoken canary hit.
    CheatCanary = 3,
    /// `4`: `FIDES` `(C,I)` taint violation or Hard Context Split breach.
    TaintViolation = 4,
    /// `5`: Single-use `EBDP/v1` parameter substitution attempt.
    EbdpSubstitution = 5,
    /// `6`: Pinned MCP `tools/list` BLAKE3 manifest drift (rug pull).
    ManifestDrift = 6,
    /// `7`: Manual operator / incident-responder subtree revocation.
    ManualOperator = 7,
}

impl RevocationReasonCode {
    /// Decodes a wire byte into a [`RevocationReasonCode`].
    ///
    /// # Errors
    /// Returns [`EpochError::UnknownReasonCode`] if outside `0..=7`.
    pub const fn from_wire(code: u8) -> Result<Self, EpochError> {
        match code {
            0 => Ok(Self::Heartbeat),
            1 => Ok(Self::AirlockMincut),
            2 => Ok(Self::JitLlmExec),
            3 => Ok(Self::CheatCanary),
            4 => Ok(Self::TaintViolation),
            5 => Ok(Self::EbdpSubstitution),
            6 => Ok(Self::ManifestDrift),
            7 => Ok(Self::ManualOperator),
            other => Err(EpochError::UnknownReasonCode(other)),
        }
    }

    /// Returns the wire byte representation (`0..=7`).
    #[must_use]
    pub const fn as_wire(self) -> u8 {
        self as u8
    }
}

/// Exact 92-byte big-endian signed binary gossip frame (`EpochRevocationFrame/v1`).
///
/// Wire layout (`docs/protocols/EBDP_AND_TAINT.md` §6.1):
/// - Byte `0`: `(version << 4) | (cmd & 0x0F)` (`version = 1`)
/// - Byte `1`: `reason_code`
/// - Bytes `2..4`: `tenant_id: u16` BE
/// - Bytes `4..8`: `tenant_epoch: u32` BE
/// - Bytes `8..16`: `epoch_prefix: u64` BE
/// - Byte `16`: `prefix_bit_len: u8` (`1..=64`)
/// - Byte `17`: `flags: u8` (`0x01 = TIER0_FAIL_CLOSED`, `0x02 = PROPAGATE_BULKHEAD`)
/// - Bytes `18..20`: `reserved: u16` BE (`0x0000`)
/// - Bytes `20..28`: `timestamp_ms: u64` BE
/// - Bytes `28..92`: 64-byte Ed25519 signature over header bytes `0..28` (`verify_strict`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpochRevocationFrameV1 {
    /// Protocol version (`1`).
    pub version: u8,
    /// Frame command (`RevokePrefix`, `LeaseHeartbeat`, `RevokeTenant`).
    pub command: EpochFrameCommand,
    /// Revocation or control reason code.
    pub reason_code: RevocationReasonCode,
    /// 16-bit tenant identifier.
    pub tenant_id: u16,
    /// Monotonic 32-bit tenant epoch counter.
    pub tenant_epoch: u32,
    /// 64-bit big-endian lineage epoch prefix.
    pub epoch_prefix: u64,
    /// Bit-prefix length (`1..=64`).
    pub prefix_bit_len: u8,
    /// Control flags (`FRAME_FLAG_TIER0_FAIL_CLOSED`, `FRAME_FLAG_PROPAGATE_BULKHEAD`).
    pub flags: u8,
    /// Reserved field; MUST be `0x0000`.
    pub reserved: u16,
    /// Frame creation timestamp in Unix milliseconds.
    pub timestamp_ms: u64,
    /// 64-byte Ed25519 signature over the 28-byte big-endian header (`bytes 0..28`).
    pub signature: [u8; 64],
}

impl EpochRevocationFrameV1 {
    /// Constructs an unsigned `REVOKE_PREFIX` frame with validated `prefix_bit_len` (`1..=64`).
    ///
    /// # Errors
    /// Returns [`EpochError::InvalidPrefixBitLen`] or [`EpochError::UnknownReasonCode`] if invalid.
    pub fn new_revoke_prefix(
        reason_code: RevocationReasonCode,
        tenant_id: u16,
        tenant_epoch: u32,
        epoch_prefix: u64,
        prefix_bit_len: u8,
        flags: u8,
        timestamp_ms: u64,
    ) -> Result<Self, EpochError> {
        if reason_code == RevocationReasonCode::Heartbeat {
            return Err(EpochError::UnknownReasonCode(0));
        }
        let _ = prefix_bitmask(prefix_bit_len)?;
        Ok(Self {
            version: EPOCH_FRAME_VERSION_V1,
            command: EpochFrameCommand::RevokePrefix,
            reason_code,
            tenant_id,
            tenant_epoch,
            epoch_prefix,
            prefix_bit_len,
            flags,
            reserved: 0,
            timestamp_ms,
            signature: [0_u8; 64],
        })
    }

    /// Constructs an unsigned `LEASE_HEARTBEAT` frame for advancing regional CAP leases.
    #[must_use]
    pub const fn new_lease_heartbeat(tenant_id: u16, tenant_epoch: u32, timestamp_ms: u64) -> Self {
        Self {
            version: EPOCH_FRAME_VERSION_V1,
            command: EpochFrameCommand::LeaseHeartbeat,
            reason_code: RevocationReasonCode::Heartbeat,
            tenant_id,
            tenant_epoch,
            epoch_prefix: 0,
            prefix_bit_len: 64,
            flags: FRAME_FLAG_TIER0_FAIL_CLOSED,
            reserved: 0,
            timestamp_ms,
            signature: [0_u8; 64],
        }
    }

    /// Constructs an unsigned `REVOKE_TENANT` frame targeting `tenant_id` (and 16-bit prefix).
    ///
    /// # Errors
    /// Returns [`EpochError::UnknownReasonCode`] if `reason_code` is [`RevocationReasonCode::Heartbeat`].
    pub const fn new_revoke_tenant(
        reason_code: RevocationReasonCode,
        tenant_id: u16,
        tenant_epoch: u32,
        flags: u8,
        timestamp_ms: u64,
    ) -> Result<Self, EpochError> {
        if matches!(reason_code, RevocationReasonCode::Heartbeat) {
            return Err(EpochError::UnknownReasonCode(0));
        }
        Ok(Self {
            version: EPOCH_FRAME_VERSION_V1,
            command: EpochFrameCommand::RevokeTenant,
            reason_code,
            tenant_id,
            tenant_epoch,
            epoch_prefix: (tenant_id as u64) << 48,
            prefix_bit_len: 16,
            flags,
            reserved: 0,
            timestamp_ms,
            signature: [0_u8; 64],
        })
    }

    /// Validates all structural header invariants prior to encoding or verification.
    ///
    /// # Errors
    /// Returns [`EpochError`] if version, reserved bytes, reason code, or `prefix_bit_len` is invalid.
    pub fn validate_header(&self) -> Result<(), EpochError> {
        if self.version != EPOCH_FRAME_VERSION_V1 {
            return Err(EpochError::UnsupportedFrameVersion(self.version));
        }
        if self.reserved != 0 {
            return Err(EpochError::NonZeroReserved(self.reserved));
        }
        if self.command == EpochFrameCommand::LeaseHeartbeat
            && self.reason_code != RevocationReasonCode::Heartbeat
        {
            return Err(EpochError::UnknownReasonCode(self.reason_code.as_wire()));
        }
        if self.command != EpochFrameCommand::LeaseHeartbeat
            && self.reason_code == RevocationReasonCode::Heartbeat
        {
            return Err(EpochError::UnknownReasonCode(0));
        }
        let _ = prefix_bitmask(self.prefix_bit_len)?;
        Ok(())
    }

    /// Encodes the 28-byte big-endian header (`bytes 0..28`) signed by Ed25519.
    ///
    /// # Errors
    /// Returns [`EpochError`] if header validation fails.
    pub fn header_bytes(&self) -> Result<[u8; EPOCH_REVOCATION_HEADER_BYTES], EpochError> {
        self.validate_header()?;
        let mut header = [0_u8; EPOCH_REVOCATION_HEADER_BYTES];
        header[0] = (self.version << 4) | (self.command.as_wire() & 0x0F);
        header[1] = self.reason_code.as_wire();
        header[2..4].copy_from_slice(&self.tenant_id.to_be_bytes());
        header[4..8].copy_from_slice(&self.tenant_epoch.to_be_bytes());
        header[8..16].copy_from_slice(&self.epoch_prefix.to_be_bytes());
        header[16] = self.prefix_bit_len;
        header[17] = self.flags;
        header[18..20].copy_from_slice(&self.reserved.to_be_bytes());
        header[20..28].copy_from_slice(&self.timestamp_ms.to_be_bytes());
        Ok(header)
    }

    /// Signs header bytes `0..28` with the 32-byte Ed25519 `signing_seed`, storing the signature
    /// in `self.signature`.
    ///
    /// # Errors
    /// Returns [`EpochError`] if header validation fails.
    pub fn sign(&mut self, signing_seed: &[u8; 32]) -> Result<(), EpochError> {
        let header = self.header_bytes()?;
        let sk = SigningKey::from_bytes(signing_seed);
        self.signature = sk.sign(&header).to_bytes();
        Ok(())
    }

    /// Encodes this frame into its exact 92-byte big-endian wire representation.
    ///
    /// # Errors
    /// Returns [`EpochError`] if header validation fails.
    pub fn encode(&self) -> Result<[u8; EPOCH_REVOCATION_FRAME_BYTES], EpochError> {
        let header = self.header_bytes()?;
        let mut out = [0_u8; EPOCH_REVOCATION_FRAME_BYTES];
        out[0..EPOCH_REVOCATION_HEADER_BYTES].copy_from_slice(&header);
        out[EPOCH_REVOCATION_HEADER_BYTES..EPOCH_REVOCATION_FRAME_BYTES]
            .copy_from_slice(&self.signature);
        Ok(out)
    }

    /// Convenience helper that signs and returns the exact 92-byte wire frame.
    ///
    /// # Errors
    /// Returns [`EpochError`] if header validation fails.
    pub fn sign_and_encode(
        &mut self,
        signing_seed: &[u8; 32],
    ) -> Result<[u8; EPOCH_REVOCATION_FRAME_BYTES], EpochError> {
        self.sign(signing_seed)?;
        self.encode()
    }

    /// Decodes a 92-byte wire frame WITHOUT verifying its Ed25519 signature.
    ///
    /// Prefer [`Self::decode_and_verify`] on untrusted inputs.
    ///
    /// # Errors
    /// Returns [`EpochError`] if length, version, command, reason code, bitlen, or reserved bytes are invalid.
    pub fn decode_unverified(bytes: &[u8]) -> Result<Self, EpochError> {
        if bytes.len() != EPOCH_REVOCATION_FRAME_BYTES {
            return Err(EpochError::InvalidFrameLength(bytes.len()));
        }
        let version = bytes[0] >> 4;
        if version != EPOCH_FRAME_VERSION_V1 {
            return Err(EpochError::UnsupportedFrameVersion(version));
        }
        let command = EpochFrameCommand::from_wire(bytes[0] & 0x0F)?;
        let reason_code = RevocationReasonCode::from_wire(bytes[1])?;
        let tenant_id = u16::from_be_bytes([bytes[2], bytes[3]]);
        let tenant_epoch = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let epoch_prefix = u64::from_be_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        let prefix_bit_len = bytes[16];
        let flags = bytes[17];
        let reserved = u16::from_be_bytes([bytes[18], bytes[19]]);
        let timestamp_ms = u64::from_be_bytes([
            bytes[20], bytes[21], bytes[22], bytes[23], bytes[24], bytes[25], bytes[26], bytes[27],
        ]);
        let mut signature = [0_u8; 64];
        signature.copy_from_slice(&bytes[EPOCH_REVOCATION_HEADER_BYTES..]);

        let frame = Self {
            version,
            command,
            reason_code,
            tenant_id,
            tenant_epoch,
            epoch_prefix,
            prefix_bit_len,
            flags,
            reserved,
            timestamp_ms,
            signature,
        };
        frame.validate_header()?;
        Ok(frame)
    }

    /// Strictly verifies the 64-byte Ed25519 signature over header bytes `0..28` using
    /// `ed25519_dalek::VerifyingKey::verify_strict`.
    ///
    /// # Errors
    /// Returns [`EpochError::InvalidVerifyingKey`] or [`EpochError::SignatureVerificationFailed`].
    pub fn verify(&self, verifying_key: &[u8; 32]) -> Result<(), EpochError> {
        let header = self.header_bytes()?;
        let vk = VerifyingKey::from_bytes(verifying_key).map_err(|_| {
            EpochError::InvalidVerifyingKey("epoch revocation frame verifying key".to_string())
        })?;
        let sig = Signature::from_bytes(&self.signature);
        vk.verify_strict(&header, &sig).map_err(|_| {
            EpochError::SignatureVerificationFailed("EpochRevocationFrame/v1".to_string())
        })
    }

    /// Decodes a 92-byte binary wire frame and strictly verifies its Ed25519 signature.
    ///
    /// # Errors
    /// Returns [`EpochError`] on any structural or cryptographic verification failure.
    pub fn decode_and_verify(bytes: &[u8], verifying_key: &[u8; 32]) -> Result<Self, EpochError> {
        let frame = Self::decode_unverified(bytes)?;
        frame.verify(verifying_key)?;
        Ok(frame)
    }
}

/// Metadata stored for each active prefix revocation inside [`EpochTree`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RevocationRecord {
    /// Masked 64-bit revoked prefix (trailing `64 - prefix_bit_len` bits are zeroed).
    pub masked_prefix: u64,
    /// Bit-prefix length (`1..=64`).
    pub prefix_bit_len: u8,
    /// Reason code explaining why the subtree was revoked.
    pub reason_code: RevocationReasonCode,
    /// Revocation timestamp in Unix milliseconds.
    pub revoked_at_ms: u64,
}

/// Fast multiplicative `u64` hasher for internally authenticated [`EpochTree`] prefix tables.
///
/// Only Ed25519-verified control-plane frames or trusted operators may insert keys into
/// [`EpochTree`], eliminating untrusted `HashDoS` while achieving sub-100 ns `O(1)` lookups.
#[derive(Debug, Default, Clone, Copy)]
struct PrefixU64BuildHasher;

#[derive(Debug, Default)]
struct PrefixU64Hasher(u64);

impl Hasher for PrefixU64Hasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let mut acc = self.0;
        for &b in bytes {
            acc = acc
                .wrapping_mul(0x517c_c1b7_2722_0a95)
                .wrapping_add(u64::from(b));
        }
        self.0 = acc;
    }

    #[inline]
    fn write_u64(&mut self, value: u64) {
        let mixed = value ^ (value >> 30);
        self.0 = mixed.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    }
}

impl BuildHasher for PrefixU64BuildHasher {
    type Hasher = PrefixU64Hasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        PrefixU64Hasher(0)
    }
}

/// Per-bitlen prefix bucket with a zero-hash inline fast path for small revocation sets (`<= 4`).
#[derive(Debug)]
struct LevelBucket {
    inline_keys: [u64; 4],
    /// `0..=4`: all keys live in `inline_keys[..inline_len]`; `> 4`: overflowed to `records` / bitmap.
    inline_len: usize,
    records: HashMap<u64, RevocationRecord, PrefixU64BuildHasher>,
}

impl LevelBucket {
    fn new() -> Self {
        Self {
            inline_keys: [0_u64; 4],
            inline_len: 0,
            records: HashMap::with_hasher(PrefixU64BuildHasher),
        }
    }

    fn insert(&mut self, masked_prefix: u64, record: RevocationRecord) -> bool {
        match self.records.entry(masked_prefix) {
            Entry::Vacant(slot) => {
                slot.insert(record);
                if self.inline_len < self.inline_keys.len() {
                    self.inline_keys[self.inline_len] = masked_prefix;
                    self.inline_len += 1;
                } else {
                    self.inline_len = self.inline_keys.len() + 1;
                }
                true
            }
            Entry::Occupied(_) => false,
        }
    }

    #[inline]
    fn contains_key(&self, masked_prefix: u64) -> bool {
        if self.inline_len <= self.inline_keys.len() {
            let mut i = 0;
            while i < self.inline_len {
                if self.inline_keys[i] == masked_prefix {
                    return true;
                }
                i += 1;
            }
            return false;
        }
        self.records.contains_key(&masked_prefix)
    }

    #[inline]
    fn get(&self, masked_prefix: u64) -> Option<&RevocationRecord> {
        self.records.get(&masked_prefix)
    }
}

#[derive(Debug)]
struct EpochTreeInner {
    /// Per-bitlen (`0..64` -> `bitlen 1..=64`) lazy buckets of `masked_prefix -> RevocationRecord`.
    levels: [Option<LevelBucket>; 64],
    /// Compressed Roaring Bitmap of revoked 16-bit top prefixes (`bitlen == 16`) for fast lookup.
    prefix16_bitmap: RoaringBitmap,
    /// Compressed Roaring Bitmap of explicitly revoked 16-bit tenant IDs (`RevokeTenant`).
    revoked_tenants: RoaringBitmap,
    /// Monotonic high-water `tenant_epoch` counter per `tenant_id`.
    tenant_epochs: HashMap<u16, u32>,
    /// Total number of distinct prefix revocations currently installed.
    prefix_count: usize,
    /// Cached deterministic BLAKE3 Merkle root digest over all active revocations.
    cached_root: Option<[u8; 32]>,
}

impl EpochTreeInner {
    fn new() -> Self {
        Self {
            levels: std::array::from_fn(|_| None),
            prefix16_bitmap: RoaringBitmap::new(),
            revoked_tenants: RoaringBitmap::new(),
            tenant_epochs: HashMap::new(),
            prefix_count: 0,
            cached_root: Some(*blake3::hash(b"caplock.epoch_tree.empty/v1\0").as_bytes()),
        }
    }

    fn compute_merkle_root(&mut self) -> [u8; 32] {
        if let Some(root) = self.cached_root {
            return root;
        }
        let mut leaves: Vec<[u8; 32]> = Vec::with_capacity(
            self.prefix_count + usize::try_from(self.revoked_tenants.len()).unwrap_or(0),
        );

        for (idx, maybe_bucket) in self.levels.iter().enumerate() {
            let Some(bucket) = maybe_bucket else {
                continue;
            };
            let bitlen = u8::try_from(idx + 1).unwrap_or(64);
            let mut prefixes: Vec<u64> = bucket.records.keys().copied().collect();
            prefixes.sort_unstable();
            for masked_prefix in prefixes {
                let mut hasher = blake3::Hasher::new();
                hasher.update(b"caplock.epoch_leaf.prefix/v1\0");
                hasher.update(&[bitlen]);
                hasher.update(&masked_prefix.to_be_bytes());
                leaves.push(*hasher.finalize().as_bytes());
            }
        }
        for tenant_id in &self.revoked_tenants {
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"caplock.epoch_leaf.tenant/v1\0");
            hasher.update(&tenant_id.to_be_bytes());
            leaves.push(*hasher.finalize().as_bytes());
        }

        let root = if leaves.is_empty() {
            *blake3::hash(b"caplock.epoch_tree.empty/v1\0").as_bytes()
        } else {
            fold_blake3_merkle_root(&mut leaves)
        };
        self.cached_root = Some(root);
        root
    }
}

fn fold_blake3_merkle_root(layer: &mut Vec<[u8; 32]>) -> [u8; 32] {
    while layer.len() > 1 {
        let mut next = Vec::with_capacity(layer.len().div_ceil(2));
        let mut i = 0;
        while i < layer.len() {
            let left = layer[i];
            let right = if i + 1 < layer.len() {
                layer[i + 1]
            } else {
                left
            };
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"caplock.epoch_node/v1\0");
            hasher.update(&left);
            hasher.update(&right);
            next.push(*hasher.finalize().as_bytes());
            i += 2;
        }
        *layer = next;
    }
    layer
        .first()
        .copied()
        .unwrap_or_else(|| *blake3::hash(b"caplock.epoch_tree.empty/v1\0").as_bytes())
}

/// Thread-safe Sparse Epoch-Tree supporting `O(1)` sub-microsecond recursive subtree revocation.
///
/// Revoking any parent prefix `(epoch_prefix, prefix_bit_len)` immediately rejects every
/// descendant agent token/lineage matching those top `prefix_bit_len` bits.
#[derive(Debug)]
pub struct EpochTree {
    /// Bit `b - 1` is set iff at least one revocation exists at `prefix_bit_len == b` (`1..=64`).
    active_bitlens: AtomicU64,
    inner: RwLock<EpochTreeInner>,
}

impl Default for EpochTree {
    fn default() -> Self {
        Self::new()
    }
}

impl EpochTree {
    /// Creates an empty [`EpochTree`] with zero active revocations.
    #[must_use]
    pub fn new() -> Self {
        Self {
            active_bitlens: AtomicU64::new(0),
            inner: RwLock::new(EpochTreeInner::new()),
        }
    }

    /// Revokes the entire subtree sharing the top `prefix_bit_len` (`1..=64`) bits of `epoch_prefix`.
    ///
    /// Returns `Ok(true)` if this `(masked_prefix, prefix_bit_len)` entry was newly inserted,
    /// or `Ok(false)` if it was already revoked (idempotent).
    ///
    /// # Errors
    /// Returns [`EpochError::InvalidPrefixBitLen`] if `prefix_bit_len` is `0` or `> 64`.
    pub fn revoke_prefix(
        &self,
        epoch_prefix: u64,
        prefix_bit_len: u8,
        reason_code: RevocationReasonCode,
        revoked_at_ms: u64,
    ) -> Result<bool, EpochError> {
        let masked_prefix = mask_epoch_prefix(epoch_prefix, prefix_bit_len)?;
        let level_idx = usize::from(prefix_bit_len - 1);
        let record = RevocationRecord {
            masked_prefix,
            prefix_bit_len,
            reason_code,
            revoked_at_ms,
        };

        let mut guard = self.inner.write();
        let bucket = guard.levels[level_idx].get_or_insert_with(LevelBucket::new);
        let newly_inserted = bucket.insert(masked_prefix, record);
        if newly_inserted {
            guard.prefix_count += 1;
            if prefix_bit_len == 16 {
                let top16 = u32::try_from(masked_prefix >> 48).unwrap_or(0);
                guard.prefix16_bitmap.insert(top16);
            }
            guard.cached_root = None;
            self.active_bitlens
                .fetch_or(1_u64 << (prefix_bit_len - 1), Ordering::Release);
        }
        Ok(newly_inserted)
    }

    /// Revokes an entire 16-bit `tenant_id` and records its monotonic `tenant_epoch`.
    ///
    /// Returns `true` if `tenant_id` was newly revoked.
    pub fn revoke_tenant(
        &self,
        tenant_id: u16,
        tenant_epoch: u32,
        reason_code: RevocationReasonCode,
        revoked_at_ms: u64,
    ) -> bool {
        let mut guard = self.inner.write();
        let entry = guard.tenant_epochs.entry(tenant_id).or_insert(0);
        if tenant_epoch > *entry {
            *entry = tenant_epoch;
        }
        let newly_revoked = guard.revoked_tenants.insert(u32::from(tenant_id));
        if newly_revoked {
            guard.cached_root = None;
        }
        // Also install the corresponding 16-bit prefix revocation so prefix-only checks catch it.
        let masked_prefix = u64::from(tenant_id) << 48;
        let bucket = guard.levels[15].get_or_insert_with(LevelBucket::new);
        if bucket.insert(
            masked_prefix,
            RevocationRecord {
                masked_prefix,
                prefix_bit_len: 16,
                reason_code,
                revoked_at_ms,
            },
        ) {
            guard.prefix_count += 1;
            guard.prefix16_bitmap.insert(u32::from(tenant_id));
            guard.cached_root = None;
            self.active_bitlens.fetch_or(1_u64 << 15, Ordering::Release);
        }
        newly_revoked
    }

    /// Atomically increments and returns the monotonic `tenant_epoch` counter for `tenant_id`.
    #[must_use]
    pub fn next_tenant_epoch(&self, tenant_id: u16) -> u32 {
        let mut guard = self.inner.write();
        let entry = guard.tenant_epochs.entry(tenant_id).or_insert(0);
        *entry = entry.saturating_add(1);
        *entry
    }

    /// Advances the high-water `tenant_epoch` for `tenant_id` monotonically (ignores older values).
    pub fn observe_tenant_epoch(&self, tenant_id: u16, tenant_epoch: u32) {
        let mut guard = self.inner.write();
        let entry = guard.tenant_epochs.entry(tenant_id).or_insert(0);
        if tenant_epoch > *entry {
            *entry = tenant_epoch;
        }
    }

    /// Returns the latest observed monotonic `tenant_epoch` for `tenant_id` (`0` if unseen).
    #[must_use]
    pub fn tenant_epoch(&self, tenant_id: u16) -> u32 {
        self.inner
            .read()
            .tenant_epochs
            .get(&tenant_id)
            .copied()
            .unwrap_or(0)
    }

    /// Checks in `O(1)` sub-microsecond time whether `epoch_prefix` is revoked directly or via
    /// ANY revoked ancestor prefix (`1..=64`).
    #[inline]
    #[must_use]
    pub fn is_revoked(&self, epoch_prefix: u64) -> bool {
        if self.active_bitlens.load(Ordering::Acquire) == 0 {
            return false;
        }
        let guard = self.inner.read();
        let mut active = self.active_bitlens.load(Ordering::Acquire);
        while active != 0 {
            let idx = active.trailing_zeros();
            active &= active - 1;
            if idx == 15 {
                if let Some(bucket) = &guard.levels[15] {
                    if bucket.inline_len <= bucket.inline_keys.len() {
                        if bucket.contains_key(epoch_prefix & 0xFFFF_0000_0000_0000) {
                            return true;
                        }
                        continue;
                    }
                }
                let top16 = u32::try_from(epoch_prefix >> 48).unwrap_or(0);
                if guard.prefix16_bitmap.contains(top16) {
                    return true;
                }
                continue;
            }
            let mask = if idx == 63 {
                u64::MAX
            } else {
                !0_u64 << (63 - idx)
            };
            if let Some(bucket) = &guard.levels[idx as usize] {
                if bucket.contains_key(epoch_prefix & mask) {
                    return true;
                }
            }
        }
        false
    }

    /// Checks whether either `tenant_id` or any ancestor prefix of `epoch_prefix` is revoked.
    #[inline]
    #[must_use]
    pub fn is_revoked_for_tenant(&self, tenant_id: u16, epoch_prefix: u64) -> bool {
        if self.is_revoked(epoch_prefix) {
            return true;
        }
        self.is_tenant_revoked(tenant_id)
    }

    /// Returns `true` if `tenant_id` has been explicitly revoked via `RevokeTenant`.
    #[inline]
    #[must_use]
    pub fn is_tenant_revoked(&self, tenant_id: u16) -> bool {
        self.inner
            .read()
            .revoked_tenants
            .contains(u32::from(tenant_id))
    }

    /// Returns the shortest (broadest ancestor) [`RevocationRecord`] matching `epoch_prefix`, if any.
    #[must_use]
    pub fn revocation_match(&self, epoch_prefix: u64) -> Option<RevocationRecord> {
        if self.active_bitlens.load(Ordering::Acquire) == 0 {
            return None;
        }
        let guard = self.inner.read();
        let mut active = self.active_bitlens.load(Ordering::Acquire);
        while active != 0 {
            let idx = active.trailing_zeros();
            active &= active - 1;
            let mask = if idx == 63 {
                u64::MAX
            } else {
                !0_u64 << (63 - idx)
            };
            if let Some(bucket) = &guard.levels[idx as usize] {
                if let Some(rec) = bucket.get(epoch_prefix & mask) {
                    return Some(*rec);
                }
            }
        }
        None
    }

    /// Applies an already-verified [`EpochRevocationFrameV1`] to this [`EpochTree`].
    ///
    /// Returns `Ok(true)` if the frame installed a new revocation entry, or `Ok(false)` for
    /// duplicate revocations or `LeaseHeartbeat` frames.
    ///
    /// # Errors
    /// Returns [`EpochError`] if the frame header contains invalid bit-prefix parameters.
    pub fn apply_verified_frame(&self, frame: &EpochRevocationFrameV1) -> Result<bool, EpochError> {
        frame.validate_header()?;
        self.observe_tenant_epoch(frame.tenant_id, frame.tenant_epoch);
        match frame.command {
            EpochFrameCommand::RevokePrefix => self.revoke_prefix(
                frame.epoch_prefix,
                frame.prefix_bit_len,
                frame.reason_code,
                frame.timestamp_ms,
            ),
            EpochFrameCommand::RevokeTenant => {
                let mut changed = self.revoke_tenant(
                    frame.tenant_id,
                    frame.tenant_epoch,
                    frame.reason_code,
                    frame.timestamp_ms,
                );
                if frame.epoch_prefix != 0 && frame.prefix_bit_len != 16 {
                    changed |= self.revoke_prefix(
                        frame.epoch_prefix,
                        frame.prefix_bit_len,
                        frame.reason_code,
                        frame.timestamp_ms,
                    )?;
                }
                Ok(changed)
            }
            EpochFrameCommand::LeaseHeartbeat => Ok(false),
        }
    }

    /// Returns the total number of distinct revoked prefixes stored in this tree.
    #[must_use]
    pub fn revoked_prefix_count(&self) -> usize {
        self.inner.read().prefix_count
    }

    /// Returns the number of distinct active prefix bit lengths (`0..=64`).
    #[must_use]
    pub fn active_bitlen_count(&self) -> u32 {
        self.active_bitlens.load(Ordering::Acquire).count_ones()
    }

    /// Computes (or returns cached) deterministic 32-byte BLAKE3 Merkle root digest over all
    /// currently installed prefix and tenant revocations.
    #[must_use]
    pub fn merkle_root(&self) -> [u8; 32] {
        self.inner.write().compute_merkle_root()
    }
}

/// Async in-process gossip broadcast hub distributing signed 92-byte `EpochRevocationFrame/v1`
/// frames across CAPLOCK proxy nodes in `<5 ms`.
#[derive(Debug, Clone)]
pub struct EpochGossipHub {
    sender: broadcast::Sender<[u8; EPOCH_REVOCATION_FRAME_BYTES]>,
}

impl Default for EpochGossipHub {
    fn default() -> Self {
        Self::new(DEFAULT_GOSSIP_CHANNEL_CAPACITY)
    }
}

impl EpochGossipHub {
    /// Creates a new [`EpochGossipHub`] with the given bounded ring-buffer `capacity`.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let (sender, _) = broadcast::channel(capacity.max(1));
        Self { sender }
    }

    /// Subscribes a proxy node to receive signed 92-byte gossip frames.
    #[must_use]
    pub fn subscribe(&self) -> EpochGossipSubscriber {
        EpochGossipSubscriber {
            receiver: self.sender.subscribe(),
        }
    }

    /// Returns the current number of active gossip subscribers.
    #[must_use]
    pub fn subscriber_count(&self) -> usize {
        self.sender.receiver_count()
    }

    /// Encodes and broadcasts a signed [`EpochRevocationFrameV1`] to all subscribers.
    ///
    /// Returns the number of subscribers that received the frame (`0` if none are connected).
    ///
    /// # Errors
    /// Returns [`EpochError`] if the frame header is structurally invalid.
    pub fn publish_frame(&self, frame: &EpochRevocationFrameV1) -> Result<usize, EpochError> {
        let wire = frame.encode()?;
        Ok(self.publish_raw(wire))
    }

    /// Broadcasts a pre-encoded 92-byte wire frame to all subscribers.
    ///
    /// Returns the number of subscribers that received the frame (`0` if none are connected).
    #[must_use]
    pub fn publish_raw(&self, wire: [u8; EPOCH_REVOCATION_FRAME_BYTES]) -> usize {
        self.sender.send(wire).unwrap_or(0)
    }
}

/// Receiving handle for an [`EpochGossipHub`] subscriber node.
#[derive(Debug)]
pub struct EpochGossipSubscriber {
    receiver: broadcast::Receiver<[u8; EPOCH_REVOCATION_FRAME_BYTES]>,
}

impl EpochGossipSubscriber {
    /// Receives the next raw 92-byte wire frame from the gossip hub.
    ///
    /// # Errors
    /// Returns [`EpochError::GossipReceive`] if the hub closed or the subscriber lagged behind.
    pub async fn recv_raw(&mut self) -> Result<[u8; EPOCH_REVOCATION_FRAME_BYTES], EpochError> {
        self.receiver
            .recv()
            .await
            .map_err(|e| EpochError::GossipReceive(e.to_string()))
    }

    /// Receives, decodes, and strictly verifies the next signed `EpochRevocationFrame/v1`.
    ///
    /// # Errors
    /// Returns [`EpochError`] on channel error, malformed frame, or invalid Ed25519 signature.
    pub async fn recv_verified(
        &mut self,
        verifying_key: &[u8; 32],
    ) -> Result<EpochRevocationFrameV1, EpochError> {
        let raw = self.recv_raw().await?;
        EpochRevocationFrameV1::decode_and_verify(&raw, verifying_key)
    }

    /// Receives, strictly verifies, and applies the next signed frame to `tree` and optionally
    /// advances `lease` on `LeaseHeartbeat` (or valid fresh revocation) frames.
    ///
    /// # Errors
    /// Returns [`EpochError`] on channel, verification, or lease skew failure.
    pub async fn recv_and_apply(
        &mut self,
        tree: &EpochTree,
        lease: Option<&CapLeaseEnforcer>,
        verifying_key: &[u8; 32],
        now_ms: u64,
    ) -> Result<EpochRevocationFrameV1, EpochError> {
        let frame = self.recv_verified(verifying_key).await?;
        if frame.command == EpochFrameCommand::LeaseHeartbeat {
            if let Some(enforcer) = lease {
                let _ = enforcer.record_verified_frame_timestamp(
                    frame.timestamp_ms,
                    frame.tenant_epoch,
                    now_ms,
                    DEFAULT_HEARTBEAT_FUTURE_SKEW_MS,
                )?;
            }
            let _ = tree.apply_verified_frame(&frame)?;
            return Ok(frame);
        }
        let _ = tree.apply_verified_frame(&frame)?;
        if let Some(enforcer) = lease {
            if (frame.flags & FRAME_FLAG_TIER0_FAIL_CLOSED) != 0 {
                let _ = enforcer.record_verified_frame_timestamp(
                    frame.timestamp_ms,
                    frame.tenant_epoch,
                    now_ms,
                    DEFAULT_HEARTBEAT_FUTURE_SKEW_MS,
                )?;
            }
        }
        Ok(frame)
    }
}
