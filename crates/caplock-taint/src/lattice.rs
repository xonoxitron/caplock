//! `FIDES` / `CaMeL` `(C,I)` product taint lattice with 32 confidentiality compartments
//! and monotonic integrity levels.

use serde::{Deserialize, Serialize};

use crate::error::TaintError;

/// Clean confidentiality bitmask (no secret compartments).
pub const TAINT_C_CLEAN: u32 = 0x0000_0000;
/// Personally Identifiable Information (PII) compartment (`bit 0`).
pub const TAINT_C_PII: u32 = 0x0000_0001;
/// Cloud / workload IAM credentials compartment (`bit 1`).
pub const TAINT_C_IAM_CREDS: u32 = 0x0000_0002;
/// KMS / HSM cryptographic key material compartment (`bit 2`).
pub const TAINT_C_KMS_KEYS: u32 = 0x0000_0004;
/// Production database records compartment (`bit 3`).
pub const TAINT_C_PROD_DB: u32 = 0x0000_0008;
/// SSH private keys and host credentials compartment (`bit 4`).
pub const TAINT_C_SSH_KEYS: u32 = 0x0000_0010;
/// Financial ledger and payment settlement compartment (`bit 5`).
pub const TAINT_C_FIN_LEDGER: u32 = 0x0000_0020;
/// Proprietary source code and IP compartment (`bit 6`).
pub const TAINT_C_PROPRIETARY_SRC: u32 = 0x0000_0040;
/// Protected Health Information (PHI) compartment (`bit 7`).
pub const TAINT_C_HEALTH_PHI: u32 = 0x0000_0080;

/// Hardware-signed `IntentSeal/v1` / verified root system policy integrity bit (`0x0001`).
pub const TAINT_I_ROOT: u16 = 0x0001;
/// Cryptographically signed `BuildTrustBundle/v1` / internal signed artifact bit (`0x0002`).
pub const TAINT_I_SIGNED: u16 = 0x0002;
/// Authenticated internal database / structured internal service bit (`0x0004`).
pub const TAINT_I_INTERNAL_DB: u16 = 0x0004;
/// Untrusted external web, email, GitHub issue, RAG, or unpinned MCP input bit (`0x0008`).
pub const TAINT_I_UNTRUSTED: u16 = 0x0008;
/// Explicit taint-violation / quarantined flow bit (`0x8000`).
pub const TAINT_I_VIOLATION: u16 = 0x8000;
/// Reserved/unknown integrity bits strictly above `TAINT_I_UNTRUSTED` and below `TAINT_I_VIOLATION`.
/// Treated fail-closed as untrusted so undefined high bits can never elevate to `IntegrityLevel::Root`.
const TAINT_I_UNKNOWN_HIGH_BITS: u16 = 0x7FF0;

/// Returns the confidentiality compartment bitmask for an org-defined compartment index (`8..=31`).
#[must_use]
pub const fn taint_c_org_bit(bit_index: u8) -> Option<u32> {
    if bit_index >= 8 && bit_index <= 31 {
        Some(1_u32 << bit_index)
    } else {
        None
    }
}

/// Effective discrete integrity level derived from the highest-degradation bit in `taint_i`.
///
/// Ordered from highest trust (`Root`) to lowest/quarantined trust (`Violation`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum IntegrityLevel {
    /// Hardware-signed `IntentSeal/v1` or verified root policy (`0x0001`).
    Root = 0,
    /// Cryptographically signed internal artifact or `BuildTrustBundle/v1` (`0x0002`).
    Signed = 1,
    /// Authenticated internal structured database or service (`0x0004`).
    InternalDb = 2,
    /// Untrusted external content (`0x0008`).
    Untrusted = 3,
    /// Explicitly poisoned or quarantined taint violation (`0x8000`).
    Violation = 4,
}

impl IntegrityLevel {
    /// Returns the wire bit corresponding to this discrete integrity level.
    #[must_use]
    pub const fn wire_bit(self) -> u16 {
        match self {
            Self::Root => TAINT_I_ROOT,
            Self::Signed => TAINT_I_SIGNED,
            Self::InternalDb => TAINT_I_INTERNAL_DB,
            Self::Untrusted => TAINT_I_UNTRUSTED,
            Self::Violation => TAINT_I_VIOLATION,
        }
    }

    /// Returns `true` if `self` is at least as trusted as `required` (and never `Violation`).
    #[must_use]
    pub const fn satisfies_min_integrity(self, required: Self) -> bool {
        if matches!(self, Self::Violation) {
            return false;
        }
        (self as u8) <= (required as u8)
    }

    /// Returns the canonical wire label string (used in `EBDP/v1` taint states and OCSF logs).
    #[must_use]
    pub const fn as_wire_str(self) -> &'static str {
        match self {
            Self::Root => "I_ROOT",
            Self::Signed => "I_SIGNED",
            Self::InternalDb => "I_INTERNAL_DB",
            Self::Untrusted => "I_UNTRUSTED",
            Self::Violation => "I_TAINT_VIOLATION",
        }
    }
}

/// Product `(C, I)` information-flow label carried across agent contexts, tool arguments, and wire headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct TaintLabel {
    /// 32-bit confidentiality compartment bitmask (join = bitwise OR, meet = bitwise AND).
    pub taint_c: u32,
    /// 16-bit integrity level bitmask (join = bitwise OR, meet = bitwise AND).
    pub taint_i: u16,
}

impl TaintLabel {
    /// Constructs a `TaintLabel` with explicit confidentiality and integrity masks.
    #[must_use]
    pub const fn new(taint_c: u32, taint_i: u16) -> Self {
        Self { taint_c, taint_i }
    }

    /// Clean `ROOT`-integrity label (`C = 0`, `I = TAINT_I_ROOT`).
    #[must_use]
    pub const fn clean_root() -> Self {
        Self {
            taint_c: TAINT_C_CLEAN,
            taint_i: TAINT_I_ROOT,
        }
    }

    /// Clean `SIGNED`-integrity label (`C = 0`, `I = TAINT_I_SIGNED`).
    #[must_use]
    pub const fn clean_signed() -> Self {
        Self {
            taint_c: TAINT_C_CLEAN,
            taint_i: TAINT_I_SIGNED,
        }
    }

    /// Authenticated internal-database label with specified confidentiality compartments.
    #[must_use]
    pub const fn internal_db(taint_c: u32) -> Self {
        Self {
            taint_c,
            taint_i: TAINT_I_INTERNAL_DB,
        }
    }

    /// Clean-secret label (`C = taint_c`, `I = TAINT_I_SIGNED`).
    #[must_use]
    pub const fn secret_signed(taint_c: u32) -> Self {
        Self {
            taint_c,
            taint_i: TAINT_I_SIGNED,
        }
    }

    /// Untrusted external-data label with zero secrets (`C = 0`, `I = TAINT_I_UNTRUSTED`).
    #[must_use]
    pub const fn untrusted() -> Self {
        Self {
            taint_c: TAINT_C_CLEAN,
            taint_i: TAINT_I_UNTRUSTED,
        }
    }

    /// Lattice join (`L1 ⊔ L2`): monotonic bitwise OR across confidentiality and integrity masks.
    #[must_use]
    pub const fn join(self, other: Self) -> Self {
        Self {
            taint_c: self.taint_c | other.taint_c,
            taint_i: self.taint_i | other.taint_i,
        }
    }

    /// Checked lattice join that enforces the Hard `C=SECRET`/`I=UNTRUSTED` Context Split invariant.
    ///
    /// # Errors
    /// Returns [`TaintError::FlowPoisoned`] if `TAINT_I_VIOLATION` is set, or
    /// [`TaintError::HardContextSplitViolation`] if the joined label simultaneously carries
    /// `taint_c != 0` and `TAINT_I_UNTRUSTED`.
    pub const fn join_checked(self, other: Self) -> Result<Self, TaintError> {
        let joined = self.join(other);
        if joined.is_violation() {
            return Err(TaintError::FlowPoisoned {
                taint_i: joined.taint_i,
            });
        }
        if joined.violates_context_split() {
            return Err(TaintError::HardContextSplitViolation {
                taint_c: joined.taint_c,
                taint_i: joined.taint_i,
            });
        }
        Ok(joined)
    }

    /// Lattice meet (`L1 ⊓ L2`): bitwise AND across confidentiality and integrity masks.
    #[must_use]
    pub const fn meet(self, other: Self) -> Self {
        Self {
            taint_c: self.taint_c & other.taint_c,
            taint_i: self.taint_i & other.taint_i,
        }
    }

    /// Returns `true` if `self` dominates `other` (`self >= other` in the bitmask product lattice).
    #[must_use]
    pub const fn dominates(self, other: Self) -> bool {
        (self.taint_c & other.taint_c) == other.taint_c
            && (self.taint_i & other.taint_i) == other.taint_i
    }

    /// Returns `true` if any secret confidentiality compartment bit is set (`taint_c != 0`).
    #[must_use]
    pub const fn is_secret(self) -> bool {
        self.taint_c != TAINT_C_CLEAN
    }

    /// Returns `true` if `TAINT_I_UNTRUSTED` (`0x0008`) or any unknown/reserved higher
    /// degradation bit (`0x7FF0`) is set.
    #[must_use]
    pub const fn is_untrusted(self) -> bool {
        (self.taint_i & (TAINT_I_UNTRUSTED | TAINT_I_UNKNOWN_HIGH_BITS)) != 0
    }

    /// Returns `true` if the `TAINT_I_VIOLATION` (`0x8000`) poison bit is set.
    #[must_use]
    pub const fn is_violation(self) -> bool {
        (self.taint_i & TAINT_I_VIOLATION) != 0
    }

    /// Returns `true` if the Hard Context Split invariant (`taint_c != 0 && untrusted`) is violated.
    #[must_use]
    pub const fn violates_context_split(self) -> bool {
        self.is_secret() && self.is_untrusted()
    }

    /// Returns a copy of this label tagged with `TAINT_I_VIOLATION`.
    #[must_use]
    pub const fn with_violation(self) -> Self {
        Self {
            taint_c: self.taint_c,
            taint_i: self.taint_i | TAINT_I_VIOLATION,
        }
    }

    /// Computes the effective (most-degraded) discrete [`IntegrityLevel`] from `taint_i`.
    ///
    /// Unknown/reserved high integrity bits (`0x7FF0`) fail closed as [`IntegrityLevel::Untrusted`]
    /// to preserve monotonicity and prevent privilege elevation to [`IntegrityLevel::Root`].
    #[must_use]
    pub const fn effective_integrity(self) -> IntegrityLevel {
        if (self.taint_i & TAINT_I_VIOLATION) != 0 {
            IntegrityLevel::Violation
        } else if (self.taint_i & (TAINT_I_UNTRUSTED | TAINT_I_UNKNOWN_HIGH_BITS)) != 0 {
            IntegrityLevel::Untrusted
        } else if (self.taint_i & TAINT_I_INTERNAL_DB) != 0 {
            IntegrityLevel::InternalDb
        } else if (self.taint_i & TAINT_I_SIGNED) != 0 {
            IntegrityLevel::Signed
        } else {
            IntegrityLevel::Root
        }
    }

    /// Returns human-readable names of all standard secret compartments set in `taint_c`.
    #[must_use]
    pub fn compartment_names(self) -> Vec<&'static str> {
        let mut out = Vec::new();
        let known = [
            (TAINT_C_PII, "PII"),
            (TAINT_C_IAM_CREDS, "IAM_CREDS"),
            (TAINT_C_KMS_KEYS, "KMS_KEYS"),
            (TAINT_C_PROD_DB, "PROD_DB"),
            (TAINT_C_SSH_KEYS, "SSH_KEYS"),
            (TAINT_C_FIN_LEDGER, "FIN_LEDGER"),
            (TAINT_C_PROPRIETARY_SRC, "PROPRIETARY_SRC"),
            (TAINT_C_HEALTH_PHI, "HEALTH_PHI"),
        ];
        for (bit, name) in known {
            if (self.taint_c & bit) != 0 {
                out.push(name);
            }
        }
        out
    }
}
