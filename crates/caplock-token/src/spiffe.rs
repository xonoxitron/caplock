//! Strict SPIFFE URI parser, trust-domain policy validator, and WIMSE Proof-of-Possession identity.

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::TokenError;

/// Maximum permitted length of a SPIFFE URI per the SPIFFE specification (2,048 bytes).
pub const MAX_SPIFFE_URI_LEN: usize = 2048;

/// Maximum permitted length of a SPIFFE trust domain (255 bytes).
pub const MAX_TRUST_DOMAIN_LEN: usize = 255;

/// Validated SPIFFE workload identifier (`spiffe://<trust-domain>[/<path>]`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SpiffeId {
    raw: String,
    trust_domain_end: usize,
}

impl SpiffeId {
    /// Parses and strictly validates a SPIFFE URI according to the SPIFFE ID standard.
    ///
    /// # Errors
    /// Returns [`TokenError::InvalidSpiffeId`] if scheme, trust domain, path segments,
    /// character set, or total length violate SPIFFE rules.
    pub fn parse(uri: &str) -> Result<Self, TokenError> {
        if uri.len() > MAX_SPIFFE_URI_LEN {
            return Err(TokenError::InvalidSpiffeId {
                uri: uri.to_string(),
                reason: format!("URI exceeds {MAX_SPIFFE_URI_LEN} bytes"),
            });
        }
        let Some(rest) = uri.strip_prefix("spiffe://") else {
            return Err(TokenError::InvalidSpiffeId {
                uri: uri.to_string(),
                reason: "scheme must be `spiffe://`".to_string(),
            });
        };
        if rest.is_empty() {
            return Err(TokenError::InvalidSpiffeId {
                uri: uri.to_string(),
                reason: "missing trust domain".to_string(),
            });
        }
        if rest.contains(['?', '#']) {
            return Err(TokenError::InvalidSpiffeId {
                uri: uri.to_string(),
                reason: "query strings and fragments are forbidden in SPIFFE IDs".to_string(),
            });
        }

        let (trust_domain, path) = match rest.find('/') {
            Some(slash) => (&rest[..slash], &rest[slash..]),
            None => (rest, ""),
        };

        validate_trust_domain(uri, trust_domain)?;
        validate_path(uri, path)?;

        Ok(Self {
            raw: uri.to_string(),
            trust_domain_end: "spiffe://".len() + trust_domain.len(),
        })
    }

    /// Returns the full canonical SPIFFE URI string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Returns the validated SPIFFE trust domain (e.g., `"acme.prod"`).
    #[must_use]
    pub fn trust_domain(&self) -> &str {
        &self.raw["spiffe://".len()..self.trust_domain_end]
    }

    /// Returns the workload path portion including leading `/` (or `""` if none).
    #[must_use]
    pub fn path(&self) -> &str {
        &self.raw[self.trust_domain_end..]
    }

    /// Iterates over non-empty path segments (e.g., `["ns", "agents", "sa", "issue-triage"]`).
    pub fn segments(&self) -> impl Iterator<Item = &str> {
        self.path()
            .strip_prefix('/')
            .map_or_else(|| "".split('/'), |p| p.split('/'))
            .filter(|seg| !seg.is_empty())
    }

    /// Extracts the Kubernetes-convention namespace segment if path contains `ns/<namespace>`.
    #[must_use]
    pub fn namespace(&self) -> Option<&str> {
        let mut iter = self.segments();
        while let Some(seg) = iter.next() {
            if seg == "ns" {
                return iter.next();
            }
        }
        None
    }

    /// Extracts the Kubernetes-convention service account if path contains `sa/<service-account>`.
    #[must_use]
    pub fn service_account(&self) -> Option<&str> {
        let mut iter = self.segments();
        while let Some(seg) = iter.next() {
            if seg == "sa" {
                return iter.next();
            }
        }
        None
    }
}

impl fmt::Display for SpiffeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

impl FromStr for SpiffeId {
    type Err = TokenError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for SpiffeId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.raw)
    }
}

impl<'de> Deserialize<'de> for SpiffeId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

fn validate_trust_domain(uri: &str, td: &str) -> Result<(), TokenError> {
    if td.is_empty() || td.len() > MAX_TRUST_DOMAIN_LEN {
        return Err(TokenError::InvalidSpiffeId {
            uri: uri.to_string(),
            reason: format!("trust domain length must be in 1..={MAX_TRUST_DOMAIN_LEN}"),
        });
    }
    if td.starts_with('.') || td.ends_with('.') || td.contains("..") {
        return Err(TokenError::InvalidSpiffeId {
            uri: uri.to_string(),
            reason: "trust domain must not start/end with `.` or contain `..`".to_string(),
        });
    }
    if !td
        .bytes()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-' | b'_'))
    {
        return Err(TokenError::InvalidSpiffeId {
            uri: uri.to_string(),
            reason: "trust domain may contain only lowercase ASCII [a-z0-9._-]".to_string(),
        });
    }
    Ok(())
}

fn validate_path(uri: &str, path: &str) -> Result<(), TokenError> {
    if path.is_empty() {
        return Ok(());
    }
    if path.ends_with('/') {
        return Err(TokenError::InvalidSpiffeId {
            uri: uri.to_string(),
            reason: "SPIFFE path must not have a trailing `/`".to_string(),
        });
    }
    let Some(trimmed) = path.strip_prefix('/') else {
        return Err(TokenError::InvalidSpiffeId {
            uri: uri.to_string(),
            reason: "SPIFFE path must begin with `/`".to_string(),
        });
    };
    for segment in trimmed.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(TokenError::InvalidSpiffeId {
                uri: uri.to_string(),
                reason: "SPIFFE path contains empty, `.`, or `..` segment".to_string(),
            });
        }
        if !segment
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'-' | b'_'))
        {
            return Err(TokenError::InvalidSpiffeId {
                uri: uri.to_string(),
                reason: format!("invalid character in SPIFFE path segment `{segment}`"),
            });
        }
    }
    Ok(())
}

/// Trust-domain and optional workload path-prefix allowlist policy for SPIFFE/WIMSE identities.
#[derive(Debug, Clone, Default)]
pub struct TrustDomainPolicy {
    allowed_domains: BTreeSet<String>,
    allowed_path_prefixes: Vec<String>,
}

impl TrustDomainPolicy {
    /// Creates a policy permitting the specified SPIFFE trust domains.
    #[must_use]
    pub fn allowing_domains<I, S>(domains: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            allowed_domains: domains.into_iter().map(Into::into).collect(),
            allowed_path_prefixes: Vec::new(),
        }
    }

    /// Restricts accepted identities to paths starting with at least one added prefix (e.g. `"/ns/agents/"`).
    pub fn require_path_prefix(&mut self, prefix: impl Into<String>) {
        self.allowed_path_prefixes.push(prefix.into());
    }

    /// Validates `id` against the configured trust domains and optional path prefixes.
    ///
    /// # Errors
    /// Returns [`TokenError::UntrustedSpiffeDomain`] if the trust domain or path is not allowed.
    pub fn validate(&self, id: &SpiffeId) -> Result<(), TokenError> {
        if !self.allowed_domains.contains(id.trust_domain()) {
            return Err(TokenError::UntrustedSpiffeDomain {
                uri: id.as_str().to_string(),
                reason: format!("trust domain `{}` is not in allowlist", id.trust_domain()),
            });
        }
        if !self.allowed_path_prefixes.is_empty()
            && !self
                .allowed_path_prefixes
                .iter()
                .any(|prefix| id.path().starts_with(prefix))
        {
            return Err(TokenError::UntrustedSpiffeDomain {
                uri: id.as_str().to_string(),
                reason: format!(
                    "workload path `{}` does not match any allowed path prefix",
                    id.path()
                ),
            });
        }
        Ok(())
    }
}

/// WIMSE Workload Identity Token binding a [`SpiffeId`], Ed25519 Proof-of-Possession key,
/// and pinned `agent_checksum`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WimseWorkloadIdentity {
    /// Validated SPIFFE workload identifier.
    pub spiffe_id: SpiffeId,
    /// 32-byte Ed25519 Proof-of-Possession public key bound to this workload.
    pub pop_verifying_key: [u8; 32],
    /// Pinned `blake3:<64-hex>` `agent_checksum` from `BuildTrustBundle/v1`.
    pub agent_checksum: String,
    /// Issued-at Unix timestamp (seconds).
    pub iat: u64,
    /// Expiration Unix timestamp (seconds).
    pub exp: u64,
}

impl WimseWorkloadIdentity {
    /// Verifies a Proof-of-Possession Ed25519 signature over `challenge` using `verify_strict`,
    /// checking optional wall-clock bounds (`iat..=exp`).
    ///
    /// # Errors
    /// Returns [`TokenError::WimsePopFailed`] on expiry, invalid key, or failed `PoP` signature.
    pub fn verify_pop(
        &self,
        challenge: &[u8],
        sig_bytes: &[u8; 64],
        now_unix_sec: Option<u64>,
    ) -> Result<(), TokenError> {
        if self.exp <= self.iat {
            return Err(TokenError::WimsePopFailed(
                "WIMSE identity has exp <= iat".to_string(),
            ));
        }
        if let Some(now) = now_unix_sec {
            if now < self.iat || now > self.exp {
                return Err(TokenError::WimsePopFailed(format!(
                    "WIMSE identity outside validity window ({}..={}) at {now}",
                    self.iat, self.exp
                )));
            }
        }
        let vk = VerifyingKey::from_bytes(&self.pop_verifying_key).map_err(|_| {
            TokenError::WimsePopFailed("invalid Ed25519 PoP public key".to_string())
        })?;
        let sig = Signature::from_bytes(sig_bytes);
        vk.verify_strict(challenge, &sig)
            .map_err(|_| TokenError::WimsePopFailed("PoP verify_strict failed".to_string()))
    }
}
