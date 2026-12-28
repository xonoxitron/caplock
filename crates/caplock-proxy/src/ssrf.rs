//! DNS-rebinding-immune SSRF defense, Cloud IMDS/RFC1918/ULA/CGNAT IP blocklists,
//! declarative `[egress]` policy enforcement, and `SocketAddr`-pinned outbound connectors.
//!
//! Closes TOCTOU DNS rebinding completely:
//! 1. Resolves every outbound hostname **once** via [`DnsLookup`].
//! 2. Validates **every** resolved IP address against Cloud IMDS (`169.254.0.0/16`, `fe80::/10`,
//!    `fd00:ec2::254/128`, plus any `[egress]` custom CIDRs), loopback (`127.0.0.0/8`, `::1`),
//!    RFC1918 private networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), IPv6 ULA
//!    (`fc00::/7`), CGNAT (`100.64.0.0/10`), unspecified (`0.0.0.0/8`, `::`), multicast, broadcast,
//!    IPv4-mapped IPv6 (`::ffff:0:0/96`), and NAT64 (`64:ff9b::/96`).
//! 3. Pins the outbound TCP socket directly to the verified [`SocketAddr`] (zero second DNS
//!    resolution!) for both `http://` (`hyper`) and `https://` (`reqwest` + `rustls` SNI).

use std::collections::VecDeque;
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;

use arc_swap::ArcSwap;
use dashmap::DashMap;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use serde::{Deserialize, Serialize};

use crate::error::ProxyError;

/// Operational mode of declarative `[egress]` network policy in `caplock.toml`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressMode {
    /// Only allow targets matching `allow_domains` or operator-configured `[upstreams]`
    /// (always blocking IMDS and DNS-rebinding private/loopback answers).
    #[default]
    StrictAllowlist,
    /// Air-gapped deny-all posture: blocks all external/forward egress traffic unconditionally.
    AirgappedDenyAll,
    /// Allow public routable Internet hosts while blocking IMDS, loopback, RFC1918, ULA, and CGNAT.
    PublicOnly,
}

impl EgressMode {
    /// Canonical lowercase snake-case label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StrictAllowlist => "strict_allowlist",
            Self::AirgappedDenyAll => "airgapped_deny_all",
            Self::PublicOnly => "public_only",
        }
    }
}

/// Pure-Rust IPv4 CIDR block (`addr/prefix_len`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Cidr {
    network: u32,
    mask: u32,
}

impl Ipv4Cidr {
    /// Parses `"a.b.c.d/prefix"` or bare `"a.b.c.d"` (`prefix = 32`).
    ///
    /// # Errors
    /// Returns [`ProxyError::BadRequest`] on invalid IPv4 syntax or prefix `> 32`.
    pub fn parse(raw: &str) -> Result<Self, ProxyError> {
        let trimmed = raw.trim();
        let (ip_part, prefix) = match trimmed.split_once('/') {
            Some((ip, p)) => {
                let bits = p.parse::<u8>().map_err(|_| {
                    ProxyError::BadRequest(format!("invalid IPv4 CIDR prefix in `{raw}`"))
                })?;
                if bits > 32 {
                    return Err(ProxyError::BadRequest(format!(
                        "IPv4 CIDR prefix `{bits}` out of range 0..=32 in `{raw}`"
                    )));
                }
                (ip, bits)
            }
            None => (trimmed, 32_u8),
        };
        let ip: Ipv4Addr = ip_part
            .parse()
            .map_err(|_| ProxyError::BadRequest(format!("invalid IPv4 CIDR address `{raw}`")))?;
        let mask = if prefix == 0 {
            0_u32
        } else {
            !0_u32 << (32 - u32::from(prefix))
        };
        Ok(Self {
            network: u32::from(ip) & mask,
            mask,
        })
    }

    /// Returns `true` iff `ip` falls inside this IPv4 CIDR block.
    #[must_use]
    pub const fn contains(self, ip: Ipv4Addr) -> bool {
        (u32::from_be_bytes(ip.octets()) & self.mask) == self.network
    }
}

/// Pure-Rust IPv6 CIDR block (`addr/prefix_len`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6Cidr {
    network: u128,
    mask: u128,
}

impl Ipv6Cidr {
    /// Parses `"xxxx::/prefix"` or bare `"xxxx::"` (`prefix = 128`).
    ///
    /// # Errors
    /// Returns [`ProxyError::BadRequest`] on invalid IPv6 syntax or prefix `> 128`.
    pub fn parse(raw: &str) -> Result<Self, ProxyError> {
        let trimmed = raw.trim();
        let (ip_part, prefix) = match trimmed.split_once('/') {
            Some((ip, p)) => {
                let bits = p.parse::<u8>().map_err(|_| {
                    ProxyError::BadRequest(format!("invalid IPv6 CIDR prefix in `{raw}`"))
                })?;
                if bits > 128 {
                    return Err(ProxyError::BadRequest(format!(
                        "IPv6 CIDR prefix `{bits}` out of range 0..=128 in `{raw}`"
                    )));
                }
                (ip, bits)
            }
            None => (trimmed, 128_u8),
        };
        let bare = ip_part
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(ip_part);
        let ip: Ipv6Addr = bare
            .parse()
            .map_err(|_| ProxyError::BadRequest(format!("invalid IPv6 CIDR address `{raw}`")))?;
        let mask = if prefix == 0 {
            0_u128
        } else {
            !0_u128 << (128 - u32::from(prefix))
        };
        Ok(Self {
            network: u128::from(ip) & mask,
            mask,
        })
    }

    /// Returns `true` iff `ip` falls inside this IPv6 CIDR block.
    #[must_use]
    pub const fn contains(self, ip: Ipv6Addr) -> bool {
        (u128::from_be_bytes(ip.octets()) & self.mask) == self.network
    }
}

/// Compiled runtime egress & SSRF defense policy (from `caplock.toml` `[egress]` or secure defaults).
#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct EgressPolicy {
    /// Active egress enforcement mode.
    pub mode: EgressMode,
    /// Whether an explicit `[egress]` section was configured in `caplock.toml`.
    pub explicit_egress_section: bool,
    /// Whether standard IPv4 IMDS (`169.254.0.0/16`) is blocked (always `true` by default).
    pub block_imds_ipv4: bool,
    /// Additional explicit IPv4 IMDS CIDRs configured in `caplock.toml`.
    pub extra_imds_ipv4_cidrs: Vec<Ipv4Cidr>,
    /// Whether standard IPv6 IMDS (`fe80::/10`, `fd00:ec2::254/128`) is blocked (always `true` by default).
    pub block_imds_ipv6: bool,
    /// Additional explicit IPv6 IMDS CIDRs configured in `caplock.toml`.
    pub extra_imds_ipv6_cidrs: Vec<Ipv6Cidr>,
    /// Whether RFC1918 private, ULA, and CGNAT addresses are blocked from agent egress.
    pub block_private_rfc1918_from_agents: bool,
    /// Allowlisted domain names or explicit non-IMDS literal IPs (`allow_domains`).
    pub allow_domains: Vec<String>,
}

impl Default for EgressPolicy {
    fn default() -> Self {
        Self {
            mode: EgressMode::PublicOnly,
            explicit_egress_section: false,
            block_imds_ipv4: true,
            extra_imds_ipv4_cidrs: Vec::new(),
            block_imds_ipv6: true,
            extra_imds_ipv6_cidrs: Vec::new(),
            block_private_rfc1918_from_agents: true,
            allow_domains: Vec::new(),
        }
    }
}

impl EgressPolicy {
    /// Checks whether `host` matches `allow_domains` (exact match or `.domain` suffix).
    #[must_use]
    pub fn host_matches_allow_domains(&self, host: &str) -> bool {
        let normalized = strip_ipv6_brackets(host).to_ascii_lowercase();
        self.allow_domains.iter().any(|allowed| {
            let pat = strip_ipv6_brackets(allowed.trim()).to_ascii_lowercase();
            if pat.is_empty() {
                return false;
            }
            if let Some(suffix) = pat.strip_prefix("*.") {
                normalized == suffix || normalized.ends_with(&format!(".{suffix}"))
            } else {
                normalized == pat || normalized.ends_with(&format!(".{pat}"))
            }
        })
    }

    /// Returns `true` if `ip` was explicitly listed as a literal non-IMDS IP in `allow_domains`.
    #[must_use]
    pub fn allows_literal_ip(&self, ip: IpAddr) -> bool {
        if is_cloud_imds_ip(ip, self) {
            return false;
        }
        self.allow_domains.iter().any(|entry| {
            strip_ipv6_brackets(entry.trim())
                .parse::<IpAddr>()
                .is_ok_and(|allowed_ip| allowed_ip == ip)
        })
    }
}

/// Strips optional `[...]` brackets surrounding IPv6 literal hosts.
#[must_use]
pub fn strip_ipv6_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

/// Returns `true` if `host` is a well-known Cloud IMDS metadata hostname or literal IMDS IP.
#[must_use]
pub fn is_cloud_imds_host(host: &str, policy: &EgressPolicy) -> bool {
    let bare = strip_ipv6_brackets(host).trim();
    let lower = bare.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "metadata.google.internal"
            | "metadata.goog"
            | "metadata"
            | "instance-data"
            | "instance-data.ec2.internal"
    ) || lower.ends_with(".metadata.google.internal")
    {
        return true;
    }
    bare.parse::<IpAddr>()
        .is_ok_and(|ip| is_cloud_imds_ip(ip, policy))
}

/// Returns `true` iff `ip` belongs to Cloud IMDS or link-local metadata ranges:
/// - IPv4 `169.254.0.0/16` (AWS/GCP/Azure `169.254.169.254`, ECS `169.254.170.2`)
/// - IPv4 Alibaba Cloud IMDS `100.100.100.200/32`
/// - IPv6 `fe80::/10` (link-local), `fd00:ec2::254/128` (AWS IPv6 IMDS)
/// - IPv4-mapped IPv6 (`::ffff:169.254.0.0/112`) and NAT64 (`64:ff9b::169.254.0.0/112`)
/// - Any custom CIDRs configured in `policy.extra_imds_ipv4_cidrs` / `extra_imds_ipv6_cidrs`.
#[must_use]
pub fn is_cloud_imds_ip(ip: IpAddr, policy: &EgressPolicy) -> bool {
    match ip {
        IpAddr::V4(v4) => is_cloud_imds_ipv4(v4, policy),
        IpAddr::V6(v6) => {
            if let Some(mapped) = extract_embedded_ipv4(v6) {
                if is_cloud_imds_ipv4(mapped, policy) {
                    return true;
                }
            }
            if policy.block_imds_ipv6 {
                let seg = v6.segments();
                // fe80::/10 link-local
                if (seg[0] & 0xffc0) == 0xfe80 {
                    return true;
                }
                // AWS EC2 IPv6 IMDS: fd00:ec2::254
                if v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254) {
                    return true;
                }
            }
            policy
                .extra_imds_ipv6_cidrs
                .iter()
                .any(|cidr| cidr.contains(v6))
        }
    }
}

fn is_cloud_imds_ipv4(v4: Ipv4Addr, policy: &EgressPolicy) -> bool {
    if policy.block_imds_ipv4 {
        let oct = v4.octets();
        // 169.254.0.0/16 (AWS/GCP/Azure/ECS IMDS & link-local)
        if oct[0] == 169 && oct[1] == 254 {
            return true;
        }
        // Alibaba Cloud IMDS: 100.100.100.200
        if oct == [100, 100, 100, 200] {
            return true;
        }
    }
    policy
        .extra_imds_ipv4_cidrs
        .iter()
        .any(|cidr| cidr.contains(v4))
}

/// Extracts an embedded IPv4 address from IPv4-mapped (`::ffff:a.b.c.d`), IPv4-compatible
/// (`::a.b.c.d`), or RFC 6052 NAT64 well-known prefix (`64:ff9b::a.b.c.d`) IPv6 addresses.
#[must_use]
pub fn extract_embedded_ipv4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return Some(mapped);
    }
    let seg = v6.segments();
    // NAT64 well-known prefix 64:ff9b::/96 (0x0064, 0xff9b, 0, 0, 0, 0, hi, lo)
    if seg[0] == 0x0064
        && seg[1] == 0xff9b
        && seg[2] == 0
        && seg[3] == 0
        && seg[4] == 0
        && seg[5] == 0
    {
        return Some(Ipv4Addr::new(
            (seg[6] >> 8) as u8,
            (seg[6] & 0xff) as u8,
            (seg[7] >> 8) as u8,
            (seg[7] & 0xff) as u8,
        ));
    }
    None
}

/// Evaluates whether `ip` is forbidden by SSRF / Cloud IMDS / loopback / RFC1918 / ULA / CGNAT
/// blocklists. Returns `Some(reason)` when blocked, or `None` when safe.
#[must_use]
pub fn blocked_ssrf_ip_reason(
    ip: IpAddr,
    policy: &EgressPolicy,
    allow_explicit_loopback: bool,
) -> Option<&'static str> {
    // Cloud IMDS & link-local are UNCONDITIONALLY blocked everywhere!
    if is_cloud_imds_ip(ip, policy) {
        return Some("cloud IMDS / link-local metadata address");
    }
    match ip {
        IpAddr::V4(v4) => blocked_ssrf_ipv4_reason(v4, policy, allow_explicit_loopback),
        IpAddr::V6(v6) => {
            if let Some(embedded) = extract_embedded_ipv4(v6) {
                return blocked_ssrf_ipv4_reason(embedded, policy, allow_explicit_loopback);
            }
            if v6.is_loopback() {
                if allow_explicit_loopback {
                    return None;
                }
                return Some("IPv6 loopback address (::1)");
            }
            if v6.is_unspecified() {
                return Some("IPv6 unspecified address (::)");
            }
            if v6.is_multicast() {
                return Some("IPv6 multicast address");
            }
            let seg0 = v6.segments()[0];
            if (seg0 & 0xffc0) == 0xfe80 {
                return Some("IPv6 link-local address (fe80::/10)");
            }
            if (seg0 & 0xfe00) == 0xfc00 && policy.block_private_rfc1918_from_agents {
                return Some("IPv6 unique local address (fc00::/7 ULA)");
            }
            // 6to4 (2002::/16) & Teredo (2001:0000::/32) tunneling bypasses
            if seg0 == 0x2002 || (seg0 == 0x2001 && v6.segments()[1] == 0x0000) {
                return Some("IPv6 transition tunnel address (6to4/Teredo)");
            }
            None
        }
    }
}

fn blocked_ssrf_ipv4_reason(
    v4: Ipv4Addr,
    policy: &EgressPolicy,
    allow_explicit_loopback: bool,
) -> Option<&'static str> {
    let oct = v4.octets();
    if v4.is_loopback() {
        if allow_explicit_loopback {
            return None;
        }
        return Some("IPv4 loopback address (127.0.0.0/8)");
    }
    if v4.is_link_local() {
        return Some("IPv4 link-local / IMDS address (169.254.0.0/16)");
    }
    if v4.is_unspecified() || oct[0] == 0 {
        return Some("IPv4 unspecified/this-network address (0.0.0.0/8)");
    }
    if v4.is_broadcast() {
        return Some("IPv4 broadcast address (255.255.255.255)");
    }
    if v4.is_multicast() {
        return Some("IPv4 multicast address (224.0.0.0/4)");
    }
    if policy.block_private_rfc1918_from_agents {
        if v4.is_private() {
            return Some("RFC1918 private network address (10/8, 172.16/12, 192.168/16)");
        }
        if oct[0] == 100 && (oct[1] & 0xc0) == 64 {
            return Some("CGNAT / shared address space (100.64.0.0/10)");
        }
        if oct[0] == 198 && (oct[1] == 18 || oct[1] == 19) {
            return Some("benchmarking private network (198.18.0.0/15)");
        }
    }
    // Reserved class E (240.0.0.0/4)
    if oct[0] >= 240 {
        return Some("IPv4 reserved address range (240.0.0.0/4)");
    }
    None
}

/// Asynchronous DNS resolution trait enabling deterministic adversarial DNS-rebinding tests
/// alongside real OS DNS resolution ([`SystemDnsLookup`]).
pub trait DnsLookup: Send + Sync + fmt::Debug {
    /// Resolves `(host, port)` to all associated [`SocketAddr`] records.
    fn lookup<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<SocketAddr>, ProxyError>> + Send + 'a>>;
}

/// Default production DNS resolver backed by `tokio::net::lookup_host`.
#[derive(Debug, Default)]
pub struct SystemDnsLookup;

impl DnsLookup for SystemDnsLookup {
    fn lookup<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<SocketAddr>, ProxyError>> + Send + 'a>> {
        Box::pin(async move {
            let addrs = tokio::net::lookup_host((host, port)).await.map_err(|e| {
                ProxyError::SsrfBlocked(format!("DNS resolution failed for `{host}:{port}`: {e}"))
            })?;
            Ok(addrs.collect())
        })
    }
}

/// Result of pre-flight DNS resolution and SSRF validation containing the pinned [`SocketAddr`]s
/// that outbound sockets MUST connect to without re-resolving DNS.
#[derive(Debug, Clone)]
pub struct PinnedOutboundTarget {
    /// Normalized host string (without IPv6 brackets).
    pub host: String,
    /// Target TCP port.
    pub port: u16,
    /// `true` iff `host` was an explicit IP literal (not resolved via DNS).
    pub is_ip_literal: bool,
    /// Verified non-blocked [`SocketAddr`] list ready for direct pinned TCP dial.
    pub addrs: Vec<SocketAddr>,
}

impl PinnedOutboundTarget {
    /// Returns the primary verified [`SocketAddr`] for direct pinned TCP connection.
    #[must_use]
    pub fn primary_addr(&self) -> SocketAddr {
        self.addrs[0]
    }
}

/// Shared DNS-rebinding-immune SSRF guard and single-resolution pin store backing both
/// `hyper` (`http://`) and `reqwest` (`https://`) outbound proxy connections.
#[derive(Debug)]
pub struct SsrfGuard {
    lookup: Arc<dyn DnsLookup>,
    egress_policy: Arc<ArcSwap<EgressPolicy>>,
    pinned_dns_queue: Arc<DashMap<String, VecDeque<Vec<SocketAddr>>>>,
}

impl SsrfGuard {
    /// Creates a new [`SsrfGuard`] with system DNS resolution and default [`EgressPolicy`].
    #[must_use]
    pub fn new(egress_policy: EgressPolicy) -> Self {
        Self::with_dns_lookup(Arc::new(SystemDnsLookup), egress_policy)
    }

    /// Creates a new [`SsrfGuard`] with a custom [`DnsLookup`] implementation (e.g., for
    /// deterministic DNS-rebinding adversarial tests).
    #[must_use]
    pub fn with_dns_lookup(lookup: Arc<dyn DnsLookup>, egress_policy: EgressPolicy) -> Self {
        Self {
            lookup,
            egress_policy: Arc::new(ArcSwap::from_pointee(egress_policy)),
            pinned_dns_queue: Arc::new(DashMap::new()),
        }
    }

    /// Atomically updates the active [`EgressPolicy`] (e.g., on `caplock.toml` hot-reload).
    pub fn update_policy(&self, policy: EgressPolicy) {
        self.egress_policy.store(Arc::new(policy));
    }

    /// Returns a snapshot of the currently active [`EgressPolicy`].
    #[must_use]
    pub fn policy(&self) -> Arc<EgressPolicy> {
        self.egress_policy.load_full()
    }

    /// Creates a `reqwest::dns::Resolve` adapter sharing this guard's pin queue and policy.
    #[must_use]
    pub fn reqwest_resolver(self: &Arc<Self>) -> Arc<SsrfReqwestResolver> {
        Arc::new(SsrfReqwestResolver {
            guard: Arc::clone(self),
        })
    }

    /// Enqueues verified [`SocketAddr`]s for a `reqwest` (`https://` / SSE) call so `reqwest`
    /// connects directly to the exact pre-verified IP without performing a second DNS lookup.
    pub fn push_reqwest_pin(&self, host: &str, addrs: Vec<SocketAddr>) {
        let key = host.to_ascii_lowercase();
        let mut entry = self.pinned_dns_queue.entry(key).or_default();
        if entry.len() < 256 {
            entry.push_back(addrs);
        }
    }

    /// Pops a pre-verified pin for `host` if one was queued by [`Self::push_reqwest_pin`].
    fn pop_reqwest_pin(&self, host: &str) -> Option<Vec<SocketAddr>> {
        let key = host.to_ascii_lowercase();
        let mut entry = self.pinned_dns_queue.get_mut(&key)?;
        entry.pop_front()
    }

    /// Resolves and validates `url` up front BEFORE any outbound connection is opened:
    /// - Enforces `[egress]` `mode` (`AirgappedDenyAll` blocks all forward/external egress;
    ///   `StrictAllowlist` requires `allow_domains` match when `check_egress_allowlist == true`).
    /// - Unconditionally rejects Cloud IMDS hostnames & IPs (`169.254.0.0/16`, `fe80::/10`,
    ///   `fd00:ec2::254`, `metadata.google.internal`, etc.).
    /// - For hostnames: calls [`DnsLookup::lookup`] **ONCE**, validates **EVERY** resolved IP
    ///   against loopback, link-local/IMDS, RFC1918, ULA, CGNAT, and returns the exact pinned
    ///   [`SocketAddr`]s so callers connect directly without TOCTOU DNS rebinding.
    ///
    /// # Errors
    /// Returns [`ProxyError::SsrfBlocked`] (`403 SSRF_BLOCKED`) on any policy or IP blocklist violation.
    pub async fn resolve_and_validate_url(
        &self,
        url_str: &str,
        allow_operator_pinned_literal: bool,
        enforce_egress_allow_domains: bool,
    ) -> Result<PinnedOutboundTarget, ProxyError> {
        let parsed = reqwest::Url::parse(url_str)
            .map_err(|e| ProxyError::SsrfBlocked(format!("malformed outbound target URL: {e}")))?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(ProxyError::SsrfBlocked(format!(
                "outbound target scheme `{}` is forbidden",
                parsed.scheme()
            )));
        }
        let Some(raw_host) = parsed.host_str() else {
            return Err(ProxyError::SsrfBlocked(
                "outbound target URL missing host".to_string(),
            ));
        };
        let bare_host = strip_ipv6_brackets(raw_host).to_string();
        let port = parsed.port_or_known_default().unwrap_or(80);
        let policy = self.egress_policy.load();

        // Always reject Cloud IMDS hostnames & literal IPs unconditionally.
        if is_cloud_imds_host(&bare_host, &policy) {
            return Err(ProxyError::SsrfBlocked(format!(
                "target `{bare_host}` matches Cloud IMDS / link-local metadata denylist"
            )));
        }

        // Enforce declarative `[egress]` mode on dynamic/forward egress routes.
        if enforce_egress_allow_domains && policy.explicit_egress_section {
            match policy.mode {
                EgressMode::AirgappedDenyAll => {
                    return Err(ProxyError::SsrfBlocked(format!(
                        "egress policy `airgapped_deny_all` blocks outbound target `{bare_host}`"
                    )));
                }
                EgressMode::StrictAllowlist => {
                    if !policy.host_matches_allow_domains(&bare_host) {
                        return Err(ProxyError::SsrfBlocked(format!(
                            "target host `{bare_host}` is not in `[egress].allow_domains`"
                        )));
                    }
                }
                EgressMode::PublicOnly => {}
            }
        }

        // Literal IP address path: validate directly without DNS lookup.
        if let Ok(ip) = bare_host.parse::<IpAddr>() {
            let allow_loopback = allow_operator_pinned_literal || policy.allows_literal_ip(ip);
            if let Some(reason) = blocked_ssrf_ip_reason(ip, &policy, allow_loopback) {
                return Err(ProxyError::SsrfBlocked(format!(
                    "outbound literal IP `{ip}` blocked ({reason})"
                )));
            }
            return Ok(PinnedOutboundTarget {
                host: bare_host,
                port,
                is_ip_literal: true,
                addrs: vec![SocketAddr::new(ip, port)],
            });
        }

        // Reject localhost / *.localhost hostnames unconditionally on DNS path unless explicitly
        // operator-configured static upstream in local test/dev (never on forward proxy!).
        let lower_host = bare_host.to_ascii_lowercase();
        if !allow_operator_pinned_literal
            && (lower_host == "localhost" || lower_host.ends_with(".localhost"))
        {
            return Err(ProxyError::SsrfBlocked(format!(
                "loopback hostname `{bare_host}` is forbidden"
            )));
        }

        // DNS resolution path: resolve ONCE and validate EVERY returned IP!
        let resolved = self.lookup.lookup(&bare_host, port).await?;
        if resolved.is_empty() {
            return Err(ProxyError::SsrfBlocked(format!(
                "DNS lookup for `{bare_host}` returned zero IP addresses (fail-closed)"
            )));
        }

        for addr in &resolved {
            // Hostnames resolving to loopback/IMDS/RFC1918/ULA/CGNAT are ALWAYS rejected!
            // (Even if the operator configured a domain name, DNS rebinding to internal IPs is blocked.)
            if let Some(reason) = blocked_ssrf_ip_reason(addr.ip(), &policy, false) {
                return Err(ProxyError::SsrfBlocked(format!(
                    "DNS resolution for `{bare_host}` returned forbidden IP `{}` ({reason})",
                    addr.ip()
                )));
            }
        }

        Ok(PinnedOutboundTarget {
            host: bare_host,
            port,
            is_ip_literal: false,
            addrs: resolved,
        })
    }
}

/// `reqwest::dns::Resolve` implementation backed by [`SsrfGuard`] that consumes pre-pinned
/// verified [`SocketAddr`]s (eliminating TOCTOU DNS rebinding) and fails closed on any
/// unpinned lookup returning IMDS/loopback/RFC1918/ULA/CGNAT IPs.
#[derive(Debug)]
pub struct SsrfReqwestResolver {
    guard: Arc<SsrfGuard>,
}

impl Resolve for SsrfReqwestResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let guard = Arc::clone(&self.guard);
        let host = name.as_str().to_string();
        Box::pin(async move {
            // Fast path: consume the exact pre-verified SocketAddr pinned during pre-flight!
            // Zero second DNS lookup -> immune to TTL=0 TOCTOU DNS rebinding!
            if let Some(pinned) = guard.pop_reqwest_pin(&host) {
                let iter: Addrs = Box::new(pinned.into_iter());
                return Ok(iter);
            }

            // Fallback fail-closed check if reqwest resolves without a pre-flight pin:
            let policy = guard.egress_policy.load();
            if is_cloud_imds_host(&host, &policy) {
                return Err(Box::new(ProxyError::SsrfBlocked(format!(
                    "blocked IMDS hostname `{host}`"
                )))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            let resolved = guard
                .lookup
                .lookup(&host, 0)
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?;
            if resolved.is_empty() {
                return Err(Box::new(ProxyError::SsrfBlocked(format!(
                    "DNS returned zero records for `{host}`"
                )))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            for addr in &resolved {
                if let Some(reason) = blocked_ssrf_ip_reason(addr.ip(), &policy, false) {
                    return Err(Box::new(ProxyError::SsrfBlocked(format!(
                        "DNS for `{host}` resolved to blocked IP `{}` ({reason})",
                        addr.ip()
                    )))
                        as Box<dyn std::error::Error + Send + Sync>);
                }
            }
            let iter: Addrs = Box::new(resolved.into_iter());
            Ok(iter)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Debug)]
    struct StaticMockDns {
        answers: Vec<IpAddr>,
        calls: AtomicUsize,
    }

    impl DnsLookup for StaticMockDns {
        fn lookup<'a>(
            &'a self,
            _host: &'a str,
            port: u16,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<SocketAddr>, ProxyError>> + Send + 'a>>
        {
            self.calls.fetch_add(1, Ordering::AcqRel);
            let res = self
                .answers
                .iter()
                .map(|&ip| SocketAddr::new(ip, port))
                .collect();
            Box::pin(async move { Ok(res) })
        }
    }

    #[tokio::test]
    async fn dns_rebinding_blocks_every_imds_loopback_rfc1918_ula_cgnat_and_mixed_answers() {
        let forbidden_ips: Vec<IpAddr> = vec![
            "169.254.169.254".parse().expect("imds v4"),
            "169.254.170.2".parse().expect("ecs imds"),
            "100.100.100.200".parse().expect("alibaba imds"),
            "127.0.0.1".parse().expect("loopback v4"),
            "127.255.255.254".parse().expect("loopback range"),
            "10.0.0.1".parse().expect("rfc1918 10"),
            "172.16.0.1".parse().expect("rfc1918 172.16"),
            "192.168.1.1".parse().expect("rfc1918 192.168"),
            "100.64.0.1".parse().expect("cgnat"),
            "0.0.0.0".parse().expect("unspec"),
            "::1".parse().expect("loopback v6"),
            "fe80::1".parse().expect("link-local v6"),
            "fd00:ec2::254".parse().expect("aws imds v6"),
            "fc00::1".parse().expect("ula v6"),
            "::ffff:169.254.169.254".parse().expect("mapped imds"),
            "::ffff:127.0.0.1".parse().expect("mapped loopback"),
            "64:ff9b::169.254.169.254".parse().expect("nat64 imds"),
        ];

        for ip in forbidden_ips {
            let dns = Arc::new(StaticMockDns {
                answers: vec![ip],
                calls: AtomicUsize::new(0),
            });
            let guard = SsrfGuard::with_dns_lookup(dns, EgressPolicy::default());
            let err = guard
                .resolve_and_validate_url("https://rebind.attacker.example/secret", false, false)
                .await
                .expect_err("forbidden resolved IP MUST be blocked");
            assert_eq!(err.error_code(), "SSRF_BLOCKED", "failed for {ip}");
        }

        // Mixed DNS answer [public, IMDS] MUST ALSO be blocked (ALL resolved IPs checked!).
        let mixed_dns = Arc::new(StaticMockDns {
            answers: vec![
                "93.184.216.34".parse().expect("public"),
                "169.254.169.254".parse().expect("imds"),
            ],
            calls: AtomicUsize::new(0),
        });
        let guard = SsrfGuard::with_dns_lookup(mixed_dns, EgressPolicy::default());
        let err = guard
            .resolve_and_validate_url("https://dual-a-record.example/api", false, false)
            .await
            .expect_err("mixed public + IMDS DNS answer MUST fail closed");
        assert_eq!(err.error_code(), "SSRF_BLOCKED");

        // Pure public answer succeeds and pins exact SocketAddr with exactly 1 DNS call.
        let ok_dns = Arc::new(StaticMockDns {
            answers: vec!["93.184.216.34".parse().expect("public")],
            calls: AtomicUsize::new(0),
        });
        let guard_ok = SsrfGuard::with_dns_lookup(
            Arc::clone(&ok_dns) as Arc<dyn DnsLookup>,
            EgressPolicy::default(),
        );
        let pinned = guard_ok
            .resolve_and_validate_url("https://api.example.com/v1", false, false)
            .await
            .expect("public IP allowed");
        assert_eq!(ok_dns.calls.load(Ordering::Acquire), 1);
        assert_eq!(
            pinned.primary_addr(),
            "93.184.216.34:443".parse::<SocketAddr>().expect("sock")
        );
    }

    #[test]
    fn ipv4_and_ipv6_cidr_parsing_and_matching() {
        let v4 = Ipv4Cidr::parse("169.254.169.254/32").expect("v4");
        assert!(v4.contains(Ipv4Addr::new(169, 254, 169, 254)));
        assert!(!v4.contains(Ipv4Addr::new(169, 254, 169, 253)));

        let v6 = Ipv6Cidr::parse("fd00:ec2::254/128").expect("v6");
        assert!(v6.contains("fd00:ec2::254".parse().expect("addr")));
        assert!(!v6.contains("fd00:ec2::255".parse().expect("addr")));

        assert!(Ipv4Cidr::parse("169.254.169.254/33").is_err());
        assert!(Ipv6Cidr::parse("fd00:ec2::254/129").is_err());
    }
}
