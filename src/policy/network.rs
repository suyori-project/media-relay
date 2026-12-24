//! IP/CIDR filtering, DNS-rebinding-safe resolver, and post-quantum TLS upstream clients.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::redirect::Policy as RedirectPolicy;
use rustls::ClientConfig as RustlsClientConfig;

use crate::policy::DestinationPolicy;

/// Determine whether a resolved or literal IP address is permitted under `allow_private_networks`.
///
/// Link-local/metadata (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`), unspecified,
/// multicast, broadcast, and Teredo ranges are blocked unconditionally.
pub fn is_ip_allowed(ip: IpAddr, allow_private_networks: bool) -> bool {
    if is_unconditionally_blocked_ip(ip) {
        return false;
    }
    if !allow_private_networks && is_private_or_local_ip(ip) {
        return false;
    }
    true
}

/// Detect local-only hostnames that should be rejected when `allow_private_networks` is false.
pub(crate) fn is_local_domain_name(domain: &str) -> bool {
    let lower = domain.trim_end_matches('.').to_ascii_lowercase();
    lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
}

fn is_unconditionally_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_unconditionally_blocked_v4(v4),
        IpAddr::V6(v6) => is_unconditionally_blocked_v6(v6),
    }
}

fn is_unconditionally_blocked_v4(v4: Ipv4Addr) -> bool {
    let [a, b, _, _] = v4.octets();
    a == 0 || (a == 169 && b == 254) || a >= 224
}

fn is_unconditionally_blocked_v6(v6: Ipv6Addr) -> bool {
    if v6.is_unspecified() || v6.is_multicast() {
        return true;
    }
    let s = v6.segments();
    if (s[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    if v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254) {
        return true;
    }
    if s[0] == 0x2001 && s[1] == 0x0000 {
        return true;
    }
    if let Some(embedded) = extract_embedded_v4(v6) {
        return is_unconditionally_blocked_v4(embedded);
    }
    false
}

fn is_private_or_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_or_local_v4(v4),
        IpAddr::V6(v6) => is_private_or_local_v6(v6),
    }
}

fn is_private_or_local_v4(v4: Ipv4Addr) -> bool {
    let [a, b, c, _] = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || (a == 100 && (64..=127).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 0 && c == 2)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
}

fn is_private_or_local_v6(v6: Ipv6Addr) -> bool {
    if v6.is_loopback() {
        return true;
    }
    let s = v6.segments();
    if (s[0] & 0xfe00) == 0xfc00 || (s[0] == 0x2001 && s[1] == 0x0db8) {
        return true;
    }
    if let Some(embedded) = extract_embedded_v4(v6) {
        return is_private_or_local_v4(embedded);
    }
    false
}

fn extract_embedded_v4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return Some(v4);
    }
    let s = v6.segments();
    if s[0] == 0x0064 && s[1] == 0xff9b && s[2..6] == [0; 4] {
        return Some(Ipv4Addr::new(
            (s[6] >> 8) as u8,
            (s[6] & 0xff) as u8,
            (s[7] >> 8) as u8,
            (s[7] & 0xff) as u8,
        ));
    }
    if s[0] == 0x2002 {
        return Some(Ipv4Addr::new(
            (s[1] >> 8) as u8,
            (s[1] & 0xff) as u8,
            (s[2] >> 8) as u8,
            (s[2] & 0xff) as u8,
        ));
    }
    if s[0..6] == [0; 6] && !v6.is_unspecified() && !v6.is_loopback() {
        return Some(Ipv4Addr::new(
            (s[6] >> 8) as u8,
            (s[6] & 0xff) as u8,
            (s[7] >> 8) as u8,
            (s[7] & 0xff) as u8,
        ));
    }
    None
}

/// DNS resolver hook enforced directly inside `reqwest` to eliminate DNS-rebinding TOCTOU gaps.
#[derive(Debug, Clone, Copy)]
pub struct ValidatedDnsResolver {
    allow_private_networks: bool,
}

impl ValidatedDnsResolver {
    /// Create a DNS resolver enforcing the given private-network policy.
    pub const fn new(allow_private_networks: bool) -> Self {
        Self {
            allow_private_networks,
        }
    }
}

impl Resolve for ValidatedDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let allow_private = self.allow_private_networks;
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|err| Box::new(err) as Box<dyn std::error::Error + Send + Sync>)?
                .collect();
            if resolved.is_empty() {
                return Err(Box::new(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "destination resolved to no addresses",
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            for addr in &resolved {
                if !is_ip_allowed(addr.ip(), allow_private) {
                    return Err(Box::new(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "destination address blocked by destination policy",
                    ))
                        as Box<dyn std::error::Error + Send + Sync>);
                }
            }
            let addrs: Addrs = Box::new(resolved.into_iter());
            Ok(addrs)
        })
    }
}

/// Build a post-quantum-capable `rustls::ClientConfig` backed by `aws-lc-rs` and Mozilla WebPKI roots.
pub fn build_tls_client_config() -> Result<Arc<RustlsClientConfig>, String> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = RustlsClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| format!("failed to configure TLS versions: {err}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// Pair of pooled upstream HTTP clients enforcing public-only vs private-allowed DNS resolution.
#[derive(Clone)]
pub struct UpstreamClients {
    public_only: reqwest::Client,
    allow_private: reqwest::Client,
    read_timeout: Duration,
}

impl UpstreamClients {
    /// Construct pooled upstream clients with manual redirects and DNS-level SSRF enforcement.
    ///
    /// `read_timeout` is enforced per idle body chunk in `RelayBodyStream` rather than via
    /// `reqwest::ClientBuilder::read_timeout`, which would otherwise silently cap per-grant
    /// `upstream_timeout_ms` while waiting for response headers.
    pub fn try_new(read_timeout: Duration) -> Result<Self, String> {
        let tls = build_tls_client_config()?;
        let public_only = build_single_client(&tls, false)?;
        let allow_private = build_single_client(&tls, true)?;
        Ok(Self {
            public_only,
            allow_private,
            read_timeout,
        })
    }

    /// Select the client matching `policy.allow_private_networks`.
    pub fn for_policy(&self, policy: DestinationPolicy) -> &reqwest::Client {
        if policy.allow_private_networks {
            &self.allow_private
        } else {
            &self.public_only
        }
    }

    /// Idle read timeout enforced while streaming upstream body chunks.
    pub const fn read_timeout(&self) -> Duration {
        self.read_timeout
    }
}

fn build_single_client(
    tls: &Arc<RustlsClientConfig>,
    allow_private: bool,
) -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .use_preconfigured_tls((**tls).clone())
        .dns_resolver(Arc::new(ValidatedDnsResolver::new(allow_private)))
        .no_proxy()
        .redirect(RedirectPolicy::none())
        .pool_idle_timeout(Duration::from_secs(60))
        .tcp_nodelay(true)
        .build()
        .map_err(|err| format!("failed to build upstream HTTP client: {err}"))
}
