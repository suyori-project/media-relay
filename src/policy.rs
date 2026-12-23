//! Generic SSRF, redirect, TLS, and upstream header validation for `RelayGrant`.
//!
//! Strictly provider-agnostic: contains zero hardcoded provider names, plugin IDs,
//! or CDN domain allowlists.

mod network;

pub use network::{UpstreamClients, ValidatedDnsResolver, build_tls_client_config, is_ip_allowed};

use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

use http::{HeaderMap, HeaderName, HeaderValue};
use suyori_contracts::suyori::relay::v1::{
    RelayDestinationPolicy, RelayGrant, RelayGrantKind, RelayGrantLimits,
};
use time::OffsetDateTime;
use url::{Host, Url};

use crate::ticket::TicketKind;
use network::is_local_domain_name;

/// Hard upper bound on HTTP redirect hops regardless of policy configuration.
pub const HARD_MAX_REDIRECTS: u32 = 10;

/// Policy or grant validation error (never contains sensitive header values or URLs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyError {
    /// Upstream URL is malformed, uses a disallowed scheme, or includes credentials/fragments.
    InvalidUrl,
    /// Upstream destination requires HTTPS per `require_tls`.
    TlsRequired,
    /// Resolved or literal IP address is disallowed by network policy.
    DisallowedAddress,
    /// Redirect exceeded `max_redirects`, had invalid `Location`, or violated cross-host rules.
    DisallowedRedirect,
    /// Grant metadata, kind, expiry, or upstream headers failed validation.
    InvalidGrant,
}

/// Sanitized destination safeguards extracted from `RelayDestinationPolicy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DestinationPolicy {
    /// Permit private/loopback/RFC1918/ULA addresses (link-local/metadata remain blocked).
    pub allow_private_networks: bool,
    /// Maximum HTTP 3xx redirects permitted (clamped to [`HARD_MAX_REDIRECTS`]).
    pub max_redirects: u32,
    /// Permit redirects to a different host/origin (upstream headers are still stripped).
    pub allow_cross_host_redirects: bool,
    /// Require HTTPS on the initial upstream target and every redirect hop.
    pub require_tls: bool,
    /// Optional per-grant upstream connect/header timeout override.
    pub upstream_timeout: Option<Duration>,
}

impl From<Option<RelayDestinationPolicy>> for DestinationPolicy {
    fn from(value: Option<RelayDestinationPolicy>) -> Self {
        let raw = value.unwrap_or_default();
        Self {
            allow_private_networks: raw.allow_private_networks,
            max_redirects: raw.max_redirects.min(HARD_MAX_REDIRECTS),
            allow_cross_host_redirects: raw.allow_cross_host_redirects,
            require_tls: raw.require_tls,
            upstream_timeout: (raw.upstream_timeout_ms > 0)
                .then(|| Duration::from_millis(u64::from(raw.upstream_timeout_ms))),
        }
    }
}

/// Resource bounds extracted from `RelayGrantLimits`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrantLimits {
    /// Maximum concurrent in-flight HTTP transfers for this grant (`0` uses relay default).
    pub max_concurrent_streams: u32,
    /// Optional cap on total response bytes served for a single HTTP request.
    pub max_response_bytes: Option<u64>,
    /// Optional per-stream bandwidth cap in bytes per second.
    pub max_bytes_per_second: Option<u64>,
}

impl From<Option<RelayGrantLimits>> for GrantLimits {
    fn from(value: Option<RelayGrantLimits>) -> Self {
        let raw = value.unwrap_or_default();
        Self {
            max_concurrent_streams: raw.max_concurrent_streams,
            max_response_bytes: raw.max_response_bytes,
            max_bytes_per_second: raw.max_bytes_per_second.filter(|&bps| bps > 0),
        }
    }
}

/// Validated, cacheable transport grant whose sensitive upstream fields are redacted in `Debug`.
#[derive(Clone)]
pub struct ValidatedGrant {
    /// Stable opaque grant identifier.
    pub grant_id: String,
    /// Owning playback or transform session identifier.
    pub session_id: String,
    /// Endpoint scope (`stream` or `asset`).
    pub kind: TicketKind,
    /// Monotonically increasing renewal revision.
    pub revision: u64,
    /// Parsed upstream URL (never exposed to clients or logs).
    pub upstream_url: Url,
    /// Sanitized upstream headers attached ONLY on the initial origin (marked sensitive).
    pub upstream_headers: HeaderMap,
    /// Optional fallback `Content-Type`.
    pub content_type: Option<HeaderValue>,
    /// Optional expected total content length in bytes.
    pub content_length: Option<u64>,
    /// Whether upstream supports HTTP byte-range requests.
    pub supports_byte_range: bool,
    /// Hard expiry instant in UTC.
    pub expires_at: OffsetDateTime,
    /// Whether `RenewRelayGrant` may refresh this grant on expiry or upstream 401/403/410.
    pub renewable: bool,
    /// Per-grant concurrency, byte, and bandwidth bounds.
    pub limits: GrantLimits,
    /// Generic SSRF, TLS, timeout, and redirect safeguards.
    pub destination_policy: DestinationPolicy,
}

impl fmt::Debug for ValidatedGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidatedGrant")
            .field("grant_id", &self.grant_id)
            .field("session_id", &self.session_id)
            .field("kind", &self.kind)
            .field("revision", &self.revision)
            .field("upstream_url", &"[REDACTED]")
            .field("upstream_headers_count", &self.upstream_headers.len())
            .field("supports_byte_range", &self.supports_byte_range)
            .field("expires_at", &self.expires_at)
            .field("renewable", &self.renewable)
            .field("limits", &self.limits)
            .field("destination_policy", &self.destination_policy)
            .finish()
    }
}

impl ValidatedGrant {
    /// Validate a protobuf `RelayGrant` against its expected endpoint kind and destination policy.
    pub fn from_proto(
        raw: RelayGrant,
        expected_kind: TicketKind,
        expected_grant_id: &str,
        expected_session_id: &str,
    ) -> Result<Self, PolicyError> {
        if raw.grant_id.is_empty()
            || raw.session_id.is_empty()
            || raw.grant_id != expected_grant_id
            || raw.session_id != expected_session_id
        {
            return Err(PolicyError::InvalidGrant);
        }
        let kind_proto = raw
            .kind
            .as_known()
            .unwrap_or(RelayGrantKind::RELAY_GRANT_KIND_UNSPECIFIED);
        let kind = TicketKind::from_proto(kind_proto).ok_or(PolicyError::InvalidGrant)?;
        if kind != expected_kind {
            return Err(PolicyError::InvalidGrant);
        }
        let ts = raw
            .expires_at
            .into_option()
            .ok_or(PolicyError::InvalidGrant)?;
        let expires_at = proto_timestamp_to_utc(ts.seconds, ts.nanos)?;

        let destination_policy = DestinationPolicy::from(raw.destination_policy.into_option());
        let upstream_url = validate_hop_url(&raw.upstream_url, destination_policy)?;
        let upstream_headers = validate_upstream_headers(&raw.upstream_headers)?;

        let content_type = match raw.content_type {
            Some(ct) if !ct.trim().is_empty() => {
                let trimmed = ct.trim();
                if trimmed.chars().any(char::is_control) {
                    return Err(PolicyError::InvalidGrant);
                }
                Some(HeaderValue::from_str(trimmed).map_err(|_| PolicyError::InvalidGrant)?)
            }
            _ => None,
        };

        Ok(Self {
            grant_id: raw.grant_id,
            session_id: raw.session_id,
            kind,
            revision: raw.revision,
            upstream_url,
            upstream_headers,
            content_type,
            content_length: raw.content_length,
            supports_byte_range: raw.supports_byte_range,
            expires_at,
            renewable: raw.renewable,
            limits: GrantLimits::from(raw.limits.into_option()),
            destination_policy,
        })
    }
}

/// Convert protobuf `(seconds, nanos)` into UTC `OffsetDateTime` without panicking.
pub fn proto_timestamp_to_utc(seconds: i64, nanos: i32) -> Result<OffsetDateTime, PolicyError> {
    if !(0..1_000_000_000).contains(&nanos) {
        return Err(PolicyError::InvalidGrant);
    }
    let total_nanos = i128::from(seconds)
        .checked_mul(1_000_000_000)
        .and_then(|s| s.checked_add(i128::from(nanos)))
        .ok_or(PolicyError::InvalidGrant)?;
    OffsetDateTime::from_unix_timestamp_nanos(total_nanos).map_err(|_| PolicyError::InvalidGrant)
}

/// Validate a single upstream target or redirect hop URL against `DestinationPolicy`.
pub fn validate_hop_url(raw: &str, policy: DestinationPolicy) -> Result<Url, PolicyError> {
    if raw.is_empty() || raw.len() > 8192 || raw.chars().any(char::is_control) {
        return Err(PolicyError::InvalidUrl);
    }
    let url = Url::parse(raw).map_err(|_| PolicyError::InvalidUrl)?;
    match url.scheme() {
        "https" => {}
        "http" if !policy.require_tls => {}
        "http" => return Err(PolicyError::TlsRequired),
        _ => return Err(PolicyError::InvalidUrl),
    }
    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        return Err(PolicyError::InvalidUrl);
    }
    match url.host() {
        Some(Host::Ipv4(ip)) => {
            if !is_ip_allowed(IpAddr::V4(ip), policy.allow_private_networks) {
                return Err(PolicyError::DisallowedAddress);
            }
        }
        Some(Host::Ipv6(ip)) => {
            if !is_ip_allowed(IpAddr::V6(ip), policy.allow_private_networks) {
                return Err(PolicyError::DisallowedAddress);
            }
        }
        Some(Host::Domain(domain)) => {
            if domain.is_empty() {
                return Err(PolicyError::InvalidUrl);
            }
            if !policy.allow_private_networks && is_local_domain_name(domain) {
                return Err(PolicyError::DisallowedAddress);
            }
        }
        None => return Err(PolicyError::InvalidUrl),
    }
    Ok(url)
}

/// Resolve and validate an HTTP `Location` redirect header against the grant's destination policy.
pub fn validate_redirect_target(
    initial_url: &Url,
    current_url: &Url,
    location: &str,
    policy: DestinationPolicy,
) -> Result<(Url, bool), PolicyError> {
    if location.is_empty() || location.len() > 8192 || location.chars().any(char::is_control) {
        return Err(PolicyError::DisallowedRedirect);
    }
    let next = current_url
        .join(location)
        .map_err(|_| PolicyError::DisallowedRedirect)?;
    let validated = validate_hop_url(next.as_str(), policy)?;
    let same_origin = same_http_origin(initial_url, &validated);
    if !same_origin && !policy.allow_cross_host_redirects {
        return Err(PolicyError::DisallowedRedirect);
    }
    Ok((validated, same_origin))
}

/// Compare two HTTP(S) URLs for exact origin equality (`scheme`, `host`, `port_or_known_default`).
pub fn same_http_origin(a: &Url, b: &Url) -> bool {
    a.scheme() == b.scheme()
        && a.host_str()
            .zip(b.host_str())
            .is_some_and(|(ha, hb)| ha.eq_ignore_ascii_case(hb))
        && a.port_or_known_default() == b.port_or_known_default()
}

fn validate_upstream_headers<S: std::hash::BuildHasher>(
    raw: &std::collections::HashMap<String, String, S>,
) -> Result<HeaderMap, PolicyError> {
    if raw.len() > 64 {
        return Err(PolicyError::InvalidGrant);
    }
    let mut headers = HeaderMap::new();
    for (name, value) in raw {
        let key = HeaderName::try_from(name.as_str()).map_err(|_| PolicyError::InvalidGrant)?;
        if is_forbidden_upstream_header(key.as_str()) || headers.contains_key(&key) {
            return Err(PolicyError::InvalidGrant);
        }
        let mut val =
            HeaderValue::try_from(value.as_str()).map_err(|_| PolicyError::InvalidGrant)?;
        val.set_sensitive(true);
        headers.insert(key, val);
    }
    Ok(headers)
}

fn is_forbidden_upstream_header(lower_name: &str) -> bool {
    matches!(
        lower_name,
        "host"
            | "connection"
            | "keep-alive"
            | "proxy-connection"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "content-length"
            | "expect"
            | "range"
            | "if-range"
            | "accept-encoding"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_policy_blocks_metadata_unconditionally_and_private_by_default() {
        let metadata_v4: IpAddr = "169.254.169.254".parse().expect("ip");
        let metadata_v6: IpAddr = "fd00:ec2::254".parse().expect("ip");
        let link_local_v6: IpAddr = "fe80::1".parse().expect("ip");
        let mapped_loopback: IpAddr = "::ffff:127.0.0.1".parse().expect("ip");
        let mapped_metadata: IpAddr = "::ffff:169.254.169.254".parse().expect("ip");
        let nat64_private: IpAddr = "64:ff9b::10.0.0.1".parse().expect("ip");
        let loopback_v4: IpAddr = "127.0.0.1".parse().expect("ip");
        let rfc1918: IpAddr = "10.24.0.5".parse().expect("ip");
        let public_v4: IpAddr = "93.184.216.34".parse().expect("ip");

        for always_blocked in [metadata_v4, metadata_v6, link_local_v6, mapped_metadata] {
            assert!(!is_ip_allowed(always_blocked, false));
            assert!(!is_ip_allowed(always_blocked, true));
        }

        for private in [loopback_v4, rfc1918, mapped_loopback, nat64_private] {
            assert!(!is_ip_allowed(private, false));
            assert!(is_ip_allowed(private, true));
        }

        assert!(is_ip_allowed(public_v4, false));
        assert!(is_ip_allowed(public_v4, true));
    }

    #[test]
    fn redirect_validation_enforces_tls_and_cross_host() {
        let initial = Url::parse("https://origin-a.example/video.mkv").expect("url");
        let strict = DestinationPolicy {
            allow_private_networks: false,
            max_redirects: 2,
            allow_cross_host_redirects: false,
            require_tls: true,
            upstream_timeout: None,
        };
        assert_eq!(
            validate_redirect_target(&initial, &initial, "http://origin-a.example/v2", strict),
            Err(PolicyError::TlsRequired)
        );
        assert_eq!(
            validate_redirect_target(&initial, &initial, "https://origin-b.example/v2", strict),
            Err(PolicyError::DisallowedRedirect)
        );
        let (same, same_origin) =
            validate_redirect_target(&initial, &initial, "/part2.mkv", strict).expect("same host");
        assert!(same_origin);
        assert_eq!(same.as_str(), "https://origin-a.example/part2.mkv");

        let cross_allowed = DestinationPolicy {
            allow_cross_host_redirects: true,
            ..strict
        };
        let (cross, is_same) =
            validate_redirect_target(&initial, &initial, "https://edge.example/v2", cross_allowed)
                .expect("cross host allowed");
        assert!(!is_same);
        assert_eq!(cross.as_str(), "https://edge.example/v2");
    }
}
