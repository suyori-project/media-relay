//! Upstream HTTP fetch loop with policy-validated manual redirects and cross-origin
//! header stripping, plus re-exported prefix-scoped HLS subpath confinement helpers.

use std::io;

use http::header::{ACCEPT_ENCODING, LOCATION};
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use tracing::warn;
use url::Url;

use crate::cache::StreamPermit;
use crate::error::RelayHttpError;
use crate::metrics::MetricsRegistry;
use crate::policy::{PolicyError, ValidatedGrant, validate_redirect_target};
use crate::stream::StreamContext;
use crate::stream::headers::extract_safe_client_headers;

pub(crate) use crate::stream::hls::{resolve_hls_subpath, validate_hls_filename};

/// Result of fetching the upstream target across allowed redirect hops.
pub(crate) enum FetchOutcome {
    /// Relayable or terminal upstream HTTP response.
    Response(reqwest::Response),
    /// Upstream returned `401`, `403`, or `410`, eligible for single transparent grant renewal.
    UpstreamRejected(u16),
}

/// Fetch `target_url` under `grant`, manually validating every redirect hop and stripping
/// upstream credentials/headers on cross-origin redirects.
pub(crate) async fn fetch_upstream_with_redirects(
    ctx: &StreamContext,
    grant: &ValidatedGrant,
    target_url: &Url,
    method: &Method,
    client_headers: &HeaderMap,
    permit: &StreamPermit,
) -> Result<FetchOutcome, RelayHttpError> {
    let client = ctx.upstream.for_policy(grant.destination_policy);
    let timeout = grant
        .destination_policy
        .upstream_timeout
        .unwrap_or(ctx.default_upstream_timeout);
    let forward_headers = extract_safe_client_headers(client_headers, grant.supports_byte_range);

    let mut current_url: Url = target_url.clone();
    let mut attach_origin_headers = true;
    let mut redirects_followed: u32 = 0;

    loop {
        if permit.cancel_token().is_cancelled() {
            return Err(RelayHttpError::Gone);
        }

        let mut req = client.request(method.clone(), current_url.clone());
        if attach_origin_headers && !grant.upstream_headers.is_empty() {
            req = req.headers(grant.upstream_headers.clone());
        }
        for (name, value) in &forward_headers {
            req = req.header(name, value);
        }
        req = req.header(ACCEPT_ENCODING, HeaderValue::from_static("identity"));

        let send_res = tokio::select! {
            biased;
            _ = permit.cancel_token().cancelled() => return Err(RelayHttpError::Gone),
            res = tokio::time::timeout(timeout, req.send()) => res,
        };

        let response = match send_res {
            Ok(Ok(resp)) => resp,
            Ok(Err(err)) => {
                if err.is_timeout() {
                    ctx.metrics.record_upstream_error("timeout");
                    return Err(RelayHttpError::GatewayTimeout);
                }
                if is_policy_connect_error(&err) {
                    ctx.metrics.policy_blocks.inc();
                    ctx.metrics.record_upstream_error("policy");
                } else {
                    ctx.metrics.record_upstream_error("connect");
                }
                warn!(
                    grant_id = %grant.grant_id,
                    "upstream fetch failed (details redacted)"
                );
                return Err(RelayHttpError::BadGateway);
            }
            Err(_) => {
                ctx.metrics.record_upstream_error("timeout");
                return Err(RelayHttpError::GatewayTimeout);
            }
        };

        let status = response.status();
        if matches!(
            status,
            StatusCode::MOVED_PERMANENTLY
                | StatusCode::FOUND
                | StatusCode::SEE_OTHER
                | StatusCode::TEMPORARY_REDIRECT
                | StatusCode::PERMANENT_REDIRECT
        ) {
            if redirects_followed >= grant.destination_policy.max_redirects {
                ctx.metrics.policy_blocks.inc();
                ctx.metrics.record_upstream_error("redirect");
                return Err(RelayHttpError::BadGateway);
            }
            let location = response
                .headers()
                .get(LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| {
                    ctx.metrics.record_upstream_error("redirect");
                    RelayHttpError::BadGateway
                })?;
            let (next_url, same_origin) = validate_redirect_target(
                &grant.upstream_url,
                &current_url,
                location,
                grant.destination_policy,
            )
            .map_err(|err| {
                record_policy_error(&ctx.metrics, err);
                RelayHttpError::BadGateway
            })?;
            current_url = next_url;
            // Never forward upstream credentials/headers across distinct origins.
            attach_origin_headers = same_origin;
            redirects_followed += 1;
            continue;
        }

        if matches!(
            status,
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::GONE
        ) {
            return Ok(FetchOutcome::UpstreamRejected(status.as_u16()));
        }

        return Ok(FetchOutcome::Response(response));
    }
}

/// Record destination/redirect policy failures in Prometheus metrics.
pub(crate) fn record_policy_error(metrics: &MetricsRegistry, err: PolicyError) {
    match err {
        PolicyError::DisallowedAddress
        | PolicyError::TlsRequired
        | PolicyError::DisallowedRedirect => {
            metrics.policy_blocks.inc();
            metrics.record_upstream_error("policy");
        }
        PolicyError::InvalidUrl | PolicyError::InvalidGrant => {
            metrics.record_upstream_error("policy");
        }
    }
}

fn is_policy_connect_error(err: &reqwest::Error) -> bool {
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(source) = current {
        if let Some(io_err) = source.downcast_ref::<io::Error>()
            && io_err.kind() == io::ErrorKind::PermissionDenied
        {
            return true;
        }
        current = source.source();
    }
    false
}
