//! HTTP `/media/` request orchestration: ticket verification, LRU cache lookup,
//! single-flight grant resolution/renewal, HLS subpath confinement, and streaming dispatch.

mod body;
mod grant;
mod headers;
mod hls;
mod upstream;

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::response::Response;
use http::{HeaderMap, Method, StatusCode};
use suyori_contracts::suyori::relay::v1::RelayRenewalReason;
use url::Url;

use crate::cache::{GrantStore, PermitError};
use crate::control::RelayControlClient;
use crate::error::RelayHttpError;
use crate::metrics::{MetricsRegistry, RequestOutcome};
use crate::policy::{UpstreamClients, ValidatedGrant};
use crate::revocation::RevocationState;
use crate::ticket::{TicketKind, TicketSigner};

use body::RelayBodyStream;
use grant::{renew_grant_single_flight, resolve_or_cache_grant};
use headers::{
    ResponseResourceKind, build_retryable_503_response, cors_preflight_response, match_cors_origin,
    populate_response_headers,
};
use upstream::{
    FetchOutcome, fetch_upstream_with_redirects, resolve_hls_subpath, validate_hls_filename,
};

/// Shared runtime dependencies used to execute `/media/` streaming requests.
#[derive(Clone)]
pub struct StreamContext {
    /// Local ticket HMAC verifier.
    pub signer: Arc<TicketSigner>,
    /// ConnectRPC client for Core's `RelayControlService`.
    pub control: RelayControlClient,
    /// Bounded LRU grant cache and concurrency/revocation store.
    pub store: Arc<GrantStore>,
    /// Live `WatchRevocations` freshness tracker.
    pub revocation: Arc<RevocationState>,
    /// Pooled DNS-validated upstream HTTP clients.
    pub upstream: UpstreamClients,
    /// Prometheus/OpenMetrics registry.
    pub metrics: MetricsRegistry,
    /// Default upstream connect/response-header timeout.
    pub default_upstream_timeout: Duration,
    /// Optional relay-wide per-stream bandwidth ceiling in bytes/sec.
    pub default_max_bytes_per_second: Option<u64>,
    /// Configured CORS allowed origins (empty keeps strict same-origin posture).
    pub cors_allow_origins: Arc<Vec<String>>,
}

/// Handle a `/media/streams/{ticket}` or `/media/assets/{ticket}` HTTP request.
pub async fn handle_media_request(
    ctx: &StreamContext,
    expected_kind: TicketKind,
    raw_ticket: &str,
    method: Method,
    request_headers: &HeaderMap,
) -> Result<Response, RelayHttpError> {
    handle_media_request_inner(
        ctx,
        expected_kind,
        raw_ticket,
        None,
        method,
        request_headers,
    )
    .await
}

/// Handle a prefix-scoped HLS `/media/streams/{ticket}/{filename}` HTTP request.
pub async fn handle_stream_subpath_request(
    ctx: &StreamContext,
    raw_ticket: &str,
    subpath: &str,
    method: Method,
    request_headers: &HeaderMap,
) -> Result<Response, RelayHttpError> {
    handle_media_request_inner(
        ctx,
        TicketKind::Stream,
        raw_ticket,
        Some(subpath),
        method,
        request_headers,
    )
    .await
}

async fn handle_media_request_inner(
    ctx: &StreamContext,
    expected_kind: TicketKind,
    raw_ticket: &str,
    subpath: Option<&str>,
    method: Method,
    request_headers: &HeaderMap,
) -> Result<Response, RelayHttpError> {
    let kind_label = expected_kind.as_label();
    let matched_cors_origin = match_cors_origin(request_headers, &ctx.cors_allow_origins);

    if method == Method::OPTIONS {
        if let Some(origin) = matched_cors_origin {
            return Ok(cors_preflight_response(&origin));
        }
        ctx.metrics
            .record_request(kind_label, RequestOutcome::Rejected);
        return Err(RelayHttpError::MethodNotAllowed);
    }

    if method != Method::GET && method != Method::HEAD {
        ctx.metrics
            .record_request(kind_label, RequestOutcome::Rejected);
        return Err(RelayHttpError::MethodNotAllowed);
    }

    if !ctx.revocation.is_fresh() {
        ctx.metrics
            .record_request(kind_label, RequestOutcome::Error);
        return Err(RelayHttpError::ServiceUnavailable);
    }

    let claims = match ctx.signer.verify(raw_ticket, expected_kind) {
        Ok(claims) => claims,
        Err(err) => {
            ctx.metrics
                .record_request(kind_label, RequestOutcome::Rejected);
            return Err(RelayHttpError::from(err));
        }
    };

    if ctx.store.is_revoked(&claims.gid, &claims.sid) {
        ctx.metrics
            .record_request(kind_label, RequestOutcome::Revoked);
        return Err(RelayHttpError::Gone);
    }

    if let Some(filename) = subpath
        && let Err(err) = validate_hls_filename(filename)
    {
        record_error_outcome(&ctx.metrics, kind_label, err);
        return Err(err);
    }

    let (mut grant, mut already_renewed) =
        match resolve_or_cache_grant(ctx, raw_ticket, &claims).await {
            Ok(res) => res,
            Err(err) => {
                record_error_outcome(&ctx.metrics, kind_label, err);
                return Err(err);
            }
        };

    let (mut target_url, mut resource_kind) = match resolve_request_target(&grant, subpath) {
        Ok(resolved) => resolved,
        Err(err) => {
            record_error_outcome(&ctx.metrics, kind_label, err);
            return Err(err);
        }
    };

    let permit = match ctx.store.acquire_stream_permit(&grant) {
        Ok(permit) => permit,
        Err(PermitError::Revoked) => {
            ctx.metrics
                .record_request(kind_label, RequestOutcome::Revoked);
            return Err(RelayHttpError::Gone);
        }
        Err(PermitError::ConcurrencyExceeded) => {
            ctx.metrics
                .record_request(kind_label, RequestOutcome::Rejected);
            return Err(RelayHttpError::TooManyRequests);
        }
    };

    let upstream_response = loop {
        match fetch_upstream_with_redirects(
            ctx,
            &grant,
            &target_url,
            &method,
            request_headers,
            &permit,
        )
        .await
        {
            Ok(FetchOutcome::Response(resp)) => break resp,
            Ok(FetchOutcome::UpstreamRejected(status_code)) => {
                if !already_renewed && grant.renewable {
                    already_renewed = true;
                    match renew_grant_single_flight(
                        ctx,
                        raw_ticket,
                        &claims,
                        &grant,
                        RelayRenewalReason::RELAY_RENEWAL_REASON_UPSTREAM_REJECTED,
                        Some(u32::from(status_code)),
                    )
                    .await
                    {
                        Ok(renewed) => {
                            grant = renewed;
                            match resolve_request_target(&grant, subpath) {
                                Ok((next_url, next_kind)) => {
                                    target_url = next_url;
                                    resource_kind = next_kind;
                                    continue;
                                }
                                Err(err) => {
                                    record_error_outcome(&ctx.metrics, kind_label, err);
                                    return Err(err);
                                }
                            }
                        }
                        Err(err) => {
                            record_error_outcome(&ctx.metrics, kind_label, err);
                            return Err(err);
                        }
                    }
                }
                ctx.metrics.record_upstream_error("status");
                ctx.metrics
                    .record_request(kind_label, RequestOutcome::Error);
                return Err(RelayHttpError::BadGateway);
            }
            Err(err) => {
                record_error_outcome(&ctx.metrics, kind_label, err);
                return Err(err);
            }
        }
    };

    if permit.cancel_token().is_cancelled() {
        ctx.metrics
            .record_request(kind_label, RequestOutcome::Revoked);
        return Err(RelayHttpError::Gone);
    }

    let status = upstream_response.status();
    if !is_relayable_status(status) {
        ctx.metrics.record_upstream_error("status");
        ctx.metrics
            .record_request(kind_label, RequestOutcome::Error);
        return Err(RelayHttpError::BadGateway);
    }

    if let Some(retryable_status) = retryable_upstream_status_label(status) {
        let response = build_retryable_503_response(
            upstream_response.headers(),
            matched_cors_origin.as_deref(),
        );
        drop(upstream_response);
        drop(permit);
        ctx.metrics.record_upstream_retryable(retryable_status);
        ctx.metrics
            .record_request(kind_label, RequestOutcome::Retryable);
        return Ok(response);
    }

    if let Some(max_bytes) = grant.limits.max_response_bytes
        && let Some(declared_len) = upstream_response.content_length()
        && declared_len > max_bytes
    {
        ctx.metrics.record_upstream_error("policy");
        ctx.metrics
            .record_request(kind_label, RequestOutcome::Error);
        return Err(RelayHttpError::BadGateway);
    }

    let mut builder = Response::builder().status(status);
    let headers = builder.headers_mut().ok_or(RelayHttpError::BadGateway)?;
    populate_response_headers(
        headers,
        upstream_response.headers(),
        &grant,
        status,
        &method,
        matched_cors_origin.as_deref(),
        resource_kind,
    );

    let response = if method == Method::HEAD
        || status == StatusCode::NO_CONTENT
        || status == StatusCode::NOT_MODIFIED
    {
        drop(upstream_response);
        drop(permit);
        builder
            .body(Body::empty())
            .map_err(|_| RelayHttpError::BadGateway)?
    } else {
        let rate_limit = effective_rate_limit(
            grant.limits.max_bytes_per_second,
            ctx.default_max_bytes_per_second,
        );
        let body_stream = RelayBodyStream::new(
            upstream_response.bytes_stream(),
            permit,
            ctx.metrics.clone(),
            grant.limits.max_response_bytes,
            rate_limit,
            ctx.upstream.read_timeout(),
        );
        builder
            .body(Body::from_stream(body_stream))
            .map_err(|_| RelayHttpError::BadGateway)?
    };

    ctx.metrics.record_request(kind_label, RequestOutcome::Ok);
    Ok(response)
}

fn resolve_request_target(
    grant: &ValidatedGrant,
    subpath: Option<&str>,
) -> Result<(Url, ResponseResourceKind), RelayHttpError> {
    match subpath {
        Some(filename) => {
            let resolved = resolve_hls_subpath(grant, filename)?;
            Ok((resolved.url, resolved.kind.resource_kind()))
        }
        None => Ok((grant.upstream_url.clone(), ResponseResourceKind::Direct)),
    }
}

fn is_relayable_status(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::OK
            | StatusCode::NO_CONTENT
            | StatusCode::PARTIAL_CONTENT
            | StatusCode::NOT_MODIFIED
            | StatusCode::PRECONDITION_FAILED
            | StatusCode::RANGE_NOT_SATISFIABLE
            | StatusCode::TOO_MANY_REQUESTS
            | StatusCode::SERVICE_UNAVAILABLE
    )
}

fn retryable_upstream_status_label(status: StatusCode) -> Option<&'static str> {
    match status {
        StatusCode::TOO_MANY_REQUESTS => Some("429"),
        StatusCode::SERVICE_UNAVAILABLE => Some("503"),
        _ => None,
    }
}

fn effective_rate_limit(grant_bps: Option<u64>, default_bps: Option<u64>) -> Option<u64> {
    match (grant_bps, default_bps) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

fn record_error_outcome(metrics: &MetricsRegistry, kind_label: &'static str, err: RelayHttpError) {
    let outcome = match err {
        RelayHttpError::Gone => RequestOutcome::Revoked,
        RelayHttpError::BadRequest
        | RelayHttpError::Unauthorized
        | RelayHttpError::Forbidden
        | RelayHttpError::MethodNotAllowed
        | RelayHttpError::TooManyRequests => RequestOutcome::Rejected,
        RelayHttpError::NotFound
        | RelayHttpError::BadGateway
        | RelayHttpError::ServiceUnavailable
        | RelayHttpError::GatewayTimeout => RequestOutcome::Error,
    };
    metrics.record_request(kind_label, outcome);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relayable_status_accepts_429_and_503_and_rejects_fatal_statuses() {
        for allowed in [
            StatusCode::OK,
            StatusCode::NO_CONTENT,
            StatusCode::PARTIAL_CONTENT,
            StatusCode::NOT_MODIFIED,
            StatusCode::PRECONDITION_FAILED,
            StatusCode::RANGE_NOT_SATISFIABLE,
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::SERVICE_UNAVAILABLE,
        ] {
            assert!(
                is_relayable_status(allowed),
                "expected {allowed} to be relayable"
            );
        }

        for rejected in [
            StatusCode::BAD_REQUEST,
            StatusCode::NOT_FOUND,
            StatusCode::INTERNAL_SERVER_ERROR,
            StatusCode::BAD_GATEWAY,
            StatusCode::GATEWAY_TIMEOUT,
        ] {
            assert!(
                !is_relayable_status(rejected),
                "expected {rejected} to be rejected as non-relayable"
            );
        }
    }

    #[test]
    fn retryable_upstream_status_label_maps_429_and_503_only() {
        assert_eq!(
            retryable_upstream_status_label(StatusCode::TOO_MANY_REQUESTS),
            Some("429")
        );
        assert_eq!(
            retryable_upstream_status_label(StatusCode::SERVICE_UNAVAILABLE),
            Some("503")
        );
        for non_retryable in [
            StatusCode::OK,
            StatusCode::PARTIAL_CONTENT,
            StatusCode::NOT_MODIFIED,
            StatusCode::RANGE_NOT_SATISFIABLE,
            StatusCode::BAD_GATEWAY,
            StatusCode::INTERNAL_SERVER_ERROR,
        ] {
            assert_eq!(
                retryable_upstream_status_label(non_retryable),
                None,
                "expected {non_retryable} not to map to a retryable label"
            );
        }
    }
}
