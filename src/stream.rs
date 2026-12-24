//! HTTP `/media/` request orchestration: ticket verification, LRU cache lookup,
//! single-flight grant resolution/renewal, and bounded-memory streaming dispatch.

mod body;
mod headers;
mod upstream;

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::response::Response;
use http::{HeaderMap, Method, StatusCode};
use suyori_contracts::suyori::relay::v1::RelayRenewalReason;
use time::OffsetDateTime;
use tracing::debug;

use crate::cache::{CacheInsertOutcome, GrantStore, PermitError};
use crate::control::{ControlError, RelayControlClient};
use crate::error::RelayHttpError;
use crate::metrics::{MetricsRegistry, RequestOutcome};
use crate::policy::{UpstreamClients, ValidatedGrant};
use crate::revocation::RevocationState;
use crate::ticket::{TicketClaims, TicketKind, TicketSigner};

use body::RelayBodyStream;
use headers::{
    build_retryable_503_response, cors_preflight_response, match_cors_origin,
    populate_response_headers,
};
use upstream::{FetchOutcome, fetch_upstream_with_redirects, record_policy_error};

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

    let (mut grant, mut already_renewed) =
        match resolve_or_cache_grant(ctx, raw_ticket, &claims).await {
            Ok(res) => res,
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
        match fetch_upstream_with_redirects(ctx, &grant, &method, request_headers, &permit).await {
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
                            continue;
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

    if status == StatusCode::SERVICE_UNAVAILABLE {
        let response = build_retryable_503_response(
            upstream_response.headers(),
            matched_cors_origin.as_deref(),
        );
        drop(upstream_response);
        drop(permit);
        ctx.metrics.record_upstream_retryable("503");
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

async fn resolve_or_cache_grant(
    ctx: &StreamContext,
    raw_ticket: &str,
    claims: &TicketClaims,
) -> Result<(Arc<ValidatedGrant>, bool), RelayHttpError> {
    let now = OffsetDateTime::now_utc();
    if let Some(cached) = ctx.store.get(claims) {
        ctx.metrics.grant_cache_hits.inc();
        if cached.expires_at > now {
            return Ok((cached, false));
        }
        if !cached.renewable {
            ctx.store.evict_grant(&claims.gid);
            return Err(RelayHttpError::Gone);
        }
        let renewed = renew_grant_single_flight(
            ctx,
            raw_ticket,
            claims,
            &cached,
            RelayRenewalReason::RELAY_RENEWAL_REASON_GRANT_EXPIRED,
            None,
        )
        .await?;
        return Ok((renewed, true));
    }

    let flight = ctx.store.flight_lock(&claims.gid);
    let _guard = flight.lock().await;

    let now = OffsetDateTime::now_utc();
    if let Some(cached) = ctx.store.get(claims) {
        if cached.expires_at > now {
            ctx.metrics.grant_cache_hits.inc();
            return Ok((cached, false));
        }
        if !cached.renewable {
            ctx.store.evict_grant(&claims.gid);
            return Err(RelayHttpError::Gone);
        }
        let renewed = renew_grant_locked(
            ctx,
            raw_ticket,
            claims,
            &cached,
            RelayRenewalReason::RELAY_RENEWAL_REASON_GRANT_EXPIRED,
            None,
        )
        .await?;
        return Ok((renewed, true));
    }

    ctx.metrics.grant_cache_misses.inc();
    let started_gen = ctx.store.generation();
    let raw_grant = ctx
        .control
        .resolve_grant(raw_ticket, claims.k)
        .await
        .map_err(|err| err.to_http_error())?;

    let validated = ValidatedGrant::from_proto(raw_grant, claims.k, &claims.gid, &claims.sid)
        .map_err(|err| {
            record_policy_error(&ctx.metrics, err);
            RelayHttpError::BadGateway
        })?;
    if validated.expires_at <= OffsetDateTime::now_utc() {
        return Err(RelayHttpError::Gone);
    }

    let (outcome, stored) = ctx.store.insert_checked(validated, started_gen);
    match outcome {
        CacheInsertOutcome::Stored => Ok((stored, false)),
        CacheInsertOutcome::RevokedInFlight => Err(RelayHttpError::Gone),
    }
}

async fn renew_grant_single_flight(
    ctx: &StreamContext,
    raw_ticket: &str,
    claims: &TicketClaims,
    stale_grant: &ValidatedGrant,
    reason: RelayRenewalReason,
    upstream_status: Option<u32>,
) -> Result<Arc<ValidatedGrant>, RelayHttpError> {
    let flight = ctx.store.flight_lock(&claims.gid);
    let _guard = flight.lock().await;
    renew_grant_locked(
        ctx,
        raw_ticket,
        claims,
        stale_grant,
        reason,
        upstream_status,
    )
    .await
}

async fn renew_grant_locked(
    ctx: &StreamContext,
    raw_ticket: &str,
    claims: &TicketClaims,
    stale_grant: &ValidatedGrant,
    reason: RelayRenewalReason,
    upstream_status: Option<u32>,
) -> Result<Arc<ValidatedGrant>, RelayHttpError> {
    let now = OffsetDateTime::now_utc();
    if let Some(current) = ctx.store.get(claims)
        && current.revision > stale_grant.revision
        && current.expires_at > now
    {
        return Ok(current);
    }

    let started_gen = ctx.store.generation();
    let raw_grant = match ctx
        .control
        .renew_grant(
            raw_ticket,
            &stale_grant.grant_id,
            stale_grant.revision,
            reason,
            upstream_status,
        )
        .await
    {
        Ok(grant) => grant,
        Err(err) => {
            ctx.metrics.record_renewal("error");
            if matches!(
                err,
                ControlError::NotFound
                    | ControlError::FailedPrecondition
                    | ControlError::PermissionDenied
            ) {
                ctx.store.evict_grant(&stale_grant.grant_id);
            }
            return Err(err.to_http_error());
        }
    };

    let validated = ValidatedGrant::from_proto(raw_grant, claims.k, &claims.gid, &claims.sid)
        .map_err(|err| {
            ctx.metrics.record_renewal("error");
            record_policy_error(&ctx.metrics, err);
            RelayHttpError::BadGateway
        })?;
    if validated.expires_at <= OffsetDateTime::now_utc() {
        ctx.metrics.record_renewal("error");
        ctx.store.evict_grant(&stale_grant.grant_id);
        return Err(RelayHttpError::Gone);
    }

    let (outcome, stored) = ctx.store.insert_checked(validated, started_gen);
    match outcome {
        CacheInsertOutcome::Stored => {
            ctx.metrics.record_renewal("success");
            debug!(
                grant_id = %stored.grant_id,
                revision = stored.revision,
                "renewed upstream relay grant"
            );
            Ok(stored)
        }
        CacheInsertOutcome::RevokedInFlight => {
            ctx.metrics.record_renewal("error");
            Err(RelayHttpError::Gone)
        }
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
            | StatusCode::SERVICE_UNAVAILABLE
    )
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
        RelayHttpError::Unauthorized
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
