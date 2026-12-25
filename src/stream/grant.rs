//! Single-flight grant cache lookup, resolution, and transparent renewal helpers.

use std::sync::Arc;

use suyori_contracts::suyori::relay::v1::RelayRenewalReason;
use time::OffsetDateTime;
use tracing::debug;

use crate::cache::CacheInsertOutcome;
use crate::control::ControlError;
use crate::error::RelayHttpError;
use crate::policy::ValidatedGrant;
use crate::stream::StreamContext;
use crate::stream::upstream::record_policy_error;
use crate::ticket::TicketClaims;

/// Resolve a grant from the bounded LRU cache, single-flighting initial `ResolveRelayGrant`
/// RPCs and transparent expiry renewals across concurrent requests for the same grant.
pub(crate) async fn resolve_or_cache_grant(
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

/// Single-flight `RenewRelayGrant` under the grant's per-ID flight mutex.
pub(crate) async fn renew_grant_single_flight(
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
