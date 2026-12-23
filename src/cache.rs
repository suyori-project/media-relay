//! Bounded in-memory LRU grant cache, revocation tombstones, single-flight locks,
//! and active-stream cancellation/concurrency management.

mod active;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex, Weak};

use tokio::sync::Mutex as AsyncMutex;
use tokio_util::sync::CancellationToken;

use crate::metrics::MetricsRegistry;
use crate::policy::ValidatedGrant;
use crate::ticket::TicketClaims;

use active::{ActiveStreams, BoundedIdSet};

/// Outcome of inserting a freshly resolved or renewed grant into the cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheInsertOutcome {
    /// Grant stored and active.
    Stored,
    /// Grant or session was revoked (or cache generation advanced) while the RPC was in flight.
    RevokedInFlight,
}

/// Failure reason when acquiring a stream concurrency permit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermitError {
    /// Grant or session is revoked.
    Revoked,
    /// Global or per-grant concurrency ceiling reached.
    ConcurrencyExceeded,
}

/// RAII permit representing one active in-flight stream/asset transfer.
///
/// Dropping this permit immediately frees global and per-grant concurrency slots,
/// removes the cancellation hook, and decrements the `active_streams` gauge.
pub struct StreamPermit {
    store: Arc<GrantStore>,
    stream_id: u64,
    cancel: CancellationToken,
}

impl StreamPermit {
    /// Cancellation token fired immediately upon session/grant revocation or staleness eviction.
    pub fn cancel_token(&self) -> &CancellationToken {
        &self.cancel
    }
}

impl Drop for StreamPermit {
    fn drop(&mut self) {
        self.store.release_stream(self.stream_id);
    }
}

struct CacheEntry {
    grant: Arc<ValidatedGrant>,
    seq: u64,
}

struct StoreInner {
    capacity: usize,
    seq: u64,
    generation: u64,
    entries: HashMap<String, CacheEntry>,
    lru_order: BTreeMap<u64, String>,
    session_grants: HashMap<String, HashSet<String>>,
    revoked_sessions: BoundedIdSet,
    revoked_grants: BoundedIdSet,
    active: ActiveStreams,
}

/// Thread-safe bounded grant cache, revocation tracker, and concurrency coordinator.
pub struct GrantStore {
    inner: Mutex<StoreInner>,
    flight_locks: Mutex<HashMap<String, Weak<AsyncMutex<()>>>>,
    metrics: MetricsRegistry,
}

impl GrantStore {
    /// Construct a fresh grant store with bounded LRU capacity and concurrency caps.
    pub fn new(
        capacity: usize,
        global_max_streams: usize,
        default_grant_concurrency: u32,
        metrics: MetricsRegistry,
    ) -> Arc<Self> {
        let tombstone_cap = capacity.saturating_mul(4).max(256);
        Arc::new(Self {
            inner: Mutex::new(StoreInner {
                capacity,
                seq: 0,
                generation: 0,
                entries: HashMap::with_capacity(capacity.min(1024)),
                lru_order: BTreeMap::new(),
                session_grants: HashMap::new(),
                revoked_sessions: BoundedIdSet::new(tombstone_cap),
                revoked_grants: BoundedIdSet::new(tombstone_cap),
                active: ActiveStreams::new(global_max_streams, default_grant_concurrency),
            }),
            flight_locks: Mutex::new(HashMap::new()),
            metrics,
        })
    }

    /// Snapshot current cache generation to detect `FULL_CLEAR` races across async RPCs.
    pub fn generation(&self) -> u64 {
        self.lock_inner().generation
    }

    /// Check whether either the grant or its owning session has already been revoked.
    pub fn is_revoked(&self, grant_id: &str, session_id: &str) -> bool {
        let inner = self.lock_inner();
        inner.revoked_grants.contains(grant_id) || inner.revoked_sessions.contains(session_id)
    }

    /// Look up a cached grant matching `claims`, updating LRU recency on hit.
    pub fn get(&self, claims: &TicketClaims) -> Option<Arc<ValidatedGrant>> {
        let mut inner = self.lock_inner();
        if inner.revoked_grants.contains(&claims.gid)
            || inner.revoked_sessions.contains(&claims.sid)
        {
            return None;
        }
        let old_seq = inner.entries.get(&claims.gid)?.seq;
        inner.lru_order.remove(&old_seq);
        inner.seq = inner.seq.wrapping_add(1);
        let new_seq = inner.seq;
        let entry = inner.entries.get_mut(&claims.gid)?;
        entry.seq = new_seq;
        let grant = Arc::clone(&entry.grant);
        inner.lru_order.insert(new_seq, claims.gid.clone());
        if grant.session_id != claims.sid || grant.kind != claims.k {
            return None;
        }
        Some(grant)
    }

    /// Insert or refresh a validated grant, guarding against concurrent revocation or `FULL_CLEAR`.
    pub fn insert_checked(
        &self,
        grant: ValidatedGrant,
        started_generation: u64,
    ) -> (CacheInsertOutcome, Arc<ValidatedGrant>) {
        let grant = Arc::new(grant);
        let mut inner = self.lock_inner();
        if inner.generation != started_generation
            || inner.revoked_grants.contains(&grant.grant_id)
            || inner.revoked_sessions.contains(&grant.session_id)
        {
            return (CacheInsertOutcome::RevokedInFlight, grant);
        }

        if let Some(existing) = inner.entries.get(&grant.grant_id)
            && existing.grant.revision > grant.revision
        {
            return (CacheInsertOutcome::Stored, Arc::clone(&existing.grant));
        }

        if let Some(previous) = inner.entries.remove(&grant.grant_id) {
            inner.lru_order.remove(&previous.seq);
            remove_session_index(
                &mut inner.session_grants,
                &previous.grant.session_id,
                &previous.grant.grant_id,
            );
        } else {
            while inner.entries.len() >= inner.capacity {
                let Some((_, oldest_gid)) = inner.lru_order.pop_first() else {
                    break;
                };
                if let Some(evicted) = inner.entries.remove(&oldest_gid) {
                    remove_session_index(
                        &mut inner.session_grants,
                        &evicted.grant.session_id,
                        &evicted.grant.grant_id,
                    );
                }
            }
        }

        inner.seq = inner.seq.wrapping_add(1);
        let seq = inner.seq;
        inner.lru_order.insert(seq, grant.grant_id.clone());
        inner
            .session_grants
            .entry(grant.session_id.clone())
            .or_default()
            .insert(grant.grant_id.clone());
        inner.entries.insert(
            grant.grant_id.clone(),
            CacheEntry {
                grant: Arc::clone(&grant),
                seq,
            },
        );
        self.metrics
            .grant_cache_entries
            .set(inner.entries.len() as i64);
        (CacheInsertOutcome::Stored, grant)
    }

    /// Evict a single cached grant without tombstoning its session.
    pub fn evict_grant(&self, grant_id: &str) {
        let mut inner = self.lock_inner();
        if let Some(removed) = inner.entries.remove(grant_id) {
            inner.lru_order.remove(&removed.seq);
            remove_session_index(
                &mut inner.session_grants,
                &removed.grant.session_id,
                grant_id,
            );
            self.metrics
                .grant_cache_entries
                .set(inner.entries.len() as i64);
        }
    }

    /// Evict all grants and abort all active transfers belonging to `session_id`.
    pub fn revoke_session(&self, session_id: &str) -> usize {
        if session_id.is_empty() {
            return 0;
        }
        let tokens = {
            let mut inner = self.lock_inner();
            inner.revoked_sessions.insert(session_id.to_owned());
            if let Some(gids) = inner.session_grants.remove(session_id) {
                for gid in gids {
                    if let Some(removed) = inner.entries.remove(&gid) {
                        inner.lru_order.remove(&removed.seq);
                    }
                }
            }
            self.metrics
                .grant_cache_entries
                .set(inner.entries.len() as i64);
            inner.active.tokens_for_session(session_id)
        };
        cancel_all(tokens)
    }

    /// Evict a specific grant and abort all active transfers bound to `grant_id`.
    pub fn revoke_grant(&self, grant_id: &str) -> usize {
        if grant_id.is_empty() {
            return 0;
        }
        let tokens = {
            let mut inner = self.lock_inner();
            inner.revoked_grants.insert(grant_id.to_owned());
            if let Some(removed) = inner.entries.remove(grant_id) {
                inner.lru_order.remove(&removed.seq);
                remove_session_index(
                    &mut inner.session_grants,
                    &removed.grant.session_id,
                    grant_id,
                );
            }
            self.metrics
                .grant_cache_entries
                .set(inner.entries.len() as i64);
            inner.active.tokens_for_grant(grant_id)
        };
        cancel_all(tokens)
    }

    /// Flush the entire grant cache, bump the generation counter, and cancel all active streams.
    pub fn full_clear(&self) -> usize {
        let tokens = {
            let mut inner = self.lock_inner();
            inner.generation = inner.generation.wrapping_add(1);
            inner.entries.clear();
            inner.lru_order.clear();
            inner.session_grants.clear();
            self.metrics.grant_cache_entries.set(0);
            inner.active.all_tokens()
        };
        cancel_all(tokens)
    }

    /// Acquire a global + per-grant concurrency permit and register a cancellation hook.
    pub fn acquire_stream_permit(
        self: &Arc<Self>,
        grant: &ValidatedGrant,
    ) -> Result<StreamPermit, PermitError> {
        let mut inner = self.lock_inner();
        if inner.revoked_grants.contains(&grant.grant_id)
            || inner.revoked_sessions.contains(&grant.session_id)
        {
            return Err(PermitError::Revoked);
        }
        let Some((stream_id, cancel)) = inner.active.try_acquire(
            &grant.grant_id,
            &grant.session_id,
            grant.limits.max_concurrent_streams,
        ) else {
            self.metrics.concurrency_rejections.inc();
            return Err(PermitError::ConcurrencyExceeded);
        };
        self.metrics.active_streams.set(inner.active.len() as i64);
        Ok(StreamPermit {
            store: Arc::clone(self),
            stream_id,
            cancel,
        })
    }

    /// Obtain a per-grant single-flight lock to coalesce concurrent resolve/renew RPCs.
    pub fn flight_lock(&self, grant_id: &str) -> Arc<AsyncMutex<()>> {
        let mut locks = self
            .flight_locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = locks.get(grant_id).and_then(Weak::upgrade) {
            return existing;
        }
        if locks.len() > 256 {
            locks.retain(|_, weak| weak.strong_count() > 0);
        }
        let lock = Arc::new(AsyncMutex::new(()));
        locks.insert(grant_id.to_owned(), Arc::downgrade(&lock));
        lock
    }

    /// Current number of cached grants (for tests and diagnostics).
    pub fn cached_len(&self) -> usize {
        self.lock_inner().entries.len()
    }

    /// Current number of active in-flight transfers (for tests and diagnostics).
    pub fn active_stream_count(&self) -> usize {
        self.lock_inner().active.len()
    }

    fn release_stream(&self, stream_id: u64) {
        let mut inner = self.lock_inner();
        if inner.active.release(stream_id) {
            self.metrics.active_streams.set(inner.active.len() as i64);
        }
    }

    fn lock_inner(&self) -> std::sync::MutexGuard<'_, StoreInner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

fn cancel_all(tokens: Vec<CancellationToken>) -> usize {
    let count = tokens.len();
    for token in tokens {
        token.cancel();
    }
    count
}

fn remove_session_index(
    index: &mut HashMap<String, HashSet<String>>,
    session_id: &str,
    grant_id: &str,
) {
    if let Some(set) = index.get_mut(session_id) {
        set.remove(grant_id);
        if set.is_empty() {
            index.remove(session_id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{DestinationPolicy, GrantLimits};
    use crate::ticket::TicketKind;
    use http::HeaderMap;
    use time::OffsetDateTime;
    use url::Url;

    fn sample_grant(gid: &str, sid: &str, max_conc: u32) -> ValidatedGrant {
        ValidatedGrant {
            grant_id: gid.into(),
            session_id: sid.into(),
            kind: TicketKind::Stream,
            revision: 1,
            upstream_url: Url::parse("https://origin.example/video.mkv").expect("url"),
            upstream_headers: HeaderMap::new(),
            content_type: None,
            content_length: None,
            supports_byte_range: true,
            expires_at: OffsetDateTime::now_utc() + time::Duration::minutes(5),
            renewable: true,
            limits: GrantLimits {
                max_concurrent_streams: max_conc,
                max_response_bytes: None,
                max_bytes_per_second: None,
            },
            destination_policy: DestinationPolicy::from(None),
        }
    }

    #[test]
    fn lru_evicts_least_recently_used_and_revocation_cancels_active() {
        let store = GrantStore::new(2, 4, 2, MetricsRegistry::new());
        let g = store.generation();
        let (_, g1) = store.insert_checked(sample_grant("g1", "s1", 2), g);
        let _ = store.insert_checked(sample_grant("g2", "s2", 2), g);

        let c1 = TicketClaims {
            v: 1,
            gid: "g1".into(),
            sid: "s1".into(),
            k: TicketKind::Stream,
            exp: i64::MAX,
            iat: None,
        };
        assert!(store.get(&c1).is_some());

        let _ = store.insert_checked(sample_grant("g3", "s3", 2), g);
        assert_eq!(store.cached_len(), 2);
        assert!(store.get(&c1).is_some());

        let permit = store.acquire_stream_permit(&g1).expect("permit");
        assert!(!permit.cancel_token().is_cancelled());
        assert_eq!(store.revoke_session("s1"), 1);
        assert!(permit.cancel_token().is_cancelled());
        drop(permit);
        assert_eq!(store.active_stream_count(), 0);
    }
}
