//! Bounded revocation tombstones and active-stream cancellation bookkeeping.

use std::collections::{BTreeMap, HashMap, HashSet};

use tokio_util::sync::CancellationToken;

/// Bounded LRU set of recently revoked IDs preventing stale in-flight re-insertion.
pub(crate) struct BoundedIdSet {
    capacity: usize,
    seq: u64,
    items: HashMap<String, u64>,
    order: BTreeMap<u64, String>,
}

impl BoundedIdSet {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(64),
            seq: 0,
            items: HashMap::new(),
            order: BTreeMap::new(),
        }
    }

    pub(crate) fn insert(&mut self, id: String) {
        if let Some(old_seq) = self.items.remove(&id) {
            self.order.remove(&old_seq);
        } else if self.items.len() >= self.capacity
            && let Some((_, oldest)) = self.order.pop_first()
        {
            self.items.remove(&oldest);
        }
        self.seq = self.seq.wrapping_add(1);
        self.order.insert(self.seq, id.clone());
        self.items.insert(id, self.seq);
    }

    pub(crate) fn contains(&self, id: &str) -> bool {
        self.items.contains_key(id)
    }
}

struct ActiveStreamEntry {
    grant_id: String,
    session_id: String,
    cancel: CancellationToken,
}

/// Active stream concurrency and cancellation index keyed by stream, grant, and session.
pub(crate) struct ActiveStreams {
    entries: HashMap<u64, ActiveStreamEntry>,
    by_session: HashMap<String, HashSet<u64>>,
    by_grant: HashMap<String, HashSet<u64>>,
    next_id: u64,
    global_max: usize,
    default_per_grant: u32,
}

impl ActiveStreams {
    pub(crate) fn new(global_max: usize, default_per_grant: u32) -> Self {
        Self {
            entries: HashMap::new(),
            by_session: HashMap::new(),
            by_grant: HashMap::new(),
            next_id: 1,
            global_max,
            default_per_grant,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(crate) fn try_acquire(
        &mut self,
        grant_id: &str,
        session_id: &str,
        grant_limit: u32,
    ) -> Option<(u64, CancellationToken)> {
        if self.entries.len() >= self.global_max {
            return None;
        }
        let per_grant = if grant_limit > 0 {
            grant_limit as usize
        } else {
            self.default_per_grant as usize
        };
        let active_for_grant = self.by_grant.get(grant_id).map_or(0, HashSet::len);
        if active_for_grant >= per_grant {
            return None;
        }
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        let cancel = CancellationToken::new();
        self.entries.insert(
            id,
            ActiveStreamEntry {
                grant_id: grant_id.to_owned(),
                session_id: session_id.to_owned(),
                cancel: cancel.clone(),
            },
        );
        self.by_grant
            .entry(grant_id.to_owned())
            .or_default()
            .insert(id);
        self.by_session
            .entry(session_id.to_owned())
            .or_default()
            .insert(id);
        Some((id, cancel))
    }

    pub(crate) fn release(&mut self, stream_id: u64) -> bool {
        let Some(removed) = self.entries.remove(&stream_id) else {
            return false;
        };
        if let Some(set) = self.by_grant.get_mut(&removed.grant_id) {
            set.remove(&stream_id);
            if set.is_empty() {
                self.by_grant.remove(&removed.grant_id);
            }
        }
        if let Some(set) = self.by_session.get_mut(&removed.session_id) {
            set.remove(&stream_id);
            if set.is_empty() {
                self.by_session.remove(&removed.session_id);
            }
        }
        true
    }

    pub(crate) fn tokens_for_session(&self, session_id: &str) -> Vec<CancellationToken> {
        self.by_session
            .get(session_id)
            .map(|ids| {
                ids.iter()
                    .filter_map(|id| self.entries.get(id).map(|e| e.cancel.clone()))
                    .collect()
            })
            .unwrap_or_default()
    }

    pub(crate) fn tokens_for_grant(&self, grant_id: &str) -> Vec<CancellationToken> {
        self.by_grant
            .get(grant_id)
            .map(|ids| {
                ids.iter()
                    .filter_map(|id| self.entries.get(id).map(|e| e.cancel.clone()))
                    .collect()
            })
            .unwrap_or_default()
    }

    pub(crate) fn all_tokens(&self) -> Vec<CancellationToken> {
        self.entries.values().map(|e| e.cancel.clone()).collect()
    }
}
