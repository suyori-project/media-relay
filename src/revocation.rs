//! Background `WatchRevocations` subscriber with bounded exponential reconnect
//! backoff and fail-closed staleness enforcement.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use rand::Rng;
use suyori_contracts::suyori::relay::v1::{
    RevocationEvent, RevocationEventKind, WatchRevocationsResponse,
};
use time::OffsetDateTime;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::cache::GrantStore;
use crate::control::RelayControlClient;
use crate::metrics::MetricsRegistry;
use crate::policy::proto_timestamp_to_utc;

/// Shared liveness and staleness state for the `WatchRevocations` stream.
pub struct RevocationState {
    started_at: Instant,
    staleness_window_ms: u64,
    fail_closed: bool,
    connected: AtomicBool,
    ever_connected: AtomicBool,
    last_healthy_at_ms: AtomicU64,
    last_sequence: AtomicU64,
    stale_evicted: AtomicBool,
}

impl RevocationState {
    /// Create a fresh revocation tracker starting in disconnected state.
    pub fn new(staleness_window: Duration, fail_closed: bool) -> Arc<Self> {
        Arc::new(Self {
            started_at: Instant::now(),
            staleness_window_ms: staleness_window.as_millis().min(u128::from(u64::MAX)) as u64,
            fail_closed,
            connected: AtomicBool::new(false),
            ever_connected: AtomicBool::new(false),
            last_healthy_at_ms: AtomicU64::new(0),
            last_sequence: AtomicU64::new(0),
            stale_evicted: AtomicBool::new(false),
        })
    }

    /// Whether the revocation stream is currently connected and verified live.
    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Acquire)
    }

    /// Last processed revocation sequence number.
    pub fn last_sequence(&self) -> u64 {
        self.last_sequence.load(Ordering::Acquire)
    }

    /// Whether the replica is permitted to serve cached/resolved grants under staleness policy.
    pub fn is_fresh(&self) -> bool {
        if !self.fail_closed {
            return true;
        }
        self.within_staleness_window()
    }

    /// Whether `/readyz` should report ready.
    pub fn is_ready(&self) -> bool {
        if self.fail_closed {
            self.within_staleness_window()
        } else {
            true
        }
    }

    /// Whether the last healthy heartbeat/event occurred within the staleness window.
    pub fn within_staleness_window(&self) -> bool {
        if !self.ever_connected.load(Ordering::Acquire) {
            return false;
        }
        let now_ms = self.elapsed_ms();
        let last_ms = self.last_healthy_at_ms.load(Ordering::Acquire);
        now_ms.saturating_sub(last_ms) <= self.staleness_window_ms
    }

    /// Age in milliseconds since the last healthy heartbeat/event.
    pub fn staleness_age_ms(&self) -> Option<u64> {
        if !self.ever_connected.load(Ordering::Acquire) {
            return None;
        }
        Some(
            self.elapsed_ms()
                .saturating_sub(self.last_healthy_at_ms.load(Ordering::Acquire)),
        )
    }

    fn mark_stream_active(&self) {
        let now_ms = self.elapsed_ms();
        self.last_healthy_at_ms.store(now_ms, Ordering::Release);
        self.stale_evicted.store(false, Ordering::Release);
        self.ever_connected.store(true, Ordering::Release);
        self.connected.store(true, Ordering::Release);
    }

    fn mark_healthy_event(&self, sequence: u64) {
        let now_ms = self.elapsed_ms();
        self.last_healthy_at_ms.store(now_ms, Ordering::Release);
        self.stale_evicted.store(false, Ordering::Release);
        if sequence > 0 {
            self.last_sequence.fetch_max(sequence, Ordering::AcqRel);
        }
    }

    fn mark_disconnected(&self) {
        self.connected.store(false, Ordering::Release);
    }

    fn elapsed_ms(&self) -> u64 {
        self.started_at
            .elapsed()
            .as_millis()
            .min(u128::from(u64::MAX)) as u64
    }
}

/// Configuration for the background revocation watcher loop.
#[derive(Debug, Clone, Copy)]
pub struct WatcherConfig {
    /// Maximum time without a stream heartbeat/event before fail-closed eviction.
    pub staleness_window: Duration,
    /// Evict cached grants and reject traffic once stale.
    pub fail_closed: bool,
    /// Minimum reconnect backoff delay.
    pub reconnect_min: Duration,
    /// Maximum reconnect backoff delay.
    pub reconnect_max: Duration,
    /// Connect timeout for establishing `WatchRevocations`.
    pub connect_timeout: Duration,
}

/// Spawn the `WatchRevocations` background subscriber and staleness sweeper.
pub fn spawn_revocation_watcher(
    control: RelayControlClient,
    store: Arc<GrantStore>,
    state: Arc<RevocationState>,
    metrics: MetricsRegistry,
    cfg: WatcherConfig,
    shutdown: CancellationToken,
) -> (JoinHandle<()>, JoinHandle<()>) {
    let sweeper = spawn_staleness_sweeper(
        Arc::clone(&store),
        Arc::clone(&state),
        cfg,
        shutdown.clone(),
    );

    let watcher = tokio::spawn(async move {
        let mut backoff = cfg.reconnect_min;
        loop {
            if shutdown.is_cancelled() {
                break;
            }
            let after_seq = state.last_sequence();
            let connect_res = tokio::select! {
                _ = shutdown.cancelled() => break,
                res = tokio::time::timeout(cfg.connect_timeout, control.watch_revocations(after_seq)) => res,
            };

            match connect_res {
                Ok(Ok(mut stream)) => {
                    // Connect server-streaming RPCs return HTTP 200 before delivering any
                    // EndStreamResponse error frame; only mark connected and reset backoff
                    // once an actual revocation event or heartbeat arrives.
                    let mut stream_verified = false;
                    loop {
                        let read_res = tokio::select! {
                            _ = shutdown.cancelled() => {
                                state.mark_disconnected();
                                metrics.revocation_stream_connected.set(0);
                                return;
                            }
                            res = tokio::time::timeout(
                                cfg.staleness_window,
                                stream.message::<WatchRevocationsResponse>(),
                            ) => res,
                        };

                        match read_res {
                            Ok(Ok(Some(msg))) => {
                                if !stream_verified {
                                    stream_verified = true;
                                    backoff = cfg.reconnect_min;
                                    state.mark_stream_active();
                                    metrics.revocation_stream_connected.set(1);
                                    info!(
                                        after_sequence = after_seq,
                                        "WatchRevocations stream active"
                                    );
                                }
                                let owned = msg.to_owned_message();
                                if let Some(event) = owned.event.into_option() {
                                    apply_revocation_event(&store, &state, &metrics, event);
                                }
                            }
                            Ok(Ok(None)) => {
                                warn!("WatchRevocations stream ended by server; reconnecting");
                                break;
                            }
                            Ok(Err(err)) => {
                                warn!(code = ?err.code, "WatchRevocations stream error; reconnecting");
                                break;
                            }
                            Err(_) => {
                                warn!("WatchRevocations stream heartbeat timeout; reconnecting");
                                break;
                            }
                        }
                    }

                    state.mark_disconnected();
                    metrics.revocation_stream_connected.set(0);
                }
                Ok(Err(err)) => {
                    state.mark_disconnected();
                    metrics.revocation_stream_connected.set(0);
                    warn!(code = ?err.code, "failed connecting to WatchRevocations");
                }
                Err(_) => {
                    state.mark_disconnected();
                    metrics.revocation_stream_connected.set(0);
                    warn!("timed out connecting to WatchRevocations");
                }
            }

            metrics.revocation_reconnects.inc();
            let sleep_for = jittered_duration(backoff);
            backoff = (backoff.saturating_mul(2)).min(cfg.reconnect_max);
            tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = tokio::time::sleep(sleep_for) => {}
            }
        }
    });

    (watcher, sweeper)
}

fn spawn_staleness_sweeper(
    store: Arc<GrantStore>,
    state: Arc<RevocationState>,
    cfg: WatcherConfig,
    shutdown: CancellationToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let tick =
            (cfg.staleness_window / 4).clamp(Duration::from_millis(50), Duration::from_secs(1));
        let mut interval = tokio::time::interval(tick);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = interval.tick() => {
                    if cfg.fail_closed
                        && state.ever_connected.load(Ordering::Acquire)
                        && !state.within_staleness_window()
                        && !state.stale_evicted.swap(true, Ordering::AcqRel)
                    {
                        let cancelled = store.full_clear();
                        warn!(
                            cancelled_streams = cancelled,
                            "revocation stream staleness window exceeded; flushed cache and cancelled active streams"
                        );
                    }
                }
            }
        }
    })
}

fn apply_revocation_event(
    store: &GrantStore,
    state: &RevocationState,
    metrics: &MetricsRegistry,
    event: RevocationEvent,
) {
    state.mark_healthy_event(event.sequence);

    if let Some(emitted) = event.emitted_at.into_option()
        && let Ok(emitted_utc) = proto_timestamp_to_utc(emitted.seconds, emitted.nanos)
    {
        let lag_ms = (OffsetDateTime::now_utc() - emitted_utc)
            .whole_milliseconds()
            .max(0)
            .min(i128::from(i64::MAX)) as i64;
        metrics.revocation_lag_ms.set(lag_ms);
    }

    let kind = event
        .kind
        .as_known()
        .unwrap_or(RevocationEventKind::REVOCATION_EVENT_KIND_UNSPECIFIED);
    match kind {
        RevocationEventKind::REVOCATION_EVENT_KIND_SESSION_REVOKED => {
            let cancelled = store.revoke_session(&event.session_id);
            metrics.record_revocation("session");
            debug!(
                sequence = event.sequence,
                cancelled_streams = cancelled,
                "processed session revocation"
            );
        }
        RevocationEventKind::REVOCATION_EVENT_KIND_GRANT_REVOKED => {
            let cancelled = store.revoke_grant(&event.grant_id);
            metrics.record_revocation("grant");
            debug!(
                sequence = event.sequence,
                cancelled_streams = cancelled,
                "processed grant revocation"
            );
        }
        RevocationEventKind::REVOCATION_EVENT_KIND_FULL_CLEAR => {
            let cancelled = store.full_clear();
            metrics.record_revocation("full_clear");
            warn!(
                sequence = event.sequence,
                cancelled_streams = cancelled,
                "processed full_clear revocation"
            );
        }
        RevocationEventKind::REVOCATION_EVENT_KIND_HEARTBEAT => {
            metrics.record_revocation("heartbeat");
        }
        RevocationEventKind::REVOCATION_EVENT_KIND_UNSPECIFIED => {
            warn!(
                sequence = event.sequence,
                "ignoring unspecified revocation event"
            );
        }
    }
}

fn jittered_duration(base: Duration) -> Duration {
    let millis = base.as_millis().min(u128::from(u64::MAX)) as u64;
    if millis <= 4 {
        return base;
    }
    let jitter_span = (millis / 4).max(1);
    let offset = rand::thread_rng().gen_range(0..=jitter_span);
    Duration::from_millis(
        millis
            .saturating_sub(jitter_span / 2)
            .saturating_add(offset),
    )
}
