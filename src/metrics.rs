//! Independent Prometheus / OpenMetrics telemetry for `suyori-media-relay`.

use std::sync::Arc;

use prometheus_client::encoding::text::encode;
use prometheus_client::encoding::{EncodeLabelSet, EncodeLabelValue};
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::registry::Registry;

/// Labels identifying a `/media/` request outcome.
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct RequestLabels {
    /// Endpoint kind (`stream` or `asset`).
    pub kind: &'static str,
    /// Outcome class (`Ok`, `Rejected`, `Revoked`, `Retryable`, `Error`).
    pub outcome: RequestOutcome,
}

/// Coarse request outcome label.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, EncodeLabelValue)]
pub enum RequestOutcome {
    /// Upstream response relayed cleanly (`2xx`/`304`/`416`).
    Ok,
    /// Rejected due to invalid ticket, method, or concurrency limit.
    Rejected,
    /// Rejected or aborted due to session/grant revocation or expiry.
    Revoked,
    /// Upstream returned a retryable wait status (such as `429` or `503`).
    Retryable,
    /// Failed due to upstream error, policy block, or unavailable control plane.
    Error,
}

/// Labels identifying a `RenewRelayGrant` outcome.
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct RenewalLabels {
    /// Outcome (`success` or `error`).
    pub outcome: &'static str,
}

/// Labels identifying a processed `WatchRevocations` event category.
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct RevocationLabels {
    /// Event kind (`session`, `grant`, `full_clear`, `heartbeat`).
    pub kind: &'static str,
}

/// Labels identifying an upstream failure category.
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct UpstreamErrorLabels {
    /// Sanitized failure reason (`timeout`, `status`, `connect`, `policy`, `redirect`, `body`).
    pub reason: &'static str,
}

/// Labels identifying a retryable upstream wait status.
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct UpstreamRetryableLabels {
    /// HTTP status code (such as `"429"` or `"503"`).
    pub status: &'static str,
}

/// Prometheus / OpenMetrics registry for media-relay operational metrics.
#[derive(Clone)]
pub struct MetricsRegistry {
    registry: Arc<Registry>,
    /// Currently active in-flight stream and asset transfers.
    pub active_streams: Gauge,
    /// Total response body bytes relayed to clients.
    pub bytes_relayed: Counter,
    /// Total `/media/` HTTP requests by kind and outcome.
    pub requests: Family<RequestLabels, Counter>,
    /// Grant LRU cache hits (requests avoiding Core RPCs).
    pub grant_cache_hits: Counter,
    /// Grant LRU cache misses triggering `ResolveRelayGrant`.
    pub grant_cache_misses: Counter,
    /// Current number of cached grants in the LRU cache.
    pub grant_cache_entries: Gauge,
    /// Transparent `RenewRelayGrant` RPC outcomes.
    pub grant_renewals: Family<RenewalLabels, Counter>,
    /// Processed `WatchRevocations` events by kind.
    pub revocations: Family<RevocationLabels, Counter>,
    /// Latest observed revocation event propagation lag in milliseconds.
    pub revocation_lag_ms: Gauge,
    /// Whether `WatchRevocations` is currently connected (`1`) or disconnected (`0`).
    pub revocation_stream_connected: Gauge,
    /// Total `WatchRevocations` reconnect attempts.
    pub revocation_reconnects: Counter,
    /// Requests rejected by global or per-grant concurrency limits.
    pub concurrency_rejections: Counter,
    /// Upstream fetch and streaming failures by sanitized reason.
    pub upstream_errors: Family<UpstreamErrorLabels, Counter>,
    /// Retryable upstream wait responses (such as `429` or `503`) relayed to clients.
    pub upstream_retryable_responses: Family<UpstreamRetryableLabels, Counter>,
    /// Requests blocked by destination/redirect/TLS policy.
    pub policy_blocks: Counter,
}

impl MetricsRegistry {
    /// Create a fresh metrics registry with all media-relay series registered.
    pub fn new() -> Self {
        let mut registry = Registry::default();
        let active_streams = Gauge::default();
        let bytes_relayed = Counter::default();
        let requests = Family::<RequestLabels, Counter>::default();
        let grant_cache_hits = Counter::default();
        let grant_cache_misses = Counter::default();
        let grant_cache_entries = Gauge::default();
        let grant_renewals = Family::<RenewalLabels, Counter>::default();
        let revocations = Family::<RevocationLabels, Counter>::default();
        let revocation_lag_ms = Gauge::default();
        let revocation_stream_connected = Gauge::default();
        let revocation_reconnects = Counter::default();
        let concurrency_rejections = Counter::default();
        let upstream_errors = Family::<UpstreamErrorLabels, Counter>::default();
        let upstream_retryable_responses = Family::<UpstreamRetryableLabels, Counter>::default();
        let policy_blocks = Counter::default();

        registry.register(
            "suyori_media_relay_active_streams",
            "Current number of active in-flight media and asset transfers",
            active_streams.clone(),
        );
        registry.register(
            "suyori_media_relay_bytes_relayed",
            "Total media and asset bytes relayed to clients",
            bytes_relayed.clone(),
        );
        registry.register(
            "suyori_media_relay_requests",
            "Total /media/ HTTP requests handled by kind and outcome",
            requests.clone(),
        );
        registry.register(
            "suyori_media_relay_grant_cache_hits",
            "Grant LRU cache hits served without contacting Core",
            grant_cache_hits.clone(),
        );
        registry.register(
            "suyori_media_relay_grant_cache_misses",
            "Grant LRU cache misses resolved via RelayControlService",
            grant_cache_misses.clone(),
        );
        registry.register(
            "suyori_media_relay_grant_cache_entries",
            "Current number of cached grants stored in memory",
            grant_cache_entries.clone(),
        );
        registry.register(
            "suyori_media_relay_grant_renewals",
            "Transparent upstream grant renewal attempts by outcome",
            grant_renewals.clone(),
        );
        registry.register(
            "suyori_media_relay_revocations",
            "Revocation events processed from WatchRevocations by kind",
            revocations.clone(),
        );
        registry.register(
            "suyori_media_relay_revocation_lag_ms",
            "Observed propagation lag in milliseconds for the latest revocation event",
            revocation_lag_ms.clone(),
        );
        registry.register(
            "suyori_media_relay_revocation_stream_connected",
            "Whether the WatchRevocations stream is currently connected (1) or disconnected (0)",
            revocation_stream_connected.clone(),
        );
        registry.register(
            "suyori_media_relay_revocation_reconnects",
            "Total WatchRevocations stream reconnection attempts",
            revocation_reconnects.clone(),
        );
        registry.register(
            "suyori_media_relay_concurrency_rejections",
            "Requests rejected due to global or per-grant concurrency limits",
            concurrency_rejections.clone(),
        );
        registry.register(
            "suyori_media_relay_upstream_errors",
            "Upstream fetch, policy, or streaming errors by sanitized reason",
            upstream_errors.clone(),
        );
        registry.register(
            "suyori_media_relay_upstream_retryable_responses",
            "Retryable upstream wait responses relayed without treating them as fatal errors",
            upstream_retryable_responses.clone(),
        );
        registry.register(
            "suyori_media_relay_policy_blocks",
            "Upstream requests or redirects blocked by destination network policy",
            policy_blocks.clone(),
        );

        Self {
            registry: Arc::new(registry),
            active_streams,
            bytes_relayed,
            requests,
            grant_cache_hits,
            grant_cache_misses,
            grant_cache_entries,
            grant_renewals,
            revocations,
            revocation_lag_ms,
            revocation_stream_connected,
            revocation_reconnects,
            concurrency_rejections,
            upstream_errors,
            upstream_retryable_responses,
            policy_blocks,
        }
    }

    /// Record a completed or rejected request outcome.
    pub fn record_request(&self, kind: &'static str, outcome: RequestOutcome) {
        self.requests
            .get_or_create(&RequestLabels { kind, outcome })
            .inc();
    }

    /// Record a renewal outcome (`"success"` or `"error"`).
    pub fn record_renewal(&self, outcome: &'static str) {
        self.grant_renewals
            .get_or_create(&RenewalLabels { outcome })
            .inc();
    }

    /// Record a processed revocation event category.
    pub fn record_revocation(&self, kind: &'static str) {
        self.revocations
            .get_or_create(&RevocationLabels { kind })
            .inc();
    }

    /// Record an upstream failure category.
    pub fn record_upstream_error(&self, reason: &'static str) {
        self.upstream_errors
            .get_or_create(&UpstreamErrorLabels { reason })
            .inc();
    }

    /// Record a retryable upstream wait response (such as `"429"` or `"503"`).
    pub fn record_upstream_retryable(&self, status: &'static str) {
        self.upstream_retryable_responses
            .get_or_create(&UpstreamRetryableLabels { status })
            .inc();
    }

    /// Render the registry in OpenMetrics text exposition format.
    pub fn render_openmetrics(&self) -> String {
        let mut out = String::new();
        let _ = encode(&mut out, &self.registry);
        out
    }
}

impl Default for MetricsRegistry {
    fn default() -> Self {
        Self::new()
    }
}
