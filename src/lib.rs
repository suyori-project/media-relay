//! Stateless, provider-agnostic HTTP media streaming relay for Suyori.
//!
//! `suyori-media-relay` serves same-origin `/media/streams/{ticket}` and
//! `/media/assets/{ticket}` endpoints across Web, Desktop, Android, compatibility
//! bridges, and transform workers. It communicates with Suyori Core exclusively
//! through the versioned `suyori.relay.v1.RelayControlService` contract.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod cache;
pub mod config;
pub mod control;
pub mod error;
pub mod http;
pub mod metrics;
pub mod policy;
pub mod revocation;
pub mod stream;
pub mod ticket;

use std::sync::Arc;

use axum::Router;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::cache::GrantStore;
use crate::config::{RelayConfig, RelaySecrets};
use crate::control::RelayControlClient;
use crate::error::ConfigError;
use crate::http::{HttpState, build_media_router, build_metrics_router};
use crate::metrics::MetricsRegistry;
use crate::policy::UpstreamClients;
use crate::revocation::{RevocationState, WatcherConfig, spawn_revocation_watcher};
use crate::stream::StreamContext;
use crate::ticket::TicketSigner;

/// Handle for running background revocation watcher and staleness sweeper tasks.
pub struct BackgroundTasks {
    shutdown: CancellationToken,
    watcher: JoinHandle<()>,
    sweeper: JoinHandle<()>,
}

impl BackgroundTasks {
    /// Request graceful cancellation and await task shutdown.
    pub async fn shutdown(self) {
        self.shutdown.cancel();
        let _ = self.watcher.await;
        let _ = self.sweeper.await;
    }
}

/// Configured stateless `media-relay` instance.
#[derive(Clone)]
pub struct MediaRelay {
    config: RelayConfig,
    control: RelayControlClient,
    store: Arc<GrantStore>,
    revocation: Arc<RevocationState>,
    metrics: MetricsRegistry,
    http_state: HttpState,
}

impl MediaRelay {
    /// Construct a relay instance by validating `config` and loading `file://` secrets.
    pub fn from_config(config: RelayConfig) -> Result<Self, ConfigError> {
        config.validate()?;
        let secrets = config.load_secrets()?;
        Self::try_new(config, secrets)
    }

    /// Construct a relay instance from validated config and already-loaded secrets.
    pub fn try_new(config: RelayConfig, secrets: RelaySecrets) -> Result<Self, ConfigError> {
        config.validate()?;
        let signer = Arc::new(
            TicketSigner::new(secrets.ticket_signing_key)
                .map_err(|_| ConfigError::Invalid("invalid ticket signing key".into()))?,
        );
        let control = RelayControlClient::try_new(
            &config.control_endpoint,
            secrets.control_auth_token.as_ref(),
            config.instance_id.clone(),
            config.control_timeout,
        )?;
        let metrics = MetricsRegistry::new();
        let store = GrantStore::new(
            config.cache_capacity,
            config.max_concurrent_streams,
            config.default_grant_concurrency,
            metrics.clone(),
        );
        let revocation = RevocationState::new(
            config.revocation_staleness_window,
            config.revocation_fail_closed,
        );
        let upstream =
            UpstreamClients::try_new(config.upstream_read_timeout).map_err(ConfigError::Invalid)?;

        let stream = Arc::new(StreamContext {
            signer,
            control: control.clone(),
            store: Arc::clone(&store),
            revocation: Arc::clone(&revocation),
            upstream,
            metrics: metrics.clone(),
            default_upstream_timeout: config.upstream_timeout,
            default_max_bytes_per_second: config.max_bytes_per_second,
            cors_allow_origins: Arc::new(config.cors_allow_origins.clone()),
        });

        let http_state = HttpState {
            stream,
            revocation: Arc::clone(&revocation),
            metrics: metrics.clone(),
            instance_id: Arc::new(config.instance_id.clone()),
        };

        Ok(Self {
            config,
            control,
            store,
            revocation,
            metrics,
            http_state,
        })
    }

    /// Spawn the background `WatchRevocations` subscriber and fail-closed staleness sweeper.
    pub fn spawn_background(&self, shutdown: CancellationToken) -> BackgroundTasks {
        let cfg = WatcherConfig {
            staleness_window: self.config.revocation_staleness_window,
            fail_closed: self.config.revocation_fail_closed,
            reconnect_min: self.config.revocation_reconnect_min,
            reconnect_max: self.config.revocation_reconnect_max,
            connect_timeout: self.config.control_timeout,
        };
        let (watcher, sweeper) = spawn_revocation_watcher(
            self.control.clone(),
            Arc::clone(&self.store),
            Arc::clone(&self.revocation),
            self.metrics.clone(),
            cfg,
            shutdown.clone(),
        );
        BackgroundTasks {
            shutdown,
            watcher,
            sweeper,
        }
    }

    /// Build the primary HTTP router serving `/media/streams/{ticket}`, `/media/assets/{ticket}`,
    /// `/healthz`, `/readyz`, and (unless `metrics_listen` is configured) `/metrics`.
    pub fn media_router(&self) -> Router {
        build_media_router(
            self.http_state.clone(),
            self.config.metrics_listen.is_none(),
        )
    }

    /// Build the isolated management/metrics router for `metrics_listen`.
    pub fn metrics_router(&self) -> Router {
        build_metrics_router(self.http_state.clone())
    }

    /// Access the Prometheus / OpenMetrics registry.
    pub fn metrics(&self) -> &MetricsRegistry {
        &self.metrics
    }

    /// Access the bounded grant cache and active-stream store.
    pub fn store(&self) -> &Arc<GrantStore> {
        &self.store
    }

    /// Access the live revocation stream state.
    pub fn revocation_state(&self) -> &Arc<RevocationState> {
        &self.revocation
    }

    /// Access the immutable relay configuration.
    pub fn config(&self) -> &RelayConfig {
        &self.config
    }
}
