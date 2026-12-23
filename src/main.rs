//! Standalone `suyori-media-relay` HTTP server entrypoint.
#![forbid(unsafe_code)]

use std::process::ExitCode;

use suyori_media_relay::MediaRelay;
use suyori_media_relay::config::RelayConfig;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> ExitCode {
    init_tracing();

    if rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .is_err()
    {
        // A global crypto provider was already installed; continue with it.
    }

    let config = match RelayConfig::from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            error!(error = %err, "failed to load media-relay configuration");
            return ExitCode::FAILURE;
        }
    };

    let relay = match MediaRelay::from_config(config.clone()) {
        Ok(relay) => relay,
        Err(err) => {
            error!(error = %err, "failed to initialize media-relay");
            return ExitCode::FAILURE;
        }
    };

    let media_listener = match TcpListener::bind(config.listen).await {
        Ok(listener) => listener,
        Err(err) => {
            error!(addr = %config.listen, error = %err, "failed binding media listener");
            return ExitCode::FAILURE;
        }
    };

    let metrics_listener = match config.metrics_listen {
        Some(addr) => match TcpListener::bind(addr).await {
            Ok(listener) => Some((addr, listener)),
            Err(err) => {
                error!(addr = %addr, error = %err, "failed binding metrics listener");
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };

    let shutdown = CancellationToken::new();
    let background = relay.spawn_background(shutdown.clone());

    let metrics_handle = metrics_listener.map(|(addr, listener)| {
        let router = relay.metrics_router();
        let token = shutdown.clone();
        info!(listen = %addr, "starting isolated media-relay metrics listener");
        tokio::spawn(async move {
            let _ = axum::serve(listener, router)
                .with_graceful_shutdown(async move {
                    token.cancelled().await;
                })
                .await;
        })
    });

    info!(
        listen = %config.listen,
        instance_id = %config.instance_id,
        cache_capacity = config.cache_capacity,
        max_concurrent_streams = config.max_concurrent_streams,
        fail_closed = config.revocation_fail_closed,
        "suyori-media-relay listening"
    );

    let media_router = relay.media_router();
    let serve_shutdown = shutdown.clone();
    let serve_res = axum::serve(media_listener, media_router)
        .with_graceful_shutdown(async move {
            wait_for_shutdown_signal().await;
            serve_shutdown.cancel();
        })
        .await;

    shutdown.cancel();
    if let Some(handle) = metrics_handle {
        let _ = handle.await;
    }
    background.shutdown().await;

    match serve_res {
        Ok(()) => {
            info!("suyori-media-relay stopped cleanly");
            ExitCode::SUCCESS
        }
        Err(err) => {
            error!(error = %err, "media listener exited with error");
            ExitCode::FAILURE
        }
    }
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .json()
        .with_target(true)
        .try_init();
}

async fn wait_for_shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sigterm) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            let _ = sigterm.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
