//! Axum HTTP routers for `/media/streams/{ticket}`, `/media/streams/{ticket}/{filename}`,
//! `/media/assets/{ticket}`, `/healthz`, `/readyz`, and `/metrics` with ticket-redacted
//! structured logging.

use std::sync::Arc;
use std::time::Instant;

use axum::Router;
use axum::extract::{Path, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, X_CONTENT_TYPE_OPTIONS};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use serde_json::json;
use tracing::info;

use crate::error::RelayHttpError;
use crate::metrics::MetricsRegistry;
use crate::revocation::RevocationState;
use crate::stream::{StreamContext, handle_media_request, handle_stream_subpath_request};
use crate::ticket::TicketKind;

const OPENMETRICS_CONTENT_TYPE: &str = "application/openmetrics-text; version=1.0.0; charset=utf-8";

/// Shared Axum router state.
#[derive(Clone)]
pub(crate) struct HttpState {
    pub(crate) stream: Arc<StreamContext>,
    pub(crate) revocation: Arc<RevocationState>,
    pub(crate) metrics: MetricsRegistry,
    pub(crate) instance_id: Arc<String>,
}

/// Build the primary `/media/` router (optionally including `/metrics` when no separate metrics listener is bound).
pub(crate) fn build_media_router(state: HttpState, include_metrics: bool) -> Router {
    let mut router = Router::new()
        .route("/media/streams/{ticket}", any(handle_stream_route))
        .route(
            "/media/streams/{ticket}/{filename}",
            any(handle_stream_subpath_route),
        )
        .route("/media/assets/{ticket}", any(handle_asset_route))
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz));
    if include_metrics {
        router = router.route("/metrics", get(metrics_handler));
    }
    router.with_state(state)
}

/// Build the dedicated management/metrics router for `SUYORI_MEDIA_RELAY_METRICS_LISTEN`.
pub(crate) fn build_metrics_router(state: HttpState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics_handler))
        .with_state(state)
}

async fn handle_stream_route(
    State(state): State<HttpState>,
    Path(ticket): Path<String>,
    method: Method,
    headers: HeaderMap,
) -> Result<Response, RelayHttpError> {
    dispatch_redacted(
        &state,
        TicketKind::Stream,
        "/media/streams/[REDACTED]",
        &ticket,
        None,
        method,
        &headers,
    )
    .await
}

async fn handle_stream_subpath_route(
    State(state): State<HttpState>,
    uri: Uri,
    Path((ticket, filename)): Path<(String, String)>,
    method: Method,
    headers: HeaderMap,
) -> Result<Response, RelayHttpError> {
    let raw_subpath = extract_raw_subpath(&uri, &filename);
    dispatch_redacted(
        &state,
        TicketKind::Stream,
        "/media/streams/[REDACTED]/[SUBPATH]",
        &ticket,
        Some(raw_subpath.as_str()),
        method,
        &headers,
    )
    .await
}

async fn handle_asset_route(
    State(state): State<HttpState>,
    Path(ticket): Path<String>,
    method: Method,
    headers: HeaderMap,
) -> Result<Response, RelayHttpError> {
    dispatch_redacted(
        &state,
        TicketKind::Asset,
        "/media/assets/[REDACTED]",
        &ticket,
        None,
        method,
        &headers,
    )
    .await
}

fn extract_raw_subpath(uri: &Uri, decoded_filename: &str) -> String {
    let raw_segment = uri
        .path()
        .strip_prefix("/media/streams/")
        .and_then(|rest| rest.split_once('/'))
        .map(|(_, seg)| seg)
        .unwrap_or(decoded_filename);
    match uri.query() {
        Some(query) => format!("{raw_segment}?{query}"),
        None => raw_segment.to_owned(),
    }
}

async fn dispatch_redacted(
    state: &HttpState,
    kind: TicketKind,
    redacted_route: &'static str,
    ticket: &str,
    subpath: Option<&str>,
    method: Method,
    headers: &HeaderMap,
) -> Result<Response, RelayHttpError> {
    let started = Instant::now();
    let method_name = method.as_str().to_owned();
    let result = match subpath {
        Some(filename) => {
            handle_stream_subpath_request(&state.stream, ticket, filename, method, headers).await
        }
        None => handle_media_request(&state.stream, kind, ticket, method, headers).await,
    };
    let status = match &result {
        Ok(resp) => resp.status().as_u16(),
        Err(err) => err.status_code().as_u16(),
    };
    info!(
        route = redacted_route,
        method = %method_name,
        status,
        latency_ms = started.elapsed().as_millis() as u64,
        "handled media relay request"
    );
    result
}

async fn healthz(State(state): State<HttpState>) -> Response {
    let body = json!({
        "status": "ok",
        "instance_id": state.instance_id.as_str(),
    })
    .to_string();
    json_status_response(StatusCode::OK, body)
}

async fn readyz(State(state): State<HttpState>) -> Response {
    let ready = state.revocation.is_ready();
    let connected = state.revocation.is_connected();
    let status = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    let body = json!({
        "status": if ready { "ready" } else { "not_ready" },
        "instance_id": state.instance_id.as_str(),
        "revocation_connected": connected,
        "revocation_sequence": state.revocation.last_sequence(),
        "revocation_staleness_ms": state.revocation.staleness_age_ms(),
    })
    .to_string();
    json_status_response(status, body)
}

async fn metrics_handler(State(state): State<HttpState>) -> Response {
    let payload = state.metrics.render_openmetrics();
    let mut resp = (StatusCode::OK, payload).into_response();
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static(OPENMETRICS_CONTENT_TYPE),
    );
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

fn json_status_response(status: StatusCode, body: String) -> Response {
    let mut resp = (status, body).into_response();
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut()
        .insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    resp
}
