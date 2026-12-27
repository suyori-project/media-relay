//! Shared real loopback ConnectRPC `RelayControlService` and HTTP Range/Streaming
//! upstream harnesses used across integration and container verification suites.

#![allow(dead_code)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::header::{
    ACCEPT_RANGES, AUTHORIZATION, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, COOKIE, ETAG,
    LOCATION, RANGE, RETRY_AFTER, SERVER, SET_COOKIE, WWW_AUTHENTICATE,
};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use bytes::Bytes;
use futures_core::Stream;
use subtle::ConstantTimeEq;
use suyori_contracts::buffa::{EnumValue, MessageField};
use suyori_contracts::buffa_types::google::protobuf::Timestamp;
use suyori_contracts::connectrpc::{
    ConnectError, Encodable, RequestContext, Response as RpcResponse, Router as ConnectRouter,
    ServiceRequest, ServiceResult, ServiceStream,
};
use suyori_contracts::suyori::relay::v1::{
    RelayControlService, RelayControlServiceExt, RelayDestinationPolicy, RelayGrant,
    RelayGrantKind, RelayGrantLimits, RenewRelayGrantRequest, RenewRelayGrantResponse,
    ResolveRelayGrantRequest, ResolveRelayGrantResponse, RevocationEvent, RevocationEventKind,
    WatchRevocationsRequest, WatchRevocationsResponse,
};
use suyori_media_relay::config::SecretBytes;
use suyori_media_relay::ticket::{TicketClaims, TicketKind, TicketSigner};
use time::OffsetDateTime;
use tokio::net::TcpListener;
use tokio::sync::{broadcast, mpsc};
use tokio_util::sync::CancellationToken;

/// Deterministic test byte at `offset` for verifying range seeks across huge virtual streams.
pub fn pattern_byte(offset: u64) -> u8 {
    ((offset.wrapping_mul(31).wrapping_add(17)) & 0xff) as u8
}

/// Generate the expected deterministic byte slice for `[start, start + len)`.
pub fn expected_pattern(start: u64, len: usize) -> Vec<u8> {
    (0..len as u64).map(|i| pattern_byte(start + i)).collect()
}

/// Helper to build a protobuf `Timestamp` offset from now.
pub fn timestamp_offset(seconds_from_now: i64) -> Timestamp {
    let target = OffsetDateTime::now_utc() + time::Duration::seconds(seconds_from_now);
    Timestamp {
        seconds: target.unix_timestamp(),
        nanos: target.nanosecond() as i32,
        ..Default::default()
    }
}

/// Helper to sign a valid `/media/` ticket with the test signing key.
pub fn sign_ticket(
    key: &[u8],
    grant_id: &str,
    session_id: &str,
    kind: TicketKind,
    ttl_secs: i64,
) -> String {
    let signer = TicketSigner::new(SecretBytes::new(key.to_vec())).expect("valid key");
    let now = OffsetDateTime::now_utc().unix_timestamp();
    signer
        .sign(&TicketClaims {
            v: 1,
            gid: grant_id.to_owned(),
            sid: session_id.to_owned(),
            k: kind,
            exp: now + ttl_secs,
            iat: Some(now),
        })
        .expect("sign ticket")
}

struct MpscStream<T>(mpsc::UnboundedReceiver<Result<T, ConnectError>>);

impl<T: Unpin> Stream for MpscStream<T> {
    type Item = Result<T, ConnectError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.0.poll_recv(cx)
    }
}

/// Live in-process ConnectRPC `RelayControlService` server for real loopback & container tests.
pub struct MockControlServer {
    pub addr: SocketAddr,
    pub resolve_calls: Arc<AtomicUsize>,
    pub renew_calls: Arc<AtomicUsize>,
    pub watch_connections: Arc<AtomicUsize>,
    state: Arc<ControlState>,
    shutdown: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

struct ControlState {
    expected_bearer: Option<String>,
    grants: Mutex<HashMap<String, RelayGrant>>,
    renewed_grants: Mutex<HashMap<String, RelayGrant>>,
    resolve_calls: Arc<AtomicUsize>,
    renew_calls: Arc<AtomicUsize>,
    watch_connections: Arc<AtomicUsize>,
    revocation_tx: broadcast::Sender<RevocationEvent>,
    history: Mutex<Vec<RevocationEvent>>,
    next_seq: AtomicU64,
    heartbeat_interval: Duration,
    drop_watchers_tx: broadcast::Sender<()>,
    refuse_watchers: AtomicBool,
    suppress_heartbeats: AtomicBool,
}

impl MockControlServer {
    /// Start a real loopback ConnectRPC server hosting `suyori.relay.v1.RelayControlService`.
    pub async fn start(expected_bearer: Option<String>, heartbeat_interval: Duration) -> Self {
        let (revocation_tx, _) = broadcast::channel(256);
        let (drop_watchers_tx, _) = broadcast::channel(16);
        let resolve_calls = Arc::new(AtomicUsize::new(0));
        let renew_calls = Arc::new(AtomicUsize::new(0));
        let watch_connections = Arc::new(AtomicUsize::new(0));
        let state = Arc::new(ControlState {
            expected_bearer,
            grants: Mutex::new(HashMap::new()),
            renewed_grants: Mutex::new(HashMap::new()),
            resolve_calls: Arc::clone(&resolve_calls),
            renew_calls: Arc::clone(&renew_calls),
            watch_connections: Arc::clone(&watch_connections),
            revocation_tx,
            history: Mutex::new(Vec::new()),
            next_seq: AtomicU64::new(0),
            heartbeat_interval,
            drop_watchers_tx,
            refuse_watchers: AtomicBool::new(false),
            suppress_heartbeats: AtomicBool::new(false),
        });

        let connect_router = Arc::clone(&state)
            .register(ConnectRouter::new())
            .into_axum_service();
        let app = Router::new().fallback_service(connect_router);
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind control listener");
        let addr = listener.local_addr().expect("control local_addr");
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    stop.cancelled().await;
                })
                .await;
        });

        Self {
            addr,
            resolve_calls,
            renew_calls,
            watch_connections,
            state,
            shutdown,
            task,
        }
    }

    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn insert_grant(&self, grant: RelayGrant) {
        self.state
            .grants
            .lock()
            .expect("lock")
            .insert(grant.grant_id.clone(), grant);
    }

    pub fn insert_renewed_grant(&self, grant: RelayGrant) {
        self.state
            .renewed_grants
            .lock()
            .expect("lock")
            .insert(grant.grant_id.clone(), grant);
    }

    pub fn emit_revocation(
        &self,
        kind: RevocationEventKind,
        session_id: &str,
        grant_id: &str,
        reason: &str,
    ) -> u64 {
        let seq = self.state.next_seq.fetch_add(1, Ordering::AcqRel) + 1;
        let now = OffsetDateTime::now_utc();
        let event = RevocationEvent {
            sequence: seq,
            kind: EnumValue::from(kind),
            session_id: session_id.to_owned(),
            grant_id: grant_id.to_owned(),
            reason: reason.to_owned(),
            emitted_at: MessageField::some(Timestamp {
                seconds: now.unix_timestamp(),
                nanos: now.nanosecond() as i32,
                ..Default::default()
            }),
            ..Default::default()
        };
        self.state.history.lock().expect("lock").push(event.clone());
        let _ = self.state.revocation_tx.send(event);
        seq
    }

    pub fn set_refuse_watchers(&self, refuse: bool) {
        self.state.refuse_watchers.store(refuse, Ordering::Release);
        if refuse {
            let _ = self.state.drop_watchers_tx.send(());
        }
    }

    pub fn set_suppress_heartbeats(&self, suppress: bool) {
        self.state
            .suppress_heartbeats
            .store(suppress, Ordering::Release);
    }

    pub fn disconnect_active_watchers(&self) {
        let _ = self.state.drop_watchers_tx.send(());
    }

    pub async fn shutdown(self) {
        self.shutdown.cancel();
        let _ = self.state.drop_watchers_tx.send(());
        let _ = self.task.await;
    }
}

impl ControlState {
    fn check_auth(&self, ctx: &RequestContext) -> Result<(), ConnectError> {
        let Some(expected) = &self.expected_bearer else {
            return Ok(());
        };
        let Some(raw) = ctx.header(AUTHORIZATION).and_then(|v| v.to_str().ok()) else {
            return Err(ConnectError::unauthenticated("missing bearer token"));
        };
        let expected_header = format!("Bearer {expected}");
        if raw.as_bytes().ct_eq(expected_header.as_bytes()).into() {
            Ok(())
        } else {
            Err(ConnectError::unauthenticated("invalid bearer token"))
        }
    }
}

impl RelayControlService for ControlState {
    async fn resolve_relay_grant<'a>(
        &'a self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ResolveRelayGrantRequest>,
    ) -> ServiceResult<impl Encodable<ResolveRelayGrantResponse> + Send + use<'a>> {
        self.check_auth(&ctx)?;
        self.resolve_calls.fetch_add(1, Ordering::AcqRel);
        let req = request.to_owned_message();
        let grant_id = extract_gid_from_ticket(&req.ticket)
            .ok_or_else(|| ConnectError::invalid_argument("invalid ticket"))?;
        let grant = self
            .grants
            .lock()
            .expect("lock")
            .get(&grant_id)
            .cloned()
            .ok_or_else(|| ConnectError::not_found("grant not found"))?;
        if req.expected_kind != EnumValue::from(RelayGrantKind::RELAY_GRANT_KIND_UNSPECIFIED)
            && grant.kind != req.expected_kind
        {
            return Err(ConnectError::permission_denied("grant kind mismatch"));
        }
        Ok(RpcResponse::new(ResolveRelayGrantResponse {
            grant: MessageField::some(grant),
            ..Default::default()
        }))
    }

    async fn renew_relay_grant<'a>(
        &'a self,
        ctx: RequestContext,
        request: ServiceRequest<'_, RenewRelayGrantRequest>,
    ) -> ServiceResult<impl Encodable<RenewRelayGrantResponse> + Send + use<'a>> {
        self.check_auth(&ctx)?;
        self.renew_calls.fetch_add(1, Ordering::AcqRel);
        let req = request.to_owned_message();
        let renewed = self
            .renewed_grants
            .lock()
            .expect("lock")
            .get(&req.grant_id)
            .cloned()
            .ok_or_else(|| ConnectError::failed_precondition("grant cannot be renewed"))?;
        self.grants
            .lock()
            .expect("lock")
            .insert(renewed.grant_id.clone(), renewed.clone());
        Ok(RpcResponse::new(RenewRelayGrantResponse {
            grant: MessageField::some(renewed),
            ..Default::default()
        }))
    }

    async fn watch_revocations(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, WatchRevocationsRequest>,
    ) -> ServiceResult<ServiceStream<impl Encodable<WatchRevocationsResponse> + Send + use<>>> {
        self.check_auth(&ctx)?;
        if self.refuse_watchers.load(Ordering::Acquire) {
            return Err(ConnectError::unavailable("revocation stream offline"));
        }
        self.watch_connections.fetch_add(1, Ordering::AcqRel);
        let after = request.after_sequence;
        let replay: Vec<RevocationEvent> = self
            .history
            .lock()
            .expect("lock")
            .iter()
            .filter(|ev| ev.sequence > after)
            .cloned()
            .collect();

        let (tx, rx) = mpsc::unbounded_channel();
        let mut live_rx = self.revocation_tx.subscribe();
        let mut drop_rx = self.drop_watchers_tx.subscribe();
        let heartbeat_interval = self.heartbeat_interval;
        // Emit immediate heartbeat on connect if not suppressed so subscribers see live liveness.
        let initial_suppress = self.suppress_heartbeats.load(Ordering::Acquire);
        let next_seq = self.next_seq.load(Ordering::Acquire);
        tokio::spawn(async move {
            for ev in replay {
                if tx
                    .send(Ok(WatchRevocationsResponse {
                        event: MessageField::some(ev),
                        ..Default::default()
                    }))
                    .is_err()
                {
                    return;
                }
            }
            if !initial_suppress {
                let now = OffsetDateTime::now_utc();
                let _ = tx.send(Ok(WatchRevocationsResponse {
                    event: MessageField::some(RevocationEvent {
                        sequence: next_seq,
                        kind: EnumValue::from(RevocationEventKind::REVOCATION_EVENT_KIND_HEARTBEAT),
                        emitted_at: MessageField::some(Timestamp {
                            seconds: now.unix_timestamp(),
                            nanos: now.nanosecond() as i32,
                            ..Default::default()
                        }),
                        ..Default::default()
                    }),
                    ..Default::default()
                }));
            }
            let mut ticker = tokio::time::interval(heartbeat_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = drop_rx.recv() => break,
                    res = live_rx.recv() => {
                        match res {
                            Ok(ev) => {
                                if tx.send(Ok(WatchRevocationsResponse {
                                    event: MessageField::some(ev),
                                    ..Default::default()
                                })).is_err() {
                                    break;
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => {
                                let _ = tx.send(Ok(WatchRevocationsResponse {
                                    event: MessageField::some(RevocationEvent {
                                        kind: EnumValue::from(RevocationEventKind::REVOCATION_EVENT_KIND_FULL_CLEAR),
                                        ..Default::default()
                                    }),
                                    ..Default::default()
                                }));
                            }
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                    _ = ticker.tick() => {
                        if !initial_suppress {
                            let now = OffsetDateTime::now_utc();
                            if tx.send(Ok(WatchRevocationsResponse {
                                event: MessageField::some(RevocationEvent {
                                    kind: EnumValue::from(RevocationEventKind::REVOCATION_EVENT_KIND_HEARTBEAT),
                                    emitted_at: MessageField::some(Timestamp {
                                        seconds: now.unix_timestamp(),
                                        nanos: now.nanosecond() as i32,
                                        ..Default::default()
                                    }),
                                    ..Default::default()
                                }),
                                ..Default::default()
                            })).is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        });

        RpcResponse::stream_ok(MpscStream(rx))
    }
}

fn extract_gid_from_ticket(ticket: &str) -> Option<String> {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let payload_b64 = ticket.split('.').nth(1)?;
    let decoded = URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
    let claims: serde_json::Value = serde_json::from_slice(&decoded).ok()?;
    claims.get("gid")?.as_str().map(ToOwned::to_owned)
}

/// Real loopback HTTP Range/Streaming/Slow/Redirect upstream server.
pub struct MockUpstreamServer {
    pub addr: SocketAddr,
    pub state: Arc<UpstreamState>,
    shutdown: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

/// Configurable sequence for a stateful `/progressive/{id}` upstream endpoint.
#[derive(Clone, Debug)]
pub struct ProgressivePlan {
    pub remaining_503: usize,
    pub retry_after: Option<String>,
    pub virtual_size: u64,
    pub content_type: &'static str,
    pub error_body_min_len: usize,
}

/// Configurable sequence for a stateful `/rate-limited/{id}` upstream endpoint returning `429`.
#[derive(Clone, Debug)]
pub struct RateLimitPlan {
    pub remaining_429: usize,
    pub retry_after: Option<String>,
    pub virtual_size: u64,
    pub content_type: &'static str,
    pub error_body_min_len: usize,
}

pub struct UpstreamState {
    pub virtual_size: u64,
    pub required_secret_header: Option<(String, String)>,
    pub saw_client_cookie: AtomicBool,
    pub saw_client_authorization: AtomicBool,
    pub saw_upstream_secret: AtomicBool,
    pub slow_streams_started: AtomicUsize,
    pub slow_streams_dropped: AtomicUsize,
    pub cross_host_redirect_target: Mutex<Option<String>>,
    pub progressive_plans: Mutex<HashMap<String, ProgressivePlan>>,
    pub rate_limit_plans: Mutex<HashMap<String, RateLimitPlan>>,
    pub delayed_header_durations: Mutex<HashMap<String, Duration>>,
}

impl MockUpstreamServer {
    pub async fn start(
        virtual_size: u64,
        required_secret_header: Option<(String, String)>,
    ) -> Self {
        let state = Arc::new(UpstreamState {
            virtual_size,
            required_secret_header,
            saw_client_cookie: AtomicBool::new(false),
            saw_client_authorization: AtomicBool::new(false),
            saw_upstream_secret: AtomicBool::new(false),
            slow_streams_started: AtomicUsize::new(0),
            slow_streams_dropped: AtomicUsize::new(0),
            cross_host_redirect_target: Mutex::new(None),
            progressive_plans: Mutex::new(HashMap::new()),
            rate_limit_plans: Mutex::new(HashMap::new()),
            delayed_header_durations: Mutex::new(HashMap::new()),
        });

        let app = Router::new()
            .route("/media/{id}", get(serve_media).head(serve_media))
            .route("/hls/{id}/{filename}", get(serve_hls).head(serve_hls))
            .route(
                "/hls-fallback/{id}/{filename}",
                get(serve_hls_fallback).head(serve_hls_fallback),
            )
            .route(
                "/hls-progressive/{id}/{filename}",
                get(serve_hls_progressive).head(serve_hls_progressive),
            )
            .route(
                "/hls-rate-limited/{id}/{filename}",
                get(serve_hls_rate_limited).head(serve_hls_rate_limited),
            )
            .route("/generic/{id}", get(serve_generic_ct))
            .route("/expired/{id}", get(serve_expired).head(serve_expired))
            .route(
                "/progressive/{id}",
                get(serve_progressive).head(serve_progressive),
            )
            .route(
                "/rate-limited/{id}",
                get(serve_rate_limited).head(serve_rate_limited),
            )
            .route("/delayed-headers/{id}", get(serve_delayed_headers))
            .route("/stalled-body/{id}", get(serve_stalled_body))
            .route("/slow/{id}", get(serve_slow))
            .route("/redirect-same/{id}", get(serve_redirect_same))
            .route("/redirect-cross/{id}", get(serve_redirect_cross))
            .route("/redirect-ssrf/{id}", get(serve_redirect_ssrf))
            .route("/redirect-loop/{id}", get(serve_redirect_loop))
            .with_state(Arc::clone(&state));

        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind upstream listener");
        let addr = listener.local_addr().expect("upstream local_addr");
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    stop.cancelled().await;
                })
                .await;
        });

        Self {
            addr,
            state,
            shutdown,
            task,
        }
    }

    pub fn url(&self, path: &str) -> String {
        format!("http://{}{}", self.addr, path)
    }

    pub fn set_cross_host_redirect_target(&self, url: String) {
        *self.state.cross_host_redirect_target.lock().expect("lock") = Some(url);
    }

    pub fn set_progressive_plan(&self, id: &str, plan: ProgressivePlan) {
        self.state
            .progressive_plans
            .lock()
            .expect("lock")
            .insert(id.to_owned(), plan);
    }

    pub fn set_rate_limit_plan(&self, id: &str, plan: RateLimitPlan) {
        self.state
            .rate_limit_plans
            .lock()
            .expect("lock")
            .insert(id.to_owned(), plan);
    }

    pub fn set_delayed_header_duration(&self, id: &str, delay: Duration) {
        self.state
            .delayed_header_durations
            .lock()
            .expect("lock")
            .insert(id.to_owned(), delay);
    }

    pub async fn shutdown(self) {
        self.shutdown.cancel();
        let _ = self.task.await;
    }
}

fn inspect_incoming_headers(state: &UpstreamState, headers: &HeaderMap) -> bool {
    if headers.contains_key(COOKIE) {
        state.saw_client_cookie.store(true, Ordering::Release);
    }
    if headers.contains_key(AUTHORIZATION) {
        state
            .saw_client_authorization
            .store(true, Ordering::Release);
    }
    if let Some((name, expected)) = &state.required_secret_header {
        let matched = headers
            .get(name.as_str())
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v == expected);
        if matched {
            state.saw_upstream_secret.store(true, Ordering::Release);
        }
        return matched;
    }
    true
}

async fn serve_media(
    State(state): State<Arc<UpstreamState>>,
    Path(_id): Path<String>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    if !inspect_incoming_headers(&state, &headers) {
        return (StatusCode::FORBIDDEN, "missing upstream secret").into_response();
    }
    serve_virtual_bytes(state.virtual_size, method, &headers, "video/x-matroska")
}

async fn serve_generic_ct(
    State(state): State<Arc<UpstreamState>>,
    Path(_id): Path<String>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    inspect_incoming_headers(&state, &headers);
    serve_virtual_bytes(1024, method, &headers, "application/octet-stream")
}

/// Deterministic HLS VOD playlist fixture served by `/hls/{id}/index.m3u8`.
pub const MOCK_HLS_PLAYLIST: &str = "#EXTM3U\n#EXT-X-VERSION:7\n#EXT-X-TARGETDURATION:4\n#EXT-X-MAP:URI=\"init.mp4\"\n#EXTINF:4.000,\nseg_00000.m4s\n#EXTINF:4.000,\nseg_00001.ts\n#EXT-X-ENDLIST\n";

async fn serve_hls(
    State(state): State<Arc<UpstreamState>>,
    Path((_id, filename)): Path<(String, String)>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    if !inspect_incoming_headers(&state, &headers) {
        return (StatusCode::FORBIDDEN, "missing upstream secret").into_response();
    }
    if filename.ends_with(".m3u8") {
        let builder = Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/vnd.apple.mpegurl")
            .header(CONTENT_LENGTH, MOCK_HLS_PLAYLIST.len().to_string())
            .header(SET_COOKIE, "hls_origin_cookie=secret")
            .header(SERVER, "secret-hls-worker")
            .header(
                HeaderName::from_static("x-upstream-internal"),
                "secret-hls-pod",
            );
        return if method == Method::HEAD {
            builder.body(Body::empty()).expect("hls head")
        } else {
            builder
                .body(Body::from(MOCK_HLS_PLAYLIST))
                .expect("hls playlist")
        };
    }
    match filename.as_str() {
        "init.mp4" | "init_v.mp4" => serve_virtual_bytes(768, method, &headers, "video/mp4"),
        name if name.starts_with("init_a") && name.ends_with(".mp4") => {
            serve_virtual_bytes(512, method, &headers, "audio/mp4")
        }
        name if name.starts_with("seg_a") && name.ends_with(".m4s") => {
            serve_virtual_bytes(1024, method, &headers, "audio/iso.segment")
        }
        name if name.ends_with(".m4s") => {
            serve_virtual_bytes(4096, method, &headers, "video/iso.segment")
        }
        name if name.ends_with(".ts") => serve_virtual_bytes(2048, method, &headers, "video/mp2t"),
        _ => (StatusCode::OK, "UNEXPECTED_SIBLING_LEAK").into_response(),
    }
}

async fn serve_hls_fallback(
    State(state): State<Arc<UpstreamState>>,
    Path((_id, filename)): Path<(String, String)>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    if !inspect_incoming_headers(&state, &headers) {
        return (StatusCode::FORBIDDEN, "missing upstream secret").into_response();
    }
    if filename.ends_with(".m3u8") {
        // Chunked/no Content-Length and missing Content-Type to verify relay fallback + no stale clamp.
        let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(2);
        tokio::spawn(async move {
            let _ = tx
                .send(Ok(Bytes::from_static(MOCK_HLS_PLAYLIST.as_bytes())))
                .await;
        });
        let stream = tokio_stream::wrappers::ReceiverStream::new(rx);
        let builder = Response::builder().status(StatusCode::OK);
        return if method == Method::HEAD {
            builder.body(Body::empty()).expect("hls fallback head")
        } else {
            builder
                .body(Body::from_stream(stream))
                .expect("hls fallback body")
        };
    }
    match filename.as_str() {
        "init.mp4" | "init_v.mp4" => {
            serve_virtual_bytes(768, method, &headers, "application/octet-stream")
        }
        name if name.starts_with("init_a") && name.ends_with(".mp4") => {
            serve_virtual_bytes(512, method, &headers, "application/octet-stream")
        }
        name if name.starts_with("seg_a") && name.ends_with(".m4s") => {
            serve_virtual_bytes(1024, method, &headers, "application/octet-stream")
        }
        name if name.ends_with(".m4s") => {
            serve_virtual_bytes(4096, method, &headers, "application/octet-stream")
        }
        name if name.ends_with(".ts") => {
            let body = expected_pattern(0, 2048);
            let builder = Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_LENGTH, body.len().to_string());
            if method == Method::HEAD {
                builder.body(Body::empty()).expect("ts head")
            } else {
                builder.body(Body::from(body)).expect("ts body")
            }
        }
        _ => (StatusCode::NOT_FOUND, "missing").into_response(),
    }
}

async fn serve_hls_progressive(
    State(state): State<Arc<UpstreamState>>,
    Path((id, filename)): Path<(String, String)>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    let key = format!("{id}/{filename}");
    serve_progressive(State(state), Path(key), method, headers).await
}

async fn serve_hls_rate_limited(
    State(state): State<Arc<UpstreamState>>,
    Path((id, filename)): Path<(String, String)>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    let key = format!("{id}/{filename}");
    serve_rate_limited(State(state), Path(key), method, headers).await
}

fn serve_virtual_bytes(
    total: u64,
    method: Method,
    headers: &HeaderMap,
    content_type: &'static str,
) -> Response {
    let (status, start, end) =
        if let Some(raw_range) = headers.get(RANGE).and_then(|v| v.to_str().ok()) {
            match parse_single_range(raw_range, total) {
                Some((s, e)) => (StatusCode::PARTIAL_CONTENT, s, e),
                None => {
                    let mut resp = Response::new(Body::empty());
                    *resp.status_mut() = StatusCode::RANGE_NOT_SATISFIABLE;
                    resp.headers_mut().insert(
                        CONTENT_RANGE,
                        HeaderValue::from_str(&format!("bytes */{total}")).expect("hdr"),
                    );
                    return resp;
                }
            }
        } else {
            (StatusCode::OK, 0, total.saturating_sub(1))
        };

    let len = if total == 0 { 0 } else { end - start + 1 };
    let mut builder = Response::builder()
        .status(status)
        .header(CONTENT_TYPE, content_type)
        .header(CONTENT_LENGTH, len.to_string())
        .header(ACCEPT_RANGES, "bytes")
        .header(ETAG, "\"virtual-v1\"")
        // Decoy headers that media-relay MUST strip:
        .header(SET_COOKIE, "upstream_session=leaked_secret; Path=/")
        .header(SERVER, "secret-origin-node-9")
        .header(
            HeaderName::from_static("x-upstream-internal"),
            "secret-cdn-edge",
        );

    if status == StatusCode::PARTIAL_CONTENT {
        builder = builder.header(CONTENT_RANGE, format!("bytes {start}-{end}/{total}"));
    }

    if method == Method::HEAD {
        return builder.body(Body::empty()).expect("head response");
    }

    let body_stream = VirtualByteStream {
        cursor: start,
        end_exclusive: start + len,
        chunk_size: 32 * 1024,
    };
    builder
        .body(Body::from_stream(body_stream))
        .expect("stream response")
}

struct VirtualByteStream {
    cursor: u64,
    end_exclusive: u64,
    chunk_size: usize,
}

impl Stream for VirtualByteStream {
    type Item = Result<Bytes, std::io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.cursor >= self.end_exclusive {
            return Poll::Ready(None);
        }
        let remaining = (self.end_exclusive - self.cursor) as usize;
        let to_send = remaining.min(self.chunk_size);
        let chunk = expected_pattern(self.cursor, to_send);
        self.cursor += to_send as u64;
        Poll::Ready(Some(Ok(Bytes::from(chunk))))
    }
}

async fn serve_expired(
    State(state): State<Arc<UpstreamState>>,
    Path(_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    inspect_incoming_headers(&state, &headers);
    Response::builder()
        .status(StatusCode::FORBIDDEN)
        .header(WWW_AUTHENTICATE, "Bearer realm=\"secret-upstream-token\"")
        .header(SET_COOKIE, "upstream_err_cookie=leak")
        .body(Body::from(
            "upstream rejected https://secret-origin.invalid/private-token-xyz",
        ))
        .expect("403 response")
}

async fn serve_progressive(
    State(state): State<Arc<UpstreamState>>,
    Path(id): Path<String>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    if !inspect_incoming_headers(&state, &headers) {
        return (StatusCode::FORBIDDEN, "missing upstream secret").into_response();
    }
    let next_action = {
        let mut plans = state.progressive_plans.lock().expect("lock");
        let Some(plan) = plans.get_mut(&id) else {
            return (StatusCode::NOT_FOUND, "unknown progressive plan").into_response();
        };
        if plan.remaining_503 > 0 {
            plan.remaining_503 -= 1;
            Err((plan.retry_after.clone(), plan.error_body_min_len))
        } else {
            Ok((plan.virtual_size, plan.content_type))
        }
    };
    match next_action {
        Ok((virtual_size, content_type)) => {
            serve_virtual_bytes(virtual_size, method, &headers, content_type)
        }
        Err((retry_after, min_len)) => {
            let mut body = String::from(
                "upstream progressive wait https://secret-origin.invalid/private-progressive-token",
            );
            if body.len() < min_len {
                body.push_str(&"x".repeat(min_len - body.len()));
            }
            let mut builder = Response::builder()
                .status(StatusCode::SERVICE_UNAVAILABLE)
                .header(CONTENT_TYPE, "text/plain")
                .header(CONTENT_LENGTH, body.len().to_string())
                .header(SET_COOKIE, "upstream_503_cookie=leak")
                .header(SERVER, "secret-transform-worker")
                .header(WWW_AUTHENTICATE, "Bearer realm=\"secret-upstream\"")
                .header(LOCATION, "https://secret-origin.invalid/internal")
                .header(
                    HeaderName::from_static("x-upstream-internal"),
                    "secret-worker-pod",
                );
            if let Some(ra) = retry_after {
                builder = builder.header(RETRY_AFTER, ra);
            }
            if method == Method::HEAD {
                builder.body(Body::empty()).expect("503 head response")
            } else {
                builder.body(Body::from(body)).expect("503 body response")
            }
        }
    }
}

async fn serve_rate_limited(
    State(state): State<Arc<UpstreamState>>,
    Path(id): Path<String>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    if !inspect_incoming_headers(&state, &headers) {
        return (StatusCode::FORBIDDEN, "missing upstream secret").into_response();
    }
    let next_action = {
        let mut plans = state.rate_limit_plans.lock().expect("lock");
        let Some(plan) = plans.get_mut(&id) else {
            return (StatusCode::NOT_FOUND, "unknown rate-limit plan").into_response();
        };
        if plan.remaining_429 > 0 {
            plan.remaining_429 -= 1;
            Err((plan.retry_after.clone(), plan.error_body_min_len))
        } else {
            Ok((plan.virtual_size, plan.content_type))
        }
    };
    match next_action {
        Ok((virtual_size, content_type)) => {
            serve_virtual_bytes(virtual_size, method, &headers, content_type)
        }
        Err((retry_after, min_len)) => {
            let mut body = String::from(
                "upstream rate limited https://secret-origin.invalid/private-rate-limit-token",
            );
            if body.len() < min_len {
                body.push_str(&"x".repeat(min_len - body.len()));
            }
            let mut builder = Response::builder()
                .status(StatusCode::TOO_MANY_REQUESTS)
                .header(CONTENT_TYPE, "text/plain")
                .header(CONTENT_LENGTH, body.len().to_string())
                .header(SET_COOKIE, "upstream_429_cookie=leak")
                .header(SERVER, "secret-upstream-edge")
                .header(WWW_AUTHENTICATE, "Bearer realm=\"secret-upstream\"")
                .header(LOCATION, "https://secret-origin.invalid/rate-limit")
                .header(
                    HeaderName::from_static("x-upstream-internal"),
                    "secret-edge-node",
                )
                .header(HeaderName::from_static("x-ratelimit-remaining"), "0");
            if let Some(ra) = retry_after {
                builder = builder.header(RETRY_AFTER, ra);
            }
            if method == Method::HEAD {
                builder.body(Body::empty()).expect("429 head response")
            } else {
                builder.body(Body::from(body)).expect("429 body response")
            }
        }
    }
}

struct SlowStreamDropGuard {
    state: Arc<UpstreamState>,
}

impl Drop for SlowStreamDropGuard {
    fn drop(&mut self) {
        self.state
            .slow_streams_dropped
            .fetch_add(1, Ordering::AcqRel);
    }
}

async fn serve_delayed_headers(
    State(state): State<Arc<UpstreamState>>,
    Path(id): Path<String>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    if !inspect_incoming_headers(&state, &headers) {
        return (StatusCode::FORBIDDEN, "missing upstream secret").into_response();
    }
    let delay = state
        .delayed_header_durations
        .lock()
        .expect("lock")
        .get(&id)
        .copied()
        .unwrap_or(Duration::ZERO);
    tokio::time::sleep(delay).await;
    serve_virtual_bytes(1024, method, &headers, "video/mp4")
}

async fn serve_stalled_body(
    State(state): State<Arc<UpstreamState>>,
    Path(_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    if !inspect_incoming_headers(&state, &headers) {
        return (StatusCode::FORBIDDEN, "missing upstream secret").into_response();
    }
    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(2);
    tokio::spawn(async move {
        let _ = tx.send(Ok(Bytes::from(expected_pattern(0, 1024)))).await;
        std::future::pending::<()>().await;
    });
    let stream = tokio_stream::wrappers::ReceiverStream::new(rx);
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "video/mp4")
        .header(ACCEPT_RANGES, "bytes")
        .body(Body::from_stream(stream))
        .expect("stalled response")
}

async fn serve_slow(
    State(state): State<Arc<UpstreamState>>,
    Path(_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    inspect_incoming_headers(&state, &headers);
    state.slow_streams_started.fetch_add(1, Ordering::AcqRel);
    let guard = SlowStreamDropGuard {
        state: Arc::clone(&state),
    };
    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
    tokio::spawn(async move {
        let _guard = guard;
        let mut seq = 0u64;
        loop {
            let chunk = Bytes::from(expected_pattern(seq * 1024, 1024));
            if tx.send(Ok(chunk)).await.is_err() {
                break;
            }
            seq += 1;
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    });
    let stream = tokio_stream::wrappers::ReceiverStream::new(rx);
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "video/x-matroska")
        .header(ACCEPT_RANGES, "bytes")
        .body(Body::from_stream(stream))
        .expect("slow response")
}

async fn serve_redirect_same(Path(id): Path<String>) -> Response {
    Response::builder()
        .status(StatusCode::FOUND)
        .header(LOCATION, format!("/media/{id}"))
        .body(Body::empty())
        .expect("redirect")
}

async fn serve_redirect_cross(State(state): State<Arc<UpstreamState>>) -> Response {
    let target = state
        .cross_host_redirect_target
        .lock()
        .expect("lock")
        .clone()
        .unwrap_or_else(|| "http://127.0.0.1:1/unreachable".into());
    Response::builder()
        .status(StatusCode::FOUND)
        .header(LOCATION, target)
        .body(Body::empty())
        .expect("redirect")
}

async fn serve_redirect_ssrf() -> Response {
    Response::builder()
        .status(StatusCode::FOUND)
        .header(LOCATION, "http://169.254.169.254/latest/meta-data/")
        .body(Body::empty())
        .expect("redirect")
}

async fn serve_redirect_loop(Path(id): Path<String>) -> Response {
    Response::builder()
        .status(StatusCode::FOUND)
        .header(LOCATION, format!("/redirect-loop/{id}"))
        .body(Body::empty())
        .expect("redirect")
}

fn parse_single_range(header: &str, total: u64) -> Option<(u64, u64)> {
    let spec = header.trim().strip_prefix("bytes=")?;
    if spec.contains(',') || total == 0 {
        return None;
    }
    let (start_s, end_s) = spec.split_once('-')?;
    if start_s.is_empty() {
        let suffix: u64 = end_s.parse().ok()?;
        if suffix == 0 {
            return None;
        }
        let start = total.saturating_sub(suffix);
        return Some((start, total - 1));
    }
    let start: u64 = start_s.parse().ok()?;
    if start >= total {
        return None;
    }
    let end = if end_s.is_empty() {
        total - 1
    } else {
        end_s.parse::<u64>().ok()?.min(total - 1)
    };
    if end < start {
        return None;
    }
    Some((start, end))
}

/// Build a `RelayGrant` targeting our loopback mock upstream with configurable policy & limits.
#[allow(clippy::too_many_arguments)]
pub fn make_grant(
    grant_id: &str,
    session_id: &str,
    kind: RelayGrantKind,
    revision: u64,
    upstream_url: String,
    expires_in_secs: i64,
    renewable: bool,
    policy: RelayDestinationPolicy,
    limits: RelayGrantLimits,
) -> RelayGrant {
    let mut upstream_headers = RelayGrant::default().upstream_headers;
    upstream_headers.insert("x-upstream-secret".into(), "top-secret-origin-token".into());
    RelayGrant {
        grant_id: grant_id.to_owned(),
        session_id: session_id.to_owned(),
        kind: EnumValue::from(kind),
        revision,
        upstream_url,
        upstream_headers,
        content_type: Some("video/x-matroska".into()),
        content_length: None,
        supports_byte_range: true,
        expires_at: MessageField::some(timestamp_offset(expires_in_secs)),
        renewable,
        limits: MessageField::some(limits),
        destination_policy: MessageField::some(policy),
        ..Default::default()
    }
}
