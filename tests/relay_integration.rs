//! End-to-end loopback integration tests exercising `suyori-media-relay` against a real
//! ConnectRPC `RelayControlService` server and real HTTP Range/Streaming upstream origins.

mod common;

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::time::Duration;

use futures_util::StreamExt;
use http::StatusCode;
use suyori_contracts::suyori::relay::v1::{
    RelayDestinationPolicy, RelayGrantKind, RelayGrantLimits, RevocationEventKind,
};
use suyori_media_relay::MediaRelay;
use suyori_media_relay::config::{RelayConfig, RelaySecrets};
use suyori_media_relay::ticket::TicketKind;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

use common::{
    MockControlServer, MockUpstreamServer, ProgressivePlan, RateLimitPlan, expected_pattern,
    make_grant, sign_ticket,
};

const TEST_SIGNING_KEY: &[u8] = b"suyori-media-relay-integration-signing-key-32b";
const TEST_CONTROL_TOKEN: &str = "suyori-internal-control-bearer-secret";

struct RunningRelay {
    addr: SocketAddr,
    relay: MediaRelay,
    shutdown: CancellationToken,
    server_task: tokio::task::JoinHandle<()>,
    bg: suyori_media_relay::BackgroundTasks,
}

impl RunningRelay {
    async fn start(control_endpoint: String, mut config: RelayConfig) -> Self {
        config.control_endpoint = control_endpoint;
        let secrets = RelaySecrets::from_raw(TEST_SIGNING_KEY, Some(TEST_CONTROL_TOKEN.into()))
            .expect("secrets");
        let relay = MediaRelay::try_new(config, secrets).expect("build relay");
        let shutdown = CancellationToken::new();
        let bg = relay.spawn_background(shutdown.clone());
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind relay");
        let addr = listener.local_addr().expect("relay addr");
        let router = relay.media_router();
        let stop = shutdown.clone();
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, router)
                .with_graceful_shutdown(async move {
                    stop.cancelled().await;
                })
                .await;
        });
        Self {
            addr,
            relay,
            shutdown,
            server_task,
            bg,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{}", self.addr, path)
    }

    async fn wait_ready(&self) {
        let client = reqwest::Client::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if let Ok(resp) = client.get(self.url("/readyz")).send().await
                && resp.status() == StatusCode::OK
            {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "relay did not become ready in time"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    async fn shutdown(self) {
        self.shutdown.cancel();
        let _ = self.server_task.await;
        self.bg.shutdown().await;
    }
}

fn default_test_config(instance_id: &str) -> RelayConfig {
    RelayConfig {
        instance_id: instance_id.into(),
        revocation_staleness_window: Duration::from_secs(10),
        revocation_fail_closed: true,
        revocation_reconnect_min: Duration::from_millis(50),
        revocation_reconnect_max: Duration::from_millis(250),
        ..Default::default()
    }
}

fn loopback_policy() -> RelayDestinationPolicy {
    RelayDestinationPolicy {
        allow_private_networks: true,
        max_redirects: 2,
        allow_cross_host_redirects: false,
        require_tls: false,
        upstream_timeout_ms: 5000,
        ..Default::default()
    }
}

#[tokio::test]
async fn range_streaming_zero_core_rpcs_on_cache_hit_and_ticket_isolation() {
    let control =
        MockControlServer::start(Some(TEST_CONTROL_TOKEN.into()), Duration::from_millis(500)).await;
    let upstream = MockUpstreamServer::start(
        64 * 1024 * 1024,
        Some(("x-upstream-secret".into(), "top-secret-origin-token".into())),
    )
    .await;

    control.insert_grant(make_grant(
        "grant-stream-1",
        "sess-1",
        RelayGrantKind::RELAY_GRANT_KIND_STREAM,
        1,
        upstream.url("/media/ep1"),
        300,
        true,
        loopback_policy(),
        RelayGrantLimits::default(),
    ));
    control.insert_grant(make_grant(
        "grant-asset-1",
        "sess-1",
        RelayGrantKind::RELAY_GRANT_KIND_ASSET,
        1,
        upstream.url("/generic/sub1"),
        300,
        false,
        loopback_policy(),
        RelayGrantLimits::default(),
    ));

    let relay = RunningRelay::start(control.base_url(), default_test_config("relay-a")).await;
    relay.wait_ready().await;

    let client = reqwest::Client::new();
    let stream_ticket = sign_ticket(
        TEST_SIGNING_KEY,
        "grant-stream-1",
        "sess-1",
        TicketKind::Stream,
        300,
    );
    let asset_ticket = sign_ticket(
        TEST_SIGNING_KEY,
        "grant-asset-1",
        "sess-1",
        TicketKind::Asset,
        300,
    );

    // 1. Initial HEAD + multiple byte-range seeks across 64 MiB virtual file.
    let head = client
        .head(relay.url(&format!("/media/streams/{stream_ticket}")))
        .send()
        .await
        .expect("head");
    assert_eq!(head.status(), StatusCode::OK);
    assert_eq!(head.headers()["content-length"], "67108864");
    assert_eq!(head.headers()["accept-ranges"], "bytes");
    assert_eq!(
        head.headers()["access-control-expose-headers"],
        "Accept-Ranges, Content-Length, Content-Range, Content-Type, ETag, X-Suyori-Subtitle-Complete"
    );
    assert_eq!(
        head.headers()["cache-control"],
        "private, no-store, no-transform"
    );
    assert_eq!(head.headers()["x-content-type-options"], "nosniff");

    for (start, end) in [
        (0u64, 1023u64),
        (1_048_576, 1_052_671),
        (67_108_800, 67_108_863),
    ] {
        let resp = client
            .get(relay.url(&format!("/media/streams/{stream_ticket}")))
            .header("Range", format!("bytes={start}-{end}"))
            .send()
            .await
            .expect("range get");
        assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            resp.headers()["content-range"],
            format!("bytes {start}-{end}/67108864")
        );
        let body = resp.bytes().await.expect("body");
        assert_eq!(
            body.as_ref(),
            expected_pattern(start, (end - start + 1) as usize)
        );
    }

    // Zero extra Core RPCs after initial cache fill!
    assert_eq!(control.resolve_calls.load(Ordering::Acquire), 1);

    // 2. Asset endpoint uses Content-Type fallback when upstream sends application/octet-stream.
    let asset_resp = client
        .get(relay.url(&format!("/media/assets/{asset_ticket}")))
        .send()
        .await
        .expect("asset get");
    assert_eq!(asset_resp.status(), StatusCode::OK);
    assert_eq!(asset_resp.headers()["content-type"], "video/x-matroska");
    assert_eq!(asset_resp.bytes().await.expect("asset bytes").len(), 1024);

    // 3. Strict endpoint isolation & HTTP method restriction (zero extra Core RPCs).
    let calls_before = control.resolve_calls.load(Ordering::Acquire);
    let wrong_route = client
        .get(relay.url(&format!("/media/streams/{asset_ticket}")))
        .send()
        .await
        .expect("wrong route");
    assert_eq!(wrong_route.status(), StatusCode::FORBIDDEN);

    let post_resp = client
        .post(relay.url(&format!("/media/streams/{stream_ticket}")))
        .send()
        .await
        .expect("post");
    assert_eq!(post_resp.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(post_resp.headers()["allow"], "GET, HEAD");

    let expired_ticket = sign_ticket(
        TEST_SIGNING_KEY,
        "grant-stream-1",
        "sess-1",
        TicketKind::Stream,
        -10,
    );
    let expired_resp = client
        .get(relay.url(&format!("/media/streams/{expired_ticket}")))
        .send()
        .await
        .expect("expired");
    assert_eq!(expired_resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(control.resolve_calls.load(Ordering::Acquire), calls_before);

    relay.shutdown().await;
    upstream.shutdown().await;
    control.shutdown().await;
}

#[tokio::test]
async fn credential_and_upstream_header_non_leakage() {
    let control =
        MockControlServer::start(Some(TEST_CONTROL_TOKEN.into()), Duration::from_millis(500)).await;
    let upstream = MockUpstreamServer::start(
        4096,
        Some(("x-upstream-secret".into(), "top-secret-origin-token".into())),
    )
    .await;

    control.insert_grant(make_grant(
        "grant-sec",
        "sess-sec",
        RelayGrantKind::RELAY_GRANT_KIND_STREAM,
        1,
        upstream.url("/media/1"),
        300,
        false,
        loopback_policy(),
        RelayGrantLimits::default(),
    ));
    control.insert_grant(make_grant(
        "grant-err",
        "sess-err",
        RelayGrantKind::RELAY_GRANT_KIND_STREAM,
        1,
        upstream.url("/expired/1"),
        300,
        false,
        loopback_policy(),
        RelayGrantLimits::default(),
    ));

    let relay = RunningRelay::start(control.base_url(), default_test_config("relay-sec")).await;
    relay.wait_ready().await;

    let client = reqwest::Client::new();
    let ok_ticket = sign_ticket(
        TEST_SIGNING_KEY,
        "grant-sec",
        "sess-sec",
        TicketKind::Stream,
        300,
    );
    let resp = client
        .get(relay.url(&format!("/media/streams/{ok_ticket}")))
        .header("Cookie", "suyori_session=super-secret-browser-cookie")
        .header("Authorization", "Bearer client-jwt-must-not-forward")
        .send()
        .await
        .expect("get");
    assert_eq!(resp.status(), StatusCode::OK);
    // Upstream secret arrived at origin, client Cookie/Authorization did NOT!
    assert!(upstream.state.saw_upstream_secret.load(Ordering::Acquire));
    assert!(!upstream.state.saw_client_cookie.load(Ordering::Acquire));
    assert!(
        !upstream
            .state
            .saw_client_authorization
            .load(Ordering::Acquire)
    );
    // Decoy upstream headers were stripped before returning to client!
    assert!(resp.headers().get("set-cookie").is_none());
    assert!(resp.headers().get("server").is_none());
    assert!(resp.headers().get("x-upstream-internal").is_none());
    assert_eq!(resp.bytes().await.expect("bytes").len(), 4096);

    // Non-renewable upstream 403 must never leak WWW-Authenticate, Set-Cookie, or upstream body URL.
    let err_ticket = sign_ticket(
        TEST_SIGNING_KEY,
        "grant-err",
        "sess-err",
        TicketKind::Stream,
        300,
    );
    let err_resp = client
        .get(relay.url(&format!("/media/streams/{err_ticket}")))
        .send()
        .await
        .expect("err get");
    assert_eq!(err_resp.status(), StatusCode::BAD_GATEWAY);
    assert!(err_resp.headers().get("www-authenticate").is_none());
    assert!(err_resp.headers().get("set-cookie").is_none());
    let err_body = err_resp.text().await.expect("err text");
    assert!(!err_body.contains("secret-origin"));
    assert!(!err_body.contains("private-token"));
    assert!(err_body.contains("upstream_unavailable"));

    relay.shutdown().await;
    upstream.shutdown().await;
    control.shutdown().await;
}

#[tokio::test]
async fn transparent_renewal_on_upstream_403_and_local_expiry() {
    let control =
        MockControlServer::start(Some(TEST_CONTROL_TOKEN.into()), Duration::from_millis(500)).await;
    let upstream = MockUpstreamServer::start(
        8192,
        Some(("x-upstream-secret".into(), "top-secret-origin-token".into())),
    )
    .await;

    // Grant 1 starts on /expired/1 (returns 403) and renews to /media/1 (revision 2).
    control.insert_grant(make_grant(
        "grant-renew-403",
        "sess-r1",
        RelayGrantKind::RELAY_GRANT_KIND_STREAM,
        1,
        upstream.url("/expired/1"),
        300,
        true,
        loopback_policy(),
        RelayGrantLimits::default(),
    ));
    control.insert_renewed_grant(make_grant(
        "grant-renew-403",
        "sess-r1",
        RelayGrantKind::RELAY_GRANT_KIND_STREAM,
        2,
        upstream.url("/media/1"),
        300,
        true,
        loopback_policy(),
        RelayGrantLimits::default(),
    ));

    // Grant 2 expires after 1 second locally and renews to revision 2.
    control.insert_grant(make_grant(
        "grant-renew-exp",
        "sess-r2",
        RelayGrantKind::RELAY_GRANT_KIND_STREAM,
        1,
        upstream.url("/media/2"),
        1,
        true,
        loopback_policy(),
        RelayGrantLimits::default(),
    ));
    control.insert_renewed_grant(make_grant(
        "grant-renew-exp",
        "sess-r2",
        RelayGrantKind::RELAY_GRANT_KIND_STREAM,
        2,
        upstream.url("/media/2"),
        300,
        true,
        loopback_policy(),
        RelayGrantLimits::default(),
    ));

    let relay = RunningRelay::start(control.base_url(), default_test_config("relay-renew")).await;
    relay.wait_ready().await;

    let client = reqwest::Client::new();
    let t403 = sign_ticket(
        TEST_SIGNING_KEY,
        "grant-renew-403",
        "sess-r1",
        TicketKind::Stream,
        300,
    );
    let resp = client
        .get(relay.url(&format!("/media/streams/{t403}")))
        .header("Range", "bytes=0-255")
        .send()
        .await
        .expect("renew 403 get");
    assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        resp.bytes().await.expect("bytes").as_ref(),
        expected_pattern(0, 256)
    );
    assert_eq!(control.resolve_calls.load(Ordering::Acquire), 1);
    assert_eq!(control.renew_calls.load(Ordering::Acquire), 1);

    // Follow-up range uses cached revision 2 with zero additional resolve/renew RPCs.
    let resp2 = client
        .get(relay.url(&format!("/media/streams/{t403}")))
        .header("Range", "bytes=256-511")
        .send()
        .await
        .expect("cached post-renew");
    assert_eq!(resp2.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        resp2.bytes().await.expect("bytes2").as_ref(),
        expected_pattern(256, 256)
    );
    assert_eq!(control.resolve_calls.load(Ordering::Acquire), 1);
    assert_eq!(control.renew_calls.load(Ordering::Acquire), 1);

    // Expiry-driven renewal.
    let texp = sign_ticket(
        TEST_SIGNING_KEY,
        "grant-renew-exp",
        "sess-r2",
        TicketKind::Stream,
        300,
    );
    let first = client
        .head(relay.url(&format!("/media/streams/{texp}")))
        .send()
        .await
        .expect("prime exp");
    assert_eq!(first.status(), StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let after_exp = client
        .get(relay.url(&format!("/media/streams/{texp}")))
        .header("Range", "bytes=0-63")
        .send()
        .await
        .expect("after exp");
    assert_eq!(after_exp.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        after_exp.bytes().await.expect("exp bytes").as_ref(),
        expected_pattern(0, 64)
    );
    assert_eq!(control.renew_calls.load(Ordering::Acquire), 2);

    relay.shutdown().await;
    upstream.shutdown().await;
    control.shutdown().await;
}

#[tokio::test]
async fn mid_stream_active_revocation_across_two_replicas() {
    let control =
        MockControlServer::start(Some(TEST_CONTROL_TOKEN.into()), Duration::from_millis(400)).await;
    let upstream = MockUpstreamServer::start(
        1024 * 1024,
        Some(("x-upstream-secret".into(), "top-secret-origin-token".into())),
    )
    .await;

    control.insert_grant(make_grant(
        "grant-slow",
        "sess-live",
        RelayGrantKind::RELAY_GRANT_KIND_STREAM,
        1,
        upstream.url("/slow/1"),
        300,
        true,
        loopback_policy(),
        RelayGrantLimits::default(),
    ));

    let relay_a = RunningRelay::start(control.base_url(), default_test_config("replica-1")).await;
    let relay_b = RunningRelay::start(control.base_url(), default_test_config("replica-2")).await;
    relay_a.wait_ready().await;
    relay_b.wait_ready().await;

    let client = reqwest::Client::new();
    let ticket = sign_ticket(
        TEST_SIGNING_KEY,
        "grant-slow",
        "sess-live",
        TicketKind::Stream,
        300,
    );

    let mut resp_a = client
        .get(relay_a.url(&format!("/media/streams/{ticket}")))
        .send()
        .await
        .expect("stream a")
        .bytes_stream();
    let mut resp_b = client
        .get(relay_b.url(&format!("/media/streams/{ticket}")))
        .send()
        .await
        .expect("stream b")
        .bytes_stream();

    // Confirm both replicas are actively streaming bytes.
    assert!(resp_a.next().await.expect("chunk a").is_ok());
    assert!(resp_b.next().await.expect("chunk b").is_ok());
    assert_eq!(relay_a.relay.store().active_stream_count(), 1);
    assert_eq!(relay_b.relay.store().active_stream_count(), 1);

    // Broadcast active session revocation from Core.
    control.emit_revocation(
        RevocationEventKind::REVOCATION_EVENT_KIND_SESSION_REVOKED,
        "sess-live",
        "",
        "session_stopped",
    );

    // Both in-flight streams MUST terminate quickly without hanging.
    let drain_a = tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(item) = resp_a.next().await {
            if item.is_err() {
                return true;
            }
        }
        true
    })
    .await
    .expect("replica-1 stream did not terminate after revocation");
    let drain_b = tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(item) = resp_b.next().await {
            if item.is_err() {
                return true;
            }
        }
        true
    })
    .await
    .expect("replica-2 stream did not terminate after revocation");
    assert!(drain_a && drain_b);

    // Follow-up requests on BOTH replicas reject immediately with 410 Gone and zero extra Core RPCs.
    let calls_before = control.resolve_calls.load(Ordering::Acquire);
    for r in [&relay_a, &relay_b] {
        let follow_up = client
            .get(r.url(&format!("/media/streams/{ticket}")))
            .send()
            .await
            .expect("post-revoke");
        assert_eq!(follow_up.status(), StatusCode::GONE);
    }
    assert_eq!(control.resolve_calls.load(Ordering::Acquire), calls_before);

    // Active stream permits released cleanly on both replicas.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(relay_a.relay.store().active_stream_count(), 0);
    assert_eq!(relay_b.relay.store().active_stream_count(), 0);
    assert_eq!(
        upstream.state.slow_streams_dropped.load(Ordering::Acquire),
        2
    );

    relay_a.shutdown().await;
    relay_b.shutdown().await;
    upstream.shutdown().await;
    control.shutdown().await;
}

#[tokio::test]
async fn fail_closed_staleness_window_and_reconnect_recovery() {
    let control =
        MockControlServer::start(Some(TEST_CONTROL_TOKEN.into()), Duration::from_millis(150)).await;
    let upstream = MockUpstreamServer::start(
        4096,
        Some(("x-upstream-secret".into(), "top-secret-origin-token".into())),
    )
    .await;

    control.insert_grant(make_grant(
        "grant-stale",
        "sess-stale",
        RelayGrantKind::RELAY_GRANT_KIND_STREAM,
        1,
        upstream.url("/media/1"),
        300,
        true,
        loopback_policy(),
        RelayGrantLimits::default(),
    ));

    let mut cfg = default_test_config("relay-stale");
    cfg.revocation_staleness_window = Duration::from_millis(500);
    cfg.revocation_reconnect_min = Duration::from_millis(50);
    cfg.revocation_reconnect_max = Duration::from_millis(150);

    let relay = RunningRelay::start(control.base_url(), cfg).await;
    relay.wait_ready().await;

    let client = reqwest::Client::new();
    let ticket = sign_ticket(
        TEST_SIGNING_KEY,
        "grant-stale",
        "sess-stale",
        TicketKind::Stream,
        300,
    );
    let ok = client
        .head(relay.url(&format!("/media/streams/{ticket}")))
        .send()
        .await
        .expect("prime");
    assert_eq!(ok.status(), StatusCode::OK);
    assert_eq!(relay.relay.store().cached_len(), 1);

    // Cut WatchRevocations and exceed staleness window -> fail closed!
    control.set_refuse_watchers(true);
    tokio::time::sleep(Duration::from_millis(750)).await;

    let ready_stale = client
        .get(relay.url("/readyz"))
        .send()
        .await
        .expect("readyz stale");
    assert_eq!(ready_stale.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(relay.relay.store().cached_len(), 0);

    let rejected = client
        .get(relay.url(&format!("/media/streams/{ticket}")))
        .send()
        .await
        .expect("media stale");
    assert_eq!(rejected.status(), StatusCode::SERVICE_UNAVAILABLE);

    // Restore WatchRevocations -> replica reconnects and serves again!
    control.set_refuse_watchers(false);
    relay.wait_ready().await;
    let recovered = client
        .head(relay.url(&format!("/media/streams/{ticket}")))
        .send()
        .await
        .expect("recovered");
    assert_eq!(recovered.status(), StatusCode::OK);

    relay.shutdown().await;
    upstream.shutdown().await;
    control.shutdown().await;
}

#[tokio::test]
async fn ssrf_redirect_and_cross_host_header_stripping() {
    let control =
        MockControlServer::start(Some(TEST_CONTROL_TOKEN.into()), Duration::from_millis(500)).await;
    let origin_a = MockUpstreamServer::start(
        2048,
        Some(("x-upstream-secret".into(), "top-secret-origin-token".into())),
    )
    .await;
    // Origin B on a different port does NOT require secret, and records whether secret leaked!
    let origin_b = MockUpstreamServer::start(
        2048,
        Some(("x-upstream-secret".into(), "top-secret-origin-token".into())),
    )
    .await;
    origin_a.set_cross_host_redirect_target(origin_b.url("/generic/cross"));

    // 1. Private network blocked when allow_private_networks = false.
    control.insert_grant(make_grant(
        "g-private-blocked",
        "s-pol",
        RelayGrantKind::RELAY_GRANT_KIND_STREAM,
        1,
        origin_a.url("/media/1"),
        300,
        false,
        RelayDestinationPolicy {
            allow_private_networks: false,
            ..Default::default()
        },
        RelayGrantLimits::default(),
    ));

    // 2. Redirect to metadata IP 169.254.169.254 blocked even with allow_private_networks = true.
    control.insert_grant(make_grant(
        "g-ssrf-redir",
        "s-pol",
        RelayGrantKind::RELAY_GRANT_KIND_STREAM,
        1,
        origin_a.url("/redirect-ssrf/1"),
        300,
        false,
        RelayDestinationPolicy {
            allow_private_networks: true,
            max_redirects: 3,
            allow_cross_host_redirects: true,
            ..Default::default()
        },
        RelayGrantLimits::default(),
    ));

    // 3. Cross-host redirect blocked when allow_cross_host_redirects = false.
    control.insert_grant(make_grant(
        "g-cross-blocked",
        "s-pol",
        RelayGrantKind::RELAY_GRANT_KIND_STREAM,
        1,
        origin_a.url("/redirect-cross/1"),
        300,
        false,
        RelayDestinationPolicy {
            allow_private_networks: true,
            max_redirects: 2,
            allow_cross_host_redirects: false,
            ..Default::default()
        },
        RelayGrantLimits::default(),
    ));

    // 4. Cross-host redirect allowed -> MUST strip x-upstream-secret on second hop!
    control.insert_grant(make_grant(
        "g-cross-allowed",
        "s-pol",
        RelayGrantKind::RELAY_GRANT_KIND_STREAM,
        1,
        origin_a.url("/redirect-cross/1"),
        300,
        false,
        RelayDestinationPolicy {
            allow_private_networks: true,
            max_redirects: 2,
            allow_cross_host_redirects: true,
            ..Default::default()
        },
        RelayGrantLimits::default(),
    ));

    // 5. Redirect loop bounded by max_redirects.
    control.insert_grant(make_grant(
        "g-redir-loop",
        "s-pol",
        RelayGrantKind::RELAY_GRANT_KIND_STREAM,
        1,
        origin_a.url("/redirect-loop/1"),
        300,
        false,
        RelayDestinationPolicy {
            allow_private_networks: true,
            max_redirects: 2,
            allow_cross_host_redirects: false,
            ..Default::default()
        },
        RelayGrantLimits::default(),
    ));

    let relay = RunningRelay::start(control.base_url(), default_test_config("relay-pol")).await;
    relay.wait_ready().await;

    let client = reqwest::Client::new();
    for blocked_gid in [
        "g-private-blocked",
        "g-ssrf-redir",
        "g-cross-blocked",
        "g-redir-loop",
    ] {
        let t = sign_ticket(
            TEST_SIGNING_KEY,
            blocked_gid,
            "s-pol",
            TicketKind::Stream,
            300,
        );
        let resp = client
            .get(relay.url(&format!("/media/streams/{t}")))
            .send()
            .await
            .expect("blocked get");
        assert_eq!(
            resp.status(),
            StatusCode::BAD_GATEWAY,
            "expected {blocked_gid} to be blocked"
        );
    }

    // Cross-host redirect succeeds AND stripped x-upstream-secret before hitting origin_b!
    let t_cross = sign_ticket(
        TEST_SIGNING_KEY,
        "g-cross-allowed",
        "s-pol",
        TicketKind::Stream,
        300,
    );
    let cross_resp = client
        .get(relay.url(&format!("/media/streams/{t_cross}")))
        .send()
        .await
        .expect("cross get");
    assert_eq!(cross_resp.status(), StatusCode::OK);
    assert_eq!(cross_resp.bytes().await.expect("bytes").len(), 1024);
    assert!(
        !origin_b.state.saw_upstream_secret.load(Ordering::Acquire),
        "upstream secret header leaked across cross-host redirect!"
    );

    relay.shutdown().await;
    origin_a.shutdown().await;
    origin_b.shutdown().await;
    control.shutdown().await;
}

#[tokio::test]
async fn concurrency_limits_byte_caps_and_prometheus_metrics() {
    let control =
        MockControlServer::start(Some(TEST_CONTROL_TOKEN.into()), Duration::from_millis(500)).await;
    let upstream = MockUpstreamServer::start(
        16_384,
        Some(("x-upstream-secret".into(), "top-secret-origin-token".into())),
    )
    .await;

    control.insert_grant(make_grant(
        "g-conc",
        "s-conc",
        RelayGrantKind::RELAY_GRANT_KIND_STREAM,
        1,
        upstream.url("/slow/1"),
        300,
        false,
        loopback_policy(),
        RelayGrantLimits {
            max_concurrent_streams: 1,
            ..Default::default()
        },
    ));
    control.insert_grant(make_grant(
        "g-cap",
        "s-cap",
        RelayGrantKind::RELAY_GRANT_KIND_STREAM,
        1,
        upstream.url("/media/cap"),
        300,
        false,
        loopback_policy(),
        RelayGrantLimits {
            max_concurrent_streams: 4,
            max_response_bytes: Some(4096),
            ..Default::default()
        },
    ));

    let relay = RunningRelay::start(control.base_url(), default_test_config("relay-lim")).await;
    relay.wait_ready().await;

    let client = reqwest::Client::new();
    let t_conc = sign_ticket(
        TEST_SIGNING_KEY,
        "g-conc",
        "s-conc",
        TicketKind::Stream,
        300,
    );

    // Hold 1 active stream (reaching per-grant limit = 1).
    let mut first_stream = client
        .get(relay.url(&format!("/media/streams/{t_conc}")))
        .send()
        .await
        .expect("first stream")
        .bytes_stream();
    assert!(first_stream.next().await.expect("first chunk").is_ok());

    // Second concurrent stream rejected with 429 Too Many Requests.
    let second = client
        .get(relay.url(&format!("/media/streams/{t_conc}")))
        .send()
        .await
        .expect("second stream");
    assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(second.headers()["retry-after"], "1");

    // Dropping client releases permit and aborts upstream.
    drop(first_stream);
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(relay.relay.store().active_stream_count(), 0);

    // max_response_bytes rejects oversized 16 KiB full response, allows 2 KiB range.
    let t_cap = sign_ticket(TEST_SIGNING_KEY, "g-cap", "s-cap", TicketKind::Stream, 300);
    let too_big = client
        .get(relay.url(&format!("/media/streams/{t_cap}")))
        .send()
        .await
        .expect("too big");
    assert_eq!(too_big.status(), StatusCode::BAD_GATEWAY);

    let within_cap = client
        .get(relay.url(&format!("/media/streams/{t_cap}")))
        .header("Range", "bytes=0-2047")
        .send()
        .await
        .expect("within cap");
    assert_eq!(within_cap.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(within_cap.bytes().await.expect("cap bytes").len(), 2048);

    // Verify Prometheus /metrics exposition.
    let metrics_text = client
        .get(relay.url("/metrics"))
        .send()
        .await
        .expect("metrics")
        .text()
        .await
        .expect("metrics text");
    for expected_series in [
        "suyori_media_relay_active_streams",
        "suyori_media_relay_bytes_relayed_total",
        "suyori_media_relay_grant_cache_hits_total",
        "suyori_media_relay_grant_cache_misses_total",
        "suyori_media_relay_concurrency_rejections_total 1",
        "suyori_media_relay_revocation_stream_connected 1",
        "suyori_media_relay_upstream_errors_total",
    ] {
        assert!(
            metrics_text.contains(expected_series),
            "missing metric `{expected_series}` in:\n{metrics_text}"
        );
    }

    relay.shutdown().await;
    upstream.shutdown().await;
    control.shutdown().await;
}

#[tokio::test]
async fn retryable_503_passthrough_sanitization_metrics_and_retry_delivery() {
    let control =
        MockControlServer::start(Some(TEST_CONTROL_TOKEN.into()), Duration::from_millis(500)).await;
    let upstream = MockUpstreamServer::start(
        8192,
        Some(("x-upstream-secret".into(), "top-secret-origin-token".into())),
    )
    .await;

    // 1. Standard worker progressive wait: 503 + Retry-After: 1, then 206 on retry.
    upstream.set_progressive_plan(
        "range-wait",
        ProgressivePlan {
            remaining_503: 1,
            retry_after: Some("1".into()),
            virtual_size: 8192,
            content_type: "video/mp4",
            error_body_min_len: 0,
        },
    );
    // 2. Oversized Retry-After + oversized error body exceeding max_response_bytes -> clamped to 30, empty body, then 200 OK.
    upstream.set_progressive_plan(
        "huge-ra",
        ProgressivePlan {
            remaining_503: 1,
            retry_after: Some("999".into()),
            virtual_size: 2048,
            content_type: "text/vtt",
            error_body_min_len: 8192,
        },
    );
    // 3. Malicious Retry-After -> sanitized to 1.
    upstream.set_progressive_plan(
        "bad-ra",
        ProgressivePlan {
            remaining_503: 1,
            retry_after: Some("evil; injected=1".into()),
            virtual_size: 1024,
            content_type: "text/vtt",
            error_body_min_len: 0,
        },
    );
    // 4. Zero Retry-After -> sanitized to 1.
    upstream.set_progressive_plan(
        "zero-ra",
        ProgressivePlan {
            remaining_503: 1,
            retry_after: Some("0".into()),
            virtual_size: 1024,
            content_type: "text/vtt",
            error_body_min_len: 0,
        },
    );
    // 5. Missing Retry-After -> defaults to 1 (tested via HEAD).
    upstream.set_progressive_plan(
        "missing-ra",
        ProgressivePlan {
            remaining_503: 1,
            retry_after: None,
            virtual_size: 1024,
            content_type: "video/mp4",
            error_body_min_len: 0,
        },
    );

    control.insert_grant(make_grant(
        "g-prog-range",
        "s-prog",
        RelayGrantKind::RELAY_GRANT_KIND_STREAM,
        1,
        upstream.url("/progressive/range-wait"),
        300,
        true,
        loopback_policy(),
        RelayGrantLimits {
            max_concurrent_streams: 1,
            ..Default::default()
        },
    ));
    control.insert_grant(make_grant(
        "g-prog-huge",
        "s-prog",
        RelayGrantKind::RELAY_GRANT_KIND_ASSET,
        1,
        upstream.url("/progressive/huge-ra"),
        300,
        false,
        loopback_policy(),
        RelayGrantLimits {
            max_concurrent_streams: 1,
            max_response_bytes: Some(4096),
            ..Default::default()
        },
    ));
    for (gid, path) in [
        ("g-prog-bad", "/progressive/bad-ra"),
        ("g-prog-zero", "/progressive/zero-ra"),
        ("g-prog-missing", "/progressive/missing-ra"),
    ] {
        control.insert_grant(make_grant(
            gid,
            "s-prog",
            RelayGrantKind::RELAY_GRANT_KIND_STREAM,
            1,
            upstream.url(path),
            300,
            false,
            loopback_policy(),
            RelayGrantLimits::default(),
        ));
    }
    // Fatal upstream 403 (non-renewable) to confirm fatal error metric separation.
    control.insert_grant(make_grant(
        "g-prog-fatal",
        "s-prog",
        RelayGrantKind::RELAY_GRANT_KIND_STREAM,
        1,
        upstream.url("/expired/1"),
        300,
        false,
        loopback_policy(),
        RelayGrantLimits::default(),
    ));

    let relay = RunningRelay::start(control.base_url(), default_test_config("relay-503")).await;
    relay.wait_ready().await;
    let client = reqwest::Client::new();

    // Helper assertions for sanitized 503 responses.
    let assert_sanitized_503 = |resp: &reqwest::Response, expected_ra: &str| {
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(resp.headers()["retry-after"], expected_ra);
        assert_eq!(resp.headers()["cache-control"], "no-store");
        assert_eq!(resp.headers()["x-content-type-options"], "nosniff");
        assert_eq!(resp.headers()["referrer-policy"], "no-referrer");
        assert_eq!(
            resp.headers()["access-control-expose-headers"],
            "Retry-After"
        );
        for stripped in [
            "set-cookie",
            "server",
            "www-authenticate",
            "location",
            "x-upstream-internal",
            "content-type",
        ] {
            assert!(
                resp.headers().get(stripped).is_none(),
                "upstream header `{stripped}` leaked on 503"
            );
        }
    };

    // 1. Range request gets 503 + Retry-After: 1 with empty body, then retries into 206.
    let t_range = sign_ticket(
        TEST_SIGNING_KEY,
        "g-prog-range",
        "s-prog",
        TicketKind::Stream,
        300,
    );
    let wait_resp = client
        .get(relay.url(&format!("/media/streams/{t_range}")))
        .header("Range", "bytes=0-1023")
        .send()
        .await
        .expect("progressive 503");
    assert_sanitized_503(&wait_resp, "1");
    assert!(wait_resp.bytes().await.expect("empty body").is_empty());
    // Concurrency permit was released immediately and no renewal RPC fired.
    assert_eq!(relay.relay.store().active_stream_count(), 0);
    assert_eq!(control.renew_calls.load(Ordering::Acquire), 0);

    let ok_206 = client
        .get(relay.url(&format!("/media/streams/{t_range}")))
        .header("Range", "bytes=0-1023")
        .send()
        .await
        .expect("retry 206");
    assert_eq!(ok_206.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(ok_206.headers()["content-range"], "bytes 0-1023/8192");
    assert_eq!(
        ok_206.bytes().await.expect("206 bytes").as_ref(),
        expected_pattern(0, 1024)
    );
    // Grant served from cache on retry (1 resolve call total for this grant).
    assert_eq!(control.resolve_calls.load(Ordering::Acquire), 1);
    assert_eq!(control.renew_calls.load(Ordering::Acquire), 0);

    // 2. Oversized Retry-After + body > max_response_bytes clamps to 30, returns empty body, then 200 OK.
    let t_huge = sign_ticket(
        TEST_SIGNING_KEY,
        "g-prog-huge",
        "s-prog",
        TicketKind::Asset,
        300,
    );
    let huge_wait = client
        .get(relay.url(&format!("/media/assets/{t_huge}")))
        .send()
        .await
        .expect("huge ra 503");
    assert_sanitized_503(&huge_wait, "30");
    assert!(huge_wait.bytes().await.expect("empty huge body").is_empty());

    let ok_200 = client
        .get(relay.url(&format!("/media/assets/{t_huge}")))
        .send()
        .await
        .expect("retry 200");
    assert_eq!(ok_200.status(), StatusCode::OK);
    assert_eq!(
        ok_200.bytes().await.expect("200 bytes").as_ref(),
        expected_pattern(0, 2048)
    );

    // 3, 4, 5. Malicious, zero, and missing Retry-After sanitize to "1" with empty body (including HEAD).
    for (gid, is_head) in [
        ("g-prog-bad", false),
        ("g-prog-zero", false),
        ("g-prog-missing", true),
    ] {
        let ticket = sign_ticket(TEST_SIGNING_KEY, gid, "s-prog", TicketKind::Stream, 300);
        let url = relay.url(&format!("/media/streams/{ticket}"));
        let req = if is_head {
            client.head(url)
        } else {
            client.get(url)
        };
        let resp = req.send().await.expect("sanitized 503");
        assert_sanitized_503(&resp, "1");
        assert!(resp.bytes().await.expect("empty body").is_empty());
    }

    // Check Prometheus metrics BEFORE any fatal upstream error: 5 retryable 503s, zero upstream_errors!
    let metrics_before_fatal = client
        .get(relay.url("/metrics"))
        .send()
        .await
        .expect("metrics before fatal")
        .text()
        .await
        .expect("metrics text");
    assert!(
        metrics_before_fatal
            .contains("suyori_media_relay_upstream_retryable_responses_total{status=\"503\"} 5"),
        "expected 5 retryable 503 responses in:\n{metrics_before_fatal}"
    );
    assert!(
        metrics_before_fatal
            .contains("suyori_media_relay_requests_total{kind=\"stream\",outcome=\"Retryable\"} 4"),
        "expected 4 stream retryable outcomes in:\n{metrics_before_fatal}"
    );
    assert!(
        metrics_before_fatal
            .contains("suyori_media_relay_requests_total{kind=\"asset\",outcome=\"Retryable\"} 1"),
        "expected 1 asset retryable outcome in:\n{metrics_before_fatal}"
    );
    assert!(
        !metrics_before_fatal.contains("suyori_media_relay_upstream_errors_total{"),
        "503 waits must not increment upstream_errors_total:\n{metrics_before_fatal}"
    );
    assert!(
        !metrics_before_fatal.contains("outcome=\"Error\""),
        "503 waits must not increment requests outcome=Error:\n{metrics_before_fatal}"
    );

    // Fatal upstream 403 increments upstream_errors_total{reason="status"} and outcome="Error", NOT retryable!
    let t_fatal = sign_ticket(
        TEST_SIGNING_KEY,
        "g-prog-fatal",
        "s-prog",
        TicketKind::Stream,
        300,
    );
    let fatal_resp = client
        .get(relay.url(&format!("/media/streams/{t_fatal}")))
        .send()
        .await
        .expect("fatal 502");
    assert_eq!(fatal_resp.status(), StatusCode::BAD_GATEWAY);

    let metrics_after_fatal = client
        .get(relay.url("/metrics"))
        .send()
        .await
        .expect("metrics after fatal")
        .text()
        .await
        .expect("metrics text");
    assert!(
        metrics_after_fatal
            .contains("suyori_media_relay_upstream_retryable_responses_total{status=\"503\"} 5"),
        "fatal 502 must not increment retryable 503 counter:\n{metrics_after_fatal}"
    );
    assert!(
        metrics_after_fatal
            .contains("suyori_media_relay_upstream_errors_total{reason=\"status\"} 1"),
        "fatal 502 must increment upstream_errors_total{{reason=\"status\"}}:\n{metrics_after_fatal}"
    );
    assert!(
        metrics_after_fatal
            .contains("suyori_media_relay_requests_total{kind=\"stream\",outcome=\"Error\"} 1"),
        "fatal 502 must increment requests outcome=Error:\n{metrics_after_fatal}"
    );

    relay.shutdown().await;
    upstream.shutdown().await;
    control.shutdown().await;
}

#[tokio::test]
async fn grant_upstream_timeout_exceeds_read_timeout_and_stalled_body_times_out() {
    let control =
        MockControlServer::start(Some(TEST_CONTROL_TOKEN.into()), Duration::from_millis(500)).await;
    let upstream = MockUpstreamServer::start(
        4096,
        Some(("x-upstream-secret".into(), "top-secret-origin-token".into())),
    )
    .await;

    // Header delay (700ms) exceeds upstream_read_timeout (350ms) but fits grant timeout (2000ms).
    upstream.set_delayed_header_duration("ok", Duration::from_millis(700));
    // Header delay (900ms) exceeds grant timeout (500ms).
    upstream.set_delayed_header_duration("slow", Duration::from_millis(900));

    control.insert_grant(make_grant(
        "g-delayed-ok",
        "s-timeout",
        RelayGrantKind::RELAY_GRANT_KIND_STREAM,
        1,
        upstream.url("/delayed-headers/ok"),
        300,
        false,
        RelayDestinationPolicy {
            allow_private_networks: true,
            upstream_timeout_ms: 2000,
            ..Default::default()
        },
        RelayGrantLimits::default(),
    ));
    control.insert_grant(make_grant(
        "g-delayed-slow",
        "s-timeout",
        RelayGrantKind::RELAY_GRANT_KIND_STREAM,
        1,
        upstream.url("/delayed-headers/slow"),
        300,
        false,
        RelayDestinationPolicy {
            allow_private_networks: true,
            upstream_timeout_ms: 500,
            ..Default::default()
        },
        RelayGrantLimits::default(),
    ));
    control.insert_grant(make_grant(
        "g-stalled-body",
        "s-timeout",
        RelayGrantKind::RELAY_GRANT_KIND_STREAM,
        1,
        upstream.url("/stalled-body/1"),
        300,
        false,
        RelayDestinationPolicy {
            allow_private_networks: true,
            upstream_timeout_ms: 2000,
            ..Default::default()
        },
        RelayGrantLimits::default(),
    ));

    let mut cfg = default_test_config("relay-timeout");
    cfg.upstream_timeout = Duration::from_millis(350);
    cfg.upstream_read_timeout = Duration::from_millis(350);
    let relay = RunningRelay::start(control.base_url(), cfg).await;
    relay.wait_ready().await;

    let client = reqwest::Client::new();

    // 1. Delayed headers > upstream_read_timeout succeed when inside per-grant upstream_timeout_ms.
    let t_ok = sign_ticket(
        TEST_SIGNING_KEY,
        "g-delayed-ok",
        "s-timeout",
        TicketKind::Stream,
        300,
    );
    let ok_resp = client
        .get(relay.url(&format!("/media/streams/{t_ok}")))
        .send()
        .await
        .expect("delayed headers ok");
    assert_eq!(ok_resp.status(), StatusCode::OK);
    assert_eq!(
        ok_resp.bytes().await.expect("delayed body").as_ref(),
        expected_pattern(0, 1024)
    );

    // 2. Delayed headers > per-grant upstream_timeout_ms return 504 Gateway Timeout.
    let t_slow = sign_ticket(
        TEST_SIGNING_KEY,
        "g-delayed-slow",
        "s-timeout",
        TicketKind::Stream,
        300,
    );
    let slow_resp = client
        .get(relay.url(&format!("/media/streams/{t_slow}")))
        .send()
        .await
        .expect("delayed headers timeout");
    assert_eq!(slow_resp.status(), StatusCode::GATEWAY_TIMEOUT);

    // 3. Stalled body chunk aborts via upstream_read_timeout (350ms), not grant timeout (2000ms).
    let t_stall = sign_ticket(
        TEST_SIGNING_KEY,
        "g-stalled-body",
        "s-timeout",
        TicketKind::Stream,
        300,
    );
    let mut stalled = client
        .get(relay.url(&format!("/media/streams/{t_stall}")))
        .send()
        .await
        .expect("stalled start")
        .bytes_stream();
    let first = tokio::time::timeout(Duration::from_secs(1), stalled.next())
        .await
        .expect("first chunk wait")
        .expect("first chunk item")
        .expect("first chunk ok");
    assert_eq!(first.as_ref(), expected_pattern(0, 1024));

    let started_idle = tokio::time::Instant::now();
    let next = tokio::time::timeout(Duration::from_millis(1200), stalled.next())
        .await
        .expect("stalled body did not time out promptly")
        .expect("expected timeout error item");
    assert!(next.is_err(), "expected stalled body error");
    assert!(
        started_idle.elapsed() >= Duration::from_millis(250),
        "timed out too early: {:?}",
        started_idle.elapsed()
    );

    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(relay.relay.store().active_stream_count(), 0);

    let metrics = client
        .get(relay.url("/metrics"))
        .send()
        .await
        .expect("metrics")
        .text()
        .await
        .expect("metrics text");
    assert!(
        metrics.contains("suyori_media_relay_upstream_errors_total{reason=\"timeout\"} 2"),
        "expected 2 timeout errors in:\n{metrics}"
    );

    relay.shutdown().await;
    upstream.shutdown().await;
    control.shutdown().await;
}

#[tokio::test]
async fn retryable_429_relayed_as_503_with_sanitized_retry_after_and_metrics() {
    let control =
        MockControlServer::start(Some(TEST_CONTROL_TOKEN.into()), Duration::from_millis(500)).await;
    let upstream = MockUpstreamServer::start(
        8192,
        Some(("x-upstream-secret".into(), "top-secret-origin-token".into())),
    )
    .await;

    // 1. Upstream 429 with explicit Retry-After: 5 on a Range stream, then 206 on retry.
    upstream.set_rate_limit_plan(
        "range-429",
        RateLimitPlan {
            remaining_429: 1,
            retry_after: Some("5".into()),
            virtual_size: 8192,
            content_type: "video/mp4",
            error_body_min_len: 0,
        },
    );
    // 2. Upstream 429 without Retry-After on an asset, defaults to Retry-After: 1, then 200 OK.
    upstream.set_rate_limit_plan(
        "no-ra-429",
        RateLimitPlan {
            remaining_429: 1,
            retry_after: None,
            virtual_size: 2048,
            content_type: "text/vtt",
            error_body_min_len: 0,
        },
    );
    // 3. Upstream 429 with oversized Retry-After + oversized error body > max_response_bytes -> clamped to 30, empty body.
    upstream.set_rate_limit_plan(
        "huge-ra-429",
        RateLimitPlan {
            remaining_429: 1,
            retry_after: Some("120".into()),
            virtual_size: 2048,
            content_type: "text/vtt",
            error_body_min_len: 8192,
        },
    );
    // 4. Upstream 429 with malicious Retry-After -> sanitized to 1.
    upstream.set_rate_limit_plan(
        "bad-ra-429",
        RateLimitPlan {
            remaining_429: 1,
            retry_after: Some("evil; injected=1".into()),
            virtual_size: 1024,
            content_type: "video/mp4",
            error_body_min_len: 0,
        },
    );
    // 5. Upstream 429 without Retry-After on HEAD -> defaults to 1.
    upstream.set_rate_limit_plan(
        "head-no-ra-429",
        RateLimitPlan {
            remaining_429: 1,
            retry_after: None,
            virtual_size: 1024,
            content_type: "video/mp4",
            error_body_min_len: 0,
        },
    );

    control.insert_grant(make_grant(
        "g-429-range",
        "s-429",
        RelayGrantKind::RELAY_GRANT_KIND_STREAM,
        1,
        upstream.url("/rate-limited/range-429"),
        300,
        true,
        loopback_policy(),
        RelayGrantLimits {
            max_concurrent_streams: 1,
            ..Default::default()
        },
    ));
    control.insert_grant(make_grant(
        "g-429-no-ra",
        "s-429",
        RelayGrantKind::RELAY_GRANT_KIND_ASSET,
        1,
        upstream.url("/rate-limited/no-ra-429"),
        300,
        false,
        loopback_policy(),
        RelayGrantLimits::default(),
    ));
    control.insert_grant(make_grant(
        "g-429-huge",
        "s-429",
        RelayGrantKind::RELAY_GRANT_KIND_ASSET,
        1,
        upstream.url("/rate-limited/huge-ra-429"),
        300,
        false,
        loopback_policy(),
        RelayGrantLimits {
            max_concurrent_streams: 1,
            max_response_bytes: Some(4096),
            ..Default::default()
        },
    ));
    for (gid, path) in [
        ("g-429-bad", "/rate-limited/bad-ra-429"),
        ("g-429-head", "/rate-limited/head-no-ra-429"),
    ] {
        control.insert_grant(make_grant(
            gid,
            "s-429",
            RelayGrantKind::RELAY_GRANT_KIND_STREAM,
            1,
            upstream.url(path),
            300,
            false,
            loopback_policy(),
            RelayGrantLimits::default(),
        ));
    }

    let mut cfg = default_test_config("relay-429");
    cfg.cors_allow_origins = vec!["https://app.example".into()];
    let relay = RunningRelay::start(control.base_url(), cfg).await;
    relay.wait_ready().await;
    let client = reqwest::Client::new();

    let assert_sanitized_429_as_503 = |resp: &reqwest::Response, expected_ra: &str| {
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(resp.headers()["retry-after"], expected_ra);
        assert_eq!(resp.headers()["cache-control"], "no-store");
        assert_eq!(resp.headers()["x-content-type-options"], "nosniff");
        assert_eq!(resp.headers()["referrer-policy"], "no-referrer");
        assert_eq!(
            resp.headers()["access-control-expose-headers"],
            "Retry-After"
        );
        for stripped in [
            "set-cookie",
            "server",
            "www-authenticate",
            "location",
            "x-upstream-internal",
            "x-ratelimit-remaining",
            "content-type",
        ] {
            assert!(
                resp.headers().get(stripped).is_none(),
                "upstream header `{stripped}` leaked on relayed 429->503"
            );
        }
    };

    // 1. Upstream 429 with Retry-After: 5 + CORS Origin -> 503 + Retry-After: 5 + CORS, then 206 on retry.
    let t_range = sign_ticket(
        TEST_SIGNING_KEY,
        "g-429-range",
        "s-429",
        TicketKind::Stream,
        300,
    );
    let wait_resp = client
        .get(relay.url(&format!("/media/streams/{t_range}")))
        .header("Range", "bytes=0-1023")
        .header("Origin", "https://app.example")
        .send()
        .await
        .expect("rate-limited 429");
    assert_sanitized_429_as_503(&wait_resp, "5");
    assert_eq!(
        wait_resp.headers()["access-control-allow-origin"],
        "https://app.example"
    );
    assert_eq!(wait_resp.headers()["vary"], "Origin");
    assert_eq!(
        wait_resp.headers()["cross-origin-resource-policy"],
        "cross-origin"
    );
    assert!(wait_resp.bytes().await.expect("empty body").is_empty());
    // Concurrency permit was released immediately and no renewal RPC fired.
    assert_eq!(relay.relay.store().active_stream_count(), 0);
    assert_eq!(control.renew_calls.load(Ordering::Acquire), 0);

    let ok_206 = client
        .get(relay.url(&format!("/media/streams/{t_range}")))
        .header("Range", "bytes=0-1023")
        .send()
        .await
        .expect("retry 206 after 429");
    assert_eq!(ok_206.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(ok_206.headers()["content-range"], "bytes 0-1023/8192");
    assert_eq!(
        ok_206.bytes().await.expect("206 bytes").as_ref(),
        expected_pattern(0, 1024)
    );
    assert_eq!(control.resolve_calls.load(Ordering::Acquire), 1);
    assert_eq!(control.renew_calls.load(Ordering::Acquire), 0);

    // 2. Upstream 429 without Retry-After -> 503 with default Retry-After: 1, then 200 OK.
    let t_no_ra = sign_ticket(
        TEST_SIGNING_KEY,
        "g-429-no-ra",
        "s-429",
        TicketKind::Asset,
        300,
    );
    let no_ra_resp = client
        .get(relay.url(&format!("/media/assets/{t_no_ra}")))
        .send()
        .await
        .expect("429 without retry-after");
    assert_sanitized_429_as_503(&no_ra_resp, "1");
    assert_eq!(
        no_ra_resp.headers()["cross-origin-resource-policy"],
        "same-origin"
    );
    assert!(no_ra_resp.bytes().await.expect("empty body").is_empty());

    let ok_200 = client
        .get(relay.url(&format!("/media/assets/{t_no_ra}")))
        .send()
        .await
        .expect("retry 200 after 429");
    assert_eq!(ok_200.status(), StatusCode::OK);
    assert_eq!(
        ok_200.bytes().await.expect("200 bytes").as_ref(),
        expected_pattern(0, 2048)
    );

    // 3. Oversized Retry-After + error body > max_response_bytes -> 503 + clamped Retry-After: 30, empty body.
    let t_huge = sign_ticket(
        TEST_SIGNING_KEY,
        "g-429-huge",
        "s-429",
        TicketKind::Asset,
        300,
    );
    let huge_resp = client
        .get(relay.url(&format!("/media/assets/{t_huge}")))
        .send()
        .await
        .expect("429 oversized retry-after");
    assert_sanitized_429_as_503(&huge_resp, "30");
    assert!(huge_resp.bytes().await.expect("empty huge body").is_empty());

    // 4 & 5. Malicious Retry-After and HEAD without Retry-After -> 503 + Retry-After: 1, empty body.
    for (gid, is_head) in [("g-429-bad", false), ("g-429-head", true)] {
        let ticket = sign_ticket(TEST_SIGNING_KEY, gid, "s-429", TicketKind::Stream, 300);
        let url = relay.url(&format!("/media/streams/{ticket}"));
        let req = if is_head {
            client.head(url)
        } else {
            client.get(url)
        };
        let resp = req.send().await.expect("sanitized 429");
        assert_sanitized_429_as_503(&resp, "1");
        assert!(resp.bytes().await.expect("empty body").is_empty());
    }

    assert_eq!(relay.relay.store().active_stream_count(), 0);
    assert_eq!(control.renew_calls.load(Ordering::Acquire), 0);

    // Verify Prometheus metrics: 5 retryable 429s (3 stream + 2 asset), zero upstream errors, zero 503-labeled retryables.
    let metrics = client
        .get(relay.url("/metrics"))
        .send()
        .await
        .expect("metrics")
        .text()
        .await
        .expect("metrics text");
    assert!(
        metrics.contains("suyori_media_relay_upstream_retryable_responses_total{status=\"429\"} 5"),
        "expected 5 retryable 429 responses in:\n{metrics}"
    );
    assert!(
        !metrics.contains("suyori_media_relay_upstream_retryable_responses_total{status=\"503\"}"),
        "upstream 429 must be labeled status=\"429\", not \"503\":\n{metrics}"
    );
    assert!(
        metrics
            .contains("suyori_media_relay_requests_total{kind=\"stream\",outcome=\"Retryable\"} 3"),
        "expected 3 stream retryable outcomes in:\n{metrics}"
    );
    assert!(
        metrics
            .contains("suyori_media_relay_requests_total{kind=\"asset\",outcome=\"Retryable\"} 2"),
        "expected 2 asset retryable outcomes in:\n{metrics}"
    );
    assert!(
        !metrics.contains("suyori_media_relay_upstream_errors_total{"),
        "upstream 429 must not increment upstream_errors_total:\n{metrics}"
    );
    assert!(
        !metrics.contains("outcome=\"Error\""),
        "upstream 429 must not increment requests outcome=Error:\n{metrics}"
    );

    relay.shutdown().await;
    upstream.shutdown().await;
    control.shutdown().await;
}
