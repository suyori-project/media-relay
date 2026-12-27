//! Integration tests for prefix-scoped HLS sibling subpath routing
//! (`/media/streams/{ticket}/{filename}`), security confinement, header fidelity,
//! revocation/expiry, retryable `503 Retry-After`, and single-file regression.

mod common;

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::time::Duration;

use http::StatusCode;
use suyori_contracts::suyori::relay::v1::{
    RelayDestinationPolicy, RelayGrantKind, RelayGrantLimits, RevocationEventKind,
};
use suyori_media_relay::MediaRelay;
use suyori_media_relay::config::{RelayConfig, RelaySecrets};
use suyori_media_relay::ticket::TicketKind;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

use common::{
    MOCK_HLS_PLAYLIST, MockControlServer, MockUpstreamServer, ProgressivePlan, RateLimitPlan,
    expected_pattern, make_grant, sign_ticket,
};

const TEST_SIGNING_KEY: &[u8] = b"suyori-media-relay-hls-integration-signing-key-32b";
const TEST_CONTROL_TOKEN: &str = "suyori-hls-internal-control-bearer-secret";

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

async fn raw_http_status(addr: SocketAddr, request_target: &str) -> u16 {
    let mut stream = TcpStream::connect(addr).await.expect("connect raw tcp");
    let raw_req =
        format!("GET {request_target} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    stream.write_all(raw_req.as_bytes()).await.expect("write");
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.expect("read");
    let head = String::from_utf8_lossy(&buf);
    head.lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .expect("HTTP status code")
}

#[tokio::test]
async fn hls_playlist_and_sibling_segments_get_head_range_and_zero_extra_rpcs() {
    let control =
        MockControlServer::start(Some(TEST_CONTROL_TOKEN.into()), Duration::from_millis(500)).await;
    let upstream = MockUpstreamServer::start(
        4096,
        Some(("x-upstream-secret".into(), "top-secret-origin-token".into())),
    )
    .await;

    let mut hls_grant = make_grant(
        "grant-hls-1",
        "sess-hls-1",
        RelayGrantKind::RELAY_GRANT_KIND_STREAM,
        1,
        upstream.url("/hls/ep1/index.m3u8"),
        300,
        true,
        loopback_policy(),
        RelayGrantLimits::default(),
    );
    hls_grant.content_type = Some("application/vnd.apple.mpegurl".into());
    // Intentionally stale length to verify neither playlist nor segments clamp/inherit it.
    hls_grant.content_length = Some(13);
    control.insert_grant(hls_grant);

    let mut fallback_grant = make_grant(
        "grant-hls-fallback",
        "sess-hls-1",
        RelayGrantKind::RELAY_GRANT_KIND_STREAM,
        1,
        upstream.url("/hls-fallback/ep2/index.m3u8"),
        300,
        false,
        loopback_policy(),
        RelayGrantLimits::default(),
    );
    fallback_grant.content_type = Some("application/vnd.apple.mpegurl".into());
    fallback_grant.content_length = Some(999_999);
    control.insert_grant(fallback_grant);

    let relay = RunningRelay::start(control.base_url(), default_test_config("relay-hls")).await;
    relay.wait_ready().await;

    let client = reqwest::Client::new();
    let ticket = sign_ticket(
        TEST_SIGNING_KEY,
        "grant-hls-1",
        "sess-hls-1",
        TicketKind::Stream,
        300,
    );

    // 1. Playlist GET + HEAD
    let pl_head = client
        .head(relay.url(&format!("/media/streams/{ticket}/index.m3u8")))
        .send()
        .await
        .expect("playlist head");
    assert_eq!(pl_head.status(), StatusCode::OK);
    assert_eq!(
        pl_head.headers()["content-type"],
        "application/vnd.apple.mpegurl"
    );
    assert_eq!(
        pl_head.headers()["content-length"],
        MOCK_HLS_PLAYLIST.len().to_string()
    );
    assert!(
        pl_head.headers()["cache-control"]
            .to_str()
            .expect("cc")
            .starts_with("private, no-store")
    );
    assert!(pl_head.headers().get("set-cookie").is_none());
    assert!(pl_head.headers().get("server").is_none());
    assert!(pl_head.headers().get("x-upstream-internal").is_none());
    assert!(pl_head.bytes().await.expect("head body").is_empty());

    let pl_get = client
        .get(relay.url(&format!("/media/streams/{ticket}/index.m3u8")))
        .send()
        .await
        .expect("playlist get");
    assert_eq!(pl_get.status(), StatusCode::OK);
    assert_eq!(
        pl_get.headers()["content-type"],
        "application/vnd.apple.mpegurl"
    );
    assert_eq!(
        pl_get.headers()["content-length"],
        MOCK_HLS_PLAYLIST.len().to_string()
    );
    assert_eq!(
        pl_get.text().await.expect("playlist text"),
        MOCK_HLS_PLAYLIST
    );

    // 2. Sibling segments GET + HEAD (init.mp4, seg_00000.m4s, seg_00001.ts,
    //    plus multi-audio demuxed variant playlists, init segments, and media segments)
    for pl_name in ["video.m3u8", "audio_0.m3u8", "audio_15.m3u8"] {
        let head = client
            .head(relay.url(&format!("/media/streams/{ticket}/{pl_name}")))
            .send()
            .await
            .expect("variant pl head");
        assert_eq!(head.status(), StatusCode::OK, "HEAD {pl_name}");
        assert_eq!(
            head.headers()["content-type"],
            "application/vnd.apple.mpegurl",
            "HEAD {pl_name}"
        );
        assert!(head.bytes().await.expect("head empty").is_empty());

        let get = client
            .get(relay.url(&format!("/media/streams/{ticket}/{pl_name}")))
            .send()
            .await
            .expect("variant pl get");
        assert_eq!(get.status(), StatusCode::OK, "GET {pl_name}");
        assert_eq!(
            get.headers()["content-type"],
            "application/vnd.apple.mpegurl",
            "GET {pl_name}"
        );
        assert_eq!(
            get.text().await.expect("variant pl body"),
            MOCK_HLS_PLAYLIST,
            "GET {pl_name}"
        );
    }

    for (name, expected_ct, expected_len) in [
        ("init.mp4", "video/mp4", 768usize),
        ("init_v.mp4", "video/mp4", 768usize),
        ("init_a0.mp4", "audio/mp4", 512usize),
        ("init_a15.mp4", "audio/mp4", 512usize),
        ("seg_00000.m4s", "video/iso.segment", 4096usize),
        ("seg_v_00000.m4s", "video/iso.segment", 4096usize),
        ("seg_a0_00000.m4s", "audio/iso.segment", 1024usize),
        ("seg_a15_0123456789.m4s", "audio/iso.segment", 1024usize),
        ("seg_00001.ts", "video/mp2t", 2048usize),
    ] {
        let head = client
            .head(relay.url(&format!("/media/streams/{ticket}/{name}")))
            .send()
            .await
            .expect("seg head");
        assert_eq!(head.status(), StatusCode::OK, "HEAD {name}");
        assert_eq!(head.headers()["content-type"], expected_ct, "HEAD {name}");
        assert_eq!(
            head.headers()["content-length"],
            expected_len.to_string(),
            "HEAD {name}"
        );
        assert!(head.bytes().await.expect("head empty").is_empty());

        let get = client
            .get(relay.url(&format!("/media/streams/{ticket}/{name}")))
            .send()
            .await
            .expect("seg get");
        assert_eq!(get.status(), StatusCode::OK, "GET {name}");
        assert_eq!(get.headers()["content-type"], expected_ct, "GET {name}");
        assert_eq!(
            get.headers()["content-length"],
            expected_len.to_string(),
            "GET {name}"
        );
        assert_eq!(
            get.bytes().await.expect("seg body").as_ref(),
            expected_pattern(0, expected_len)
        );
    }

    // 3. Range forwarding on sibling segment
    let range_resp = client
        .get(relay.url(&format!("/media/streams/{ticket}/seg_00000.m4s")))
        .header("Range", "bytes=64-191")
        .send()
        .await
        .expect("seg range");
    assert_eq!(range_resp.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(range_resp.headers()["content-type"], "video/iso.segment");
    assert_eq!(range_resp.headers()["content-range"], "bytes 64-191/4096");
    assert_eq!(
        range_resp.bytes().await.expect("range bytes").as_ref(),
        expected_pattern(64, 128)
    );

    // Single ResolveRelayGrant RPC across playlist + all segments!
    assert_eq!(control.resolve_calls.load(Ordering::Acquire), 1);

    // 4. Fallback MIME types when upstream returns generic/omitted Content-Type,
    //    and never injecting stale grant.content_length on chunked playlists or segments.
    let fb_ticket = sign_ticket(
        TEST_SIGNING_KEY,
        "grant-hls-fallback",
        "sess-hls-1",
        TicketKind::Stream,
        300,
    );
    for pl_name in ["index.m3u8", "video.m3u8", "audio_0.m3u8", "audio_15.m3u8"] {
        let fb_pl = client
            .get(relay.url(&format!("/media/streams/{fb_ticket}/{pl_name}")))
            .send()
            .await
            .expect("fb playlist");
        assert_eq!(fb_pl.status(), StatusCode::OK, "fallback {pl_name}");
        assert_eq!(
            fb_pl.headers()["content-type"],
            "application/vnd.apple.mpegurl",
            "fallback {pl_name}"
        );
        assert!(fb_pl.headers().get("content-length").is_none());
        assert_eq!(
            fb_pl.text().await.expect("fb pl text"),
            MOCK_HLS_PLAYLIST,
            "fallback {pl_name}"
        );
    }

    for (name, expected_ct, expected_len) in [
        ("init.mp4", "video/mp4", 768usize),
        ("init_v.mp4", "video/mp4", 768usize),
        ("init_a0.mp4", "audio/mp4", 512usize),
        ("init_a15.mp4", "audio/mp4", 512usize),
        ("seg_00000.m4s", "video/iso.segment", 4096usize),
        ("seg_v_00000.m4s", "video/iso.segment", 4096usize),
        ("seg_a0_00000.m4s", "audio/iso.segment", 1024usize),
        ("seg_a15_0123456789.m4s", "audio/iso.segment", 1024usize),
        ("seg_00001.ts", "video/mp2t", 2048usize),
    ] {
        let resp = client
            .get(relay.url(&format!("/media/streams/{fb_ticket}/{name}")))
            .send()
            .await
            .expect("fb seg");
        assert_eq!(resp.status(), StatusCode::OK, "fallback {name}");
        assert_eq!(
            resp.headers()["content-type"],
            expected_ct,
            "fallback {name}"
        );
        assert_eq!(
            resp.headers()["content-length"],
            expected_len.to_string(),
            "fallback {name}"
        );
        assert_eq!(
            resp.bytes().await.expect("fb bytes").as_ref(),
            expected_pattern(0, expected_len)
        );
    }

    assert_eq!(control.resolve_calls.load(Ordering::Acquire), 2);
    assert_eq!(relay.relay.store().active_stream_count(), 0);

    relay.shutdown().await;
    upstream.shutdown().await;
    control.shutdown().await;
}

#[tokio::test]
async fn hls_subpath_traversal_injection_non_hls_gate_and_direct_regression() {
    let control =
        MockControlServer::start(Some(TEST_CONTROL_TOKEN.into()), Duration::from_millis(500)).await;
    let upstream = MockUpstreamServer::start(
        2048,
        Some(("x-upstream-secret".into(), "top-secret-origin-token".into())),
    )
    .await;

    control.insert_grant(make_grant(
        "grant-hls-sec",
        "sess-sec",
        RelayGrantKind::RELAY_GRANT_KIND_STREAM,
        1,
        upstream.url("/hls/sec/index.m3u8"),
        300,
        false,
        loopback_policy(),
        RelayGrantLimits::default(),
    ));
    control.insert_grant(make_grant(
        "grant-direct-mkv",
        "sess-sec",
        RelayGrantKind::RELAY_GRANT_KIND_STREAM,
        1,
        upstream.url("/media/direct.mkv"),
        300,
        false,
        loopback_policy(),
        RelayGrantLimits::default(),
    ));

    let relay = RunningRelay::start(control.base_url(), default_test_config("relay-hls-sec")).await;
    relay.wait_ready().await;

    let client = reqwest::Client::new();
    let hls_ticket = sign_ticket(
        TEST_SIGNING_KEY,
        "grant-hls-sec",
        "sess-sec",
        TicketKind::Stream,
        300,
    );
    let direct_ticket = sign_ticket(
        TEST_SIGNING_KEY,
        "grant-direct-mkv",
        "sess-sec",
        TicketKind::Stream,
        300,
    );
    let asset_ticket = sign_ticket(
        TEST_SIGNING_KEY,
        "grant-hls-sec",
        "sess-sec",
        TicketKind::Asset,
        300,
    );

    // Pre-grant invalid subpaths MUST fail with 400 (or 404 for multi-segment raw traversal)
    // with ZERO Core RPCs!
    let oversized = format!("{}.m3u8", "a".repeat(60));
    for bad_target in [
        format!("/media/streams/{hls_ticket}/..%2fsecret"),
        format!("/media/streams/{hls_ticket}/foo%2fbar"),
        format!("/media/streams/{hls_ticket}/init%2emp4"),
        format!("/media/streams/{hls_ticket}/other.mp4"),
        format!("/media/streams/{hls_ticket}/init_a16.mp4"),
        format!("/media/streams/{hls_ticket}/init_a00.mp4"),
        format!("/media/streams/{hls_ticket}/seg_1.m4s"),
        format!("/media/streams/{hls_ticket}/seg_v_1234.m4s"),
        format!("/media/streams/{hls_ticket}/seg_a16_00000.m4s"),
        format!("/media/streams/{hls_ticket}/seg_a00_00000.m4s"),
        format!("/media/streams/{hls_ticket}/seg_a0_00000.ts"),
        format!("/media/streams/{hls_ticket}/index.m3u8?x=1"),
        format!("/media/streams/{hls_ticket}/video.m3u8?x=1"),
        format!("/media/streams/{hls_ticket}/{oversized}"),
    ] {
        let status = raw_http_status(relay.addr, &bad_target).await;
        assert_eq!(status, 400, "expected 400 for {bad_target}");
    }
    let raw_traversal = raw_http_status(
        relay.addr,
        &format!("/media/streams/{hls_ticket}/../secret"),
    )
    .await;
    assert!(
        raw_traversal == 400 || raw_traversal == 404,
        "expected 400/404 for raw traversal, got {raw_traversal}"
    );
    assert_eq!(control.resolve_calls.load(Ordering::Acquire), 0);

    // Asset ticket rejected on subpath route with 403 and zero Core RPCs.
    let asset_wrong = client
        .get(relay.url(&format!("/media/streams/{asset_ticket}/index.m3u8")))
        .send()
        .await
        .expect("asset subpath");
    assert_eq!(asset_wrong.status(), StatusCode::FORBIDDEN);
    assert_eq!(control.resolve_calls.load(Ordering::Acquire), 0);

    // Mismatched or invalid `.m3u8` basenames rejected with 400 after resolving HLS grant.
    for bad_pl in [
        "other.m3u8",
        "audio_16.m3u8",
        "audio_00.m3u8",
        "audio_01.m3u8",
    ] {
        let wrong_pl = client
            .get(relay.url(&format!("/media/streams/{hls_ticket}/{bad_pl}")))
            .send()
            .await
            .expect("bad playlist");
        assert_eq!(wrong_pl.status(), StatusCode::BAD_REQUEST, "for {bad_pl}");
    }
    assert_eq!(control.resolve_calls.load(Ordering::Acquire), 1);

    // Non-HLS grant rejected on subpath route with 403 Forbidden...
    for sub in ["index.m3u8", "init.mp4", "seg_00000.m4s"] {
        let resp = client
            .get(relay.url(&format!("/media/streams/{direct_ticket}/{sub}")))
            .send()
            .await
            .expect("non-hls subpath");
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "non-HLS {sub}");
    }

    // ...while existing direct `/media/streams/{ticket}` route continues working cleanly!
    let direct_ok = client
        .get(relay.url(&format!("/media/streams/{direct_ticket}")))
        .send()
        .await
        .expect("direct route");
    assert_eq!(direct_ok.status(), StatusCode::OK);
    assert_eq!(direct_ok.headers()["content-type"], "video/x-matroska");
    assert_eq!(
        direct_ok.bytes().await.expect("direct bytes").as_ref(),
        expected_pattern(0, 2048)
    );

    relay.shutdown().await;
    upstream.shutdown().await;
    control.shutdown().await;
}

#[tokio::test]
async fn hls_subpath_revocation_expiry_retryable_503_and_renewal() {
    let control =
        MockControlServer::start(Some(TEST_CONTROL_TOKEN.into()), Duration::from_millis(400)).await;
    let upstream = MockUpstreamServer::start(
        4096,
        Some(("x-upstream-secret".into(), "top-secret-origin-token".into())),
    )
    .await;

    control.insert_grant(make_grant(
        "grant-hls-rev",
        "sess-hls-rev",
        RelayGrantKind::RELAY_GRANT_KIND_STREAM,
        1,
        upstream.url("/hls/rev/index.m3u8"),
        300,
        true,
        loopback_policy(),
        RelayGrantLimits::default(),
    ));

    upstream.set_progressive_plan(
        "prog/seg_00000.m4s",
        ProgressivePlan {
            remaining_503: 1,
            retry_after: Some("2".into()),
            virtual_size: 4096,
            content_type: "video/iso.segment",
            error_body_min_len: 64,
        },
    );
    control.insert_grant(make_grant(
        "grant-hls-503",
        "sess-hls-503",
        RelayGrantKind::RELAY_GRANT_KIND_STREAM,
        1,
        upstream.url("/hls-progressive/prog/index.m3u8"),
        300,
        false,
        loopback_policy(),
        RelayGrantLimits::default(),
    ));

    upstream.set_rate_limit_plan(
        "rl/seg_00000.m4s",
        RateLimitPlan {
            remaining_429: 1,
            retry_after: Some("3".into()),
            virtual_size: 4096,
            content_type: "video/iso.segment",
            error_body_min_len: 64,
        },
    );
    control.insert_grant(make_grant(
        "grant-hls-429",
        "sess-hls-429",
        RelayGrantKind::RELAY_GRANT_KIND_STREAM,
        1,
        upstream.url("/hls-rate-limited/rl/index.m3u8"),
        300,
        false,
        loopback_policy(),
        RelayGrantLimits::default(),
    ));

    // Grant starts on /expired/index.m3u8 (returns 403) and transparently renews to /hls/renewed/index.m3u8.
    control.insert_grant(make_grant(
        "grant-hls-renew",
        "sess-hls-renew",
        RelayGrantKind::RELAY_GRANT_KIND_STREAM,
        1,
        upstream.url("/expired/index.m3u8"),
        300,
        true,
        loopback_policy(),
        RelayGrantLimits::default(),
    ));
    control.insert_renewed_grant(make_grant(
        "grant-hls-renew",
        "sess-hls-renew",
        RelayGrantKind::RELAY_GRANT_KIND_STREAM,
        2,
        upstream.url("/hls/renewed/index.m3u8"),
        300,
        true,
        loopback_policy(),
        RelayGrantLimits::default(),
    ));

    let relay = RunningRelay::start(control.base_url(), default_test_config("relay-hls-lc")).await;
    relay.wait_ready().await;

    let client = reqwest::Client::new();

    // 1. Expired ticket rejected on both playlist and segment with zero Core RPCs.
    let expired = sign_ticket(
        TEST_SIGNING_KEY,
        "grant-hls-rev",
        "sess-hls-rev",
        TicketKind::Stream,
        -10,
    );
    for sub in ["index.m3u8", "seg_00000.m4s"] {
        let resp = client
            .get(relay.url(&format!("/media/streams/{expired}/{sub}")))
            .send()
            .await
            .expect("expired");
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "expired {sub}");
    }
    assert_eq!(control.resolve_calls.load(Ordering::Acquire), 0);

    // 2. Prime cache then revoke session -> 410 Gone on playlist, init, and segment.
    let rev_ticket = sign_ticket(
        TEST_SIGNING_KEY,
        "grant-hls-rev",
        "sess-hls-rev",
        TicketKind::Stream,
        300,
    );
    let ok = client
        .get(relay.url(&format!("/media/streams/{rev_ticket}/index.m3u8")))
        .send()
        .await
        .expect("prime");
    assert_eq!(ok.status(), StatusCode::OK);
    let resolves_after_prime = control.resolve_calls.load(Ordering::Acquire);

    control.emit_revocation(
        RevocationEventKind::REVOCATION_EVENT_KIND_SESSION_REVOKED,
        "sess-hls-rev",
        "",
        "stopped",
    );
    tokio::time::sleep(Duration::from_millis(120)).await;

    for sub in ["index.m3u8", "init.mp4", "seg_00000.m4s"] {
        let gone = client
            .get(relay.url(&format!("/media/streams/{rev_ticket}/{sub}")))
            .send()
            .await
            .expect("post-revoke");
        assert_eq!(gone.status(), StatusCode::GONE, "revoked {sub}");
    }
    assert_eq!(
        control.resolve_calls.load(Ordering::Acquire),
        resolves_after_prime
    );

    // 3. Retryable 503 Retry-After on HLS segment followed by 200 OK retry.
    let prog_ticket = sign_ticket(
        TEST_SIGNING_KEY,
        "grant-hls-503",
        "sess-hls-503",
        TicketKind::Stream,
        300,
    );
    let wait_503 = client
        .get(relay.url(&format!("/media/streams/{prog_ticket}/seg_00000.m4s")))
        .send()
        .await
        .expect("503 seg");
    assert_eq!(wait_503.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(wait_503.headers()["retry-after"], "2");
    assert_eq!(wait_503.headers()["cache-control"], "no-store");
    assert!(wait_503.bytes().await.expect("empty 503").is_empty());

    let ready_200 = client
        .get(relay.url(&format!("/media/streams/{prog_ticket}/seg_00000.m4s")))
        .send()
        .await
        .expect("retry seg");
    assert_eq!(ready_200.status(), StatusCode::OK);
    assert_eq!(ready_200.headers()["content-type"], "video/iso.segment");
    assert_eq!(
        ready_200.bytes().await.expect("seg bytes").as_ref(),
        expected_pattern(0, 4096)
    );

    // 3b. Retryable upstream 429 on HLS segment relayed as 503 + Retry-After, followed by 200 OK retry.
    let rl_ticket = sign_ticket(
        TEST_SIGNING_KEY,
        "grant-hls-429",
        "sess-hls-429",
        TicketKind::Stream,
        300,
    );
    let wait_429 = client
        .get(relay.url(&format!("/media/streams/{rl_ticket}/seg_00000.m4s")))
        .send()
        .await
        .expect("429 seg");
    assert_eq!(wait_429.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(wait_429.headers()["retry-after"], "3");
    assert_eq!(wait_429.headers()["cache-control"], "no-store");
    assert!(wait_429.bytes().await.expect("empty 429").is_empty());

    let rl_ready_200 = client
        .get(relay.url(&format!("/media/streams/{rl_ticket}/seg_00000.m4s")))
        .send()
        .await
        .expect("retry 429 seg");
    assert_eq!(rl_ready_200.status(), StatusCode::OK);
    assert_eq!(rl_ready_200.headers()["content-type"], "video/iso.segment");
    assert_eq!(
        rl_ready_200.bytes().await.expect("rl seg bytes").as_ref(),
        expected_pattern(0, 4096)
    );

    // 4. Transparent renewal re-resolves sibling segment against renewed HLS grant URL.
    let renew_ticket = sign_ticket(
        TEST_SIGNING_KEY,
        "grant-hls-renew",
        "sess-hls-renew",
        TicketKind::Stream,
        300,
    );
    let renewed_seg = client
        .get(relay.url(&format!("/media/streams/{renew_ticket}/seg_00000.m4s")))
        .send()
        .await
        .expect("renewed seg");
    assert_eq!(renewed_seg.status(), StatusCode::OK);
    assert_eq!(renewed_seg.headers()["content-type"], "video/iso.segment");
    assert_eq!(
        renewed_seg.bytes().await.expect("renewed bytes").as_ref(),
        expected_pattern(0, 4096)
    );
    assert_eq!(control.renew_calls.load(Ordering::Acquire), 1);

    relay.shutdown().await;
    upstream.shutdown().await;
    control.shutdown().await;
}
