#[cfg(test)]
mod unit {
    use super::super::*;
    use crate::policy::{DestinationPolicy, GrantLimits};
    use crate::ticket::TicketKind;
    use http::header::{AUTHORIZATION, COOKIE, LOCATION, SERVER, SET_COOKIE, WWW_AUTHENTICATE};
    use time::OffsetDateTime;
    use url::Url;

    #[test]
    fn sanitize_retry_after_accepts_positive_bounded_integers() {
        assert_eq!(sanitize_retry_after(None), "1");
        assert_eq!(
            sanitize_retry_after(Some(&HeaderValue::from_static("1"))),
            "1"
        );
        assert_eq!(
            sanitize_retry_after(Some(&HeaderValue::from_static("5"))),
            "5"
        );
        assert_eq!(
            sanitize_retry_after(Some(&HeaderValue::from_static("30"))),
            "30"
        );
        assert_eq!(
            sanitize_retry_after(Some(&HeaderValue::from_static(" 7 "))),
            "7"
        );
        assert_eq!(
            sanitize_retry_after(Some(&HeaderValue::from_static("005"))),
            "5"
        );
    }

    #[test]
    fn sanitize_retry_after_clamps_oversized_integers() {
        assert_eq!(
            sanitize_retry_after(Some(&HeaderValue::from_static("31"))),
            "30"
        );
        assert_eq!(
            sanitize_retry_after(Some(&HeaderValue::from_static("120"))),
            "30"
        );
        assert_eq!(
            sanitize_retry_after(Some(&HeaderValue::from_static("999999"))),
            "30"
        );
    }

    #[test]
    fn sanitize_retry_after_rejects_unsafe_or_invalid_values() {
        for bad in [
            "",
            "   ",
            "0",
            "000",
            "-1",
            "+1",
            "1.5",
            "1 2",
            "abc",
            "1; evil=x",
            "1, 2",
            "Wed, 21 Oct 2015 07:28:00 GMT",
            "999999999999999999999999999999",
        ] {
            let val = HeaderValue::from_str(bad).expect("header value");
            assert_eq!(sanitize_retry_after(Some(&val)), "1", "for input `{bad}`");
        }
        let non_utf8 = HeaderValue::from_bytes(b"\xff\xfe").expect("non-utf8 header");
        assert_eq!(sanitize_retry_after(Some(&non_utf8)), "1");
        let with_ctrl = HeaderValue::from_bytes(b"\t1").expect("tab header");
        assert_eq!(sanitize_retry_after(Some(&with_ctrl)), "1");
    }

    #[test]
    fn retryable_503_response_strips_upstream_headers_and_sets_cors() {
        let mut upstream = HeaderMap::new();
        upstream.insert(RETRY_AFTER, HeaderValue::from_static("120"));
        upstream.insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        upstream.insert(CONTENT_LENGTH, HeaderValue::from_static("999999999"));
        upstream.insert(SET_COOKIE, HeaderValue::from_static("leak=secret"));
        upstream.insert(SERVER, HeaderValue::from_static("internal-node"));
        upstream.insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer realm=x"));
        upstream.insert(LOCATION, HeaderValue::from_static("/secret"));
        upstream.insert(
            HeaderName::from_static("x-upstream-internal"),
            HeaderValue::from_static("secret"),
        );

        let same_origin = build_retryable_503_response(&upstream, None);
        assert_eq!(same_origin.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(same_origin.headers()[RETRY_AFTER], "30");
        assert_eq!(same_origin.headers()[CACHE_CONTROL], "no-store");
        assert_eq!(same_origin.headers()[X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(same_origin.headers()[REFERRER_POLICY], "no-referrer");
        assert_eq!(
            same_origin.headers()[ACCESS_CONTROL_EXPOSE_HEADERS],
            "Retry-After"
        );
        assert_eq!(same_origin.headers()[CORP_HEADER], "same-origin");
        assert!(same_origin.headers().get(CONTENT_TYPE).is_none());
        assert!(same_origin.headers().get(CONTENT_LENGTH).is_none());
        assert!(same_origin.headers().get(SET_COOKIE).is_none());
        assert!(same_origin.headers().get(SERVER).is_none());
        assert!(same_origin.headers().get(WWW_AUTHENTICATE).is_none());
        assert!(same_origin.headers().get(LOCATION).is_none());
        assert!(same_origin.headers().get("x-upstream-internal").is_none());

        let cors = build_retryable_503_response(&upstream, Some("https://app.example"));
        assert_eq!(
            cors.headers()[ACCESS_CONTROL_ALLOW_ORIGIN],
            "https://app.example"
        );
        assert_eq!(cors.headers()[VARY], "Origin");
        assert_eq!(cors.headers()[CORP_HEADER], "cross-origin");
    }

    #[test]
    fn hls_headers_preserve_segment_types_and_never_clamp_to_grant_metadata() {
        let grant = ValidatedGrant {
            grant_id: "g1".into(),
            session_id: "s1".into(),
            kind: TicketKind::Stream,
            revision: 1,
            upstream_url: Url::parse("https://origin.example/hls/index.m3u8").expect("url"),
            upstream_headers: HeaderMap::new(),
            content_type: Some(HeaderValue::from_static("application/vnd.apple.mpegurl")),
            content_length: Some(42),
            supports_byte_range: true,
            expires_at: OffsetDateTime::now_utc() + time::Duration::seconds(60),
            renewable: false,
            limits: GrantLimits {
                max_concurrent_streams: 4,
                max_response_bytes: None,
                max_bytes_per_second: None,
            },
            destination_policy: DestinationPolicy {
                allow_private_networks: false,
                max_redirects: 0,
                allow_cross_host_redirects: false,
                require_tls: true,
                upstream_timeout: None,
            },
        };
        let mut up_generic = HeaderMap::new();
        up_generic.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        up_generic.insert(CONTENT_LENGTH, HeaderValue::from_static("4096"));
        let mut out = HeaderMap::new();
        populate_response_headers(
            &mut out,
            &up_generic,
            &grant,
            StatusCode::OK,
            &Method::GET,
            None,
            ResponseResourceKind::HlsSegment("video/iso.segment"),
        );
        assert_eq!(out[CONTENT_TYPE], "video/iso.segment");
        assert_eq!(out[CONTENT_LENGTH], "4096");

        let mut out_audio_init = HeaderMap::new();
        populate_response_headers(
            &mut out_audio_init,
            &up_generic,
            &grant,
            StatusCode::OK,
            &Method::GET,
            None,
            ResponseResourceKind::HlsSegment("audio/mp4"),
        );
        assert_eq!(out_audio_init[CONTENT_TYPE], "audio/mp4");
        assert_eq!(out_audio_init[CONTENT_LENGTH], "4096");

        let mut out_audio_seg = HeaderMap::new();
        populate_response_headers(
            &mut out_audio_seg,
            &HeaderMap::new(),
            &grant,
            StatusCode::OK,
            &Method::GET,
            None,
            ResponseResourceKind::HlsSegment("audio/iso.segment"),
        );
        assert_eq!(out_audio_seg[CONTENT_TYPE], "audio/iso.segment");
        assert!(out_audio_seg.get(CONTENT_LENGTH).is_none());

        let mut out_pl = HeaderMap::new();
        populate_response_headers(
            &mut out_pl,
            &HeaderMap::new(),
            &grant,
            StatusCode::OK,
            &Method::GET,
            None,
            ResponseResourceKind::HlsPlaylist,
        );
        assert_eq!(out_pl[CONTENT_TYPE], "application/vnd.apple.mpegurl");
        assert!(out_pl.get(CONTENT_LENGTH).is_none());
        assert_eq!(out_pl[CACHE_CONTROL], "private, no-store, no-transform");

        let mut out_direct = HeaderMap::new();
        populate_response_headers(
            &mut out_direct,
            &HeaderMap::new(),
            &grant,
            StatusCode::OK,
            &Method::GET,
            None,
            ResponseResourceKind::Direct,
        );
        assert_eq!(out_direct[CONTENT_LENGTH], "42");
    }

    fn test_subtitle_grant(supports_byte_range: bool) -> ValidatedGrant {
        ValidatedGrant {
            grant_id: "g-sub".into(),
            session_id: "s-sub".into(),
            kind: TicketKind::Asset,
            revision: 1,
            upstream_url: Url::parse("https://origin.example/subtitles/en.vtt").expect("url"),
            upstream_headers: HeaderMap::new(),
            content_type: Some(HeaderValue::from_static("text/vtt; charset=utf-8")),
            content_length: None,
            supports_byte_range,
            expires_at: OffsetDateTime::now_utc() + time::Duration::seconds(60),
            renewable: false,
            limits: GrantLimits {
                max_concurrent_streams: 4,
                max_response_bytes: None,
                max_bytes_per_second: None,
            },
            destination_policy: DestinationPolicy {
                allow_private_networks: false,
                max_redirects: 0,
                allow_cross_host_redirects: false,
                require_tls: true,
                upstream_timeout: None,
            },
        }
    }

    #[test]
    fn extract_safe_client_headers_forwards_valid_progressive_subtitle_header() {
        for raw in ["1", " 1 ", "   1   "] {
            for supports_byte_range in [false, true] {
                let mut client = HeaderMap::new();
                client.insert(
                    SUBTITLE_PROGRESSIVE_HEADER,
                    HeaderValue::from_str(raw).expect("header value"),
                );
                let out = extract_safe_client_headers(&client, supports_byte_range);
                assert_eq!(
                    out.get(&SUBTITLE_PROGRESSIVE_HEADER),
                    Some(&HeaderValue::from_static("1")),
                    "input `{raw}` with supports_byte_range={supports_byte_range} must forward canonically"
                );
            }
        }
    }

    #[test]
    fn extract_safe_client_headers_drops_invalid_progressive_subtitle_header() {
        assert!(
            HeaderValue::from_str("1\r\nEvil: x").is_err(),
            "CRLF injection must be rejected as an invalid header value"
        );
        for bad in ["", "   ", "0", "2", "01", "true", "1, 1", "1; evil=x"] {
            let mut client = HeaderMap::new();
            client.insert(
                SUBTITLE_PROGRESSIVE_HEADER,
                HeaderValue::from_str(bad).expect("header value"),
            );
            let out = extract_safe_client_headers(&client, false);
            assert!(
                out.get(&SUBTITLE_PROGRESSIVE_HEADER).is_none(),
                "invalid progressive value `{bad}` must be dropped"
            );
        }

        for raw_bytes in [b"\t1".as_slice(), b"1\t".as_slice(), b"\xff\xfe".as_slice()] {
            let mut client = HeaderMap::new();
            client.insert(
                SUBTITLE_PROGRESSIVE_HEADER,
                HeaderValue::from_bytes(raw_bytes).expect("raw header value"),
            );
            let out = extract_safe_client_headers(&client, true);
            assert!(
                out.get(&SUBTITLE_PROGRESSIVE_HEADER).is_none(),
                "control-bearing or non-UTF-8 progressive value `{raw_bytes:?}` must be dropped"
            );
        }
    }

    #[test]
    fn populate_response_headers_forwards_canonical_subtitle_complete_header() {
        let grant = test_subtitle_grant(false);
        for (raw, expected) in [
            ("true", "true"),
            ("TRUE", "true"),
            (" True ", "true"),
            ("false", "false"),
            ("FALSE", "false"),
            (" False ", "false"),
        ] {
            let mut upstream = HeaderMap::new();
            upstream.insert(
                SUBTITLE_COMPLETE_HEADER,
                HeaderValue::from_str(raw).expect("header value"),
            );
            let mut out = HeaderMap::new();
            populate_response_headers(
                &mut out,
                &upstream,
                &grant,
                StatusCode::OK,
                &Method::GET,
                Some("https://app.example"),
                ResponseResourceKind::Direct,
            );
            assert_eq!(
                out.get(&SUBTITLE_COMPLETE_HEADER),
                Some(&HeaderValue::from_static(expected)),
                "upstream value `{raw}` must normalize to `{expected}`"
            );
            assert_eq!(
                out[ACCESS_CONTROL_EXPOSE_HEADERS],
                "Accept-Ranges, Content-Length, Content-Range, Content-Type, ETag, X-Suyori-Subtitle-Complete"
            );
        }
    }

    #[test]
    fn populate_response_headers_drops_invalid_subtitle_complete_header() {
        let grant = test_subtitle_grant(false);
        for bad in ["", "   ", "yes", "no", "1", "0", "true, false", "true; x=1"] {
            let mut upstream = HeaderMap::new();
            upstream.insert(
                SUBTITLE_COMPLETE_HEADER,
                HeaderValue::from_str(bad).expect("header value"),
            );
            let mut out = HeaderMap::new();
            populate_response_headers(
                &mut out,
                &upstream,
                &grant,
                StatusCode::OK,
                &Method::GET,
                None,
                ResponseResourceKind::Direct,
            );
            assert!(
                out.get(&SUBTITLE_COMPLETE_HEADER).is_none(),
                "invalid subtitle-complete value `{bad}` must be dropped"
            );
        }

        for raw_bytes in [
            b"\ttrue".as_slice(),
            b"false\t".as_slice(),
            b"\xff\xfe".as_slice(),
        ] {
            let mut upstream = HeaderMap::new();
            upstream.insert(
                SUBTITLE_COMPLETE_HEADER,
                HeaderValue::from_bytes(raw_bytes).expect("raw header value"),
            );
            let mut out = HeaderMap::new();
            populate_response_headers(
                &mut out,
                &upstream,
                &grant,
                StatusCode::OK,
                &Method::GET,
                None,
                ResponseResourceKind::Direct,
            );
            assert!(
                out.get(&SUBTITLE_COMPLETE_HEADER).is_none(),
                "control-bearing or non-UTF-8 subtitle-complete value `{raw_bytes:?}` must be dropped"
            );
        }
    }

    #[test]
    fn extract_safe_client_headers_forwards_if_none_match_with_progressive_subtitle_header() {
        for etag in [r#"W/"sub-rev-3""#, r#""etag-abc123""#] {
            for supports_byte_range in [false, true] {
                let mut client = HeaderMap::new();
                client.insert(IF_NONE_MATCH, HeaderValue::from_str(etag).expect("etag"));
                client.insert(SUBTITLE_PROGRESSIVE_HEADER, HeaderValue::from_static("1"));
                client.insert(COOKIE, HeaderValue::from_static("session=secret"));
                client.insert(
                    AUTHORIZATION,
                    HeaderValue::from_static("Bearer super-secret"),
                );

                let out = extract_safe_client_headers(&client, supports_byte_range);
                assert_eq!(
                    out.get(IF_NONE_MATCH),
                    Some(&HeaderValue::from_str(etag).expect("etag"))
                );
                assert_eq!(
                    out.get(&SUBTITLE_PROGRESSIVE_HEADER),
                    Some(&HeaderValue::from_static("1"))
                );
                assert!(out.get(COOKIE).is_none());
                assert!(out.get(AUTHORIZATION).is_none());
            }
        }

        let oversized = format!(r#""{}""#, "a".repeat(255));
        for bad in [
            HeaderValue::from_static(""),
            HeaderValue::from_str(&oversized).expect("oversized etag"),
            HeaderValue::from_bytes(b"\t\"v1\"").expect("control etag"),
            HeaderValue::from_bytes(b"\xff\xfe").expect("non-utf8 etag"),
        ] {
            let mut client = HeaderMap::new();
            client.insert(IF_NONE_MATCH, bad);
            let out = extract_safe_client_headers(&client, true);
            assert!(out.get(IF_NONE_MATCH).is_none());
        }
    }

    #[test]
    fn populate_response_headers_not_modified_preserves_etag_and_subtitle_complete() {
        let mut grant = test_subtitle_grant(false);
        grant.content_length = Some(1024);

        for (raw_complete, expected_complete) in [
            ("false", "false"),
            (" FALSE ", "false"),
            ("true", "true"),
            (" TRUE ", "true"),
        ] {
            let mut upstream = HeaderMap::new();
            upstream.insert(ETAG, HeaderValue::from_static(r#"W/"sub-rev-3""#));
            upstream.insert(
                SUBTITLE_COMPLETE_HEADER,
                HeaderValue::from_str(raw_complete).expect("header value"),
            );
            upstream.insert(SET_COOKIE, HeaderValue::from_static("leak=secret"));
            upstream.insert(SERVER, HeaderValue::from_static("internal-node"));

            let mut out = HeaderMap::new();
            populate_response_headers(
                &mut out,
                &upstream,
                &grant,
                StatusCode::NOT_MODIFIED,
                &Method::GET,
                Some("https://app.example"),
                ResponseResourceKind::Direct,
            );

            assert_eq!(out[ETAG], r#"W/"sub-rev-3""#);
            assert_eq!(out[&SUBTITLE_COMPLETE_HEADER], expected_complete);
            assert_eq!(
                out[ACCESS_CONTROL_EXPOSE_HEADERS],
                "Accept-Ranges, Content-Length, Content-Range, Content-Type, ETag, X-Suyori-Subtitle-Complete"
            );
            assert_eq!(out[ACCESS_CONTROL_ALLOW_ORIGIN], "https://app.example");
            assert_eq!(out[VARY], "Origin");
            assert_eq!(out[CORP_HEADER], "cross-origin");
            assert!(out.get(CONTENT_LENGTH).is_none());
            assert!(out.get(SET_COOKIE).is_none());
            assert!(out.get(SERVER).is_none());
        }

        let mut upstream_unsafe_etag = HeaderMap::new();
        upstream_unsafe_etag.insert(
            ETAG,
            HeaderValue::from_bytes(b"\t\"bad\"").expect("control etag"),
        );
        upstream_unsafe_etag.insert(SUBTITLE_COMPLETE_HEADER, HeaderValue::from_static("false"));
        let mut out_unsafe = HeaderMap::new();
        populate_response_headers(
            &mut out_unsafe,
            &upstream_unsafe_etag,
            &grant,
            StatusCode::NOT_MODIFIED,
            &Method::GET,
            None,
            ResponseResourceKind::Direct,
        );
        assert!(out_unsafe.get(ETAG).is_none());
        assert_eq!(out_unsafe[&SUBTITLE_COMPLETE_HEADER], "false");
    }

    #[test]
    fn cors_preflight_allows_progressive_and_exposes_complete_subtitle_headers() {
        let resp = cors_preflight_response("https://app.example");
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            resp.headers()[ACCESS_CONTROL_ALLOW_HEADERS],
            "Range, If-Range, If-None-Match, X-Suyori-Subtitle-Progressive"
        );
        assert_eq!(
            resp.headers()[ACCESS_CONTROL_EXPOSE_HEADERS],
            "Accept-Ranges, Content-Length, Content-Range, Content-Type, ETag, X-Suyori-Subtitle-Complete"
        );
    }
}
