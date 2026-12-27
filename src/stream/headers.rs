//! Strict request/response header allowlists, `Content-Type` fallback, and CORS handling.

use axum::body::Body;
use axum::response::Response;
use http::header::{
    ACCEPT_RANGES, ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS,
    ACCESS_CONTROL_ALLOW_ORIGIN, ACCESS_CONTROL_EXPOSE_HEADERS, ACCESS_CONTROL_MAX_AGE,
    CACHE_CONTROL, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, ETAG, IF_MODIFIED_SINCE,
    IF_NONE_MATCH, IF_RANGE, LAST_MODIFIED, ORIGIN, RANGE, REFERRER_POLICY, RETRY_AFTER, VARY,
    X_CONTENT_TYPE_OPTIONS,
};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};

use crate::policy::ValidatedGrant;

const EXPOSE_HEADERS_VALUE: &str =
    "Accept-Ranges, Content-Length, Content-Range, Content-Type, ETag, X-Suyori-Subtitle-Complete";
const RETRYABLE_EXPOSE_HEADERS_VALUE: &str = "Retry-After";
const DEFAULT_RETRY_AFTER_VALUE: &str = "1";
/// Maximum `Retry-After` delay (in seconds) relayed from retryable upstream `429`/`503` responses,
/// aligned with Core's progressive transform grant timeout.
const MAX_RETRY_AFTER_SECS: u64 = 30;
const CORP_HEADER: HeaderName = HeaderName::from_static("cross-origin-resource-policy");
const SUBTITLE_PROGRESSIVE_HEADER: HeaderName =
    HeaderName::from_static("x-suyori-subtitle-progressive");
const SUBTITLE_COMPLETE_HEADER: HeaderName = HeaderName::from_static("x-suyori-subtitle-complete");
const HLS_PLAYLIST_CONTENT_TYPE: &str = "application/vnd.apple.mpegurl";

/// Resource classification controlling `Content-Type` and `Content-Length` fallback fidelity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResponseResourceKind {
    /// Direct single-file `/media/streams/{ticket}` or `/media/assets/{ticket}` response.
    Direct,
    /// HLS playlist served via `/media/streams/{ticket}/{playlist}.m3u8`.
    HlsPlaylist,
    /// HLS sibling segment served via `/media/streams/{ticket}/{segment}` with extension MIME fallback.
    HlsSegment(&'static str),
}

/// Extract only safe range/conditional client headers; strips `Cookie`, `Authorization`, etc.
pub(crate) fn extract_safe_client_headers(
    client_headers: &HeaderMap,
    supports_byte_range: bool,
) -> HeaderMap {
    let mut out = HeaderMap::new();
    if supports_byte_range
        && let Some(range) = client_headers.get(RANGE)
        && is_safe_range_header(range)
    {
        out.insert(RANGE, range.clone());
        if let Some(if_range) = client_headers.get(IF_RANGE)
            && is_safe_validator_header(if_range)
        {
            out.insert(IF_RANGE, if_range.clone());
        }
    }
    for name in [IF_NONE_MATCH, IF_MODIFIED_SINCE] {
        if let Some(val) = client_headers.get(&name)
            && is_safe_validator_header(val)
        {
            out.insert(name, val.clone());
        }
    }
    if let Some(progressive) = client_headers.get(&SUBTITLE_PROGRESSIVE_HEADER)
        && let Ok(raw) = progressive.to_str()
        && !raw.chars().any(char::is_control)
        && raw.trim() == "1"
    {
        out.insert(SUBTITLE_PROGRESSIVE_HEADER, HeaderValue::from_static("1"));
    }
    out
}

/// Populate response headers strictly from the allowlist plus WebGPU-safe security headers.
pub(crate) fn populate_response_headers(
    target: &mut HeaderMap,
    upstream: &HeaderMap,
    grant: &ValidatedGrant,
    status: StatusCode,
    method: &Method,
    matched_cors_origin: Option<&str>,
    resource_kind: ResponseResourceKind,
) {
    let fallback_ct = match resource_kind {
        ResponseResourceKind::Direct => grant.content_type.clone(),
        ResponseResourceKind::HlsPlaylist => {
            Some(HeaderValue::from_static(HLS_PLAYLIST_CONTENT_TYPE))
        }
        ResponseResourceKind::HlsSegment(mime) => Some(HeaderValue::from_static(mime)),
    };
    let chosen_ct = choose_content_type(upstream.get(CONTENT_TYPE), fallback_ct.as_ref());
    target.insert(CONTENT_TYPE, chosen_ct);

    if let Some(len) = upstream.get(CONTENT_LENGTH) {
        target.insert(CONTENT_LENGTH, len.clone());
    } else if resource_kind == ResponseResourceKind::Direct
        && (status == StatusCode::OK || *method == Method::HEAD)
        && let Some(expected_len) = grant.content_length
        && let Ok(val) = HeaderValue::from_str(&expected_len.to_string())
    {
        target.insert(CONTENT_LENGTH, val);
    }

    if let Some(cr) = upstream.get(CONTENT_RANGE) {
        target.insert(CONTENT_RANGE, cr.clone());
    }

    let accept_ranges = if grant.supports_byte_range
        || upstream
            .get(ACCEPT_RANGES)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("bytes"))
    {
        HeaderValue::from_static("bytes")
    } else {
        HeaderValue::from_static("none")
    };
    target.insert(ACCEPT_RANGES, accept_ranges);

    for name in [ETAG, LAST_MODIFIED] {
        if let Some(val) = upstream.get(&name)
            && is_safe_validator_header(val)
        {
            target.insert(name, val.clone());
        }
    }

    if let Some(complete) = upstream.get(&SUBTITLE_COMPLETE_HEADER)
        && let Ok(raw) = complete.to_str()
        && !raw.chars().any(char::is_control)
    {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("true") {
            target.insert(SUBTITLE_COMPLETE_HEADER, HeaderValue::from_static("true"));
        } else if trimmed.eq_ignore_ascii_case("false") {
            target.insert(SUBTITLE_COMPLETE_HEADER, HeaderValue::from_static("false"));
        }
    }

    target.insert(
        CACHE_CONTROL,
        HeaderValue::from_static("private, no-store, no-transform"),
    );
    target.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    target.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    target.insert(
        ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static(EXPOSE_HEADERS_VALUE),
    );
    apply_cors_headers(target, matched_cors_origin);
}

/// Build an empty, sanitized retryable `503 Service Unavailable` response for retryable
/// upstream `429` or `503` responses. Never copies arbitrary upstream headers or body bytes.
pub(crate) fn build_retryable_503_response(
    upstream_headers: &HeaderMap,
    matched_cors_origin: Option<&str>,
) -> Response {
    let retry_after = sanitize_retry_after(upstream_headers.get(RETRY_AFTER));
    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
    let headers = response.headers_mut();
    headers.insert(RETRY_AFTER, retry_after);
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(
        ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static(RETRYABLE_EXPOSE_HEADERS_VALUE),
    );
    apply_cors_headers(headers, matched_cors_origin);
    response
}

/// Validate and bound an upstream `Retry-After` header to positive integer seconds in
/// `[1, MAX_RETRY_AFTER_SECS]`. Missing, zero, negative, non-numeric, control-bearing,
/// HTTP-date, or overflowing values fall back to `DEFAULT_RETRY_AFTER_VALUE`.
pub(crate) fn sanitize_retry_after(raw: Option<&HeaderValue>) -> HeaderValue {
    let default_val = HeaderValue::from_static(DEFAULT_RETRY_AFTER_VALUE);
    let Some(value) = raw else {
        return default_val;
    };
    let Ok(raw_str) = value.to_str() else {
        return default_val;
    };
    if raw_str.chars().any(char::is_control) {
        return default_val;
    }
    let trimmed = raw_str.trim_matches(' ');
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return default_val;
    }
    match trimmed.parse::<u64>() {
        Ok(0) | Err(_) => default_val,
        Ok(secs) => {
            let bounded = secs.min(MAX_RETRY_AFTER_SECS);
            HeaderValue::from_str(&bounded.to_string()).unwrap_or(default_val)
        }
    }
}

fn apply_cors_headers(target: &mut HeaderMap, matched_cors_origin: Option<&str>) {
    if let Some(origin) = matched_cors_origin
        && let Ok(origin_val) = HeaderValue::from_str(origin)
    {
        target.insert(ACCESS_CONTROL_ALLOW_ORIGIN, origin_val);
        target.insert(VARY, HeaderValue::from_static("Origin"));
        target.insert(CORP_HEADER, HeaderValue::from_static("cross-origin"));
    } else {
        target.insert(CORP_HEADER, HeaderValue::from_static("same-origin"));
    }
}

/// Match request `Origin` against the configured explicit CORS origin list.
pub(crate) fn match_cors_origin(headers: &HeaderMap, allowed: &[String]) -> Option<String> {
    if allowed.is_empty() {
        return None;
    }
    let origin = headers.get(ORIGIN)?.to_str().ok()?.trim();
    allowed
        .iter()
        .find(|candidate| candidate.eq_ignore_ascii_case(origin))
        .cloned()
}

/// Build a `204 No Content` CORS preflight response for an explicitly allowed origin.
pub(crate) fn cors_preflight_response(origin: &str) -> Response {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::NO_CONTENT;
    let headers = response.headers_mut();
    if let Ok(origin_val) = HeaderValue::from_str(origin) {
        headers.insert(ACCESS_CONTROL_ALLOW_ORIGIN, origin_val);
    }
    headers.insert(VARY, HeaderValue::from_static("Origin"));
    headers.insert(
        ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, HEAD"),
    );
    headers.insert(
        ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("Range, If-Range, If-None-Match, X-Suyori-Subtitle-Progressive"),
    );
    headers.insert(
        ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static(EXPOSE_HEADERS_VALUE),
    );
    headers.insert(ACCESS_CONTROL_MAX_AGE, HeaderValue::from_static("600"));
    response
}

fn choose_content_type(
    upstream_ct: Option<&HeaderValue>,
    grant_fallback: Option<&HeaderValue>,
) -> HeaderValue {
    if let Some(up) = upstream_ct
        && let Ok(raw) = up.to_str()
    {
        let trimmed = raw.trim();
        let lower = trimmed.to_ascii_lowercase();
        let is_generic = lower.is_empty()
            || lower.starts_with("application/octet-stream")
            || lower.starts_with("binary/octet-stream");
        if !is_generic && !trimmed.chars().any(char::is_control) {
            return up.clone();
        }
        if let Some(fallback) = grant_fallback {
            return fallback.clone();
        }
        if !trimmed.is_empty() && !trimmed.chars().any(char::is_control) {
            return up.clone();
        }
    }
    grant_fallback
        .cloned()
        .unwrap_or_else(|| HeaderValue::from_static("application/octet-stream"))
}

fn is_safe_range_header(value: &HeaderValue) -> bool {
    value.to_str().is_ok_and(|raw| {
        let trimmed = raw.trim();
        !trimmed.is_empty()
            && trimmed.len() <= 256
            && trimmed.starts_with("bytes=")
            && !trimmed.chars().any(char::is_control)
    })
}

fn is_safe_validator_header(value: &HeaderValue) -> bool {
    value
        .to_str()
        .is_ok_and(|raw| !raw.is_empty() && raw.len() <= 256 && !raw.chars().any(char::is_control))
}

#[cfg(test)]
#[path = "headers_tests.rs"]
mod tests;
