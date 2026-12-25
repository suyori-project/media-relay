//! Error types and sanitized HTTP responses for `suyori-media-relay`.
//!
//! Errors returned to HTTP clients never expose upstream URLs, headers,
//! credentials, internal addresses, or raw ticket tokens.

use axum::http::header::{ALLOW, CACHE_CONTROL, CONTENT_TYPE, RETRY_AFTER, X_CONTENT_TYPE_OPTIONS};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::json;
use thiserror::Error;

/// Configuration or secret loading error encountered at startup.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// A required environment variable or field was missing or invalid.
    #[error("invalid configuration: {0}")]
    Invalid(String),
    /// Reading a `file://` secret failed (never includes secret contents).
    #[error("failed reading secret for `{field}` from `{path}`: {reason}")]
    SecretRead {
        /// Logical setting name.
        field: &'static str,
        /// Configured path or `file://` URI.
        path: String,
        /// Sanitized I/O or validation reason.
        reason: String,
    },
}

/// Local cryptographic ticket validation or signing failure.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum TicketError {
    /// Ticket structure, length, encoding, or JSON payload is invalid.
    #[error("malformed ticket")]
    Malformed,
    /// HMAC-SHA256 verification failed.
    #[error("invalid ticket signature")]
    InvalidSignature,
    /// Ticket `exp` deadline has passed.
    #[error("ticket expired")]
    Expired,
    /// Ticket kind (`stream` vs `asset`) does not match the requested route.
    #[error("ticket kind mismatch")]
    KindMismatch,
    /// Signing key or serialization failed while minting a ticket.
    #[error("ticket signing failed")]
    SigningFailed,
}

/// Sanitized HTTP failure mapped to generic client-safe responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayHttpError {
    /// Request subpath failed strict flat-filename or HLS allowlist validation.
    BadRequest,
    /// HTTP method other than `GET`/`HEAD` (or preflight `OPTIONS` when CORS is configured).
    MethodNotAllowed,
    /// Ticket missing, malformed, tampered, or expired.
    Unauthorized,
    /// Ticket kind mismatch or permission denied by Core.
    Forbidden,
    /// Grant not found by Core.
    NotFound,
    /// Grant or session revoked or expired without renewal.
    Gone,
    /// Global or per-grant concurrency limit exceeded.
    TooManyRequests,
    /// Upstream origin failed, returned an invalid status, or violated destination policy.
    BadGateway,
    /// Relay control plane unavailable or revocation stream is stale in fail-closed mode.
    ServiceUnavailable,
    /// Upstream origin timed out.
    GatewayTimeout,
}

impl RelayHttpError {
    /// Associated HTTP status code.
    pub const fn status_code(self) -> StatusCode {
        match self {
            Self::BadRequest => StatusCode::BAD_REQUEST,
            Self::MethodNotAllowed => StatusCode::METHOD_NOT_ALLOWED,
            Self::Unauthorized => StatusCode::UNAUTHORIZED,
            Self::Forbidden => StatusCode::FORBIDDEN,
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::Gone => StatusCode::GONE,
            Self::TooManyRequests => StatusCode::TOO_MANY_REQUESTS,
            Self::BadGateway => StatusCode::BAD_GATEWAY,
            Self::ServiceUnavailable => StatusCode::SERVICE_UNAVAILABLE,
            Self::GatewayTimeout => StatusCode::GATEWAY_TIMEOUT,
        }
    }

    /// Stable machine-readable error code with zero upstream details.
    pub const fn code(self) -> &'static str {
        match self {
            Self::BadRequest => "invalid_subpath",
            Self::MethodNotAllowed => "method_not_allowed",
            Self::Unauthorized => "invalid_or_expired_ticket",
            Self::Forbidden => "forbidden",
            Self::NotFound => "grant_not_found",
            Self::Gone => "grant_revoked_or_expired",
            Self::TooManyRequests => "concurrency_limit_exceeded",
            Self::BadGateway => "upstream_unavailable",
            Self::ServiceUnavailable => "relay_unavailable",
            Self::GatewayTimeout => "upstream_timeout",
        }
    }
}

impl From<TicketError> for RelayHttpError {
    fn from(value: TicketError) -> Self {
        match value {
            TicketError::KindMismatch => Self::Forbidden,
            TicketError::Malformed
            | TicketError::InvalidSignature
            | TicketError::Expired
            | TicketError::SigningFailed => Self::Unauthorized,
        }
    }
}

impl IntoResponse for RelayHttpError {
    fn into_response(self) -> Response {
        let body = json!({ "error": self.code() }).to_string();
        let mut response = (self.status_code(), body).into_response();
        let headers = response.headers_mut();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        headers.insert(
            CACHE_CONTROL,
            HeaderValue::from_static("private, no-store, no-transform"),
        );
        headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
        if self == Self::MethodNotAllowed {
            headers.insert(ALLOW, HeaderValue::from_static("GET, HEAD"));
        }
        if self == Self::TooManyRequests {
            headers.insert(RETRY_AFTER, HeaderValue::from_static("1"));
        }
        response
    }
}
