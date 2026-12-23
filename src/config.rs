//! Declarative runtime configuration loaded from `SUYORI_MEDIA_RELAY_*` environment variables.

mod secrets;

pub use secrets::{MIN_TICKET_KEY_LEN, RelaySecrets, SecretBytes, SecretString, read_secret_file};

use std::env;
use std::net::SocketAddr;
use std::time::Duration;

use url::Url;
use uuid::Uuid;

use crate::error::ConfigError;

/// Default public HTTP bind address for `/media/` routes.
pub const DEFAULT_LISTEN_ADDR: &str = "0.0.0.0:8082";
/// Default maximum number of cached grants held in the bounded LRU cache.
pub const DEFAULT_CACHE_CAPACITY: usize = 4096;
/// Default global ceiling on concurrent in-flight streams.
pub const DEFAULT_MAX_CONCURRENT_STREAMS: usize = 256;
/// Default per-grant concurrency cap when Core leaves `max_concurrent_streams` as zero.
pub const DEFAULT_GRANT_CONCURRENCY: u32 = 8;
/// Default revocation stream staleness threshold in seconds.
pub const DEFAULT_REVOCATION_STALENESS_SECS: u64 = 60;
/// Default upstream connect/header timeout in milliseconds.
pub const DEFAULT_UPSTREAM_TIMEOUT_MS: u64 = 15_000;
/// Default upstream body chunk read timeout in milliseconds.
pub const DEFAULT_UPSTREAM_READ_TIMEOUT_MS: u64 = 30_000;
/// Default ConnectRPC unary control-plane timeout in milliseconds.
pub const DEFAULT_CONTROL_TIMEOUT_MS: u64 = 10_000;
/// Default minimum backoff when reconnecting `WatchRevocations` in milliseconds.
pub const DEFAULT_REVOCATION_RECONNECT_MIN_MS: u64 = 250;
/// Default maximum backoff when reconnecting `WatchRevocations` in milliseconds.
pub const DEFAULT_REVOCATION_RECONNECT_MAX_MS: u64 = 5_000;

/// Declarative configuration for a stateless `media-relay` replica.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayConfig {
    /// Address to serve `/media/streams/{ticket}`, `/media/assets/{ticket}`, `/healthz`, `/readyz`.
    pub listen: SocketAddr,
    /// Optional isolated listener for `/metrics` (and probes); when `None`, `/metrics` is served on `listen`.
    pub metrics_listen: Option<SocketAddr>,
    /// Internal ConnectRPC base URL of Core's `RelayControlService`.
    pub control_endpoint: String,
    /// `file://` URI (or path) to the shared ticket signing key.
    pub ticket_signing_key_file: String,
    /// Optional `file://` URI (or path) to the bearer token for `RelayControlService`.
    pub control_auth_token_file: Option<String>,
    /// Replica identifier reported in `RelayControlService` telemetry fields.
    pub instance_id: String,
    /// Maximum entries in the bounded in-memory LRU grant cache.
    pub cache_capacity: usize,
    /// Global limit on concurrent active stream/asset transfers.
    pub max_concurrent_streams: usize,
    /// Default per-grant concurrency limit when Core specifies `0`.
    pub default_grant_concurrency: u32,
    /// Optional default per-stream bandwidth limit in bytes/sec.
    pub max_bytes_per_second: Option<u64>,
    /// Maximum duration without a revocation stream heartbeat/event before becoming stale.
    pub revocation_staleness_window: Duration,
    /// Fail closed on cached grants and `/readyz` when revocation stream is stale.
    pub revocation_fail_closed: bool,
    /// Minimum backoff between `WatchRevocations` reconnect attempts.
    pub revocation_reconnect_min: Duration,
    /// Maximum backoff between `WatchRevocations` reconnect attempts.
    pub revocation_reconnect_max: Duration,
    /// Default connect and response-header timeout for upstream fetches.
    pub upstream_timeout: Duration,
    /// Idle read timeout while streaming upstream body chunks.
    pub upstream_read_timeout: Duration,
    /// Timeout for unary `ResolveRelayGrant` and `RenewRelayGrant` RPCs.
    pub control_timeout: Duration,
    /// Optional explicit CORS allowed origins (empty keeps strict same-origin posture).
    pub cors_allow_origins: Vec<String>,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            listen: SocketAddr::from(([0, 0, 0, 0], 8082)),
            metrics_listen: None,
            control_endpoint: String::new(),
            ticket_signing_key_file: String::new(),
            control_auth_token_file: None,
            instance_id: default_instance_id(),
            cache_capacity: DEFAULT_CACHE_CAPACITY,
            max_concurrent_streams: DEFAULT_MAX_CONCURRENT_STREAMS,
            default_grant_concurrency: DEFAULT_GRANT_CONCURRENCY,
            max_bytes_per_second: None,
            revocation_staleness_window: Duration::from_secs(DEFAULT_REVOCATION_STALENESS_SECS),
            revocation_fail_closed: true,
            revocation_reconnect_min: Duration::from_millis(DEFAULT_REVOCATION_RECONNECT_MIN_MS),
            revocation_reconnect_max: Duration::from_millis(DEFAULT_REVOCATION_RECONNECT_MAX_MS),
            upstream_timeout: Duration::from_millis(DEFAULT_UPSTREAM_TIMEOUT_MS),
            upstream_read_timeout: Duration::from_millis(DEFAULT_UPSTREAM_READ_TIMEOUT_MS),
            control_timeout: Duration::from_millis(DEFAULT_CONTROL_TIMEOUT_MS),
            cors_allow_origins: Vec::new(),
        }
    }
}

impl RelayConfig {
    /// Load and validate relay settings from `SUYORI_MEDIA_RELAY_*` environment variables.
    pub fn from_env() -> Result<Self, ConfigError> {
        let mut cfg = Self::default();
        if let Some(raw) = non_empty_env("SUYORI_MEDIA_RELAY_LISTEN") {
            cfg.listen = raw
                .parse()
                .map_err(|_| ConfigError::Invalid("invalid SUYORI_MEDIA_RELAY_LISTEN".into()))?;
        }
        if let Some(raw) = non_empty_env("SUYORI_MEDIA_RELAY_METRICS_LISTEN") {
            cfg.metrics_listen = Some(raw.parse().map_err(|_| {
                ConfigError::Invalid("invalid SUYORI_MEDIA_RELAY_METRICS_LISTEN".into())
            })?);
        }
        cfg.control_endpoint =
            non_empty_env("SUYORI_MEDIA_RELAY_CONTROL_ENDPOINT").ok_or_else(|| {
                ConfigError::Invalid("SUYORI_MEDIA_RELAY_CONTROL_ENDPOINT is required".into())
            })?;
        cfg.ticket_signing_key_file = non_empty_env("SUYORI_MEDIA_RELAY_TICKET_SIGNING_KEY_FILE")
            .ok_or_else(|| {
            ConfigError::Invalid("SUYORI_MEDIA_RELAY_TICKET_SIGNING_KEY_FILE is required".into())
        })?;
        cfg.control_auth_token_file = non_empty_env("SUYORI_MEDIA_RELAY_CONTROL_AUTH_TOKEN_FILE");
        if let Some(id) = non_empty_env("SUYORI_MEDIA_RELAY_INSTANCE_ID") {
            cfg.instance_id = id;
        }
        parse_env_into("SUYORI_MEDIA_RELAY_CACHE_CAPACITY", &mut cfg.cache_capacity)?;
        parse_env_into(
            "SUYORI_MEDIA_RELAY_MAX_CONCURRENT_STREAMS",
            &mut cfg.max_concurrent_streams,
        )?;
        parse_env_into(
            "SUYORI_MEDIA_RELAY_DEFAULT_GRANT_CONCURRENCY",
            &mut cfg.default_grant_concurrency,
        )?;
        if let Some(raw) = non_empty_env("SUYORI_MEDIA_RELAY_MAX_BYTES_PER_SECOND") {
            let bps: u64 = raw.parse().map_err(|_| {
                ConfigError::Invalid("invalid SUYORI_MEDIA_RELAY_MAX_BYTES_PER_SECOND".into())
            })?;
            cfg.max_bytes_per_second = Some(bps);
        }
        parse_duration_secs(
            "SUYORI_MEDIA_RELAY_REVOCATION_STALENESS_SECS",
            &mut cfg.revocation_staleness_window,
        )?;
        if let Some(raw) = non_empty_env("SUYORI_MEDIA_RELAY_REVOCATION_FAIL_CLOSED") {
            cfg.revocation_fail_closed = parse_bool(&raw).ok_or_else(|| {
                ConfigError::Invalid("invalid SUYORI_MEDIA_RELAY_REVOCATION_FAIL_CLOSED".into())
            })?;
        }
        parse_duration_ms(
            "SUYORI_MEDIA_RELAY_UPSTREAM_TIMEOUT_MS",
            &mut cfg.upstream_timeout,
        )?;
        parse_duration_ms(
            "SUYORI_MEDIA_RELAY_UPSTREAM_READ_TIMEOUT_MS",
            &mut cfg.upstream_read_timeout,
        )?;
        parse_duration_ms(
            "SUYORI_MEDIA_RELAY_CONTROL_TIMEOUT_MS",
            &mut cfg.control_timeout,
        )?;
        if let Some(raw) = non_empty_env("SUYORI_MEDIA_RELAY_CORS_ALLOW_ORIGINS") {
            cfg.cors_allow_origins = raw
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect();
        }
        cfg.validate()?;
        Ok(cfg)
    }

    /// Load configured `file://` secrets referenced by this config.
    pub fn load_secrets(&self) -> Result<RelaySecrets, ConfigError> {
        RelaySecrets::load_from_paths(
            &self.ticket_signing_key_file,
            self.control_auth_token_file.as_deref(),
        )
    }

    /// Validate all configuration invariants and bounds.
    pub fn validate(&self) -> Result<(), ConfigError> {
        validate_http_endpoint(&self.control_endpoint, "control_endpoint")?;
        if self.instance_id.trim().is_empty()
            || self.instance_id.len() > 128
            || self.instance_id.chars().any(char::is_control)
        {
            return Err(ConfigError::Invalid(
                "instance_id must be 1..=128 printable characters".into(),
            ));
        }
        if !(16..=1_000_000).contains(&self.cache_capacity) {
            return Err(ConfigError::Invalid(
                "cache_capacity must be within 16..=1000000".into(),
            ));
        }
        if !(1..=100_000).contains(&self.max_concurrent_streams) {
            return Err(ConfigError::Invalid(
                "max_concurrent_streams must be within 1..=100000".into(),
            ));
        }
        if !(1..=1024).contains(&self.default_grant_concurrency) {
            return Err(ConfigError::Invalid(
                "default_grant_concurrency must be within 1..=1024".into(),
            ));
        }
        if let Some(bps) = self.max_bytes_per_second
            && bps < 1024
        {
            return Err(ConfigError::Invalid(
                "max_bytes_per_second must be at least 1024 bytes/sec".into(),
            ));
        }
        if self.revocation_staleness_window < Duration::from_millis(200)
            || self.revocation_staleness_window > Duration::from_secs(3600)
        {
            return Err(ConfigError::Invalid(
                "revocation_staleness_window must be within 200ms..=3600s".into(),
            ));
        }
        if self.revocation_reconnect_min.is_zero()
            || self.revocation_reconnect_min > self.revocation_reconnect_max
        {
            return Err(ConfigError::Invalid(
                "revocation reconnect backoff bounds are invalid".into(),
            ));
        }
        if self.upstream_timeout < Duration::from_millis(100)
            || self.upstream_timeout > Duration::from_secs(300)
        {
            return Err(ConfigError::Invalid(
                "upstream_timeout must be within 100ms..=300s".into(),
            ));
        }
        if self.upstream_read_timeout < Duration::from_millis(250)
            || self.upstream_read_timeout > Duration::from_secs(600)
        {
            return Err(ConfigError::Invalid(
                "upstream_read_timeout must be within 250ms..=600s".into(),
            ));
        }
        if self.control_timeout < Duration::from_millis(100)
            || self.control_timeout > Duration::from_secs(120)
        {
            return Err(ConfigError::Invalid(
                "control_timeout must be within 100ms..=120s".into(),
            ));
        }
        for origin in &self.cors_allow_origins {
            let parsed = validate_http_endpoint(origin, "cors_allow_origins")?;
            if parsed.path() != "/" {
                return Err(ConfigError::Invalid(
                    "cors_allow_origins entries must not include paths".into(),
                ));
            }
        }
        Ok(())
    }
}

fn validate_http_endpoint(raw: &str, field: &str) -> Result<Url, ConfigError> {
    if raw.chars().any(char::is_control) {
        return Err(ConfigError::Invalid(format!(
            "{field} must not contain control characters"
        )));
    }
    let url = Url::parse(raw)
        .map_err(|_| ConfigError::Invalid(format!("{field} must be a valid HTTP(S) URL")))?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(ConfigError::Invalid(format!(
            "{field} must be an HTTP(S) URL without credentials, query, or fragment"
        )));
    }
    Ok(url)
}

fn default_instance_id() -> String {
    if let Some(host) = non_empty_env("HOSTNAME")
        && host.len() <= 100
        && !host.chars().any(char::is_control)
    {
        return format!("relay-{host}");
    }
    format!("relay-{}", Uuid::now_v7())
}

fn non_empty_env(name: &str) -> Option<String> {
    env::var(name)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

fn parse_env_into<T: std::str::FromStr>(name: &str, dest: &mut T) -> Result<(), ConfigError> {
    if let Some(raw) = non_empty_env(name) {
        *dest = raw
            .parse()
            .map_err(|_| ConfigError::Invalid(format!("invalid {name}")))?;
    }
    Ok(())
}

fn parse_duration_secs(name: &str, dest: &mut Duration) -> Result<(), ConfigError> {
    if let Some(raw) = non_empty_env(name) {
        let secs: u64 = raw
            .parse()
            .map_err(|_| ConfigError::Invalid(format!("invalid {name}")))?;
        *dest = Duration::from_secs(secs);
    }
    Ok(())
}

fn parse_duration_ms(name: &str, dest: &mut Duration) -> Result<(), ConfigError> {
    if let Some(raw) = non_empty_env(name) {
        let ms: u64 = raw
            .parse()
            .map_err(|_| ConfigError::Invalid(format!("invalid {name}")))?;
        *dest = Duration::from_millis(ms);
    }
    Ok(())
}

fn parse_bool(raw: &str) -> Option<bool> {
    match raw.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}
