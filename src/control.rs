//! ConnectRPC control-plane client for `suyori.relay.v1.RelayControlService`.
//!
//! Communicates exclusively over versioned contracts (`suyori-contracts`) with optional
//! `Authorization: Bearer <token>` authentication loaded from `file://`.

use std::time::Duration;

use http::header::AUTHORIZATION;
use http::{HeaderValue, Uri};
use suyori_contracts::connectrpc::client::{
    CallOptions, ClientConfig, ClientTransport, HttpClient, ServerStream,
};
use suyori_contracts::connectrpc::{CodecFormat, ConnectError, ErrorCode, Protocol};
use suyori_contracts::suyori::relay::v1::{
    RelayControlServiceClient, RelayGrant, RelayRenewalReason, RenewRelayGrantRequest,
    ResolveRelayGrantRequest, WatchRevocationsRequest, WatchRevocationsResponseView,
};

use crate::config::SecretString;
use crate::error::{ConfigError, RelayHttpError};
use crate::policy::build_tls_client_config;
use crate::ticket::TicketKind;

/// Response stream type returned by `RelayControlService.WatchRevocations`.
pub type RevocationStream = ServerStream<
    <HttpClient as ClientTransport>::ResponseBody,
    WatchRevocationsResponseView<'static>,
>;

/// Typed error returned by `RelayControlService` calls.
#[derive(Debug)]
pub enum ControlError {
    /// Core reported that the grant/session was not found.
    NotFound,
    /// Core denied permission for the ticket or kind.
    PermissionDenied,
    /// Core rejected the ticket or control auth credentials.
    Unauthenticated,
    /// Core rejected renewal because the session/grant is no longer active or renewable.
    FailedPrecondition,
    /// Core returned an invalid or empty payload.
    InvalidResponse,
    /// Control-plane transport error or unavailability.
    Unavailable,
}

impl ControlError {
    /// Convert a control-plane failure into a client-safe HTTP error.
    pub const fn to_http_error(&self) -> RelayHttpError {
        match self {
            Self::NotFound => RelayHttpError::NotFound,
            Self::PermissionDenied => RelayHttpError::Forbidden,
            Self::Unauthenticated => RelayHttpError::Unauthorized,
            Self::FailedPrecondition => RelayHttpError::Gone,
            Self::InvalidResponse => RelayHttpError::BadGateway,
            Self::Unavailable => RelayHttpError::ServiceUnavailable,
        }
    }
}

impl From<ConnectError> for ControlError {
    fn from(err: ConnectError) -> Self {
        match err.code {
            ErrorCode::NotFound => Self::NotFound,
            ErrorCode::PermissionDenied => Self::PermissionDenied,
            ErrorCode::Unauthenticated => Self::Unauthenticated,
            ErrorCode::FailedPrecondition => Self::FailedPrecondition,
            ErrorCode::InvalidArgument => Self::InvalidResponse,
            _ => Self::Unavailable,
        }
    }
}

/// Authenticated ConnectRPC client for Core's `RelayControlService`.
#[derive(Clone)]
pub struct RelayControlClient {
    client: RelayControlServiceClient<HttpClient>,
    auth_header: Option<HeaderValue>,
    instance_id: String,
    unary_timeout: Duration,
}

impl RelayControlClient {
    /// Create a ConnectRPC client targeting `control_endpoint`.
    pub fn try_new(
        control_endpoint: &str,
        control_auth_token: Option<&SecretString>,
        instance_id: String,
        unary_timeout: Duration,
    ) -> Result<Self, ConfigError> {
        let base_uri: Uri = control_endpoint
            .parse()
            .map_err(|_| ConfigError::Invalid("invalid control_endpoint URI".into()))?;
        let http = match base_uri.scheme_str() {
            Some("http") => HttpClient::plaintext(),
            Some("https") => {
                let tls = build_tls_client_config().map_err(ConfigError::Invalid)?;
                HttpClient::with_tls(tls)
            }
            _ => {
                return Err(ConfigError::Invalid(
                    "control_endpoint must use http:// or https://".into(),
                ));
            }
        };
        let auth_header = match control_auth_token {
            Some(token) => {
                let mut val = HeaderValue::from_str(&format!("Bearer {}", token.expose()))
                    .map_err(|_| {
                        ConfigError::Invalid(
                            "control_auth_token contains invalid HTTP header characters".into(),
                        )
                    })?;
                val.set_sensitive(true);
                Some(val)
            }
            None => None,
        };
        let config = ClientConfig::new(base_uri)
            .with_protocol(Protocol::Connect)
            .with_codec_format(CodecFormat::Proto);
        let client = RelayControlServiceClient::new(http, config);
        Ok(Self {
            client,
            auth_header,
            instance_id,
            unary_timeout,
        })
    }

    /// Resolve an opaque signed ticket into a cacheable `RelayGrant`.
    pub async fn resolve_grant(
        &self,
        ticket: &str,
        expected_kind: TicketKind,
    ) -> Result<RelayGrant, ControlError> {
        let req = ResolveRelayGrantRequest {
            ticket: ticket.to_owned(),
            expected_kind: expected_kind.to_proto().into(),
            relay_instance_id: self.instance_id.clone(),
            ..Default::default()
        };
        let resp = self
            .client
            .resolve_relay_grant_with_options(req, self.unary_options())
            .await
            .map_err(ControlError::from)?;
        let owned = resp.into_view().to_owned_message();
        owned
            .grant
            .into_option()
            .ok_or(ControlError::InvalidResponse)
    }

    /// Transparently renew an expired or upstream-rejected grant.
    pub async fn renew_grant(
        &self,
        ticket: &str,
        grant_id: &str,
        current_revision: u64,
        reason: RelayRenewalReason,
        upstream_status_code: Option<u32>,
    ) -> Result<RelayGrant, ControlError> {
        let req = RenewRelayGrantRequest {
            ticket: ticket.to_owned(),
            grant_id: grant_id.to_owned(),
            current_revision,
            reason: reason.into(),
            upstream_status_code,
            relay_instance_id: self.instance_id.clone(),
            ..Default::default()
        };
        let resp = self
            .client
            .renew_relay_grant_with_options(req, self.unary_options())
            .await
            .map_err(ControlError::from)?;
        let owned = resp.into_view().to_owned_message();
        owned
            .grant
            .into_option()
            .ok_or(ControlError::InvalidResponse)
    }

    /// Open a `WatchRevocations` server stream resuming after `after_sequence`.
    pub async fn watch_revocations(
        &self,
        after_sequence: u64,
    ) -> Result<RevocationStream, ConnectError> {
        let req = WatchRevocationsRequest {
            relay_instance_id: self.instance_id.clone(),
            after_sequence,
            ..Default::default()
        };
        let mut options = CallOptions::default();
        if let Some(auth) = &self.auth_header {
            options = options.with_header(AUTHORIZATION, auth.clone());
        }
        self.client
            .watch_revocations_with_options(req, options)
            .await
    }

    fn unary_options(&self) -> CallOptions {
        let mut options = CallOptions::default().with_timeout(self.unary_timeout);
        if let Some(auth) = &self.auth_header {
            options = options.with_header(AUTHORIZATION, auth.clone());
        }
        options
    }
}
