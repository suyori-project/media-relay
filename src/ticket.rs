//! Local cryptographic verification and minting of short-lived opaque `/media/` tickets.
//!
//! Wire format shared with Suyori Core:
//! `v1.<payload_b64url>.<sig_b64url>`
//!
//! - `payload_b64url`: URL-safe Base64 (no padding) of compact JSON [`TicketClaims`].
//! - `sig_b64url`: URL-safe Base64 (no padding) of 32-byte
//!   `HMAC-SHA256(key = trimmed_secret_bytes, msg = b"suyori.relay.ticket.v1." || payload_b64url)`.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use suyori_contracts::suyori::relay::v1::RelayGrantKind;
use time::OffsetDateTime;

use crate::config::{MIN_TICKET_KEY_LEN, SecretBytes};
use crate::error::TicketError;

type HmacSha256 = Hmac<Sha256>;

/// Wire version prefix for signed media relay tickets.
pub const TICKET_VERSION_PREFIX: &str = "v1";
/// Domain-separation prefix included in every HMAC-SHA256 signature.
pub const TICKET_DOMAIN_SEPARATOR: &[u8] = b"suyori.relay.ticket.v1.";
/// Maximum accepted ticket length in bytes.
pub const MAX_TICKET_LEN: usize = 1024;
/// Maximum accepted grant or session identifier length in bytes.
pub const MAX_IDENTIFIER_LEN: usize = 256;

/// Endpoint scope encoded inside a signed ticket to isolate `/media/streams/` and `/media/assets/`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TicketKind {
    /// Primary or transformed playback stream (`/media/streams/{ticket}`).
    Stream,
    /// Auxiliary playback asset such as subtitles, fonts, chapters, or trickplay (`/media/assets/{ticket}`).
    Asset,
}

impl TicketKind {
    /// Convert to the `suyori.relay.v1.RelayGrantKind` contract enum.
    pub const fn to_proto(self) -> RelayGrantKind {
        match self {
            Self::Stream => RelayGrantKind::RELAY_GRANT_KIND_STREAM,
            Self::Asset => RelayGrantKind::RELAY_GRANT_KIND_ASSET,
        }
    }

    /// Convert from the `suyori.relay.v1.RelayGrantKind` contract enum.
    pub const fn from_proto(kind: RelayGrantKind) -> Option<Self> {
        match kind {
            RelayGrantKind::RELAY_GRANT_KIND_STREAM => Some(Self::Stream),
            RelayGrantKind::RELAY_GRANT_KIND_ASSET => Some(Self::Asset),
            RelayGrantKind::RELAY_GRANT_KIND_UNSPECIFIED => None,
        }
    }

    /// Short metric label for this endpoint kind.
    pub const fn as_label(self) -> &'static str {
        match self {
            Self::Stream => "stream",
            Self::Asset => "asset",
        }
    }
}

/// Verified claims extracted from an opaque signed `/media/` ticket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketClaims {
    /// Ticket schema version (must be `1`).
    pub v: u8,
    /// Stable opaque grant identifier matching `RelayGrant.grant_id`.
    pub gid: String,
    /// Owning playback or transform session identifier matching `RelayGrant.session_id`.
    pub sid: String,
    /// Endpoint scope (`stream` or `asset`).
    pub k: TicketKind,
    /// Hard expiration instant as Unix timestamp in seconds.
    pub exp: i64,
    /// Optional issuance instant as Unix timestamp in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iat: Option<i64>,
}

/// Local HMAC-SHA256 ticket verifier and signer.
#[derive(Debug, Clone)]
pub struct TicketSigner {
    key: SecretBytes,
}

impl TicketSigner {
    /// Build a ticket verifier/signer from shared key bytes.
    pub fn new(key: SecretBytes) -> Result<Self, TicketError> {
        if key.expose().len() < MIN_TICKET_KEY_LEN {
            return Err(TicketError::SigningFailed);
        }
        Ok(Self { key })
    }

    /// Mint a signed opaque ticket string (`v1.<payload_b64url>.<sig_b64url>`).
    pub fn sign(&self, claims: &TicketClaims) -> Result<String, TicketError> {
        validate_claims_shape(claims)?;
        let payload_json = serde_json::to_vec(claims).map_err(|_| TicketError::SigningFailed)?;
        let payload_b64 = URL_SAFE_NO_PAD.encode(&payload_json);
        let mac = self.compute_mac(&payload_b64)?;
        let sig_b64 = URL_SAFE_NO_PAD.encode(mac);
        let token = format!("{TICKET_VERSION_PREFIX}.{payload_b64}.{sig_b64}");
        if token.len() > MAX_TICKET_LEN {
            return Err(TicketError::SigningFailed);
        }
        Ok(token)
    }

    /// Verify ticket signature, payload shape, endpoint kind, and expiration against the current UTC clock.
    pub fn verify(
        &self,
        raw_ticket: &str,
        expected_kind: TicketKind,
    ) -> Result<TicketClaims, TicketError> {
        let now_unix = OffsetDateTime::now_utc().unix_timestamp();
        self.verify_at(raw_ticket, expected_kind, now_unix)
    }

    /// Verify a ticket against an explicit Unix timestamp in seconds (deterministic for tests).
    pub fn verify_at(
        &self,
        raw_ticket: &str,
        expected_kind: TicketKind,
        now_unix: i64,
    ) -> Result<TicketClaims, TicketError> {
        if raw_ticket.is_empty()
            || raw_ticket.len() > MAX_TICKET_LEN
            || raw_ticket
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(TicketError::Malformed);
        }

        let mut parts = raw_ticket.split('.');
        let version = parts.next().ok_or(TicketError::Malformed)?;
        let payload_b64 = parts.next().ok_or(TicketError::Malformed)?;
        let sig_b64 = parts.next().ok_or(TicketError::Malformed)?;
        if parts.next().is_some()
            || version != TICKET_VERSION_PREFIX
            || payload_b64.is_empty()
            || sig_b64.is_empty()
        {
            return Err(TicketError::Malformed);
        }

        // Verify signature in constant time before decoding or parsing untrusted payload JSON.
        let sig_bytes = URL_SAFE_NO_PAD
            .decode(sig_b64)
            .map_err(|_| TicketError::Malformed)?;
        if sig_bytes.len() != 32 {
            return Err(TicketError::Malformed);
        }
        let mut mac = HmacSha256::new_from_slice(self.key.expose())
            .map_err(|_| TicketError::SigningFailed)?;
        mac.update(TICKET_DOMAIN_SEPARATOR);
        mac.update(payload_b64.as_bytes());
        mac.verify_slice(&sig_bytes)
            .map_err(|_| TicketError::InvalidSignature)?;

        let payload_bytes = URL_SAFE_NO_PAD
            .decode(payload_b64)
            .map_err(|_| TicketError::Malformed)?;
        let claims: TicketClaims =
            serde_json::from_slice(&payload_bytes).map_err(|_| TicketError::Malformed)?;
        validate_claims_shape(&claims)?;

        if claims.k != expected_kind {
            return Err(TicketError::KindMismatch);
        }
        if claims.exp <= now_unix {
            return Err(TicketError::Expired);
        }
        Ok(claims)
    }

    fn compute_mac(&self, payload_b64: &str) -> Result<[u8; 32], TicketError> {
        let mut mac = HmacSha256::new_from_slice(self.key.expose())
            .map_err(|_| TicketError::SigningFailed)?;
        mac.update(TICKET_DOMAIN_SEPARATOR);
        mac.update(payload_b64.as_bytes());
        let bytes = mac.finalize().into_bytes();
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        Ok(out)
    }
}

fn validate_claims_shape(claims: &TicketClaims) -> Result<(), TicketError> {
    if claims.v != 1 || claims.exp <= 0 {
        return Err(TicketError::Malformed);
    }
    if !is_valid_id(&claims.gid) || !is_valid_id(&claims.sid) {
        return Err(TicketError::Malformed);
    }
    Ok(())
}

fn is_valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_IDENTIFIER_LEN
        && !value.chars().any(|c| c.is_control() || c.is_whitespace())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_signer() -> TicketSigner {
        TicketSigner::new(SecretBytes::new(
            b"suyori-test-signing-key-32-bytes!".to_vec(),
        ))
        .expect("valid key")
    }

    #[test]
    fn round_trip_and_isolation() {
        let signer = test_signer();
        let claims = TicketClaims {
            v: 1,
            gid: "grant-123".into(),
            sid: "session-456".into(),
            k: TicketKind::Stream,
            exp: 2_000_000_000,
            iat: Some(1_999_999_000),
        };
        let token = signer.sign(&claims).expect("sign");
        assert!(token.starts_with("v1."));
        let verified = signer
            .verify_at(&token, TicketKind::Stream, 1_999_999_500)
            .expect("verify");
        assert_eq!(verified, claims);
        assert_eq!(
            signer.verify_at(&token, TicketKind::Asset, 1_999_999_500),
            Err(TicketError::KindMismatch)
        );
        assert_eq!(
            signer.verify_at(&token, TicketKind::Stream, 2_000_000_000),
            Err(TicketError::Expired)
        );
    }

    #[test]
    fn rejects_tampering_and_wrong_key() {
        let signer = test_signer();
        let other = TicketSigner::new(SecretBytes::new(
            b"different-signing-key-32-bytes!!".to_vec(),
        ))
        .expect("valid key");
        let claims = TicketClaims {
            v: 1,
            gid: "g-1".into(),
            sid: "s-1".into(),
            k: TicketKind::Asset,
            exp: 2_000_000_000,
            iat: None,
        };
        let token = signer.sign(&claims).expect("sign");
        assert_eq!(
            other.verify_at(&token, TicketKind::Asset, 1_999_999_500),
            Err(TicketError::InvalidSignature)
        );
        let mut tampered = token.clone().into_bytes();
        let idx = tampered.len() - 1;
        tampered[idx] = if tampered[idx] == b'A' { b'B' } else { b'A' };
        let tampered = String::from_utf8(tampered).expect("utf8");
        assert_eq!(
            signer.verify_at(&tampered, TicketKind::Asset, 1_999_999_500),
            Err(TicketError::InvalidSignature)
        );
    }
}
