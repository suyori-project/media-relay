//! Safe `file://` secret loading and zeroized wrappers with redacted `Debug`.

use std::fmt;
use std::path::Path;

use zeroize::Zeroizing;

use crate::error::ConfigError;

/// Minimum required byte length for the trimmed ticket HMAC signing key.
pub const MIN_TICKET_KEY_LEN: usize = 16;

/// Redacted secret string zeroized on drop.
#[derive(Clone)]
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    /// Wrap secret material.
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    /// Borrow the secret value strictly at the point of use.
    pub fn expose(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString([REDACTED])")
    }
}

/// Redacted secret bytes zeroized on drop.
#[derive(Clone)]
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    /// Wrap secret bytes.
    pub fn new(value: Vec<u8>) -> Self {
        Self(Zeroizing::new(value))
    }

    /// Borrow the underlying key bytes strictly at the point of use.
    pub fn expose(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes([REDACTED])")
    }
}

/// Loaded runtime secrets for ticket verification and `RelayControlService` auth.
#[derive(Debug, Clone)]
pub struct RelaySecrets {
    /// Shared HMAC-SHA256 key bytes for `/media/` ticket verification.
    pub ticket_signing_key: SecretBytes,
    /// Optional bearer token sent on `RelayControlService` calls.
    pub control_auth_token: Option<SecretString>,
}

impl RelaySecrets {
    /// Construct secrets directly from already-loaded values (primarily for tests).
    pub fn from_raw(
        ticket_signing_key: impl AsRef<[u8]>,
        control_auth_token: Option<String>,
    ) -> Result<Self, ConfigError> {
        let key_bytes = ticket_signing_key.as_ref();
        if key_bytes.len() < MIN_TICKET_KEY_LEN {
            return Err(ConfigError::Invalid(format!(
                "ticket signing key must be at least {MIN_TICKET_KEY_LEN} bytes"
            )));
        }
        let token = match control_auth_token {
            Some(raw) => {
                let trimmed = raw.trim().to_owned();
                if trimmed.is_empty() {
                    return Err(ConfigError::Invalid(
                        "control auth token cannot be empty".into(),
                    ));
                }
                Some(SecretString::new(trimmed))
            }
            None => None,
        };
        Ok(Self {
            ticket_signing_key: SecretBytes::new(key_bytes.to_vec()),
            control_auth_token: token,
        })
    }

    /// Load configured secrets strictly from `file://` URIs or local file paths.
    pub fn load_from_paths(
        ticket_signing_key_file: &str,
        control_auth_token_file: Option<&str>,
    ) -> Result<Self, ConfigError> {
        let signing_secret = read_secret_file("ticket_signing_key_file", ticket_signing_key_file)?;
        if signing_secret.expose().len() < MIN_TICKET_KEY_LEN {
            return Err(ConfigError::SecretRead {
                field: "ticket_signing_key_file",
                path: ticket_signing_key_file.to_owned(),
                reason: format!("key must be at least {MIN_TICKET_KEY_LEN} bytes after trimming"),
            });
        }
        let control_auth_token = control_auth_token_file
            .map(|uri| read_secret_file("control_auth_token_file", uri))
            .transpose()?;
        Ok(Self {
            ticket_signing_key: SecretBytes::new(signing_secret.expose().as_bytes().to_vec()),
            control_auth_token,
        })
    }
}

/// Read a trimmed non-empty secret from a `file://` URI or local filesystem path.
pub fn read_secret_file(
    field: &'static str,
    uri_or_path: &str,
) -> Result<SecretString, ConfigError> {
    let trimmed_ref = uri_or_path.trim();
    if trimmed_ref.is_empty() {
        return Err(ConfigError::SecretRead {
            field,
            path: uri_or_path.to_owned(),
            reason: "secret file path is empty".into(),
        });
    }
    let raw_path = if let Some(rest) = trimmed_ref.strip_prefix("file://") {
        rest
    } else if trimmed_ref.contains("://") {
        return Err(ConfigError::SecretRead {
            field,
            path: uri_or_path.to_owned(),
            reason: "only file:// URIs or filesystem paths are supported".into(),
        });
    } else {
        trimmed_ref
    };
    let contents =
        std::fs::read_to_string(Path::new(raw_path)).map_err(|err| ConfigError::SecretRead {
            field,
            path: uri_or_path.to_owned(),
            reason: err.to_string(),
        })?;
    let trimmed = contents.trim();
    if trimmed.is_empty() {
        return Err(ConfigError::SecretRead {
            field,
            path: uri_or_path.to_owned(),
            reason: "secret file is empty".into(),
        });
    }
    Ok(SecretString::new(trimmed))
}
