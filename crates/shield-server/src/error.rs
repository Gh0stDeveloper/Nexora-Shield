//! Exact, stable errors for the server core.
//!
//! Every rejection carries a stable `code` the native client
//! can switch on, the exact human-readable `message`, and the
//! HTTP status the transport answers. Nothing is guessed and
//! nothing fails silently: a limit, an invalid combination, a
//! missing signing configuration or a cleanup that could not
//! be verified each say exactly what happened.

use core::fmt;

/// One exact server rejection/failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerError {
    /// Stable machine-readable code (`apk_too_large`, …).
    pub code: &'static str,
    /// Exact reason, safe to show the client. Never contains
    /// a password, a keystore byte or another secret.
    pub message: String,
    /// HTTP status the transport answers for this error.
    pub http_status: u16,
}

impl ServerError {
    /// Build an error with an explicit code/status.
    #[must_use]
    pub fn new(code: &'static str, http_status: u16, message: String) -> Self {
        Self {
            code,
            message,
            http_status,
        }
    }

    pub(crate) fn malformed(message: String) -> Self {
        Self::new("malformed_request", 400, message)
    }

    pub(crate) fn invalid_config(message: String) -> Self {
        Self::new("invalid_config", 500, message)
    }

    pub(crate) fn internal(message: String) -> Self {
        Self::new("internal_error", 500, message)
    }
}

impl fmt::Display for ServerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for ServerError {}

/// Server-core result alias.
pub type Result<T> = core::result::Result<T, ServerError>;
