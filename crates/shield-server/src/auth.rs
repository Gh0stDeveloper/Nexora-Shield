//! Transport authentication: scoped bearer tokens.
//!
//! Two scopes exist because the two kinds of caller must not
//! hold the same power:
//!
//! - [`AuthScope::Operator`] — the Fase 4 native client /
//!   operator tooling: submit jobs, download results, bind
//!   packages, read the alert panel, register/rotate/revoke
//!   server-delivered keys.
//! - [`AuthScope::Device`] — a protected app running on a
//!   phone: attestation verdict exchange, A2 threat reports
//!   and server-delivered key fetch. A device token leaked
//!   from one APK can never submit jobs or read another
//!   owner's panel. (It is still only a transport gate: key
//!   delivery additionally requires a verified attestation
//!   verdict per package policy, see [`crate::keys`].)
//!
//! Tokens are operator-chosen secrets supplied through
//! environment variables (never configuration files, never
//! logged, never returned). Only their SHA-256 hashes are
//! kept in memory and comparison is constant-time over the
//! hash, so a memory/log leak does not hand out a usable
//! token and timing does not reveal one. Several tokens per
//! scope may be configured (comma-separated in the env var)
//! so rotation is: add new, deploy clients, remove old.
//!
//! Enforcement lives in the transport + API routing
//! ([`crate::api::handle_request`]); the in-process
//! [`crate::api::handle`] entry point is a trusted local
//! caller, exactly like calling [`crate::JobServer`]
//! methods directly.

use crate::error::{Result, ServerError};
use sha2::{Digest as _, Sha256};

/// What a token is allowed to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthScope {
    /// Operator / Fase 4 client: jobs, packages, alerts,
    /// key registration. Implies device routes too.
    Operator,
    /// Protected app on a device: attestation, threat
    /// reports, key delivery. Nothing else.
    Device,
}

impl AuthScope {
    /// Stable contract string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Operator => "operator",
            Self::Device => "device",
        }
    }

    /// Whether this scope may use a route requiring
    /// `required`.
    #[must_use]
    pub const fn allows(self, required: Self) -> bool {
        matches!(
            (self, required),
            (Self::Operator, _) | (Self::Device, Self::Device)
        )
    }
}

/// Who a request authenticated as. `None` in a request
/// context means unauthenticated (only public routes, or a
/// loopback dev server with no tokens configured).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthIdentity {
    /// Scope the presented token carries.
    pub scope: AuthScope,
}

/// Minimum token length accepted at startup. Short tokens
/// are refused exactly instead of being silently weak;
/// `nexora-shield-server gen-token` mints 256-bit ones.
pub const MIN_TOKEN_BYTES: usize = 32;

/// Bearer-token verifier. Holds hashes only.
#[derive(Clone, Default)]
pub struct Authenticator {
    operator_hashes: Vec<[u8; 32]>,
    device_hashes: Vec<[u8; 32]>,
    require_auth: bool,
}

impl core::fmt::Debug for Authenticator {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("Authenticator")
            .field("operator_tokens", &self.operator_hashes.len())
            .field("device_tokens", &self.device_hashes.len())
            .field("require_auth", &self.require_auth)
            .finish()
    }
}

impl Authenticator {
    /// Build from raw token lists (each entry one token;
    /// empty entries are refused, short ones too).
    ///
    /// # Errors
    /// Exact reason for an empty/short token. The token
    /// value itself is never included in the message.
    pub fn new(
        operator_tokens: &[&str],
        device_tokens: &[&str],
        require_auth: bool,
    ) -> Result<Self> {
        Ok(Self {
            operator_hashes: hash_tokens(operator_tokens, "operator")?,
            device_hashes: hash_tokens(device_tokens, "device")?,
            require_auth,
        })
    }

    /// Build from environment variables named by the
    /// operator. Each variable holds one token or several
    /// comma-separated (rotation overlap). A named variable
    /// that is unset/empty is a startup error, never a
    /// silent "no auth".
    ///
    /// # Errors
    /// Exact reason naming the variable (never its value).
    pub fn from_env(
        operator_token_env: Option<&str>,
        device_token_env: Option<&str>,
        require_auth: bool,
    ) -> Result<Self> {
        let operator = tokens_from_env(operator_token_env, "operator")?;
        let device = tokens_from_env(device_token_env, "device")?;
        let operator_refs: Vec<&str> = operator.iter().map(String::as_str).collect();
        let device_refs: Vec<&str> = device.iter().map(String::as_str).collect();
        Self::new(&operator_refs, &device_refs, require_auth)
    }

    /// Whether any token is configured at all.
    #[must_use]
    pub fn is_configured(&self) -> bool {
        !self.operator_hashes.is_empty() || !self.device_hashes.is_empty()
    }

    /// Whether an operator token exists. Exposing the
    /// server beyond loopback (native TLS or reverse proxy)
    /// requires one: device-only auth would leave job
    /// submission either open or unusable.
    #[must_use]
    pub fn has_operator_token(&self) -> bool {
        !self.operator_hashes.is_empty()
    }

    /// Whether unauthenticated requests must be refused
    /// even on loopback. True when the operator asked
    /// (`--require-auth`) or when tokens are configured at
    /// all — configuring a token and then not requiring it
    /// would be a silent no-op.
    #[must_use]
    pub fn auth_required(&self) -> bool {
        self.require_auth || self.is_configured()
    }

    /// Verify an `Authorization` header value
    /// (`Bearer <token>`). Returns the identity, or `None`
    /// for a missing/malformed/wrong token — the caller
    /// answers one exact `401 unauthorized` either way, so
    /// the response does not oracle which part failed.
    #[must_use]
    pub fn verify_authorization_header(&self, header: Option<&str>) -> Option<AuthIdentity> {
        let token = header?.strip_prefix("Bearer ")?.trim();
        if token.is_empty() {
            return None;
        }
        let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        // Check every configured hash in both scopes without
        // early exit on a match position, so timing reveals
        // neither scope nor which token matched.
        let mut scope = None;
        for hash in &self.operator_hashes {
            if constant_time_eq(hash, &digest) {
                scope = Some(AuthScope::Operator);
            }
        }
        for hash in &self.device_hashes {
            if constant_time_eq(hash, &digest) && scope.is_none() {
                scope = Some(AuthScope::Device);
            }
        }
        scope.map(|scope| AuthIdentity { scope })
    }
}

fn hash_tokens(tokens: &[&str], scope_name: &str) -> Result<Vec<[u8; 32]>> {
    let mut hashes = Vec::with_capacity(tokens.len());
    for token in tokens {
        let token = token.trim();
        if token.len() < MIN_TOKEN_BYTES {
            return Err(ServerError::invalid_config(format!(
                "{scope_name} auth token is {} bytes; tokens must be at least {MIN_TOKEN_BYTES} bytes (mint one with `nexora-shield-server gen-token`)",
                token.len()
            )));
        }
        hashes.push(Sha256::digest(token.as_bytes()).into());
    }
    Ok(hashes)
}

fn tokens_from_env(name: Option<&str>, scope_name: &str) -> Result<Vec<String>> {
    let Some(name) = name else {
        return Ok(Vec::new());
    };
    let value = std::env::var(name).map_err(|_| {
        ServerError::invalid_config(format!(
            "{scope_name} auth token environment variable '{name}' is not set; refusing to start with auth silently disabled"
        ))
    })?;
    let tokens: Vec<String> = value
        .split(',')
        .map(|token| token.trim().to_owned())
        .filter(|token| !token.is_empty())
        .collect();
    if tokens.is_empty() {
        return Err(ServerError::invalid_config(format!(
            "{scope_name} auth token environment variable '{name}' holds no token"
        )));
    }
    Ok(tokens)
}

/// Constant-time equality over fixed-size hashes.
#[must_use]
pub fn constant_time_eq(left: &[u8; 32], right: &[u8; 32]) -> bool {
    let mut difference = 0_u8;
    for index in 0..32 {
        difference |= left[index] ^ right[index];
    }
    difference == 0
}
