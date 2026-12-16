//! Minimal HTTP/1.1 transport with auth, rate limits and
//! optional native TLS.
//!
//! There is no HTTP framework in the workspace; this is
//! the smallest honest transport over the
//! transport-agnostic API in [`crate::api`]: one request
//! per connection, `Content-Length` bodies only, hard
//! header/body limits, read/write timeouts, bounded
//! concurrent connections, thread per connection.
//!
//! Exposure policy, fail-closed ([`TransportSecurity`]):
//!
//! - `PlainLoopback` — plaintext, loopback bind only
//!   (local development / tests). A non-loopback bind is
//!   refused exactly instead of serving keystores and
//!   keys in clear.
//! - `ReverseProxy` — plaintext on loopback behind a
//!   TLS-terminating proxy (Caddy/nginx in the deploy
//!   bundle). Loopback bind only, operator token
//!   required, and a forwarded hop that declares itself
//!   non-HTTPS is refused.
//! - `NativeTls` — rustls termination in-process
//!   (`tls` feature, TLS 1.2+). Any bind, operator token
//!   required. Without the feature this mode does not
//!   exist and the binary says so exactly.
//!
//! Every mode enforces bearer-token auth when tokens are
//! configured (scope per route in [`crate::api`]) and
//! per-IP rate limits (general / job submit / device
//! routes) before routing. Still no chunked encoding and
//! no keep-alive: `Connection: close`, documented.

use crate::api::{handle_request, ApiResponse, RequestContext};
use crate::auth::Authenticator;
use crate::error::{Result, ServerError};
use crate::queue::JobServer;
use crate::ratelimit::{now_unix_ms, RateDecision, RateLimiter};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Largest request header block accepted.
const MAX_HEADER_BYTES: usize = 16 * 1024;
/// Read/write timeout per connection.
const IO_TIMEOUT: Duration = Duration::from_secs(30);
/// Concurrent connection ceiling; beyond it new
/// connections get an exact `503 server_busy` instead of
/// unbounded thread growth.
const MAX_CONCURRENT_CONNECTIONS: usize = 256;

/// How the transport is exposed. See module docs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportSecurity {
    /// Plaintext, loopback only (development).
    PlainLoopback,
    /// Plaintext loopback behind a TLS reverse proxy.
    ReverseProxy,
    /// Native rustls TLS termination (`tls` feature).
    NativeTls,
}

impl TransportSecurity {
    /// Stable name for logs/health.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PlainLoopback => "plain-loopback",
            Self::ReverseProxy => "reverse-proxy",
            Self::NativeTls => "native-tls",
        }
    }
}

/// Validate an exposure choice against bind address and
/// configured auth, before binding. Fail-closed: every
/// unsafe combination is refused with its exact reason.
///
/// # Errors
/// `invalid_config` naming the exact unsafe combination.
pub fn validate_exposure(
    address: SocketAddr,
    security: TransportSecurity,
    authenticator: &Authenticator,
) -> Result<()> {
    match security {
        TransportSecurity::PlainLoopback => {
            if !address.ip().is_loopback() {
                return Err(ServerError::invalid_config(format!(
                    "refusing to bind {address} in plain-loopback mode: plaintext HTTP is served on loopback only; use native TLS (--tls-cert/--tls-key, tls feature) or a TLS reverse proxy (--behind-reverse-proxy) to expose the server"
                )));
            }
        }
        TransportSecurity::ReverseProxy => {
            if !address.ip().is_loopback() {
                return Err(ServerError::invalid_config(format!(
                    "refusing to bind {address} behind a reverse proxy: the plaintext hop must stay on loopback so only the proxy can reach it"
                )));
            }
            if !authenticator.has_operator_token() {
                return Err(ServerError::invalid_config(
                    "refusing reverse-proxy mode without an operator auth token (--operator-token-env): exposing the server requires transport authentication".into(),
                ));
            }
        }
        TransportSecurity::NativeTls => {
            if !authenticator.has_operator_token() {
                return Err(ServerError::invalid_config(
                    "refusing native TLS mode without an operator auth token (--operator-token-env): TLS encrypts the wire, it does not authenticate callers".into(),
                ));
            }
        }
    }
    Ok(())
}

/// Bind after validating the exposure policy.
///
/// # Errors
/// Exact policy refusal or bind failure.
pub fn bind_checked(
    address: SocketAddr,
    security: TransportSecurity,
    authenticator: &Authenticator,
) -> Result<TcpListener> {
    validate_exposure(address, security, authenticator)?;
    TcpListener::bind(address)
        .map_err(|error| ServerError::invalid_config(format!("could not bind {address}: {error}")))
}

/// Bind loopback plaintext (development/tests). Kept for
/// compatibility; new code uses [`bind_checked`].
///
/// # Errors
/// `invalid_config` for a non-loopback address.
pub fn bind_loopback(address: SocketAddr) -> Result<TcpListener> {
    if !address.ip().is_loopback() {
        return Err(ServerError::invalid_config(format!(
            "refusing to bind {address}: plaintext HTTP is served on loopback only; use native TLS or a TLS reverse proxy to expose the server"
        )));
    }
    TcpListener::bind(address)
        .map_err(|error| ServerError::invalid_config(format!("could not bind {address}: {error}")))
}

/// Per-IP limiters for the three route classes.
struct Limiters {
    general: RateLimiter,
    job_submit: RateLimiter,
    device: RateLimiter,
}

impl Limiters {
    fn from_server(server: &JobServer) -> Self {
        let limits = server.config().limits;
        Self {
            general: RateLimiter::new(limits.max_requests_per_minute_per_ip, 60),
            job_submit: RateLimiter::new(limits.max_job_submits_per_minute_per_ip, 60),
            device: RateLimiter::new(limits.max_device_requests_per_minute_per_ip, 60),
        }
    }

    fn check(&self, peer: &str, method: &str, path: &str) -> RateDecision {
        let now = now_unix_ms();
        if let RateDecision::Limited {
            retry_after_seconds,
        } = self.general.check(peer, now)
        {
            return RateDecision::Limited {
                retry_after_seconds,
            };
        }
        let path = path.split('?').next().unwrap_or(path);
        let class = if method == "POST" && path == "/v1/jobs" {
            Some(&self.job_submit)
        } else if matches!(
            path,
            "/v1/attestation/verify" | "/v1/threat-reports" | "/v1/keys/deliver"
        ) {
            Some(&self.device)
        } else {
            None
        };
        match class {
            Some(limiter) => limiter.check(peer, now),
            None => RateDecision::Allowed,
        }
    }
}

/// Serve plaintext forever (loopback or reverse-proxy
/// hop; the bind was already policy-checked). Returns
/// only on a fatal accept error.
///
/// # Errors
/// The exact accept failure that ended serving.
pub fn serve(listener: &TcpListener, server: &Arc<JobServer>) -> Result<()> {
    serve_mode(listener, server, TransportSecurity::PlainLoopback)
}

/// Serve plaintext behind a TLS reverse proxy.
///
/// # Errors
/// The exact accept failure that ended serving.
pub fn serve_reverse_proxy(listener: &TcpListener, server: &Arc<JobServer>) -> Result<()> {
    serve_mode(listener, server, TransportSecurity::ReverseProxy)
}

fn serve_mode(
    listener: &TcpListener,
    server: &Arc<JobServer>,
    security: TransportSecurity,
) -> Result<()> {
    let limiters = Arc::new(Limiters::from_server(server));
    let active = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let server = Arc::clone(server);
                let limiters = Arc::clone(&limiters);
                let active = Arc::clone(&active);
                std::thread::spawn(move || {
                    let _ = handle_tcp(stream, &server, &limiters, &active, security);
                });
            }
            Err(error) => {
                return Err(ServerError::internal(format!(
                    "accepting a connection failed: {error}"
                )));
            }
        }
    }
    Ok(())
}

fn handle_tcp(
    mut stream: TcpStream,
    server: &JobServer,
    limiters: &Limiters,
    active: &AtomicUsize,
    security: TransportSecurity,
) -> std::io::Result<()> {
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    let peer = stream
        .peer_addr()
        .map_or_else(|_| "unknown".to_owned(), |addr| addr.ip().to_string());
    if active.fetch_add(1, Ordering::SeqCst) >= MAX_CONCURRENT_CONNECTIONS {
        active.fetch_sub(1, Ordering::SeqCst);
        return write_response(
            &mut stream,
            &error_response(
                503,
                "server_busy",
                "too many concurrent connections; retry shortly",
            ),
        );
    }
    let response = dispatch(&mut stream, server, limiters, &peer, security);
    let result = write_response(&mut stream, &response);
    active.fetch_sub(1, Ordering::SeqCst);
    result
}

/// Read, rate-limit, authenticate and route one request
/// over any byte stream (plaintext TCP or a TLS session).
fn dispatch<S: std::io::Read + std::io::Write>(
    stream: &mut S,
    server: &JobServer,
    limiters: &Limiters,
    peer: &str,
    security: TransportSecurity,
) -> ApiResponse {
    let request = match read_request(stream, server.config().max_request_body_bytes()) {
        Ok(request) => request,
        Err(response) => return response,
    };
    if security == TransportSecurity::ReverseProxy {
        if let Some(proto) = &request.forwarded_proto {
            if !proto.eq_ignore_ascii_case("https") {
                return error_response(
                    403,
                    "insecure_proxy_hop",
                    "the reverse proxy forwarded this request over a non-HTTPS hop; refusing it",
                );
            }
        }
    }
    // Rate limit before auth/routing: credential guessing
    // and floods are throttled at the same ceiling.
    if let RateDecision::Limited {
        retry_after_seconds,
    } = limiters.check(peer, &request.method, &request.path)
    {
        let mut response = error_response(
            429,
            "rate_limited",
            &format!("rate limit reached for this peer; retry after {retry_after_seconds} seconds"),
        );
        response
            .headers
            .push(("Retry-After".into(), retry_after_seconds.to_string()));
        return response;
    }
    let identity = server
        .authenticator()
        .verify_authorization_header(request.authorization.as_deref());
    // A presented-but-invalid token is refused even on
    // public routes and even when auth is not required:
    // silently downgrading it to anonymous would mask a
    // broken/rotated credential.
    if request.authorization.is_some() && identity.is_none() {
        let mut response = error_response(
            401,
            "unauthorized",
            "the presented bearer token is not valid",
        );
        response
            .headers
            .push(("WWW-Authenticate".into(), "Bearer".into()));
        return response;
    }
    handle_request(
        server,
        &RequestContext {
            identity,
            peer: Some(peer.to_owned()),
        },
        &request.method,
        &request.path,
        &request.body,
    )
}

struct RawRequest {
    method: String,
    path: String,
    body: Vec<u8>,
    authorization: Option<String>,
    forwarded_proto: Option<String>,
}

/// Read one request: header block, then exactly
/// `Content-Length` body bytes. Every malformed shape
/// gets an exact coded answer; nothing is guessed.
fn read_request<S: std::io::Read>(
    stream: &mut S,
    max_body_bytes: usize,
) -> core::result::Result<RawRequest, ApiResponse> {
    let mut buffer = Vec::new();
    let mut chunk = [0_u8; 8192];
    let header_end = loop {
        if let Some(position) = find_header_end(&buffer) {
            break position;
        }
        if buffer.len() > MAX_HEADER_BYTES {
            return Err(error_response(
                431,
                "headers_too_large",
                "request headers exceed the limit",
            ));
        }
        match stream.read(&mut chunk) {
            Ok(0) => {
                return Err(error_response(
                    400,
                    "malformed_request",
                    "connection closed before the request headers completed",
                ));
            }
            Ok(read) => buffer.extend_from_slice(&chunk[..read]),
            Err(_) => {
                return Err(error_response(
                    400,
                    "malformed_request",
                    "request could not be read",
                ));
            }
        }
    };
    let header_text = String::from_utf8_lossy(&buffer[..header_end]).into_owned();
    let (method, path, content_length, authorization, forwarded_proto) =
        parse_headers(&header_text)?;
    let body_length = match content_length {
        Some(length) => length,
        None if method == "POST" => {
            return Err(error_response(
                411,
                "length_required",
                "POST requests must send Content-Length",
            ));
        }
        None => 0,
    };
    if body_length > max_body_bytes {
        return Err(error_response(
            413,
            "request_too_large",
            &format!("request body is {body_length} bytes; the limit is {max_body_bytes} bytes"),
        ));
    }
    let mut body = buffer[header_end + 4..].to_vec();
    while body.len() < body_length {
        match stream.read(&mut chunk) {
            Ok(0) => {
                return Err(error_response(
                    400,
                    "malformed_request",
                    "connection closed before the request body completed",
                ));
            }
            Ok(read) => body.extend_from_slice(&chunk[..read]),
            Err(_) => {
                return Err(error_response(
                    400,
                    "malformed_request",
                    "request body could not be read",
                ));
            }
        }
    }
    body.truncate(body_length);
    Ok(RawRequest {
        method,
        path,
        body,
        authorization,
        forwarded_proto,
    })
}

/// Parse the request line and the headers this transport
/// honours (`Content-Length`, `Authorization`,
/// `X-Forwarded-Proto`; chunked is refused exactly).
#[allow(clippy::type_complexity)]
fn parse_headers(
    header_text: &str,
) -> core::result::Result<
    (
        String,
        String,
        Option<usize>,
        Option<String>,
        Option<String>,
    ),
    ApiResponse,
> {
    let mut lines = header_text.lines();
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let (Some(method), Some(path), Some(version)) = (parts.next(), parts.next(), parts.next())
    else {
        return Err(error_response(
            400,
            "malformed_request",
            "request line must be METHOD PATH HTTP/x.y",
        ));
    };
    if !version.starts_with("HTTP/1.") {
        return Err(error_response(
            505,
            "unsupported_http_version",
            "only HTTP/1.x requests are accepted",
        ));
    }
    let mut content_length: Option<usize> = None;
    let mut authorization: Option<String> = None;
    let mut forwarded_proto: Option<String> = None;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return Err(error_response(
                400,
                "malformed_request",
                "a request header line has no colon",
            ));
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        match name.as_str() {
            "content-length" => {
                if content_length.is_some() {
                    return Err(error_response(
                        400,
                        "malformed_request",
                        "duplicate Content-Length header",
                    ));
                }
                content_length = Some(value.parse::<usize>().map_err(|_| {
                    error_response(
                        400,
                        "malformed_request",
                        "Content-Length is not a non-negative integer",
                    )
                })?);
            }
            "authorization" => {
                if authorization.is_some() {
                    return Err(error_response(
                        400,
                        "malformed_request",
                        "duplicate Authorization header",
                    ));
                }
                authorization = Some(value.to_owned());
            }
            "x-forwarded-proto" => {
                forwarded_proto = Some(value.to_owned());
            }
            "transfer-encoding" => {
                return Err(error_response(
                    501,
                    "unsupported_transfer_encoding",
                    "chunked transfer encoding is not supported; send Content-Length",
                ));
            }
            _ => {}
        }
    }
    Ok((
        method.to_owned(),
        path.to_owned(),
        content_length,
        authorization,
        forwarded_proto,
    ))
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer.windows(4).position(|window| window == b"\r\n\r\n")
}

fn error_response(status: u16, code: &str, message: &str) -> ApiResponse {
    let document = serde_json::json!({
        "schema_version": crate::api::SERVER_API_SCHEMA_VERSION,
        "error": { "code": code, "message": message }
    });
    let mut body = serde_json::to_string_pretty(&document)
        .unwrap_or_else(|_| unreachable!("error document serialization cannot fail"));
    body.push('\n');
    ApiResponse {
        status,
        content_type: "application/json",
        body: body.into_bytes(),
        headers: Vec::new(),
    }
}

fn write_response<S: std::io::Write>(
    stream: &mut S,
    response: &ApiResponse,
) -> std::io::Result<()> {
    let reason = match response.status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        410 => "Gone",
        411 => "Length Required",
        413 => "Payload Too Large",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        505 => "HTTP Version Not Supported",
        _ => "Status",
    };
    let mut header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n",
        response.status,
        reason,
        response.content_type,
        response.body.len()
    );
    for (name, value) in &response.headers {
        // Header values here are server-generated (numbers,
        // "Bearer"); refuse anything that could split.
        if !name
            .bytes()
            .any(|byte| byte == b'\r' || byte == b'\n' || byte == b':')
            && !value.bytes().any(|byte| byte == b'\r' || byte == b'\n')
        {
            use core::fmt::Write as _;
            let _ = write!(header, "{name}: {value}\r\n");
        }
    }
    header.push_str("\r\n");
    stream.write_all(header.as_bytes())?;
    stream.write_all(&response.body)?;
    stream.flush()
}

// ---------------------------------------------------------------------
// Native TLS (rustls). PEM parsing is the minimal strict
// subset needed for a cert chain + one private key, so no
// extra PEM dependency is pulled in.
// ---------------------------------------------------------------------

/// Re-exported so embedders/tests can build matching
/// rustls clients without a second dependency edge.
#[cfg(feature = "tls")]
pub use rustls;
/// Re-exported likewise.
#[cfg(feature = "tls")]
pub use rustls_pki_types;

/// Load a rustls server configuration from PEM files:
/// certificate chain (leaf first) + PKCS#8/EC/RSA private
/// key. TLS 1.2 and 1.3 only, ALPN `http/1.1`.
///
/// # Errors
/// Exact reason for unreadable/malformed PEM or a
/// cert/key pair rustls refuses.
#[cfg(feature = "tls")]
pub fn load_tls_config(
    cert_pem_path: &std::path::Path,
    key_pem_path: &std::path::Path,
) -> Result<Arc<rustls::ServerConfig>> {
    let cert_pem = std::fs::read_to_string(cert_pem_path).map_err(|error| {
        ServerError::invalid_config(format!(
            "TLS certificate file '{}' could not be read: {error}",
            cert_pem_path.display()
        ))
    })?;
    let key_pem = std::fs::read_to_string(key_pem_path).map_err(|error| {
        ServerError::invalid_config(format!(
            "TLS private key file '{}' could not be read: {error}",
            key_pem_path.display()
        ))
    })?;
    tls_config_from_pem(&cert_pem, &key_pem)
}

/// [`load_tls_config`] from PEM text (tests, embedders).
///
/// # Errors
/// Exact reason for malformed PEM or a refused pair.
#[cfg(feature = "tls")]
pub fn tls_config_from_pem(cert_pem: &str, key_pem: &str) -> Result<Arc<rustls::ServerConfig>> {
    let certs: Vec<rustls_pki_types::CertificateDer<'static>> = pem_blocks(cert_pem, "CERTIFICATE")
        .into_iter()
        .map(rustls_pki_types::CertificateDer::from)
        .collect();
    if certs.is_empty() {
        return Err(ServerError::invalid_config(
            "TLS certificate PEM contains no CERTIFICATE block".into(),
        ));
    }
    let key = ["PRIVATE KEY", "EC PRIVATE KEY", "RSA PRIVATE KEY"]
        .iter()
        .find_map(|label| pem_blocks(key_pem, label).into_iter().next())
        .ok_or_else(|| {
            ServerError::invalid_config(
                "TLS private key PEM contains no PRIVATE KEY / EC PRIVATE KEY / RSA PRIVATE KEY block".into(),
            )
        })?;
    let key = rustls_pki_types::PrivateKeyDer::try_from(key).map_err(|error| {
        ServerError::invalid_config(format!("TLS private key is not valid DER: {error}"))
    })?;
    // ring provider: classical key exchange only (no
    // post-quantum groups; rustls marks it deprecated for
    // that reason). Switching to aws-lc-rs is a provider
    // swap here when PQ groups are wanted.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|error| {
            ServerError::invalid_config(format!("TLS protocol versions refused: {error}"))
        })?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|error| {
            ServerError::invalid_config(format!("TLS certificate/key pair was refused: {error}"))
        })?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// Decode every PEM block with `label`. Malformed base64
/// inside a block yields no block for it, which the
/// callers refuse exactly as "no block found".
#[cfg(feature = "tls")]
fn pem_blocks(pem: &str, label: &str) -> Vec<Vec<u8>> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let mut blocks = Vec::new();
    let mut rest = pem;
    while let Some(start) = rest.find(&begin) {
        let after = &rest[start + begin.len()..];
        let Some(stop) = after.find(&end) else {
            break;
        };
        let encoded: String = after[..stop]
            .chars()
            .filter(|character| !character.is_whitespace())
            .collect();
        if let Ok(der) = crate::api::decode_base64(&encoded) {
            blocks.push(der);
        }
        rest = &after[stop + end.len()..];
    }
    blocks
}

/// Serve native TLS forever. Handshake failures drop the
/// connection without an HTTP answer (there is no
/// plaintext to answer on).
///
/// # Errors
/// The exact accept failure that ended serving.
#[cfg(feature = "tls")]
#[allow(clippy::needless_pass_by_value)]
pub fn serve_tls(
    listener: &TcpListener,
    server: &Arc<JobServer>,
    tls_config: Arc<rustls::ServerConfig>,
) -> Result<()> {
    let limiters = Arc::new(Limiters::from_server(server));
    let active = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let server = Arc::clone(server);
                let limiters = Arc::clone(&limiters);
                let active = Arc::clone(&active);
                let tls_config = Arc::clone(&tls_config);
                std::thread::spawn(move || {
                    let _ = handle_tls(stream, &server, &limiters, &active, &tls_config);
                });
            }
            Err(error) => {
                return Err(ServerError::internal(format!(
                    "accepting a connection failed: {error}"
                )));
            }
        }
    }
    Ok(())
}

#[cfg(feature = "tls")]
fn handle_tls(
    stream: TcpStream,
    server: &JobServer,
    limiters: &Limiters,
    active: &AtomicUsize,
    tls_config: &Arc<rustls::ServerConfig>,
) -> std::io::Result<()> {
    use std::io::Write as _;
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    let peer = stream
        .peer_addr()
        .map_or_else(|_| "unknown".to_owned(), |addr| addr.ip().to_string());
    if active.fetch_add(1, Ordering::SeqCst) >= MAX_CONCURRENT_CONNECTIONS {
        active.fetch_sub(1, Ordering::SeqCst);
        return Ok(());
    }
    let result = (|| -> std::io::Result<()> {
        let connection = rustls::ServerConnection::new(Arc::clone(tls_config))
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
        let mut tls = rustls::StreamOwned::new(connection, stream);
        let response = dispatch(
            &mut tls,
            server,
            limiters,
            &peer,
            TransportSecurity::NativeTls,
        );
        write_response(&mut tls, &response)?;
        tls.conn.send_close_notify();
        let _ = tls.flush();
        Ok(())
    })();
    active.fetch_sub(1, Ordering::SeqCst);
    result
}
