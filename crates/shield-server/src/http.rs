//! Minimal std-only HTTP/1.1 transport.
//!
//! There is no HTTP framework in `Cargo.lock`, and Grupo 1
//! adds no heavy dependency (disk pressure on the VM is a
//! standing constraint), so this is the smallest honest
//! transport over the transport-agnostic API in
//! [`crate::api`]: one request per connection,
//! `Content-Length` bodies only, hard header/body limits,
//! read timeouts, thread per connection. Exact limits,
//! documented in `docs/SERVER.md`: no TLS, no transport
//! authentication, no chunked encoding, no keep-alive —
//! which is why binding is **loopback only** in Grupo 1.
//! Exposing the server beyond loopback waits for the group
//! that adds TLS/auth; refusing a non-loopback bind here is
//! fail-closed, not a missing feature dressed up.

use crate::api::{handle, ApiResponse};
use crate::error::{Result, ServerError};
use crate::queue::JobServer;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

/// Largest request header block accepted.
const MAX_HEADER_BYTES: usize = 16 * 1024;
/// Read timeout per connection.
const READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Bind the transport. Loopback only in Grupo 1 (see module
/// docs); a non-loopback address is refused with the exact
/// reason instead of serving keystores over plaintext.
///
/// # Errors
///
/// `invalid_config` for a non-loopback address, or the exact
/// bind failure.
pub fn bind_loopback(address: SocketAddr) -> Result<TcpListener> {
    if !address.ip().is_loopback() {
        return Err(ServerError::invalid_config(format!(
            "refusing to bind {address}: the Grupo 1 transport has no TLS or transport \
             authentication yet, so it serves loopback only"
        )));
    }
    TcpListener::bind(address)
        .map_err(|error| ServerError::invalid_config(format!("could not bind {address}: {error}")))
}

/// Serve forever on an already-bound listener (thread per
/// connection; jobs run on the server's worker thread).
/// Returns only on a fatal accept error.
///
/// # Errors
///
/// The exact accept failure that ended serving.
pub fn serve(listener: &TcpListener, server: &Arc<JobServer>) -> Result<()> {
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let server = Arc::clone(server);
                std::thread::spawn(move || {
                    let _ = handle_connection(stream, &server);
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

fn handle_connection(mut stream: TcpStream, server: &JobServer) -> std::io::Result<()> {
    let _ = stream.set_read_timeout(Some(READ_TIMEOUT));
    let _ = stream.set_write_timeout(Some(READ_TIMEOUT));
    let response = match read_request(&mut stream, server.config().max_request_body_bytes()) {
        Ok((method, path, body)) => handle(server, &method, &path, &body),
        Err(response) => response,
    };
    write_response(&mut stream, &response)
}

/// Read one request: header block, then exactly
/// `Content-Length` body bytes. Every malformed shape gets
/// an exact coded answer; nothing is guessed.
fn read_request(
    stream: &mut TcpStream,
    max_body_bytes: usize,
) -> core::result::Result<(String, String, Vec<u8>), ApiResponse> {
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
    let (method, path, content_length) = parse_headers(&header_text)?;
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
    Ok((method, path, body))
}

/// Parse the request line and the headers this transport
/// honours (`Content-Length`; chunked is refused exactly).
fn parse_headers(
    header_text: &str,
) -> core::result::Result<(String, String, Option<usize>), ApiResponse> {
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
    Ok((method.to_owned(), path.to_owned(), content_length))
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
    }
}

fn write_response(stream: &mut TcpStream, response: &ApiResponse) -> std::io::Result<()> {
    let reason = match response.status {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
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
        505 => "HTTP Version Not Supported",
        _ => "Status",
    };
    let header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        response.status,
        reason,
        response.content_type,
        response.body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(&response.body)?;
    stream.flush()
}
