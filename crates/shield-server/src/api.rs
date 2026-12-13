//! Transport-agnostic client API (Fase 3 Grupo 1).
//!
//! The operations the Fase 4 native client (almost all C++)
//! consumes, as plain method/path/body in, status/content-
//! type/body out — the HTTP layer is a thin shell over this,
//! and tests drive it without sockets:
//!
//! - `GET  /v1/health` — liveness + API schema version.
//! - `GET  /v1/catalog` — the Fase 2 client catalog JSON.
//! - `POST /v1/validate-selection` — Fase 2 selection
//!   validation without protecting (200 valid, 422 invalid,
//!   body is the Fase 2 result JSON either way).
//! - `POST /v1/jobs` — submit a job (202 + job id).
//! - `GET  /v1/jobs/{id}` — job status JSON.
//! - `GET  /v1/jobs/{id}/apk` — protected APK download.
//! - `GET  /v1/jobs/{id}/result` — Fase 2 result JSON.
//!
//! The submit envelope is one JSON document (fixed shape,
//! unknown fields rejected) with the APK and the client
//! keystore base64-encoded: simple for a C++ client, no
//! multipart parser to get wrong. The cost is ~33% size
//! overhead, bounded by the configured limits. Errors are
//! `{schema_version, error:{code, message}}` with stable
//! codes. No price or plan field exists anywhere.

use crate::error::ServerError;
use crate::queue::{JobServer, SubmitRequest};
use crate::signing::{ClientKeystore, SigningOption};
use nexora_shield_core::{client_catalog_json, validate_selection_json};
use serde::Deserialize;
use zeroize::Zeroize as _;

/// Version of the server API envelope/status shapes.
pub const SERVER_API_SCHEMA_VERSION: u32 = 1;

/// One API answer, transport-agnostic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiResponse {
    /// HTTP status code.
    pub status: u16,
    /// Content type of the body.
    pub content_type: &'static str,
    /// Body bytes.
    pub body: Vec<u8>,
}

impl ApiResponse {
    fn json(status: u16, body: String) -> Self {
        Self {
            status,
            content_type: "application/json",
            body: body.into_bytes(),
        }
    }

    fn error(error: &ServerError) -> Self {
        let document = serde_json::json!({
            "schema_version": SERVER_API_SCHEMA_VERSION,
            "error": {
                "code": error.code,
                "message": error.message,
            }
        });
        let mut body = serde_json::to_string_pretty(&document)
            .unwrap_or_else(|_| unreachable!("error document serialization cannot fail"));
        body.push('\n');
        Self::json(error.http_status, body)
    }
}

/// Route one API request. Never panics on client input;
/// every refusal is an exact coded error.
#[must_use]
pub fn handle(server: &JobServer, method: &str, path: &str, body: &[u8]) -> ApiResponse {
    let path = path.split('?').next().unwrap_or(path);
    match (method, path) {
        ("GET", "/v1/health") => ApiResponse::json(
            200,
            format!(
                "{{\n  \"schema_version\": {SERVER_API_SCHEMA_VERSION},\n  \"status\": \"ok\"\n}}\n"
            ),
        ),
        ("GET", "/v1/catalog") => ApiResponse::json(200, client_catalog_json()),
        ("POST", "/v1/validate-selection") => validate_selection(server, body),
        ("POST", "/v1/jobs") => {
            let limit = server.config().max_request_body_bytes();
            if body.len() > limit {
                ApiResponse::error(&ServerError::new(
                    "request_too_large",
                    413,
                    format!(
                        "request body is {} bytes; the limit is {limit} bytes",
                        body.len()
                    ),
                ))
            } else {
                submit_job(server, body)
            }
        }
        ("GET", _) => match job_route(path) {
            Some((job_id, JobRoute::Status)) => match server.status(job_id) {
                Ok(status) => ApiResponse::json(200, status.to_json()),
                Err(error) => ApiResponse::error(&error),
            },
            Some((job_id, JobRoute::Apk)) => match server.download_apk(job_id) {
                Ok(apk) => ApiResponse {
                    status: 200,
                    content_type: "application/vnd.android.package-archive",
                    body: apk,
                },
                Err(error) => ApiResponse::error(&error),
            },
            Some((job_id, JobRoute::Result)) => match server.download_result(job_id) {
                Ok(result) => ApiResponse::json(200, result),
                Err(error) => ApiResponse::error(&error),
            },
            None => ApiResponse::error(&ServerError::new(
                "unknown_route",
                404,
                format!("no such route: {method} {path}"),
            )),
        },
        _ => {
            if is_known_path(path) {
                ApiResponse::error(&ServerError::new(
                    "method_not_allowed",
                    405,
                    format!("method {method} is not allowed on {path}"),
                ))
            } else {
                ApiResponse::error(&ServerError::new(
                    "unknown_route",
                    404,
                    format!("no such route: {method} {path}"),
                ))
            }
        }
    }
}

enum JobRoute {
    Status,
    Apk,
    Result,
}

fn job_route(path: &str) -> Option<(&str, JobRoute)> {
    let rest = path.strip_prefix("/v1/jobs/")?;
    if let Some(id) = rest.strip_suffix("/apk") {
        return valid_job_id(id).then_some((id, JobRoute::Apk));
    }
    if let Some(id) = rest.strip_suffix("/result") {
        return valid_job_id(id).then_some((id, JobRoute::Result));
    }
    valid_job_id(rest).then_some((rest, JobRoute::Status))
}

fn valid_job_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn is_known_path(path: &str) -> bool {
    matches!(
        path,
        "/v1/health" | "/v1/catalog" | "/v1/validate-selection" | "/v1/jobs"
    ) || job_route(path).is_some()
}

fn validate_selection(server: &JobServer, body: &[u8]) -> ApiResponse {
    let limit = server.config().limits.max_selection_bytes;
    if body.len() > limit {
        return ApiResponse::error(&ServerError::new(
            "selection_too_large",
            413,
            format!(
                "selection JSON is {} bytes; the limit is {limit} bytes",
                body.len()
            ),
        ));
    }
    let Ok(text) = core::str::from_utf8(body) else {
        return ApiResponse::error(&ServerError::new(
            "malformed_request",
            400,
            "selection request body is not UTF-8 JSON".into(),
        ));
    };
    let result = validate_selection_json(text);
    let valid = result.lines().any(|line| line.trim() == "\"valid\": true,");
    ApiResponse::json(if valid { 200 } else { 422 }, result)
}

/// Submit envelope (fixed shape; unknown fields rejected so
/// a client typo cannot pass in silence).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SubmitEnvelope {
    schema_version: u32,
    selection: serde_json::Value,
    signing: SigningEnvelope,
    apk_base64: String,
    #[serde(default)]
    client_ref: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SigningEnvelope {
    option: String,
    #[serde(default)]
    alias: Option<String>,
    #[serde(default)]
    keystore_base64: Option<String>,
    #[serde(default)]
    keystore_password: Option<String>,
    #[serde(default)]
    key_password: Option<String>,
    #[serde(default)]
    play_certificate_sha256: Option<String>,
}

fn submit_job(server: &JobServer, body: &[u8]) -> ApiResponse {
    match parse_submit(server, body) {
        Ok(request) => match server.submit(request) {
            Ok(job_id) => {
                let document = serde_json::json!({
                    "schema_version": SERVER_API_SCHEMA_VERSION,
                    "job_id": job_id,
                    "state": "received",
                });
                let mut text = serde_json::to_string_pretty(&document)
                    .unwrap_or_else(|_| unreachable!("submit answer serialization cannot fail"));
                text.push('\n');
                ApiResponse::json(202, text)
            }
            Err(error) => ApiResponse::error(&error),
        },
        Err(error) => ApiResponse::error(&error),
    }
}

fn parse_submit(
    server: &JobServer,
    body: &[u8],
) -> core::result::Result<SubmitRequest, ServerError> {
    let mut envelope: SubmitEnvelope = serde_json::from_slice(body).map_err(|error| {
        ServerError::new(
            "malformed_request",
            400,
            format!("job submission is not the documented JSON shape: {error}"),
        )
    })?;
    if envelope.schema_version != SERVER_API_SCHEMA_VERSION {
        return Err(ServerError::new(
            "unsupported_schema_version",
            400,
            format!(
                "job submission schema_version must be {SERVER_API_SCHEMA_VERSION} (got {})",
                envelope.schema_version
            ),
        ));
    }
    let selection_json = envelope.selection.to_string();
    let signing = parse_signing(&mut envelope.signing)?;
    let apk = decode_base64_limited(
        &envelope.apk_base64,
        server.config().limits.max_apk_bytes,
        "apk_too_large",
        "APK",
    )?;
    Ok(SubmitRequest {
        apk,
        selection_json,
        signing,
        client_ref: envelope.client_ref.take(),
    })
}

fn parse_signing(
    envelope: &mut SigningEnvelope,
) -> core::result::Result<SigningOption, ServerError> {
    match envelope.option.as_str() {
        "client_keystore" => {
            let alias = envelope.alias.take().ok_or_else(|| {
                malformed_signing("signing option client_keystore requires alias")
            })?;
            let keystore_base64 = envelope.keystore_base64.take().ok_or_else(|| {
                malformed_signing("signing option client_keystore requires keystore_base64")
            })?;
            let keystore_password = envelope.keystore_password.take().ok_or_else(|| {
                malformed_signing("signing option client_keystore requires keystore_password")
            })?;
            reject_unexpected(
                envelope,
                &["play_certificate_sha256"],
            )?;
            // The decoded size limit is enforced by the queue
            // with the exact limit; here only the encoding is
            // checked, with a generous decode cap so a hostile
            // envelope cannot allocate without bound. The
            // transport already bounded the whole body.
            let keystore_bytes = decode_base64(&keystore_base64).map_err(|message| {
                ServerError::new("malformed_request", 400, message)
            })?;
            Ok(SigningOption::ClientKeystore(Box::new(
                ClientKeystore::new(
                    keystore_bytes,
                    alias,
                    keystore_password,
                    envelope.key_password.take(),
                ),
            )))
        }
        "protector_certificate" => {
            reject_unexpected(
                envelope,
                &[
                    "alias",
                    "keystore_base64",
                    "keystore_password",
                    "key_password",
                    "play_certificate_sha256",
                ],
            )?;
            Ok(SigningOption::ProtectorCertificate)
        }
        "unsigned" => {
            reject_unexpected(
                envelope,
                &["alias", "keystore_base64", "keystore_password", "key_password"],
            )?;
            let fingerprint = match envelope.play_certificate_sha256.take() {
                None => None,
                Some(text) => Some(parse_fingerprint(&text)?),
            };
            Ok(SigningOption::Unsigned {
                play_certificate_sha256: fingerprint,
            })
        }
        other => Err(malformed_signing(&format!(
            "unknown signing option '{other}': expected client_keystore, protector_certificate or unsigned"
        ))),
    }
}

fn malformed_signing(message: &str) -> ServerError {
    ServerError::new("malformed_request", 400, message.to_owned())
}

/// Fields that do not belong to the chosen option are
/// rejected, never ignored — and password fields are
/// zeroized before the error returns.
fn reject_unexpected(
    envelope: &mut SigningEnvelope,
    fields: &[&str],
) -> core::result::Result<(), ServerError> {
    for field in fields {
        let present = match *field {
            "alias" => envelope.alias.is_some(),
            "keystore_base64" => envelope.keystore_base64.is_some(),
            "keystore_password" => envelope.keystore_password.is_some(),
            "key_password" => envelope.key_password.is_some(),
            "play_certificate_sha256" => envelope.play_certificate_sha256.is_some(),
            _ => false,
        };
        if present {
            if let Some(password) = &mut envelope.keystore_password {
                password.zeroize();
            }
            if let Some(password) = &mut envelope.key_password {
                password.zeroize();
            }
            return Err(malformed_signing(&format!(
                "signing field '{field}' does not belong to option '{}'",
                envelope.option
            )));
        }
    }
    Ok(())
}

fn parse_fingerprint(text: &str) -> core::result::Result<[u8; 32], ServerError> {
    let compact: String = text
        .chars()
        .filter(|c| *c != ':' && !c.is_whitespace())
        .collect();
    if compact.len() != 64 || !compact.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(malformed_signing(
            "play_certificate_sha256 must be 64 hex characters",
        ));
    }
    let mut out = [0_u8; 32];
    for (index, pair) in compact.as_bytes().chunks(2).enumerate() {
        let text_pair = core::str::from_utf8(pair)
            .map_err(|_| malformed_signing("play_certificate_sha256 must be hex"))?;
        out[index] = u8::from_str_radix(text_pair, 16)
            .map_err(|_| malformed_signing("play_certificate_sha256 must be hex"))?;
    }
    Ok(out)
}

fn decode_base64_limited(
    text: &str,
    max_bytes: usize,
    code: &'static str,
    what: &str,
) -> core::result::Result<Vec<u8>, ServerError> {
    // Reject by encoded length first, so an oversized APK is
    // refused with the exact limit before allocating it.
    let max_encoded = max_bytes.saturating_mul(4).div_ceil(3) + 4;
    if text.len() > max_encoded {
        return Err(ServerError::new(
            code,
            413,
            format!("{what} exceeds the limit of {max_bytes} bytes"),
        ));
    }
    let bytes = decode_base64(text)
        .map_err(|message| ServerError::new("malformed_request", 400, message))?;
    if bytes.len() > max_bytes {
        return Err(ServerError::new(
            code,
            413,
            format!(
                "{what} is {} bytes; the limit is {max_bytes} bytes",
                bytes.len()
            ),
        ));
    }
    Ok(bytes)
}

const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64 encoding (with padding), for tests and
/// embedders building envelopes.
#[must_use]
pub fn encode_base64(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let mut value = 0_u32;
        for (index, byte) in chunk.iter().enumerate() {
            value |= u32::from(*byte) << (16 - 8 * index);
        }
        for index in 0..4 {
            if index < chunk.len() + 1 {
                let digit = ((value >> (18 - 6 * index)) & 0x3f) as usize;
                out.push(char::from(BASE64_ALPHABET[digit]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Strict standard base64 decoding: correct alphabet,
/// correct padding, no whitespace, no trailing garbage.
///
/// # Errors
///
/// Exact reason the input is not strict base64.
pub fn decode_base64(text: &str) -> core::result::Result<Vec<u8>, String> {
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if !bytes.len().is_multiple_of(4) {
        return Err("base64 length is not a multiple of 4".into());
    }
    let padding = bytes.iter().rev().take_while(|byte| **byte == b'=').count();
    if padding > 2 {
        return Err("base64 padding is invalid".into());
    }
    let mut values = Vec::with_capacity(bytes.len());
    for (index, byte) in bytes.iter().enumerate() {
        if *byte == b'=' {
            if index < bytes.len() - padding {
                return Err("base64 padding appears before the end".into());
            }
            values.push(0);
        } else if let Some(value) = BASE64_ALPHABET.iter().position(|digit| digit == byte) {
            values.push(u8::try_from(value).unwrap_or(0));
        } else {
            return Err(format!(
                "base64 contains an invalid character at position {index}"
            ));
        }
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in values.chunks(4) {
        let value = (u32::from(chunk[0]) << 18)
            | (u32::from(chunk[1]) << 12)
            | (u32::from(chunk[2]) << 6)
            | u32::from(chunk[3]);
        out.push(u8::try_from((value >> 16) & 0xff).unwrap_or(0));
        out.push(u8::try_from((value >> 8) & 0xff).unwrap_or(0));
        out.push(u8::try_from(value & 0xff).unwrap_or(0));
    }
    out.truncate(out.len() - padding);
    Ok(out)
}
