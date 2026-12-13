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
//! - `POST /v1/packages/bind` — bind package→owner email.
//! - `GET  /v1/packages?owner_email=…` — owner's packages.
//! - `GET  /v1/packages/{package}` — one binding.
//! - `POST /v1/attestation/verify` — A1 verdict exchange.
//! - `POST /v1/threat-reports` — A2 anonymized intake.
//! - `GET  /v1/alerts?owner_email=…[&package_name=…]` —
//!   owner alert panel (aggregates + newest page).
//!
//! Grupo 2 online routes resolve against the package→email
//! registry, never client claims alone. A2 intake is
//! schema-strict: a free-form field or a stable identifier
//! is refused exactly and nothing is stored. All of it
//! rides the Grupo 1 loopback surface (no TLS/auth yet).
//!
//! The submit envelope is one JSON document (fixed shape,
//! unknown fields rejected) with the APK and the client
//! keystore base64-encoded: simple for a C++ client, no
//! multipart parser to get wrong. The cost is ~33% size
//! overhead, bounded by the configured limits. Errors are
//! `{schema_version, error:{code, message}}` with stable
//! codes. No price or plan field exists anywhere.

use crate::error::ServerError;
use crate::online::{
    BindRequest, OnlineValidationMode, PackageBindingRequest, ThreatEventRecord, THREAT_KINDS,
};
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
    let (path, query) = match path.split_once('?') {
        Some((path, query)) => (path, query),
        None => (path, ""),
    };
    match (method, path) {
        ("GET", "/v1/health") => ApiResponse::json(
            200,
            format!(
                "{{\n  \"schema_version\": {SERVER_API_SCHEMA_VERSION},\n  \"status\": \"ok\"\n}}\n"
            ),
        ),
        ("GET", "/v1/catalog") => ApiResponse::json(200, client_catalog_json()),
        ("POST", "/v1/validate-selection") => validate_selection(server, body),
        ("POST", "/v1/packages/bind") => bind_package(server, body),
        ("POST", "/v1/attestation/verify") => verify_attestation(server, body),
        ("POST", "/v1/threat-reports") => threat_reports(server, body),
        ("GET", "/v1/packages") => owner_packages(server, query),
        ("GET", "/v1/alerts") => alert_panel(server, query),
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
        ("GET", _) if path.starts_with("/v1/packages/") => {
            let package = &path["/v1/packages/".len()..];
            if package.is_empty() || package.contains('/') {
                ApiResponse::error(&ServerError::new(
                    "unknown_route",
                    404,
                    format!("no such route: {method} {path}"),
                ))
            } else {
                match server.registry().binding(package) {
                    Ok(binding) => ApiResponse::json(200, binding.to_json()),
                    Err(error) => ApiResponse::error(&error),
                }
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
        "/v1/health"
            | "/v1/catalog"
            | "/v1/validate-selection"
            | "/v1/jobs"
            | "/v1/packages/bind"
            | "/v1/packages"
            | "/v1/attestation/verify"
            | "/v1/threat-reports"
            | "/v1/alerts"
    ) || job_route(path).is_some()
        || path.starts_with("/v1/packages/")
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
    #[serde(default)]
    binding: Option<BindingEnvelope>,
}

/// Package→owner binding carried by a protect submission;
/// registered only when the job reaches `ready`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BindingEnvelope {
    package_name: String,
    owner_email: String,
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
        binding: envelope.binding.map(|binding| PackageBindingRequest {
            package_name: binding.package_name,
            owner_email: binding.owner_email,
        }),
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

// ---------------------------------------------------------------------
// Fase 3 Grupo 2: online validation surface (A1/A2, registry,
// alert panel). Strict fixed-shape JSON: an unknown field is
// refused exactly, and in A2 intake a free-form field or a
// stable identifier gets its own exact code — the Fase 1
// privacy audit shape is enforced at the door, nothing is
// stored from a refused batch.
// ---------------------------------------------------------------------

/// Largest Grupo 2 request body (bind / verify / reports).
/// A 128-event A2 batch is far below this; the bound exists
/// so a hostile body cannot allocate without limit.
const MAX_ONLINE_BODY_BYTES: usize = 256 * 1024;

/// Field names that must never appear in an A2 event: stable
/// device/user identifiers. Their presence is refused as
/// `stable_identifier_field`, distinct from a merely unknown
/// field, so a client bug that starts sending raw ids is
/// named exactly.
const STABLE_IDENTIFIER_FIELDS: [&str; 14] = [
    "android_id",
    "device_id",
    "imei",
    "imsi",
    "serial",
    "mac_address",
    "advertising_id",
    "gaid",
    "user_id",
    "account_id",
    "email",
    "owner_email",
    "phone",
    "name",
];

/// Field names that are free-form content. Refused as
/// `free_form_field`: the panel schema has no place for
/// text a person typed or a path from their device.
const FREE_FORM_FIELDS: [&str; 10] = [
    "message",
    "note",
    "notes",
    "comment",
    "description",
    "path",
    "file_path",
    "stack_trace",
    "content",
    "text",
];

fn parse_online_body(body: &[u8], what: &str) -> Result<serde_json::Value, ServerError> {
    if body.len() > MAX_ONLINE_BODY_BYTES {
        return Err(ServerError::new(
            "request_too_large",
            413,
            format!(
                "{what} body is {} bytes; the limit is {MAX_ONLINE_BODY_BYTES} bytes",
                body.len()
            ),
        ));
    }
    let value: serde_json::Value = serde_json::from_slice(body).map_err(|error| {
        ServerError::malformed(format!(
            "{what} body is not the documented JSON shape: {error}"
        ))
    })?;
    if !value.is_object() {
        return Err(ServerError::malformed(format!(
            "{what} body must be a JSON object"
        )));
    }
    check_schema_version(&value, what)?;
    Ok(value)
}

fn check_schema_version(value: &serde_json::Value, what: &str) -> Result<(), ServerError> {
    match value
        .get("schema_version")
        .and_then(serde_json::Value::as_u64)
    {
        Some(version) if version == u64::from(SERVER_API_SCHEMA_VERSION) => Ok(()),
        Some(version) => Err(ServerError::new(
            "unsupported_schema_version",
            400,
            format!("{what} schema_version must be {SERVER_API_SCHEMA_VERSION} (got {version})"),
        )),
        None => Err(ServerError::malformed(format!(
            "{what} requires schema_version {SERVER_API_SCHEMA_VERSION}"
        ))),
    }
}

/// Refuse any key outside `allowed`, with the A2 privacy
/// codes for identifier/free-form names when `privacy` is on.
fn check_keys(
    value: &serde_json::Value,
    allowed: &[&str],
    what: &str,
    privacy: bool,
) -> Result<(), ServerError> {
    let Some(object) = value.as_object() else {
        return Err(ServerError::malformed(format!(
            "{what} must be a JSON object"
        )));
    };
    for key in object.keys() {
        if allowed.contains(&key.as_str()) {
            continue;
        }
        if privacy && STABLE_IDENTIFIER_FIELDS.contains(&key.as_str()) {
            return Err(ServerError::new(
                "stable_identifier_field",
                400,
                format!(
                    "{what} field '{key}' is a stable identifier: threat events carry only the anonymous device fingerprint hash, never a raw identifier; nothing was stored"
                ),
            ));
        }
        if privacy && FREE_FORM_FIELDS.contains(&key.as_str()) {
            return Err(ServerError::new(
                "free_form_field",
                400,
                format!(
                    "{what} field '{key}' is free-form content: the anonymized threat-event schema has no free-form fields; nothing was stored"
                ),
            ));
        }
        return Err(ServerError::new(
            "unknown_field",
            400,
            format!(
                "{what} field '{key}' is not part of the documented schema; nothing was stored"
            ),
        ));
    }
    Ok(())
}

fn required_str<'a>(
    value: &'a serde_json::Value,
    field: &str,
    what: &str,
) -> Result<&'a str, ServerError> {
    value
        .get(field)
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| ServerError::malformed(format!("{what} requires string field '{field}'")))
}

fn optional_bool(value: &serde_json::Value, field: &str, what: &str) -> Result<bool, ServerError> {
    match value.get(field) {
        None | Some(serde_json::Value::Null) => Ok(false),
        Some(serde_json::Value::Bool(flag)) => Ok(*flag),
        Some(_) => Err(ServerError::malformed(format!(
            "{what} field '{field}' must be a boolean"
        ))),
    }
}

fn bind_package(server: &JobServer, body: &[u8]) -> ApiResponse {
    let parsed = (|| -> Result<(crate::online::PackageBinding, bool), ServerError> {
        let value = parse_online_body(body, "package binding")?;
        check_keys(
            &value,
            &[
                "schema_version",
                "package_name",
                "owner_email",
                "validation_mode",
                "a1_selected",
                "a2_selected",
            ],
            "package binding",
            false,
        )?;
        let mode = match value.get("validation_mode") {
            None | Some(serde_json::Value::Null) => OnlineValidationMode::Local,
            Some(serde_json::Value::String(text)) => OnlineValidationMode::parse(text)?,
            Some(_) => {
                return Err(ServerError::malformed(
                    "package binding field 'validation_mode' must be a string".into(),
                ))
            }
        };
        server.bind_package(&BindRequest {
            package_name: required_str(&value, "package_name", "package binding")?.to_owned(),
            owner_email: required_str(&value, "owner_email", "package binding")?.to_owned(),
            validation_mode: mode,
            a1_selected: optional_bool(&value, "a1_selected", "package binding")?,
            a2_selected: optional_bool(&value, "a2_selected", "package binding")?,
            source_job_id: None,
        })
    })();
    match parsed {
        Ok((binding, created)) => {
            ApiResponse::json(if created { 201 } else { 200 }, binding.to_json())
        }
        Err(error) => ApiResponse::error(&error),
    }
}

fn verify_attestation(server: &JobServer, body: &[u8]) -> ApiResponse {
    let parsed = (|| -> Result<crate::online::AttestationAnswer, ServerError> {
        let value = parse_online_body(body, "attestation verify")?;
        check_keys(
            &value,
            &["schema_version", "package_name", "integrity_token"],
            "attestation verify",
            false,
        )?;
        server.verify_attestation(
            required_str(&value, "package_name", "attestation verify")?,
            required_str(&value, "integrity_token", "attestation verify")?,
        )
    })();
    match parsed {
        Ok(answer) => ApiResponse::json(answer.http_status, answer.to_json()),
        Err(error) => ApiResponse::error(&error),
    }
}

fn threat_reports(server: &JobServer, body: &[u8]) -> ApiResponse {
    let parsed = (|| -> Result<(String, Vec<u64>), ServerError> {
        let value = parse_online_body(body, "threat reports")?;
        check_keys(
            &value,
            &["schema_version", "package_name", "events"],
            "threat reports",
            true,
        )?;
        let package_name = required_str(&value, "package_name", "threat reports")?.to_owned();
        let events = value
            .get("events")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| {
                ServerError::malformed("threat reports requires array field 'events'".into())
            })?;
        let limit = server.config().limits.max_threat_events_per_batch;
        if events.is_empty() || events.len() > limit {
            return Err(ServerError::new(
                "threat_batch_invalid_size",
                413,
                format!(
                    "threat report batch carries {} events; the limit is 1-{limit} events",
                    events.len()
                ),
            ));
        }
        let mut records = Vec::with_capacity(events.len());
        for (index, event) in events.iter().enumerate() {
            records.push(parse_threat_event(event, index)?);
        }
        let ids = server.store_threat_reports(&package_name, records)?;
        Ok((package_name, ids))
    })();
    match parsed {
        Ok((package_name, ids)) => {
            let document = serde_json::json!({
                "schema_version": SERVER_API_SCHEMA_VERSION,
                "package_name": package_name,
                "accepted": ids.len(),
                "alert_ids": ids,
            });
            let mut text = serde_json::to_string_pretty(&document)
                .unwrap_or_else(|_| unreachable!("threat report answer serialization cannot fail"));
            text.push('\n');
            ApiResponse::json(202, text)
        }
        Err(error) => ApiResponse::error(&error),
    }
}

/// One A2 event, exactly the Fase 1 schema. Every defect is
/// an exact refusal and the whole batch stores nothing.
fn parse_threat_event(
    event: &serde_json::Value,
    index: usize,
) -> Result<ThreatEventRecord, ServerError> {
    let what = format!("threat event {index}");
    check_keys(
        event,
        &[
            "kind",
            "occurred_at_unix_ms",
            "app_version_code",
            "device_fingerprint",
            "occurrences",
        ],
        &what,
        true,
    )?;
    let kind = required_str(event, "kind", &what)?;
    if !THREAT_KINDS.contains(&kind) {
        return Err(ServerError::malformed(format!(
            "{what} kind '{kind}' is not one of {}",
            THREAT_KINDS.join(", ")
        )));
    }
    let occurred_at_unix_ms = event
        .get("occurred_at_unix_ms")
        .and_then(serde_json::Value::as_u64)
        .filter(|value| *value > 0)
        .ok_or_else(|| {
            ServerError::malformed(format!(
                "{what} requires positive integer field 'occurred_at_unix_ms'"
            ))
        })?;
    // Client clocks skew, but an event far in the future is
    // a malformed clock, not panel data. Five minutes of
    // skew is honoured; beyond that the batch is refused.
    let now_ms = crate::job::now_unix().saturating_mul(1000);
    if occurred_at_unix_ms > now_ms.saturating_add(300_000) {
        return Err(ServerError::malformed(format!(
            "{what} occurred_at_unix_ms {occurred_at_unix_ms} is more than 5 minutes in the future"
        )));
    }
    let app_version_code = event
        .get("app_version_code")
        .and_then(serde_json::Value::as_u64)
        .filter(|value| *value > 0)
        .ok_or_else(|| {
            ServerError::malformed(format!(
                "{what} requires positive integer field 'app_version_code'"
            ))
        })?;
    let device_fingerprint = match event.get("device_fingerprint") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(text)) => {
            let valid = text.len() == 64
                && text
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
            if !valid {
                return Err(ServerError::new(
                    "invalid_device_fingerprint",
                    400,
                    format!(
                        "{what} device_fingerprint must be null or the 64-character lower-case hex SHA-256 anonymous fingerprint; a raw device identifier is never accepted"
                    ),
                ));
            }
            Some(text.clone())
        }
        Some(_) => {
            return Err(ServerError::malformed(format!(
                "{what} field 'device_fingerprint' must be a string or null"
            )))
        }
    };
    let occurrences = match event.get("occurrences") {
        None | Some(serde_json::Value::Null) => 1,
        Some(value) => value
            .as_u64()
            .and_then(|count| u32::try_from(count).ok())
            .filter(|count| (1..=10_000).contains(count))
            .ok_or_else(|| {
                ServerError::malformed(format!(
                    "{what} field 'occurrences' must be an integer in 1-10000"
                ))
            })?,
    };
    Ok(ThreatEventRecord {
        kind: kind.to_owned(),
        occurred_at_unix_ms,
        app_version_code,
        device_fingerprint,
        occurrences,
    })
}

fn query_param(query: &str, name: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((key, value)) = pair.split_once('=') {
            if key == name {
                return Some(percent_decode(value));
            }
        }
    }
    None
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            b'%' if index + 2 < bytes.len() => {
                let hex = core::str::from_utf8(&bytes[index + 1..index + 3]).unwrap_or("");
                if let Ok(byte) = u8::from_str_radix(hex, 16) {
                    out.push(byte);
                    index += 3;
                } else {
                    out.push(bytes[index]);
                    index += 1;
                }
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn owner_packages(server: &JobServer, query: &str) -> ApiResponse {
    let Some(owner_email) = query_param(query, "owner_email") else {
        return ApiResponse::error(&ServerError::malformed(
            "GET /v1/packages requires query parameter owner_email".into(),
        ));
    };
    match server.registry().bindings_for_owner(&owner_email) {
        Ok(bindings) => {
            let packages: Vec<serde_json::Value> = bindings
                .iter()
                .map(|binding| {
                    serde_json::from_str(&binding.to_json()).unwrap_or(serde_json::Value::Null)
                })
                .collect();
            let document = serde_json::json!({
                "schema_version": SERVER_API_SCHEMA_VERSION,
                "owner_email": bindings[0].owner_email,
                "packages": packages,
            });
            let mut text = serde_json::to_string_pretty(&document)
                .unwrap_or_else(|_| unreachable!("owner packages serialization cannot fail"));
            text.push('\n');
            ApiResponse::json(200, text)
        }
        Err(error) => ApiResponse::error(&error),
    }
}

fn alert_panel(server: &JobServer, query: &str) -> ApiResponse {
    let Some(owner_email) = query_param(query, "owner_email") else {
        return ApiResponse::error(&ServerError::malformed(
            "GET /v1/alerts requires query parameter owner_email".into(),
        ));
    };
    let package_name = query_param(query, "package_name");
    let limit = match query_param(query, "limit") {
        None => 100,
        Some(text) => match text.parse::<usize>() {
            Ok(limit) if (1..=500).contains(&limit) => limit,
            _ => {
                return ApiResponse::error(&ServerError::malformed(
                    "GET /v1/alerts limit must be an integer in 1-500".into(),
                ))
            }
        },
    };
    match server
        .registry()
        .alert_panel(&owner_email, package_name.as_deref(), limit)
    {
        Ok(panel) => ApiResponse::json(200, panel.to_json()),
        Err(error) => ApiResponse::error(&error),
    }
}
