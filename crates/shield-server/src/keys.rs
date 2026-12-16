//! Server-delivered keys: per-app master key, per-device
//! derived key, wrapped to the device's X25519 public key,
//! gated by attestation policy.
//!
//! Why this shape (and its honest limits):
//!
//! - The protected APK carries **no** app key. The operator
//!   registers the package here; the server mints a random
//!   per-app master key and stores it only wrapped under an
//!   operator key-encryption key (KEK) supplied by
//!   environment variable. A state-file leak alone yields
//!   no usable key; a KEK leak alone yields nothing either.
//! - A device never receives the master key. It receives
//!   `HKDF(master, package ‖ device ‖ version)`, so a key
//!   extracted from one rooted phone compromises that
//!   device's derived key only, and revoking that device
//!   (or rotating the app version) cuts it off from future
//!   deliveries. The runtime must therefore be built to
//!   consume a per-device key — that client wiring is the
//!   Fase 4 / runtime scope; this module is the server
//!   contract it consumes, with [`unwrap_delivered_key`] as
//!   the reference unwrap the client mirrors.
//! - Delivery is wrapped to a device-generated X25519 key
//!   pair (ephemeral server key pair per delivery, HKDF
//!   over the shared secret, ChaCha20-Poly1305). The
//!   device public key is pinned on first delivery:
//!   a later delivery for the same device id with a
//!   different public key is refused exactly
//!   (`device_key_mismatch`) until the operator revokes
//!   the device. TLS protects the wire; the wrap protects
//!   the key even if TLS terminates at a reverse proxy.
//! - Attestation gate: per-app policy
//!   (`attestation_required`, default true;
//!   `require_strong`, default false). When required, the
//!   delivery request must carry a Play Integrity token
//!   that the A1 exchange verifies for that package —
//!   manipulation/rejected/expired/not-configured all
//!   refuse delivery, fail-closed, with the exact A1
//!   reason. Apps distributed outside Play may be
//!   registered with the gate off explicitly; that choice
//!   is recorded on the record, never silent.
//! - What this cannot do: once a device unwraps its key,
//!   the server cannot remotely erase it. `expires_at` is
//!   the re-fetch deadline the client must honour;
//!   cryptographic cut-off is version rotation/revocation
//!   plus the runtime refusing stale versions. Anyone
//!   claiming more is faking it.
//!
//! Without a configured KEK every key endpoint answers
//! `503 key_delivery_not_configured` exactly — no key is
//! minted, stored or delivered under an invented secret.

use crate::api::{decode_base64, encode_base64};
use crate::error::{Result, ServerError};
use crate::job::now_unix;
use crate::online::validate_package_name;
use crate::ratelimit::{now_unix_ms, RateDecision, RateLimiter};
use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use curve25519_dalek::montgomery::MontgomeryPoint;
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::HashMap;
use std::io::Read as _;
use std::sync::Mutex;
use zeroize::Zeroizing;

/// Exact reason key endpoints answer without a KEK.
pub const NO_KEY_MASTER_REASON: &str = "no key-encryption key is configured on this server (set the operator environment variable named by --key-master-env): server-delivered keys are not minted or delivered under an invented secret";

/// Algorithm identifiers returned with every delivery, so
/// the Fase 4 client pins the exact construction.
pub const KEY_DELIVERY_ALGORITHM: &str = "x25519+hkdf-sha256+chacha20poly1305";
/// Per-device derivation identifier.
pub const DEVICE_KEY_DERIVATION: &str = "hkdf-sha256(app-master, package|device|version)";

/// OS randomness, or an exact refusal. Never a predictable
/// fallback for key material, ids or nonces.
///
/// # Errors
/// `internal_error` when `/dev/urandom` cannot be read.
pub fn os_random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0_u8; N];
    let mut file = std::fs::File::open("/dev/urandom")
        .map_err(|error| ServerError::internal(format!("could not read OS randomness: {error}")))?;
    file.read_exact(&mut bytes)
        .map_err(|error| ServerError::internal(format!("could not read OS randomness: {error}")))?;
    Ok(bytes)
}

/// One wrapped blob at rest (app master under the KEK).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrappedBlob {
    /// ChaCha20-Poly1305 nonce, base64.
    pub nonce_base64: String,
    /// Ciphertext + tag, base64.
    pub ciphertext_base64: String,
}

/// One app master-key version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppKeyVersion {
    /// Monotonic version, starting at 1.
    pub version: u32,
    /// Master key wrapped under the operator KEK.
    pub wrapped_master: WrappedBlob,
    /// Minted at (unix seconds).
    pub created_at_unix: u64,
    /// Revoked versions are never delivered again.
    pub revoked: bool,
}

/// Per-app key record + delivery policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppKeyRecord {
    /// Android package name.
    pub package_name: String,
    /// Delivery requires a verified A1 verdict.
    pub attestation_required: bool,
    /// Delivery additionally requires STRONG integrity.
    pub require_strong: bool,
    /// All versions ever minted (revoked ones kept so a
    /// version number is never reused).
    pub versions: Vec<AppKeyVersion>,
    /// Registered at (unix seconds).
    pub created_at_unix: u64,
    /// Last policy/rotation change (unix seconds).
    pub updated_at_unix: u64,
}

impl AppKeyRecord {
    /// Highest non-revoked version, when one exists.
    #[must_use]
    pub fn active_version(&self) -> Option<&AppKeyVersion> {
        self.versions.iter().rev().find(|version| !version.revoked)
    }
}

/// One pinned device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceKeyRecord {
    /// Package the device belongs to.
    pub package_name: String,
    /// Anonymous device id: SHA-256 hex the client computes
    /// locally; the raw stable id never reaches the server
    /// (same privacy shape as A2 fingerprints).
    pub device_id: String,
    /// Pinned X25519 public key, base64 (32 bytes).
    pub public_key_base64: String,
    /// First delivery (unix seconds).
    pub first_seen_at_unix: u64,
    /// Most recent delivery (unix seconds).
    pub last_delivery_at_unix: u64,
    /// Deliveries made to this device.
    pub deliveries: u64,
    /// Revoked devices receive nothing; revocation also
    /// clears the pin so a reinstalled app can re-register.
    pub revoked: bool,
}

/// Serializable key-registry state (wrapped masters only;
/// safe to persist in the state file, see module docs).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyRegistryState {
    /// Apps by package name.
    pub apps: HashMap<String, AppKeyRecord>,
    /// Devices by `package\0device_id`.
    pub devices: HashMap<String, DeviceKeyRecord>,
}

/// One delivery request, transport-agnostic. The
/// attestation token is handled by the caller
/// ([`crate::JobServer::deliver_key`]) against app policy;
/// it never reaches this module or any log.
#[derive(Debug, Clone)]
pub struct KeyDeliveryRequest {
    /// Package asking for its key.
    pub package_name: String,
    /// Anonymous device id (64 lower-case hex).
    pub device_id: String,
    /// Device X25519 public key, base64 (32 bytes).
    pub device_public_key_base64: String,
    /// Client nonce, base64 (16 bytes): binds this delivery
    /// to this request (HKDF salt + AEAD associated data),
    /// so a captured response cannot be replayed into a
    /// different request context.
    pub client_nonce_base64: String,
}

/// One wrapped delivery. Contains no plaintext key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyDelivery {
    /// Package the key belongs to.
    pub package_name: String,
    /// Device the key was derived for.
    pub device_id: String,
    /// App key version delivered.
    pub key_version: u32,
    /// Construction identifiers (pinned contract).
    pub algorithm: &'static str,
    /// Per-device derivation identifier.
    pub derivation: &'static str,
    /// Ephemeral server X25519 public key, base64.
    pub ephemeral_public_key_base64: String,
    /// AEAD nonce, base64.
    pub nonce_base64: String,
    /// Wrapped per-device key, base64.
    pub wrapped_key_base64: String,
    /// Client nonce echoed for AAD reconstruction, base64.
    pub client_nonce_base64: String,
    /// Re-fetch deadline the client must honour (unix
    /// seconds). See module docs for what expiry can and
    /// cannot enforce.
    pub expires_at_unix: u64,
}

impl KeyDelivery {
    /// Fixed-shape JSON document for the client.
    #[must_use]
    pub fn to_json(&self) -> String {
        let document = serde_json::json!({
            "schema_version": crate::api::SERVER_API_SCHEMA_VERSION,
            "package_name": self.package_name,
            "device_id": self.device_id,
            "key_version": self.key_version,
            "algorithm": self.algorithm,
            "derivation": self.derivation,
            "ephemeral_public_key_base64": self.ephemeral_public_key_base64,
            "nonce_base64": self.nonce_base64,
            "wrapped_key_base64": self.wrapped_key_base64,
            "client_nonce_base64": self.client_nonce_base64,
            "expires_at_unix": self.expires_at_unix,
        });
        let mut text = serde_json::to_string_pretty(&document)
            .unwrap_or_else(|_| unreachable!("key delivery serialization cannot fail"));
        text.push('\n');
        text
    }
}

/// The key service: KEK (when configured) + registry +
/// per-device delivery rate limit.
pub struct KeyService {
    kek: Option<Zeroizing<[u8; 32]>>,
    state: Mutex<KeyRegistryState>,
    delivery_limiter: RateLimiter,
    delivery_ttl_seconds: u64,
}

impl core::fmt::Debug for KeyService {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("KeyService")
            .field("kek_configured", &self.kek.is_some())
            .finish_non_exhaustive()
    }
}

impl KeyService {
    /// Build with an optional KEK. `delivery_limit_per_hour`
    /// caps deliveries per package+device.
    #[must_use]
    pub fn new(
        kek: Option<[u8; 32]>,
        delivery_limit_per_hour: u32,
        delivery_ttl_seconds: u64,
    ) -> Self {
        Self {
            kek: kek.map(Zeroizing::new),
            state: Mutex::new(KeyRegistryState::default()),
            delivery_limiter: RateLimiter::new(delivery_limit_per_hour, 3600),
            delivery_ttl_seconds,
        }
    }

    /// Whether a KEK is configured (the value never leaves).
    #[must_use]
    pub fn is_configured(&self) -> bool {
        self.kek.is_some()
    }

    fn require_kek(&self) -> Result<&[u8; 32]> {
        self.kek.as_deref().ok_or_else(|| {
            ServerError::new(
                "key_delivery_not_configured",
                503,
                NO_KEY_MASTER_REASON.into(),
            )
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, KeyRegistryState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Snapshot for persistence (wrapped masters only).
    #[must_use]
    pub fn export_state(&self) -> KeyRegistryState {
        self.lock().clone()
    }

    /// Restore a persisted snapshot at startup.
    pub fn import_state(&self, state: KeyRegistryState) {
        *self.lock() = state;
    }

    /// Register an app (minting master v1) or update its
    /// delivery policy. Re-registering never rekeys
    /// silently; rotation is its own explicit operation.
    ///
    /// # Errors
    /// `key_delivery_not_configured` without a KEK, or the
    /// exact package-name refusal.
    pub fn register_app(
        &self,
        package_name: &str,
        attestation_required: bool,
        require_strong: bool,
    ) -> Result<AppKeyRecord> {
        let kek = *self.require_kek()?;
        let package_name = validate_package_name(package_name)?;
        let now = now_unix();
        let mut state = self.lock();
        if let Some(existing) = state.apps.get_mut(&package_name) {
            existing.attestation_required = attestation_required;
            existing.require_strong = require_strong;
            existing.updated_at_unix = now;
            return Ok(existing.clone());
        }
        let version = mint_version(&kek, &package_name, 1, now)?;
        let record = AppKeyRecord {
            package_name: package_name.clone(),
            attestation_required,
            require_strong,
            versions: vec![version],
            created_at_unix: now,
            updated_at_unix: now,
        };
        state.apps.insert(package_name, record.clone());
        Ok(record)
    }

    /// Mint the next master version. Devices re-fetch and
    /// get the new derived key; old versions stay
    /// deliverable only until revoked (grace is the
    /// operator's explicit revocation, not a timer that
    /// bricks offline devices).
    ///
    /// # Errors
    /// `unknown_package` when the app was never registered.
    pub fn rotate_app(&self, package_name: &str) -> Result<AppKeyRecord> {
        let kek = *self.require_kek()?;
        let package_name = validate_package_name(package_name)?;
        let now = now_unix();
        let mut state = self.lock();
        let record = state.apps.get_mut(&package_name).ok_or_else(|| {
            ServerError::new(
                "unknown_package",
                404,
                format!("package {package_name} has no server-delivered key registered"),
            )
        })?;
        let next = record
            .versions
            .iter()
            .map(|version| version.version)
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        let version = mint_version(&kek, &package_name, next, now)?;
        record.versions.push(version);
        record.updated_at_unix = now;
        Ok(record.clone())
    }

    /// Revoke one version (never delivered again).
    ///
    /// # Errors
    /// `unknown_package` / `unknown_key_version` exactly.
    pub fn revoke_version(&self, package_name: &str, version: u32) -> Result<AppKeyRecord> {
        self.require_kek()?;
        let package_name = validate_package_name(package_name)?;
        let mut state = self.lock();
        let record = state.apps.get_mut(&package_name).ok_or_else(|| {
            ServerError::new(
                "unknown_package",
                404,
                format!("package {package_name} has no server-delivered key registered"),
            )
        })?;
        let entry = record
            .versions
            .iter_mut()
            .find(|entry| entry.version == version)
            .ok_or_else(|| {
                ServerError::new(
                    "unknown_key_version",
                    404,
                    format!("package {package_name} has no key version {version}"),
                )
            })?;
        entry.revoked = true;
        record.updated_at_unix = now_unix();
        Ok(record.clone())
    }

    /// Revoke one device and clear its public-key pin.
    ///
    /// # Errors
    /// `unknown_device` when no such device is pinned.
    pub fn revoke_device(&self, package_name: &str, device_id: &str) -> Result<()> {
        self.require_kek()?;
        let package_name = validate_package_name(package_name)?;
        let device_id = validate_device_id(device_id)?;
        let mut state = self.lock();
        let key = device_key(&package_name, &device_id);
        let device = state.devices.get_mut(&key).ok_or_else(|| {
            ServerError::new(
                "unknown_device",
                404,
                format!("device {device_id} is not registered for package {package_name}"),
            )
        })?;
        device.revoked = true;
        device.public_key_base64.clear();
        Ok(())
    }

    /// Clear a device revocation (operator): the record is
    /// removed, so the next attestation-gated delivery
    /// re-pins the device's current public key.
    ///
    /// # Errors
    /// `unknown_device` when no such device exists.
    pub fn unrevoke_device(&self, package_name: &str, device_id: &str) -> Result<()> {
        self.require_kek()?;
        let package_name = validate_package_name(package_name)?;
        let device_id = validate_device_id(device_id)?;
        let mut state = self.lock();
        if state
            .devices
            .remove(&device_key(&package_name, &device_id))
            .is_none()
        {
            return Err(ServerError::new(
                "unknown_device",
                404,
                format!("device {device_id} is not registered for package {package_name}"),
            ));
        }
        Ok(())
    }

    /// App record (policy + versions, no key material).
    ///
    /// # Errors
    /// `unknown_package` when never registered.
    pub fn app_record(&self, package_name: &str) -> Result<AppKeyRecord> {
        let package_name = validate_package_name(package_name)?;
        self.lock().apps.get(&package_name).cloned().ok_or_else(|| {
            ServerError::new(
                "unknown_package",
                404,
                format!("package {package_name} has no server-delivered key registered"),
            )
        })
    }

    /// Deliver the per-device key, wrapped. The caller has
    /// already enforced the attestation policy; this
    /// enforces pin, revocation, shape and rate limit.
    ///
    /// # Errors
    /// Exact refusal: not configured, unknown package, no
    /// active version, malformed device id/public key/
    /// nonce, `device_key_mismatch`, `device_revoked`, or
    /// `rate_limited` (429, retry seconds in the message).
    pub fn deliver(&self, request: &KeyDeliveryRequest) -> Result<KeyDelivery> {
        let kek = *self.require_kek()?;
        let package_name = validate_package_name(&request.package_name)?;
        let device_id = validate_device_id(&request.device_id)?;
        let device_public = decode_fixed::<32>(
            &request.device_public_key_base64,
            "device_public_key_base64",
        )?;
        let client_nonce = decode_fixed::<16>(&request.client_nonce_base64, "client_nonce_base64")?;

        match self
            .delivery_limiter
            .check(&format!("{package_name}\0{device_id}"), now_unix_ms())
        {
            RateDecision::Allowed => {}
            RateDecision::Limited {
                retry_after_seconds,
            } => {
                return Err(ServerError::new(
                    "rate_limited",
                    429,
                    format!(
                        "key delivery rate limit for this device reached; retry after {retry_after_seconds} seconds"
                    ),
                ));
            }
        }

        let now = now_unix();
        let (version_number, master) = {
            let mut state = self.lock();
            let app = state.apps.get(&package_name).ok_or_else(|| {
                ServerError::new(
                    "unknown_package",
                    404,
                    format!("package {package_name} has no server-delivered key registered"),
                )
            })?;
            let active = app.active_version().ok_or_else(|| {
                ServerError::new(
                    "no_active_key_version",
                    409,
                    format!(
                        "every key version for package {package_name} is revoked; rotate to mint a new one"
                    ),
                )
            })?;
            let version_number = active.version;
            let master = unwrap_master(&kek, &package_name, active)?;

            // Device pin: first delivery pins, later ones
            // must present the same public key.
            let key = device_key(&package_name, &device_id);
            match state.devices.get_mut(&key) {
                Some(device) if device.revoked => {
                    return Err(ServerError::new(
                        "device_revoked",
                        403,
                        format!(
                            "device {device_id} was revoked for package {package_name}; the operator must clear the revocation before it can receive keys again"
                        ),
                    ));
                }
                Some(device) => {
                    if device.public_key_base64 != request.device_public_key_base64 {
                        return Err(ServerError::new(
                            "device_key_mismatch",
                            403,
                            format!(
                                "device {device_id} is pinned to a different public key for package {package_name}; refusing to wrap a key to an unpinned key"
                            ),
                        ));
                    }
                    device.last_delivery_at_unix = now;
                    device.deliveries = device.deliveries.saturating_add(1);
                }
                None => {
                    state.devices.insert(
                        key,
                        DeviceKeyRecord {
                            package_name: package_name.clone(),
                            device_id: device_id.clone(),
                            public_key_base64: request.device_public_key_base64.clone(),
                            first_seen_at_unix: now,
                            last_delivery_at_unix: now,
                            deliveries: 1,
                            revoked: false,
                        },
                    );
                }
            }
            (version_number, master)
        };

        let device_key = derive_device_key(&master, &package_name, &device_id, version_number);
        let expires_at_unix = now.saturating_add(self.delivery_ttl_seconds);
        wrap_for_device(
            &device_key,
            &device_public,
            &client_nonce,
            &package_name,
            &device_id,
            version_number,
            expires_at_unix,
        )
    }
}

fn device_key(package_name: &str, device_id: &str) -> String {
    format!("{package_name}\0{device_id}")
}

/// Anonymous device id shape: 64 lower-case hex (a SHA-256
/// the client computes locally). Raw stable identifiers are
/// refused by shape, exactly like A2 fingerprints.
///
/// # Errors
/// Exact shape refusal.
pub fn validate_device_id(device_id: &str) -> Result<String> {
    if device_id.len() == 64
        && device_id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        Ok(device_id.to_owned())
    } else {
        Err(ServerError::malformed(
            "device_id must be 64 lower-case hex characters (a SHA-256 computed on the device; never send a raw stable identifier)".into(),
        ))
    }
}

fn decode_fixed<const N: usize>(text: &str, field: &str) -> Result<[u8; N]> {
    let bytes = decode_base64(text).map_err(|reason| {
        ServerError::malformed(format!("{field} is not valid base64: {reason}"))
    })?;
    bytes.try_into().map_err(|bytes: Vec<u8>| {
        ServerError::malformed(format!(
            "{field} decodes to {} bytes; exactly {N} are required",
            bytes.len()
        ))
    })
}

fn aead_encrypt(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    ChaCha20Poly1305::new(Key::from_slice(key))
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| ServerError::internal("key wrapping failed".into()))
}

fn aead_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    ChaCha20Poly1305::new(Key::from_slice(key))
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| {
            ServerError::internal(
                "a stored wrapped key could not be unwrapped (wrong key-encryption key or corrupted state)".into(),
            )
        })
}

fn master_aad(package_name: &str, version: u32) -> Vec<u8> {
    format!("nexora-shield/app-master/v1|{package_name}|{version}").into_bytes()
}

fn mint_version(
    kek: &[u8; 32],
    package_name: &str,
    version: u32,
    now: u64,
) -> Result<AppKeyVersion> {
    let master = Zeroizing::new(os_random::<32>()?);
    let nonce = os_random::<12>()?;
    let ciphertext = aead_encrypt(kek, &nonce, &master_aad(package_name, version), &*master)?;
    Ok(AppKeyVersion {
        version,
        wrapped_master: WrappedBlob {
            nonce_base64: encode_base64(&nonce),
            ciphertext_base64: encode_base64(&ciphertext),
        },
        created_at_unix: now,
        revoked: false,
    })
}

fn unwrap_master(
    kek: &[u8; 32],
    package_name: &str,
    version: &AppKeyVersion,
) -> Result<Zeroizing<[u8; 32]>> {
    let nonce = decode_fixed::<12>(&version.wrapped_master.nonce_base64, "stored nonce")
        .map_err(|_| ServerError::internal("stored wrapped key state is corrupted".into()))?;
    let ciphertext = decode_base64(&version.wrapped_master.ciphertext_base64)
        .map_err(|_| ServerError::internal("stored wrapped key state is corrupted".into()))?;
    let plaintext = aead_decrypt(
        kek,
        &nonce,
        &master_aad(package_name, version.version),
        &ciphertext,
    )?;
    let master: [u8; 32] = plaintext
        .try_into()
        .map_err(|_| ServerError::internal("stored wrapped key state is corrupted".into()))?;
    Ok(Zeroizing::new(master))
}

fn hkdf_expand(ikm: &[u8], salt: &[u8], info: &[u8]) -> [u8; 32] {
    let hkdf = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut out = [0_u8; 32];
    // 32 bytes is always within HKDF-SHA256 output limits.
    let _ = hkdf.expand(info, &mut out);
    out
}

fn derive_device_key(
    master: &[u8; 32],
    package_name: &str,
    device_id: &str,
    version: u32,
) -> Zeroizing<[u8; 32]> {
    let info = format!("nexora-shield/device-key/v1\0{package_name}\0{device_id}\0{version}");
    Zeroizing::new(hkdf_expand(
        master,
        package_name.as_bytes(),
        info.as_bytes(),
    ))
}

fn delivery_aad(
    package_name: &str,
    device_id: &str,
    version: u32,
    expires_at_unix: u64,
    client_nonce_base64: &str,
) -> Vec<u8> {
    format!(
        "nexora-shield/key-delivery/v1|{package_name}|{device_id}|{version}|{expires_at_unix}|{client_nonce_base64}"
    )
    .into_bytes()
}

fn delivery_wrap_key(
    shared_secret: &[u8; 32],
    client_nonce: &[u8; 16],
    package_name: &str,
    device_id: &str,
    version: u32,
) -> Zeroizing<[u8; 32]> {
    let info = format!("nexora-shield/key-delivery/v1\0{package_name}\0{device_id}\0{version}");
    Zeroizing::new(hkdf_expand(shared_secret, client_nonce, info.as_bytes()))
}

fn wrap_for_device(
    device_key: &[u8; 32],
    device_public: &[u8; 32],
    client_nonce: &[u8; 16],
    package_name: &str,
    device_id: &str,
    version: u32,
    expires_at_unix: u64,
) -> Result<KeyDelivery> {
    let ephemeral_private = Zeroizing::new(os_random::<32>()?);
    let ephemeral_public = MontgomeryPoint::mul_base_clamped(*ephemeral_private).0;
    let shared = MontgomeryPoint(*device_public)
        .mul_clamped(*ephemeral_private)
        .0;
    if shared.iter().all(|byte| *byte == 0) {
        // Small-order device public key: the shared secret
        // would be known to everyone. Refuse exactly.
        return Err(ServerError::malformed(
            "device_public_key_base64 is a small-order X25519 point; refusing to wrap a key to it"
                .into(),
        ));
    }
    let shared = Zeroizing::new(shared);
    let wrap_key = delivery_wrap_key(&shared, client_nonce, package_name, device_id, version);
    let nonce = os_random::<12>()?;
    let client_nonce_base64 = encode_base64(client_nonce);
    let aad = delivery_aad(
        package_name,
        device_id,
        version,
        expires_at_unix,
        &client_nonce_base64,
    );
    let wrapped = aead_encrypt(&wrap_key, &nonce, &aad, device_key)?;
    Ok(KeyDelivery {
        package_name: package_name.to_owned(),
        device_id: device_id.to_owned(),
        key_version: version,
        algorithm: KEY_DELIVERY_ALGORITHM,
        derivation: DEVICE_KEY_DERIVATION,
        ephemeral_public_key_base64: encode_base64(&ephemeral_public),
        nonce_base64: encode_base64(&nonce),
        wrapped_key_base64: encode_base64(&wrapped),
        client_nonce_base64,
        expires_at_unix,
    })
}

/// Reference unwrap for the Fase 4 client: given the
/// device's X25519 private key and one delivery document's
/// fields, recover the per-device key. Any tampering with
/// package/device/version/expiry/nonce/ciphertext fails
/// the AEAD check exactly.
///
/// # Errors
/// Exact shape or authentication failure.
pub fn unwrap_delivered_key(
    device_private_key: &[u8; 32],
    delivery: &KeyDelivery,
) -> Result<Zeroizing<[u8; 32]>> {
    let ephemeral_public = decode_fixed::<32>(
        &delivery.ephemeral_public_key_base64,
        "ephemeral_public_key_base64",
    )?;
    let nonce = decode_fixed::<12>(&delivery.nonce_base64, "nonce_base64")?;
    let client_nonce = decode_fixed::<16>(&delivery.client_nonce_base64, "client_nonce_base64")?;
    let wrapped = decode_base64(&delivery.wrapped_key_base64).map_err(|reason| {
        ServerError::malformed(format!("wrapped_key_base64 is not valid base64: {reason}"))
    })?;
    let shared = MontgomeryPoint(ephemeral_public)
        .mul_clamped(*device_private_key)
        .0;
    if shared.iter().all(|byte| *byte == 0) {
        return Err(ServerError::malformed(
            "ephemeral_public_key_base64 is a small-order X25519 point".into(),
        ));
    }
    let shared = Zeroizing::new(shared);
    let wrap_key = delivery_wrap_key(
        &shared,
        &client_nonce,
        &delivery.package_name,
        &delivery.device_id,
        delivery.key_version,
    );
    let aad = delivery_aad(
        &delivery.package_name,
        &delivery.device_id,
        delivery.key_version,
        delivery.expires_at_unix,
        &delivery.client_nonce_base64,
    );
    let plaintext = ChaCha20Poly1305::new(Key::from_slice(&*wrap_key))
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &wrapped,
                aad: &aad,
            },
        )
        .map_err(|_| {
            ServerError::new(
                "key_unwrap_failed",
                400,
                "the wrapped key did not authenticate for this device and delivery context".into(),
            )
        })?;
    let key: [u8; 32] = plaintext.try_into().map_err(|_| {
        ServerError::new(
            "key_unwrap_failed",
            400,
            "the wrapped key did not authenticate for this device and delivery context".into(),
        )
    })?;
    Ok(Zeroizing::new(key))
}

/// X25519 public key for a private key (client/test
/// helper; the device generates its pair on-device).
#[must_use]
pub fn x25519_public_key(private_key: &[u8; 32]) -> [u8; 32] {
    MontgomeryPoint::mul_base_clamped(*private_key).0
}
