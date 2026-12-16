//! Real AEAD sealing for entries that used to be merely obfuscated.
//!
//! Pedro's direction (O1): protected strings/entries must be
//! *encrypted*, not XOR-obfuscated with a public digest
//! (`entry_obfuscation`, kept only so already-shipped keyless images
//! keep opening). This module is the replacement path: every entry is
//! sealed with XChaCha20-Poly1305 under a per-entry key derived from
//! the schedule root. The root may be derived locally
//! (`derive_content_root`, certificate + per-build constants) or
//! delivered by the server after attestation
//! (`KeySchedule::from_delivered_root`); this module neither knows
//! nor cares which — it never stores, logs or returns key material.
//!
//! Wire format (deliberately carries no magic, name or kind string an
//! analyst could grep for):
//!
//! ```text
//! [version: u8 = 2][nonce: 24][ciphertext || Poly1305 tag: 16]
//! ```
//!
//! The key is `content_key_for(domain, logical_id)`, the nonce is
//! bound to the plaintext hash (`nonce_for`), and the associated
//! data binds version, domain, the opaque item id and the build
//! context hash. Consequences, all fail-closed:
//!
//! * a tampered byte, a wrong root, a wrong build identity, a wrong
//!   domain or a wrong logical id never opens;
//! * an envelope transplanted to another entry/build never opens;
//! * legacy XOR-obscured bytes never open here — there is no
//!   obfuscation fallback on this path, by construction.
//!
//! Honest limit: AEAD only protects the entry while the root stays
//! out of the attacker's hands. A locally derived root can be
//! re-derived by anyone who extracts the per-build constants from
//! the shipped library; a server-delivered root raises that bar to
//! "must pass server attestation first", but once delivered to a
//! compromised device it can be captured there. Encryption removes
//! the plaintext from the APK and forces a runtime attack; it does
//! not make a client-side secret unextractable in principle.

use crate::aead::{open_aead, seal_aead};
use crate::container::DEFAULT_MAX_PLAINTEXT_BYTES;
use crate::error::{DataProtectionError, Result};
use crate::key::{sha256, KeyDomain, KeySchedule, NONCE_LEN, ROOT_SECRET_LEN};
use zeroize::Zeroizing;

/// Sealed-envelope format version. Version 1 was the keyless XOR
/// obfuscation (`entry_obfuscation`); it has no header and is never
/// accepted here.
pub const SEALED_ENVELOPE_VERSION: u8 = 2;
/// `version || nonce` prefix length.
pub const SEALED_ENVELOPE_HEADER_LEN: usize = 1 + NONCE_LEN;
/// Poly1305 tag length appended to every ciphertext.
const TAG_LEN: usize = 16;

/// Seal `plaintext` for one logical entry under `schedule`.
///
/// `logical_id` is an internal identifier (entry slot, unit name);
/// it is hashed into the opaque item id and never written to the
/// envelope, so the stored bytes reveal neither the id nor the kind.
/// # Errors
/// Rejects an empty/NUL logical id and plaintext over the container
/// size cap.
pub fn seal_envelope(
    schedule: &KeySchedule,
    domain: KeyDomain,
    logical_id: &str,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let plaintext_len =
        u64::try_from(plaintext.len()).map_err(|_| DataProtectionError::SizeLimitExceeded {
            context: "sealed plaintext".into(),
            size: u64::MAX,
            limit: DEFAULT_MAX_PLAINTEXT_BYTES,
        })?;
    if plaintext_len > DEFAULT_MAX_PLAINTEXT_BYTES {
        return Err(DataProtectionError::SizeLimitExceeded {
            context: "sealed plaintext".into(),
            size: plaintext_len,
            limit: DEFAULT_MAX_PLAINTEXT_BYTES,
        });
    }
    let key = schedule.content_key_for(domain, logical_id)?;
    let nonce = schedule.nonce_for(domain, logical_id, &sha256(plaintext))?;
    let aad = associated_data(schedule, domain, logical_id, &nonce)?;
    let ciphertext = seal_aead(&key, &nonce, &aad, plaintext)?;
    let mut envelope = Vec::with_capacity(SEALED_ENVELOPE_HEADER_LEN + ciphertext.len());
    envelope.push(SEALED_ENVELOPE_VERSION);
    envelope.extend_from_slice(&nonce);
    envelope.extend_from_slice(&ciphertext);
    Ok(envelope)
}

/// Open a sealed envelope. Any mismatch — version, truncation,
/// tampering, wrong root/identity/domain/id — fails closed with
/// [`DataProtectionError::AuthenticationFailed`] (or a format error
/// for a structurally impossible envelope); corrupted plaintext is
/// never returned.
/// # Errors
/// See above; legacy obfuscated bytes are rejected like any other
/// unauthenticated input.
pub fn open_envelope(
    schedule: &KeySchedule,
    domain: KeyDomain,
    logical_id: &str,
    envelope: &[u8],
) -> Result<Vec<u8>> {
    if envelope.len() < SEALED_ENVELOPE_HEADER_LEN + TAG_LEN {
        return Err(DataProtectionError::InvalidContainer(
            "sealed envelope is truncated".into(),
        ));
    }
    let plaintext_len = envelope.len() - SEALED_ENVELOPE_HEADER_LEN - TAG_LEN;
    if u64::try_from(plaintext_len).unwrap_or(u64::MAX) > DEFAULT_MAX_PLAINTEXT_BYTES {
        return Err(DataProtectionError::SizeLimitExceeded {
            context: "sealed plaintext".into(),
            size: u64::try_from(plaintext_len).unwrap_or(u64::MAX),
            limit: DEFAULT_MAX_PLAINTEXT_BYTES,
        });
    }
    if envelope[0] != SEALED_ENVELOPE_VERSION {
        return Err(DataProtectionError::UnsupportedVersion(envelope[0]));
    }
    let mut nonce = [0_u8; NONCE_LEN];
    nonce.copy_from_slice(&envelope[1..SEALED_ENVELOPE_HEADER_LEN]);
    let key = schedule.content_key_for(domain, logical_id)?;
    let aad = associated_data(schedule, domain, logical_id, &nonce)?;
    open_aead(&key, &nonce, &aad, &envelope[SEALED_ENVELOPE_HEADER_LEN..])
}

/// Seal one protected string entry (the O1 replacement path).
/// `logical_id` names the entry slot internally; it is not stored.
/// # Errors
/// As [`seal_envelope`].
pub fn seal_string_entry(schedule: &KeySchedule, logical_id: &str, value: &str) -> Result<Vec<u8>> {
    seal_envelope(schedule, KeyDomain::String, logical_id, value.as_bytes())
}

/// Open one protected string entry sealed by [`seal_string_entry`].
/// The plaintext is returned in a `Zeroizing` buffer; the caller
/// uses it at the point of need and drops it — no plaintext cache.
/// # Errors
/// As [`open_envelope`], plus invalid UTF-8 after a successful open
/// (a sealed non-string under a string id fails closed).
pub fn open_string_entry(
    schedule: &KeySchedule,
    logical_id: &str,
    envelope: &[u8],
) -> Result<Zeroizing<String>> {
    let bytes = Zeroizing::new(open_envelope(
        schedule,
        KeyDomain::String,
        logical_id,
        envelope,
    )?);
    let value = std::str::from_utf8(&bytes).map_err(|_| DataProtectionError::InvalidUtf8)?;
    Ok(Zeroizing::new(value.to_owned()))
}

/// Wrap a root secret for server delivery: the server seals the
/// per-build root under a delivery schedule (e.g. derived from the
/// attested session), and only a client holding that schedule can
/// unwrap it. `key_id` binds the envelope to one delivery (build +
/// key generation); a wrapped root replayed under another id, build
/// or session never unwraps. Transport and attestation are the
/// server's job; this is only the AEAD envelope.
/// # Errors
/// Rejects an all-zero root (an uninitialised buffer must never be
/// delivered as if it were a key) and a bad `key_id`.
pub fn wrap_delivered_root(
    delivery_schedule: &KeySchedule,
    key_id: &str,
    root: &Zeroizing<[u8; ROOT_SECRET_LEN]>,
) -> Result<Vec<u8>> {
    if root.iter().all(|byte| *byte == 0) {
        return Err(DataProtectionError::KeyDerivation(
            "delivered root must not be all zero".into(),
        ));
    }
    seal_envelope(
        delivery_schedule,
        KeyDomain::KeyDelivery,
        key_id,
        root.as_ref(),
    )
}

/// Unwrap a server-delivered root wrapped by [`wrap_delivered_root`].
/// The root is returned in a `Zeroizing` buffer ready for
/// [`KeySchedule::from_delivered_root`].
/// # Errors
/// Fails closed on any tampering or binding mismatch, and on a
/// payload that is not exactly one non-zero root.
pub fn unwrap_delivered_root(
    delivery_schedule: &KeySchedule,
    key_id: &str,
    envelope: &[u8],
) -> Result<Zeroizing<[u8; ROOT_SECRET_LEN]>> {
    let bytes = Zeroizing::new(open_envelope(
        delivery_schedule,
        KeyDomain::KeyDelivery,
        key_id,
        envelope,
    )?);
    if bytes.len() != ROOT_SECRET_LEN || bytes.iter().all(|byte| *byte == 0) {
        return Err(DataProtectionError::KeyDerivation(
            "delivered root has an invalid shape".into(),
        ));
    }
    let mut root = Zeroizing::new([0_u8; ROOT_SECRET_LEN]);
    root.copy_from_slice(&bytes);
    Ok(root)
}

fn associated_data(
    schedule: &KeySchedule,
    domain: KeyDomain,
    logical_id: &str,
    nonce: &[u8; NONCE_LEN],
) -> Result<Vec<u8>> {
    let item_id = schedule.opaque_item_id(domain, logical_id)?;
    let mut aad = Vec::with_capacity(1 + 1 + item_id.len() + 32 + NONCE_LEN);
    aad.push(SEALED_ENVELOPE_VERSION);
    aad.push(domain as u8);
    aad.extend_from_slice(&item_id);
    aad.extend_from_slice(schedule.context_hash());
    aad.extend_from_slice(nonce);
    Ok(aad)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
    use super::*;
    use crate::entry_obfuscation::{obscure_entry_bytes, reveal_entry_bytes};
    use crate::key::BuildIdentity;

    fn make_schedule(root: u8, build: &str) -> KeySchedule {
        KeySchedule::new(
            &[root; 32],
            BuildIdentity::new("com.example.app", build).expect("identity"),
        )
        .expect("schedule")
    }

    #[test]
    fn string_entry_round_trips_and_hides_plaintext() {
        let schedule = make_schedule(0x11, "build-1");
        let value = "https://api.example.invalid/v1/secret-endpoint";
        let sealed = seal_string_entry(&schedule, "entry-0", value).expect("seal");
        assert_eq!(sealed[0], SEALED_ENVELOPE_VERSION);
        for needle in [
            value.as_bytes(),
            b"api.example",
            b"secret-endpoint",
            b"entry-0",
        ] {
            assert!(
                !sealed.windows(needle.len()).any(|w| w == needle),
                "sealed entry leaks {needle:?}"
            );
        }
        let opened = open_string_entry(&schedule, "entry-0", &sealed).expect("open");
        assert_eq!(opened.as_str(), value);
    }

    #[test]
    fn sealed_entry_fails_closed_on_every_mismatch() {
        let schedule = make_schedule(0x11, "build-1");
        let sealed = seal_string_entry(&schedule, "entry-0", "fixture-token-value").expect("seal");
        // Tampered ciphertext, tag, nonce and version.
        for index in [0, 1, SEALED_ENVELOPE_HEADER_LEN, sealed.len() - 1] {
            let mut tampered = sealed.clone();
            tampered[index] ^= 0x01;
            assert!(
                open_string_entry(&schedule, "entry-0", &tampered).is_err(),
                "tamper at {index} must fail closed"
            );
        }
        // Truncation and extension.
        assert!(open_string_entry(&schedule, "entry-0", &sealed[..sealed.len() - 1]).is_err());
        let mut extended = sealed.clone();
        extended.push(0);
        assert!(open_string_entry(&schedule, "entry-0", &extended).is_err());
        assert!(open_string_entry(&schedule, "entry-0", &[]).is_err());
        // Wrong entry id, wrong root, wrong build identity.
        assert!(open_string_entry(&schedule, "entry-1", &sealed).is_err());
        assert!(open_string_entry(&make_schedule(0x22, "build-1"), "entry-0", &sealed).is_err());
        assert!(open_string_entry(&make_schedule(0x11, "build-2"), "entry-0", &sealed).is_err());
        // Wrong domain never opens a string entry.
        assert!(open_envelope(&schedule, KeyDomain::Guard, "entry-0", &sealed).is_err());
        assert!(open_envelope(&schedule, KeyDomain::DexUnit, "entry-0", &sealed).is_err());
    }

    #[test]
    fn legacy_xor_obfuscation_never_opens_as_sealed() {
        // The O1 point: the old keyless form is not a fallback. Bytes
        // anyone can reveal with the public digest must be rejected
        // by the encrypted path, even padded to a plausible length.
        let schedule = make_schedule(0x11, "build-1");
        let digest = sha256(b"fixture-token-value");
        let obscured = obscure_entry_bytes(&digest, b"fixture-token-value");
        assert_eq!(
            reveal_entry_bytes(&digest, &obscured),
            b"fixture-token-value"
        );
        assert!(open_string_entry(&schedule, "entry-0", &obscured).is_err());
        let mut padded = vec![SEALED_ENVELOPE_VERSION];
        padded.extend_from_slice(&obscured);
        padded.resize(SEALED_ENVELOPE_HEADER_LEN + TAG_LEN + 19, 0x5a);
        assert!(open_string_entry(&schedule, "entry-0", &padded).is_err());
        // And the sealed form is not the XOR form.
        let sealed = seal_string_entry(&schedule, "entry-0", "fixture-token-value").expect("seal");
        assert_ne!(sealed, obscured);
    }

    #[test]
    fn delivered_root_wrap_round_trips_and_binds() {
        let delivery = make_schedule(0x33, "build-1");
        let root = Zeroizing::new([0x44_u8; ROOT_SECRET_LEN]);
        let wrapped = wrap_delivered_root(&delivery, "key-2026-01", &root).expect("wrap");
        assert!(!wrapped.windows(32).any(|w| w == root.as_slice()));
        let unwrapped = unwrap_delivered_root(&delivery, "key-2026-01", &wrapped).expect("unwrap");
        assert_eq!(unwrapped.as_ref(), root.as_ref());
        // Another session, another key id, another build: no unwrap.
        assert!(
            unwrap_delivered_root(&make_schedule(0x55, "build-1"), "key-2026-01", &wrapped)
                .is_err()
        );
        assert!(unwrap_delivered_root(&delivery, "key-2026-02", &wrapped).is_err());
        assert!(
            unwrap_delivered_root(&make_schedule(0x33, "build-2"), "key-2026-01", &wrapped)
                .is_err()
        );
        // An all-zero root is refused at wrap time.
        assert!(wrap_delivered_root(
            &delivery,
            "key-2026-01",
            &Zeroizing::new([0_u8; ROOT_SECRET_LEN])
        )
        .is_err());
        // The unwrapped root feeds a schedule that opens entries the
        // protector sealed under the same root (server-delivered key
        // path end to end, at the crypto layer).
        let protector = KeySchedule::from_delivered_root(&root, delivery.identity().clone())
            .expect("protector schedule");
        let sealed = seal_string_entry(&protector, "entry-0", "server-keyed-value").expect("seal");
        let client = KeySchedule::from_delivered_root(&unwrapped, delivery.identity().clone())
            .expect("client schedule");
        assert_eq!(
            open_string_entry(&client, "entry-0", &sealed)
                .expect("open")
                .as_str(),
            "server-keyed-value"
        );
    }
}
