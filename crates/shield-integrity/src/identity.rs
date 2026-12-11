use crate::error::{IntegrityError, Result};
use crate::hash::{hash_components, Sha256Digest};
use nexora_shield_crypto::deobfuscate_seeded;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// HKDF/domain label, seeded-keystream-obfuscated (round 11 Fase C tarea 3,
/// re-keyed Fase A H5).
const CERTIFICATE_BINDING_LABEL_OBFUSCATED: &[u8] = &[
    0xc0, 0x82, 0xc3, 0xf7, 0x8f, 0x46, 0xcc, 0x64, 0x8e, 0xcc, 0x9d, 0x8d, 0x78, 0x98, 0xca, 0x5f,
    0x7c, 0x23, 0xc3, 0xb3, 0xe9, 0xfb, 0xa1, 0x2a, 0xee, 0x46, 0x81, 0x6c, 0xaf, 0x30, 0xa9, 0xe2,
    0x61, 0x3b, 0x8a, 0xa1, 0x9d,
];
const CERTIFICATE_BINDING_LABEL_SEED: u64 = 0x5eed_0000_0000_0008;
/// HKDF/domain label, seeded-keystream-obfuscated (round 11 Fase C tarea 3,
/// re-keyed Fase A H5).
const CERTIFICATE_OBSERVATION_LABEL_OBFUSCATED: &[u8] = &[
    0xec, 0xa8, 0xf5, 0x71, 0x5a, 0x9d, 0xb0, 0x05, 0x83, 0xb8, 0x4d, 0xec, 0x52, 0x0a, 0x71, 0x68,
    0x04, 0xf9, 0xdc, 0xa7, 0x96, 0xcd, 0x8d, 0x59, 0x0d, 0x45, 0x60, 0x5e, 0x87, 0xe9, 0x27, 0xe4,
    0xc0, 0x28, 0x72, 0x5f, 0x87, 0xe6, 0xad, 0xf3, 0xf0,
];
const CERTIFICATE_OBSERVATION_LABEL_SEED: u64 = 0x5eed_0000_0000_0009;
/// HKDF/domain label, seeded-keystream-obfuscated (round 11 Fase C tarea 3,
/// re-keyed Fase A H5).
const PACKAGE_BINDING_LABEL_OBFUSCATED: &[u8] = &[
    0xf2, 0xb6, 0xc0, 0x08, 0xef, 0xa7, 0xa4, 0x69, 0x67, 0xf8, 0x39, 0xda, 0xa3, 0x96, 0x39, 0x73,
    0x0c, 0x9d, 0xf7, 0x16, 0x79, 0x56, 0x99, 0xe1, 0xae, 0xe8, 0x27, 0xf0, 0x59, 0x73, 0xd3, 0x6e,
    0x48,
];
const PACKAGE_BINDING_LABEL_SEED: u64 = 0x5eed_0000_0000_000a;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CertificatePolicy {
    ExactCurrent,
    CurrentOrLineage,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateBinding {
    pub policy: CertificatePolicy,
    pub allowed_current: BTreeSet<Sha256Digest>,
    pub allowed_lineage: BTreeSet<Sha256Digest>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateObservation {
    pub current: BTreeSet<Sha256Digest>,
    pub lineage: BTreeSet<Sha256Digest>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateCheck {
    pub matched: bool,
    pub expected_fingerprint: Sha256Digest,
    pub observed_fingerprint: Sha256Digest,
    pub reason: String,
}

impl CertificateBinding {
    pub fn new(
        policy: CertificatePolicy,
        allowed_current: impl IntoIterator<Item = Sha256Digest>,
        allowed_lineage: impl IntoIterator<Item = Sha256Digest>,
    ) -> Result<Self> {
        let allowed_current = allowed_current.into_iter().collect::<BTreeSet<_>>();
        let allowed_lineage = allowed_lineage.into_iter().collect::<BTreeSet<_>>();
        if allowed_current.is_empty() {
            return Err(IntegrityError::InvalidCertificateBinding(
                "at least one current signer digest is required".into(),
            ));
        }

        Ok(Self {
            policy,
            allowed_current,
            allowed_lineage,
        })
    }

    #[must_use]
    pub fn fingerprint(&self) -> Sha256Digest {
        let policy = match self.policy {
            CertificatePolicy::ExactCurrent => b"exact-current".as_slice(),
            CertificatePolicy::CurrentOrLineage => b"current-or-lineage".as_slice(),
        };
        let mut components = Vec::<Vec<u8>>::new();
        components.push(policy.to_vec());
        for digest in &self.allowed_current {
            components.push(digest.as_bytes().to_vec());
        }
        components.push(b"lineage".to_vec());
        for digest in &self.allowed_lineage {
            components.push(digest.as_bytes().to_vec());
        }
        hash_components(
            &deobfuscate_seeded(
                CERTIFICATE_BINDING_LABEL_OBFUSCATED,
                CERTIFICATE_BINDING_LABEL_SEED,
            ),
            components.iter().map(Vec::as_slice),
        )
    }

    #[must_use]
    pub fn verify(&self, observation: &CertificateObservation) -> CertificateCheck {
        let current_match = !self.allowed_current.is_disjoint(&observation.current);
        let lineage_match = !self.allowed_current.is_disjoint(&observation.lineage)
            || !self.allowed_lineage.is_disjoint(&observation.current)
            || !self.allowed_lineage.is_disjoint(&observation.lineage);

        let matched = match self.policy {
            CertificatePolicy::ExactCurrent => current_match,
            CertificatePolicy::CurrentOrLineage => current_match || lineage_match,
        };

        CertificateCheck {
            matched,
            expected_fingerprint: self.fingerprint(),
            observed_fingerprint: observation.fingerprint(),
            reason: if matched {
                "signer certificate matches configured binding".into()
            } else {
                "observed signer/lineage does not match configured binding".into()
            },
        }
    }
}

impl CertificateObservation {
    pub fn new(
        current: impl IntoIterator<Item = Sha256Digest>,
        lineage: impl IntoIterator<Item = Sha256Digest>,
    ) -> Result<Self> {
        let current = current.into_iter().collect::<BTreeSet<_>>();
        let lineage = lineage.into_iter().collect::<BTreeSet<_>>();
        if current.is_empty() {
            return Err(IntegrityError::InvalidCertificateBinding(
                "observed current signer set must not be empty".into(),
            ));
        }
        Ok(Self { current, lineage })
    }

    #[must_use]
    pub fn fingerprint(&self) -> Sha256Digest {
        let mut components = Vec::<Vec<u8>>::new();
        for digest in &self.current {
            components.push(digest.as_bytes().to_vec());
        }
        components.push(b"lineage".to_vec());
        for digest in &self.lineage {
            components.push(digest.as_bytes().to_vec());
        }
        hash_components(
            &deobfuscate_seeded(
                CERTIFICATE_OBSERVATION_LABEL_OBFUSCATED,
                CERTIFICATE_OBSERVATION_LABEL_SEED,
            ),
            components.iter().map(Vec::as_slice),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageBinding {
    pub application_id: String,
    pub version_code: u64,
    pub split_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageObservation {
    pub application_id: String,
    pub version_code: u64,
    pub split_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageCheck {
    pub matched: bool,
    pub expected_fingerprint: Sha256Digest,
    pub observed_fingerprint: Sha256Digest,
    pub reason: String,
}

impl PackageBinding {
    pub fn new(
        application_id: impl Into<String>,
        version_code: u64,
        split_name: Option<String>,
    ) -> Result<Self> {
        let binding = Self {
            application_id: application_id.into(),
            version_code,
            split_name,
        };
        validate_package_components(&binding.application_id, binding.split_name.as_deref())?;
        Ok(binding)
    }

    #[must_use]
    pub fn fingerprint(&self) -> Sha256Digest {
        package_fingerprint(
            &self.application_id,
            self.version_code,
            self.split_name.as_deref(),
        )
    }

    #[must_use]
    pub fn verify(&self, observed: &PackageObservation) -> PackageCheck {
        let matched = self.application_id == observed.application_id
            && self.version_code == observed.version_code
            && self.split_name == observed.split_name;
        PackageCheck {
            matched,
            expected_fingerprint: self.fingerprint(),
            observed_fingerprint: observed.fingerprint(),
            reason: if matched {
                "package identity matches protected build".into()
            } else {
                "package name/version/split identity differs from protected build".into()
            },
        }
    }
}

impl PackageObservation {
    pub fn new(
        application_id: impl Into<String>,
        version_code: u64,
        split_name: Option<String>,
    ) -> Result<Self> {
        let observation = Self {
            application_id: application_id.into(),
            version_code,
            split_name,
        };
        validate_package_components(
            &observation.application_id,
            observation.split_name.as_deref(),
        )?;
        Ok(observation)
    }

    #[must_use]
    pub fn fingerprint(&self) -> Sha256Digest {
        package_fingerprint(
            &self.application_id,
            self.version_code,
            self.split_name.as_deref(),
        )
    }
}

fn validate_package_components(application_id: &str, split_name: Option<&str>) -> Result<()> {
    if application_id.trim().is_empty()
        || application_id.as_bytes().contains(&0)
        || application_id.starts_with('.')
        || application_id.ends_with('.')
        || application_id.contains("..")
    {
        return Err(IntegrityError::InvalidPackageIdentity(
            "application_id is empty or malformed".into(),
        ));
    }
    if let Some(split) = split_name {
        if split.is_empty() || split.as_bytes().contains(&0) {
            return Err(IntegrityError::InvalidPackageIdentity(
                "split_name must be non-empty and contain no NUL".into(),
            ));
        }
    }
    Ok(())
}

fn package_fingerprint(
    application_id: &str,
    version_code: u64,
    split_name: Option<&str>,
) -> Sha256Digest {
    let version = version_code.to_le_bytes();
    hash_components(
        &deobfuscate_seeded(PACKAGE_BINDING_LABEL_OBFUSCATED, PACKAGE_BINDING_LABEL_SEED),
        [
            application_id.as_bytes(),
            version.as_slice(),
            split_name.unwrap_or("").as_bytes(),
        ],
    )
}

#[cfg(test)]
mod obfuscated_labels_tests {
    use super::*;
    use nexora_shield_crypto::deobfuscate_seeded;

    #[test]
    fn obfuscated_labels_decode_to_the_literals() {
        assert_eq!(
            deobfuscate_seeded(
                CERTIFICATE_BINDING_LABEL_OBFUSCATED,
                CERTIFICATE_BINDING_LABEL_SEED
            ),
            b"NexoraShield:D:certificate-binding:v1"
        );
        assert_eq!(
            deobfuscate_seeded(
                CERTIFICATE_OBSERVATION_LABEL_OBFUSCATED,
                CERTIFICATE_OBSERVATION_LABEL_SEED
            ),
            b"NexoraShield:D:certificate-observation:v1"
        );
        assert_eq!(
            deobfuscate_seeded(PACKAGE_BINDING_LABEL_OBFUSCATED, PACKAGE_BINDING_LABEL_SEED),
            b"NexoraShield:D:package-binding:v1"
        );
    }
}
