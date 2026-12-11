use crate::constant_pool::ConstantPool;
use crate::ir::VmException;
use crate::value::VmValue;

pub trait VmHost {
    fn load_field(
        &mut self,
        object: Option<&VmValue>,
        field: u32,
        constants: &ConstantPool,
    ) -> std::result::Result<VmValue, VmException>;

    fn store_field(
        &mut self,
        object: Option<&VmValue>,
        field: u32,
        value: &VmValue,
        constants: &ConstantPool,
    ) -> std::result::Result<(), VmException>;

    fn call(
        &mut self,
        method: u32,
        args: &[VmValue],
        constants: &ConstantPool,
    ) -> std::result::Result<VmValue, VmException>;

    fn exception_type(&self, _value: &VmValue, _constants: &ConstantPool) -> Option<String> {
        None
    }

    fn create_exception(&mut self, type_name: &str, _constants: &ConstantPool) -> VmException {
        VmException {
            type_name: Some(type_name.to_owned()),
            value: VmValue::Null,
        }
    }

    fn exception_matches(
        &self,
        expected: &str,
        actual: Option<&str>,
        _constants: &ConstantPool,
    ) -> bool {
        actual == Some(expected)
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct NullHost;

impl VmHost for NullHost {
    fn load_field(
        &mut self,
        _object: Option<&VmValue>,
        _field: u32,
        _constants: &ConstantPool,
    ) -> std::result::Result<VmValue, VmException> {
        Err(host_exception())
    }

    fn store_field(
        &mut self,
        _object: Option<&VmValue>,
        _field: u32,
        _value: &VmValue,
        _constants: &ConstantPool,
    ) -> std::result::Result<(), VmException> {
        Err(host_exception())
    }

    fn call(
        &mut self,
        _method: u32,
        _args: &[VmValue],
        _constants: &ConstantPool,
    ) -> std::result::Result<VmValue, VmException> {
        Err(host_exception())
    }
}

/// `Ldev/nexora/shield/VmHostException;`, seeded-keystream-obfuscated
/// (round 11 Fase C tarea 2, re-keyed Fase A H5 — the same mechanism as
/// the class names in `shield-native::jni_onload`): this type name is
/// embedded in the runtime `.so` (the VM compares it in
/// `exception_matches`), and the package name must not appear in the
/// library. Decoded only at the call site, below. (shield-vm does not
/// depend on shield-crypto, so the tiny keystream is duplicated here
/// instead of imported — it must match `keystream_byte` in
/// `shield-crypto::obfuscated` byte for byte; the decode below is
/// pinned by `host_exception_decodes_to_the_literal`.)
const VM_HOST_EXCEPTION_OBFUSCATED: &[u8] = &[
    0xd9, 0x25, 0x64, 0x2c, 0x03, 0x2a, 0xc1, 0xde, 0xe3, 0x5e, 0xd4, 0x11, 0x90, 0x08, 0x4e, 0x71,
    0x04, 0x0b, 0x53, 0x8e, 0x56, 0x4e, 0xaa, 0xc7, 0x05, 0x20, 0x88, 0x12, 0x4d, 0x5a, 0xf4, 0xa1,
    0x15, 0xa2, 0x6c,
];
const VM_HOST_EXCEPTION_SEED: u64 = 0x5eed_0000_0000_0012;

/// One SplitMix64 keystream byte — byte-for-byte the function in
/// `shield-crypto::obfuscated` (see there for the rationale).
fn keystream_byte(seed: u64, index: usize) -> u8 {
    let mut z = seed.wrapping_add(
        (index as u64)
            .wrapping_add(1)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15),
    );
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    ((z ^ (z >> 31)) >> 56) as u8
}

fn host_exception() -> VmException {
    VmException {
        type_name: Some(
            VM_HOST_EXCEPTION_OBFUSCATED
                .iter()
                .enumerate()
                .map(|(index, byte)| {
                    char::from(byte ^ keystream_byte(VM_HOST_EXCEPTION_SEED, index))
                })
                .collect(),
        ),
        value: VmValue::Null,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_exception_decodes_to_the_literal() {
        // The duplicated keystream above must stay byte-identical to
        // `shield-crypto::obfuscated::keystream_byte` (Fase A H5):
        // if it drifts, the VM host exception type name decodes to
        // garbage and `exception_matches` never fires.
        assert_eq!(
            host_exception().type_name.as_deref(),
            Some("Ldev/nexora/shield/VmHostException;")
        );
        // And the stored form must not contain the literal or any
        // `nexora`/`shield` token in clear.
        for needle in [b"nexora".as_slice(), b"Nexora", b"shield", b"Shield"] {
            assert!(
                !VM_HOST_EXCEPTION_OBFUSCATED
                    .windows(needle.len())
                    .any(|w| w == needle),
                "stored host exception leaks {needle:?}"
            );
        }
    }
}
