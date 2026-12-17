use crate::constant_pool::{ConstantPool, VmConstant};
use crate::ir::{ArrayKind, VmException};
use crate::value::VmValue;
use std::collections::BTreeMap;
use std::fmt;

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

    /// Allocate an object of the named type (`new-instance`).
    /// Default: fail closed. `type_name` is the DEX descriptor from
    /// the constant pool (e.g. `Ljava/lang/StringBuilder;`).
    fn new_instance(
        &mut self,
        _type_name: &str,
        _constants: &ConstantPool,
    ) -> std::result::Result<VmValue, VmException> {
        Err(host_exception())
    }

    /// Verify `value` is assignable to `type_name` (`check-cast`);
    /// `Null` always passes. Default: fail closed.
    fn check_cast(
        &mut self,
        _value: &VmValue,
        _type_name: &str,
        _constants: &ConstantPool,
    ) -> std::result::Result<(), VmException> {
        Err(host_exception())
    }

    /// `instance-of` test; `Null` is never an instance.
    /// Default: fail closed.
    fn instance_of(
        &mut self,
        _value: &VmValue,
        _type_name: &str,
        _constants: &ConstantPool,
    ) -> std::result::Result<bool, VmException> {
        Err(host_exception())
    }

    /// Allocate an array of `size` elements (`new-array`).
    /// Default: fail closed.
    fn new_array(
        &mut self,
        _type_name: &str,
        _size: i32,
        _constants: &ConstantPool,
    ) -> std::result::Result<VmValue, VmException> {
        Err(host_exception())
    }

    /// Allocate and fill an array (`filled-new-array`).
    /// Default: fail closed.
    fn filled_new_array(
        &mut self,
        _type_name: &str,
        _elements: &[VmValue],
        _constants: &ConstantPool,
    ) -> std::result::Result<VmValue, VmException> {
        Err(host_exception())
    }

    fn array_length(
        &mut self,
        _array: &VmValue,
        _constants: &ConstantPool,
    ) -> std::result::Result<i32, VmException> {
        Err(host_exception())
    }

    fn array_load(
        &mut self,
        _array: &VmValue,
        _index: i32,
        _kind: ArrayKind,
        _constants: &ConstantPool,
    ) -> std::result::Result<VmValue, VmException> {
        Err(host_exception())
    }

    fn array_store(
        &mut self,
        _array: &VmValue,
        _index: i32,
        _value: &VmValue,
        _kind: ArrayKind,
        _constants: &ConstantPool,
    ) -> std::result::Result<(), VmException> {
        Err(host_exception())
    }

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

/// Maximum elements a `MemoryHost` array may hold. Bounds allocation
/// so a hostile or corrupt program cannot exhaust memory through
/// `new-array`; exceeding it raises `OutOfMemoryError` as a VM
/// exception (dispatchable to handlers), never a panic.
pub const MAX_MEMORY_HOST_ARRAY: i32 = 1_000_000;

#[derive(Debug, Clone, PartialEq, Eq)]
enum HeapObject {
    Instance {
        type_name: String,
        fields: BTreeMap<u32, VmValue>,
    },
    Array {
        type_name: String,
        kind: ArrayKind,
        elements: Vec<VmValue>,
    },
}

type CallHandler = Box<dyn FnMut(&[VmValue]) -> std::result::Result<VmValue, VmException>>;

/// Reference in-memory `VmHost`: a small heap for objects and arrays,
/// static/instance fields keyed by DEX field index, and registered
/// call handlers keyed by DEX method index.
///
/// This makes the expanded V1 surface (boolean/long/String values,
/// arrays, objects, calls, fields, handlers) executable and testable
/// without Android. It is **not** the Android runtime: a JNI host
/// would map `Ref` handles to `jobject` global references and
/// dispatch calls/fields through JNI with real class resolution.
/// Assignability here is exact-type plus explicitly registered
/// supertypes (`register_supertype`) and the universal
/// `Ljava/lang/Object;`; array types are also assignable to
/// `Cloneable`/`Serializable`, and `Text` to `String`/`CharSequence`.
#[derive(Default)]
pub struct MemoryHost {
    heap: BTreeMap<u64, HeapObject>,
    next_ref: u64,
    statics: BTreeMap<u32, VmValue>,
    supertypes: BTreeMap<String, String>,
    calls: BTreeMap<u32, CallHandler>,
}

impl fmt::Debug for MemoryHost {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MemoryHost")
            .field("heap_objects", &self.heap.len())
            .field("statics", &self.statics.len())
            .field("registered_calls", &self.calls.len())
            .finish_non_exhaustive()
    }
}

impl MemoryHost {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a call handler for a DEX method index.
    pub fn register_call(
        &mut self,
        method: u32,
        handler: impl FnMut(&[VmValue]) -> std::result::Result<VmValue, VmException> + 'static,
    ) {
        self.calls.insert(method, Box::new(handler));
    }

    /// Declare `parent` as the direct supertype of `child` for
    /// `check-cast` / `instance-of` / handler matching.
    pub fn register_supertype(&mut self, child: &str, parent: &str) {
        self.supertypes.insert(child.to_owned(), parent.to_owned());
    }

    pub fn set_static(&mut self, field: u32, value: VmValue) {
        self.statics.insert(field, value);
    }

    #[must_use]
    pub fn static_value(&self, field: u32) -> Option<&VmValue> {
        self.statics.get(&field)
    }

    /// Allocate an instance directly (test/host setup).
    pub fn allocate_instance(&mut self, type_name: &str) -> VmValue {
        self.alloc(HeapObject::Instance {
            type_name: type_name.to_owned(),
            fields: BTreeMap::new(),
        })
    }

    /// Snapshot of an array's elements, if `value` is a heap array.
    #[must_use]
    pub fn array_elements(&self, value: &VmValue) -> Option<Vec<VmValue>> {
        match self.object(value)? {
            HeapObject::Array { elements, .. } => Some(elements.clone()),
            HeapObject::Instance { .. } => None,
        }
    }

    /// Type descriptor of a heap object/array or `Text` value.
    #[must_use]
    pub fn object_type(&self, value: &VmValue) -> Option<String> {
        match value {
            VmValue::Text(_) => Some("Ljava/lang/String;".to_owned()),
            _ => match self.object(value)? {
                HeapObject::Instance { type_name, .. } | HeapObject::Array { type_name, .. } => {
                    Some(type_name.clone())
                }
            },
        }
    }

    fn alloc(&mut self, object: HeapObject) -> VmValue {
        self.next_ref = self.next_ref.saturating_add(1).max(1);
        let handle = self.next_ref;
        self.heap.insert(handle, object);
        VmValue::Ref(handle)
    }

    fn object(&self, value: &VmValue) -> Option<&HeapObject> {
        match value {
            VmValue::Ref(handle) => self.heap.get(handle),
            _ => None,
        }
    }

    fn is_assignable(&self, actual: &str, expected: &str) -> bool {
        if actual == expected || expected == "Ljava/lang/Object;" {
            return true;
        }
        if actual.starts_with('[')
            && matches!(expected, "Ljava/lang/Cloneable;" | "Ljava/io/Serializable;")
        {
            return true;
        }
        if actual == "Ljava/lang/String;"
            && matches!(
                expected,
                "Ljava/lang/CharSequence;" | "Ljava/lang/Comparable;" | "Ljava/io/Serializable;"
            )
        {
            return true;
        }
        let mut current = actual;
        // Bounded walk: a cyclic supertype table cannot hang the VM.
        for _ in 0..256 {
            match self.supertypes.get(current) {
                Some(parent) if parent == expected => return true,
                Some(parent) => current = parent,
                None => return false,
            }
        }
        false
    }

    fn array_mut(
        &mut self,
        array: &VmValue,
    ) -> std::result::Result<&mut Vec<VmValue>, VmException> {
        match array {
            VmValue::Null => Err(java_exception("Ljava/lang/NullPointerException;")),
            VmValue::Ref(handle) => match self.heap.get_mut(handle) {
                Some(HeapObject::Array { elements, .. }) => Ok(elements),
                _ => Err(host_exception()),
            },
            _ => Err(host_exception()),
        }
    }
}

fn java_exception(type_name: &str) -> VmException {
    VmException {
        type_name: Some(type_name.to_owned()),
        value: VmValue::Null,
    }
}

/// Element kind/default for an array descriptor like `[J` or
/// `[Ljava/lang/String;`.
fn array_kind(type_name: &str) -> ArrayKind {
    match type_name.as_bytes().get(1) {
        Some(b'J') => ArrayKind::Long,
        Some(b'Z') => ArrayKind::Bool,
        Some(b'B') => ArrayKind::Byte,
        Some(b'C') => ArrayKind::Char,
        Some(b'S') => ArrayKind::Short,
        Some(b'I') => ArrayKind::Int,
        _ => ArrayKind::Object,
    }
}

fn array_default(kind: ArrayKind) -> VmValue {
    match kind {
        ArrayKind::Long => VmValue::Long(0),
        ArrayKind::Bool => VmValue::Bool(false),
        ArrayKind::Object => VmValue::Null,
        _ => VmValue::Int(0),
    }
}

/// Coerce a value being stored into an array of `kind`, mirroring
/// Dalvik's int-register storage for boolean/byte/char/short.
/// Dalvik truncates byte/char/short stores; the casts are the semantics.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn coerce_element(kind: ArrayKind, value: &VmValue) -> std::result::Result<VmValue, VmException> {
    Ok(match (kind, value) {
        (ArrayKind::Bool, VmValue::Bool(_))
        | (ArrayKind::Long, VmValue::Long(_))
        | (ArrayKind::Int, VmValue::Int(_)) => value.clone(),
        (ArrayKind::Bool, VmValue::Int(v)) => VmValue::Bool(*v != 0),
        (ArrayKind::Object, v) if v.is_reference() => value.clone(),
        (ArrayKind::Byte, VmValue::Int(v)) => VmValue::Int(i32::from(*v as i8)),
        (ArrayKind::Char, VmValue::Int(v)) => VmValue::Int(i32::from(*v as u16)),
        (ArrayKind::Short, VmValue::Int(v)) => VmValue::Int(i32::from(*v as i16)),
        (ArrayKind::Int, VmValue::Bool(v)) => VmValue::Int(i32::from(*v)),
        _ => return Err(host_exception()),
    })
}

impl VmHost for MemoryHost {
    fn load_field(
        &mut self,
        object: Option<&VmValue>,
        field: u32,
        _constants: &ConstantPool,
    ) -> std::result::Result<VmValue, VmException> {
        match object {
            None => Ok(self.statics.get(&field).cloned().unwrap_or(VmValue::Null)),
            Some(VmValue::Null) => Err(java_exception("Ljava/lang/NullPointerException;")),
            Some(value) => match self.object(value) {
                Some(HeapObject::Instance { fields, .. }) => {
                    Ok(fields.get(&field).cloned().unwrap_or(VmValue::Null))
                }
                _ => Err(host_exception()),
            },
        }
    }

    fn store_field(
        &mut self,
        object: Option<&VmValue>,
        field: u32,
        value: &VmValue,
        _constants: &ConstantPool,
    ) -> std::result::Result<(), VmException> {
        match object {
            None => {
                self.statics.insert(field, value.clone());
                Ok(())
            }
            Some(VmValue::Null) => Err(java_exception("Ljava/lang/NullPointerException;")),
            Some(VmValue::Ref(handle)) => match self.heap.get_mut(handle) {
                Some(HeapObject::Instance { fields, .. }) => {
                    fields.insert(field, value.clone());
                    Ok(())
                }
                _ => Err(host_exception()),
            },
            Some(_) => Err(host_exception()),
        }
    }

    fn call(
        &mut self,
        method: u32,
        args: &[VmValue],
        _constants: &ConstantPool,
    ) -> std::result::Result<VmValue, VmException> {
        match self.calls.get_mut(&method) {
            Some(handler) => handler(args),
            None => Err(host_exception()),
        }
    }

    fn new_instance(
        &mut self,
        type_name: &str,
        _constants: &ConstantPool,
    ) -> std::result::Result<VmValue, VmException> {
        if type_name.starts_with('[') || !type_name.starts_with('L') {
            return Err(host_exception());
        }
        Ok(self.allocate_instance(type_name))
    }

    fn check_cast(
        &mut self,
        value: &VmValue,
        type_name: &str,
        constants: &ConstantPool,
    ) -> std::result::Result<(), VmException> {
        if matches!(value, VmValue::Null) {
            return Ok(());
        }
        if self.instance_of(value, type_name, constants)? {
            Ok(())
        } else {
            Err(java_exception("Ljava/lang/ClassCastException;"))
        }
    }

    fn instance_of(
        &mut self,
        value: &VmValue,
        type_name: &str,
        _constants: &ConstantPool,
    ) -> std::result::Result<bool, VmException> {
        if matches!(value, VmValue::Null) {
            return Ok(false);
        }
        match self.object_type(value) {
            Some(actual) => Ok(self.is_assignable(&actual, type_name)),
            // A primitive in a reference test is a malformed program,
            // not a `false`: fail closed.
            None => Err(host_exception()),
        }
    }

    fn new_array(
        &mut self,
        type_name: &str,
        size: i32,
        _constants: &ConstantPool,
    ) -> std::result::Result<VmValue, VmException> {
        if size < 0 {
            return Err(java_exception("Ljava/lang/NegativeArraySizeException;"));
        }
        if size > MAX_MEMORY_HOST_ARRAY {
            return Err(java_exception("Ljava/lang/OutOfMemoryError;"));
        }
        let kind = array_kind(type_name);
        let elements = vec![array_default(kind); usize::try_from(size).unwrap_or(0)];
        Ok(self.alloc(HeapObject::Array {
            type_name: type_name.to_owned(),
            kind,
            elements,
        }))
    }

    fn filled_new_array(
        &mut self,
        type_name: &str,
        elements: &[VmValue],
        _constants: &ConstantPool,
    ) -> std::result::Result<VmValue, VmException> {
        let kind = array_kind(type_name);
        let mut coerced = Vec::with_capacity(elements.len());
        for element in elements {
            coerced.push(coerce_element(kind, element)?);
        }
        Ok(self.alloc(HeapObject::Array {
            type_name: type_name.to_owned(),
            kind,
            elements: coerced,
        }))
    }

    fn array_length(
        &mut self,
        array: &VmValue,
        _constants: &ConstantPool,
    ) -> std::result::Result<i32, VmException> {
        match array {
            VmValue::Null => Err(java_exception("Ljava/lang/NullPointerException;")),
            _ => match self.object(array) {
                Some(HeapObject::Array { elements, .. }) => {
                    Ok(i32::try_from(elements.len()).unwrap_or(i32::MAX))
                }
                _ => Err(host_exception()),
            },
        }
    }

    fn array_load(
        &mut self,
        array: &VmValue,
        index: i32,
        _kind: ArrayKind,
        _constants: &ConstantPool,
    ) -> std::result::Result<VmValue, VmException> {
        if matches!(array, VmValue::Null) {
            return Err(java_exception("Ljava/lang/NullPointerException;"));
        }
        match self.object(array) {
            Some(HeapObject::Array { elements, .. }) => usize::try_from(index)
                .ok()
                .and_then(|index| elements.get(index).cloned())
                .ok_or_else(|| java_exception("Ljava/lang/ArrayIndexOutOfBoundsException;")),
            _ => Err(host_exception()),
        }
    }

    fn array_store(
        &mut self,
        array: &VmValue,
        index: i32,
        value: &VmValue,
        kind: ArrayKind,
        _constants: &ConstantPool,
    ) -> std::result::Result<(), VmException> {
        let coerced = coerce_element(kind, value)?;
        let elements = self.array_mut(array)?;
        let slot = usize::try_from(index)
            .ok()
            .and_then(|index| elements.get_mut(index))
            .ok_or_else(|| java_exception("Ljava/lang/ArrayIndexOutOfBoundsException;"))?;
        *slot = coerced;
        Ok(())
    }

    fn exception_type(&self, value: &VmValue, _constants: &ConstantPool) -> Option<String> {
        self.object_type(value)
    }

    fn create_exception(&mut self, type_name: &str, _constants: &ConstantPool) -> VmException {
        // Materialize the exception object so a handler's
        // `move-exception` register receives a real reference whose
        // type `exception_type` can report on rethrow.
        let value = self.allocate_instance(type_name);
        VmException {
            type_name: Some(type_name.to_owned()),
            value,
        }
    }

    fn exception_matches(
        &self,
        expected: &str,
        actual: Option<&str>,
        _constants: &ConstantPool,
    ) -> bool {
        actual.is_some_and(|actual| self.is_assignable(actual, expected))
    }
}

/// Resolve a `type_const` pool index to its descriptor for host
/// dispatch. A non-`Type` constant is a malformed program.
pub(crate) fn type_descriptor(
    constants: &ConstantPool,
    type_const: u16,
) -> std::result::Result<&str, VmException> {
    match constants.get(type_const) {
        Ok(VmConstant::Type(name)) => Ok(name),
        _ => Err(host_exception()),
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
