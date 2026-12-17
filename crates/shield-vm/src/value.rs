use crate::error::{Result, VmError};
use serde::{Deserialize, Serialize};

/// A VM register value (V1 expanded).
///
/// `Bool`, `Long` and `Text` are first-class values: a `boolean` or
/// `long` method parameter/return and a `String` constant no longer
/// collapse into an opaque `Int`/`Const`. Objects and arrays stay
/// host-owned references (`Ref` handles minted by the `VmHost`, e.g.
/// `MemoryHost` or a future JNI host mapping handles to `jobject`
/// global references); the VM never dereferences a handle itself, so
/// identity, mutation aliasing and garbage collection remain the
/// host's contract, exactly like field access and calls.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum VmValue {
    Int(i32),
    Bool(bool),
    Long(i64),
    /// A `java.lang.String` value. Equality is by content: interned
    /// string constants compare equal, which matches ART for
    /// `const-string` identity; two distinct host-created `String`
    /// objects with equal content are indistinguishable here (the
    /// host must return `Ref` handles if it needs identity).
    Text(String),
    Ref(u64),
    Const(u16),
    Null,
    Void,
    Uninitialized,
}

impl VmValue {
    pub fn as_int(&self) -> Result<i32> {
        match self {
            Self::Int(value) => Ok(*value),
            // Dalvik stores boolean/byte/char/short in int registers;
            // a Bool reaching an int operation is its 0/1 form.
            Self::Bool(value) => Ok(i32::from(*value)),
            _ => Err(VmError::InvalidValueType("int")),
        }
    }

    pub fn as_bool(&self) -> Result<bool> {
        match self {
            Self::Bool(value) => Ok(*value),
            Self::Int(value) => Ok(*value != 0),
            _ => Err(VmError::InvalidValueType("boolean")),
        }
    }

    pub fn as_long(&self) -> Result<i64> {
        match self {
            Self::Long(value) => Ok(*value),
            _ => Err(VmError::InvalidValueType("long")),
        }
    }

    pub fn as_text(&self) -> Result<&str> {
        match self {
            Self::Text(value) => Ok(value),
            _ => Err(VmError::InvalidValueType("String")),
        }
    }

    /// Reference-like values: host objects/arrays, strings, type
    /// constants and `null`. Used by branch-on-zero and cast checks.
    #[must_use]
    pub const fn is_reference(&self) -> bool {
        matches!(
            self,
            Self::Ref(_) | Self::Text(_) | Self::Const(_) | Self::Null
        )
    }
}
