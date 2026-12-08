//! Honest string obfuscation for DEX string literals (option B).
//!
//! Option B forbids any key material in the protected app or in Shield's
//! output. A string that is *encrypted* with a key would need that key (or a
//! derivation of it) at runtime, which option B does not allow. This module
//! therefore does **not** encrypt strings: it *encodes* them.
//!
//! Encoding scheme (public, reversible by anyone reading the DEX):
//!
//! * Literals of 4..=128 UTF-16 code units are eligible (Phase F
//!   task 3; the cap is measured — see `MAX_OBFUSCATED_STRING_LEN`).
//!   Each UTF-16 unit `c` becomes `c ^ k`, where `k` is a single
//!   byte in `1..=127` derived deterministically from the string
//!   index and the build seed. XORing only the low 7 bits keeps the
//!   encoded value a valid string of exactly the same UTF-16 length:
//!   bits 7..15 of every unit are unchanged, so a BMP unit can never
//!   enter the surrogate range `0xD800..=0xDFFF` (whose bits 11..15
//!   it does not share), and a surrogate pair stays a pair (high vs
//!   low surrogates differ at bit 10, also unchanged). The encoded
//!   units are additionally required to be non-zero and to form a
//!   valid `String` (`String::from_utf16` re-checks pairing), and
//!   the result must differ from the original and from every
//!   existing string value. Non-ASCII literals are therefore safe
//!   to encode; their MUTF-8 byte length may change, so the encoded
//!   value is written through the emitter's rename path (any
//!   length, index-stable), not the fixed-width patcher.
//! * The `k` byte is emitted as a `const/16` literal next to the decoding
//!   instructions (see `flow.rs`). It is visible in the output DEX by
//!   design: it is an obfuscation parameter, not a secret. Anyone who reads
//!   the code can undo the encoding. What the encoding defeats is naive
//!   extraction (`strings` on the DEX, or a plain byte scan for the
//!   plaintext), not a determined analyst.
//! * The plaintext literal is removed from the string table (replaced by the
//!   encoded form) *and* every `const-string` site that loaded it is
//!   rewritten to build the decoded value at runtime from immediates. A
//!   literal is only encoded when **every** site that can observe it is
//!   rewritten; otherwise it is left untouched and reported as skipped.
//!
//! A string is never encoded when it can be observed outside the rewritten
//! code: type descriptors, method/field names, proto shorties, source file
//! names, annotation values, static values and debug-info parameter names
//! are all collected first. Annotation/static-value/debug-info references
//! are walked conservatively; any malformed structure disables string
//! encoding for the whole DEX (fail closed) instead of risking a broken
//! annotation or a stale debug name.

use crate::error::{DexError, Result};
use crate::model::{DexFile, ReferenceKind};
use std::collections::{BTreeMap, BTreeSet};

/// Maximum literal length accepted for inline decoding, in UTF-16
/// code units. Longer literals stay plaintext and are reported as
/// skipped. Measured on the Phase F task 3 targets (eligible-shape
/// literals: literal-only, not referenced outside code, every
/// loading method structurally rewritable): cap 32 covered 75.4%
/// (VPN) / 71.2% (Player), cap 64 covered 90.5% / 86.4%, cap 128
/// covered 95.3% / 90.3%, and cap 256 added only +0.9/+0.6 points —
/// so 128 is the measured knee. Each unit costs 8 code units of
/// inline decode (`flow.rs`), and the 32,767 code-unit method cap
/// still applies on top.
pub const MAX_OBFUSCATED_STRING_LEN: usize = 128;
/// Minimum literal length, in UTF-16 code units. Shorter literals
/// are not worth the code growth and would make the
/// plaintext-absence check unreliable.
pub const MIN_OBFUSCATED_STRING_LEN: usize = 4;

/// Why one literal was left as plaintext by the encoder itself
/// (length bounds or no safe key). Recorded verbatim in the plan's
/// `skipped` map so evidence can count skip reasons per category.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncodeSkip {
    /// Fewer than [`MIN_OBFUSCATED_STRING_LEN`] UTF-16 units.
    TooShort,
    /// More than [`MAX_OBFUSCATED_STRING_LEN`] UTF-16 units.
    TooLong,
    /// No key byte in 1..=127 keeps every encoded unit non-zero,
    /// the result a valid string distinct from the original and
    /// from every existing value.
    NoSafeKey,
}

impl EncodeSkip {
    /// Stable machine-readable skip reason for evidence.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::TooShort => "literal shorter than 4 UTF-16 units",
            Self::TooLong => "literal longer than 128 UTF-16 units (inline-decode cap)",
            Self::NoSafeKey => "no safe encoding key byte exists",
        }
    }
}

/// One encoded literal: the value written into the string table and the
/// single public byte the runtime decoder XORs with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedString {
    pub key: u8,
    pub encoded: String,
}

/// The outcome of string planning for one DEX unit.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StringObfuscationPlan {
    /// String index -> encoding. Only entries listed here may be decoded.
    pub encodings: BTreeMap<u32, EncodedString>,
    /// String index -> reason it was left as plaintext.
    pub skipped: BTreeMap<u32, String>,
    /// False when the DEX cannot prove that encoding is safe (for example a
    /// malformed annotation directory). Then `encodings` is empty.
    pub available: bool,
    /// Set when `available` is false.
    pub disabled_reason: Option<String>,
}

impl StringObfuscationPlan {
    /// Build the plan for one DEX unit.
    ///
    /// `rewritable_methods` is the set of method indices whose code the flow
    /// pass will actually rewrite. A literal is only encoded when every
    /// `const-string` site that loads it lives in one of those methods.
    /// `excluded` holds string indices reserved by another layer (for
    /// example asset filenames, which are renamed instead of encoded).
    #[must_use]
    pub fn build(
        dex: &DexFile,
        rewritable_methods: &BTreeSet<u32>,
        excluded: &BTreeSet<u32>,
        seed: u64,
    ) -> Self {
        let mut plan = Self {
            available: true,
            ..Self::default()
        };
        // Decoding needs the char-array type and the String(char[]) ctor to
        // already exist in the DEX. Without them there is no honest way to
        // rebuild the value at runtime.
        if crate::flow::decode_prerequisites(dex).is_none() {
            plan.available = false;
            plan.disabled_reason = Some(
                "DEX does not reference [C / String.<init>([C)V; no inline decoder is available"
                    .into(),
            );
            return plan;
        }
        let non_code_refs = match collect_non_code_string_refs(dex) {
            Ok(refs) => refs,
            Err(error) => {
                plan.available = false;
                plan.disabled_reason = Some(format!(
                    "annotation/static-value/debug-info scan failed, string encoding disabled: {error}"
                ));
                return plan;
            }
        };
        let existing_values: BTreeSet<&str> = dex
            .strings
            .iter()
            .map(|string| string.value.as_str())
            .collect();
        let sites = const_string_sites(dex);
        for (string_idx, methods) in &sites {
            let Some(value) = dex.string(*string_idx) else {
                continue;
            };
            if excluded.contains(string_idx) {
                plan.skipped.insert(
                    *string_idx,
                    "reserved by another transform layer (asset filename)".into(),
                );
                continue;
            }
            if non_code_refs.contains(string_idx) {
                plan.skipped.insert(
                    *string_idx,
                    "referenced outside executable code (annotation/static value/debug info)"
                        .into(),
                );
                continue;
            }
            if !is_literal_only_string(dex, *string_idx, &non_code_refs) {
                plan.skipped.insert(
                    *string_idx,
                    "string is also a type/method/field name or other non-literal".into(),
                );
                continue;
            }
            if methods
                .iter()
                .any(|method| !rewritable_methods.contains(method))
            {
                plan.skipped.insert(
                    *string_idx,
                    "loaded by a method that will not be rewritten".into(),
                );
                continue;
            }
            match encode_literal(value, *string_idx, seed, &existing_values) {
                Ok(encoded) => {
                    plan.encodings.insert(*string_idx, encoded);
                }
                Err(skip) => {
                    plan.skipped.insert(*string_idx, skip.reason().into());
                }
            }
        }
        plan
    }

    /// String indices whose `const-string` sites the flow pass must expand.
    #[must_use]
    pub fn encoded_indices(&self) -> BTreeSet<u32> {
        self.encodings.keys().copied().collect()
    }
}

/// Map every string index loaded by `const-string`/`const-string/jumbo` to
/// the set of methods (by method index) that load it.
#[must_use]
pub fn const_string_sites(dex: &DexFile) -> BTreeMap<u32, BTreeSet<u32>> {
    let mut sites: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();
    for data in dex.class_data.values() {
        for encoded in data.methods() {
            let Some(code) = dex.code_items.get(&encoded.code_off) else {
                continue;
            };
            for instruction in &code.instructions {
                if !matches!(instruction.opcode, 0x1a | 0x1b) {
                    continue;
                }
                let Some((ReferenceKind::String, string_idx)) = instruction.reference else {
                    continue;
                };
                sites
                    .entry(string_idx)
                    .or_default()
                    .insert(encoded.method_idx);
            }
        }
    }
    sites
}

/// True when a string index is used only as a `const-string` literal: it is
/// not a type descriptor, proto shorty, field/method name, source file name,
/// or any annotation/static-value/debug-info reference.
#[must_use]
pub fn is_literal_only_string(
    dex: &DexFile,
    string_idx: u32,
    non_code_refs: &BTreeSet<u32>,
) -> bool {
    if non_code_refs.contains(&string_idx) {
        return false;
    }
    if dex
        .types
        .iter()
        .any(|type_id| type_id.descriptor_idx == string_idx)
        || dex
            .protos
            .iter()
            .any(|proto| proto.shorty_idx == string_idx)
        || dex.fields.iter().any(|field| field.name_idx == string_idx)
        || dex
            .methods
            .iter()
            .any(|method| method.name_idx == string_idx)
        || dex
            .classes
            .iter()
            .any(|class| class.source_file_idx == string_idx)
    {
        return false;
    }
    true
}

/// Encode one literal with a public per-string XOR byte over its
/// UTF-16 units (see the module header for why this is MUTF-8-safe
/// for non-ASCII values too).
///
/// Returns the precise skip reason when the literal is outside the
/// 4..=128 UTF-16-unit bounds or no key byte in 1..=127 works.
fn encode_literal(
    value: &str,
    string_idx: u32,
    seed: u64,
    existing_values: &BTreeSet<&str>,
) -> std::result::Result<EncodedString, EncodeSkip> {
    let units: Vec<u16> = value.encode_utf16().collect();
    if units.len() < MIN_OBFUSCATED_STRING_LEN {
        return Err(EncodeSkip::TooShort);
    }
    if units.len() > MAX_OBFUSCATED_STRING_LEN {
        return Err(EncodeSkip::TooLong);
    }
    // Deterministic starting key from the string index and the build
    // seed, folded into the documented 1..=127 range (only the low
    // 7 bits flip — see the module header proof).
    let derived =
        (0x5a_u64 ^ u64::from(string_idx).wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ seed) as u16;
    let mut key = (derived % 127 + 1) as u8;
    for _ in 0..127 {
        let key16 = u16::from(key);
        let encoded_units: Vec<u16> = units.iter().map(|unit| unit ^ key16).collect();
        // Encoded units must never be NUL, and the result must be a
        // valid string (surrogate pairing re-checked here, fail
        // closed) distinct from the original and from every
        // existing value.
        if encoded_units.iter().all(|unit| *unit != 0) {
            if let Ok(encoded_string) = String::from_utf16(&encoded_units) {
                if encoded_string != value && !existing_values.contains(encoded_string.as_str()) {
                    return Ok(EncodedString {
                        key,
                        encoded: encoded_string,
                    });
                }
            }
        }
        key = if key >= 127 { 1 } else { key + 1 };
    }
    Err(EncodeSkip::NoSafeKey)
}

/// String indices referenced outside executable code: annotations, static
/// values and debug-info parameter names. Any malformed structure is an
/// error, so the caller can disable string encoding fail-closed.
pub fn non_code_string_refs(dex: &DexFile) -> Result<BTreeSet<u32>> {
    collect_non_code_string_refs(dex)
}

/// Annotation type descriptors attached to each class definition, keyed
/// by class index: the class-level annotations plus every annotation on
/// its fields, methods and method parameters. A malformed annotation
/// directory is an error, so the caller can record the detector as
/// unavailable instead of trusting a partial scan.
///
/// Phase F task 1: the serialization detector (`serialization.rs`)
/// reads this — a class carrying `@Entity`, `@SerializedName` or
/// `@Json` on any member is a wire-format class whose names must not
/// be renamed, even when the annotation sits on a field rather than
/// on the class itself.
pub(crate) fn annotation_types_by_class(dex: &DexFile) -> Result<BTreeMap<u32, BTreeSet<String>>> {
    let mut out: BTreeMap<u32, BTreeSet<String>> = BTreeMap::new();
    for class in &dex.classes {
        if class.annotations_off == 0 {
            continue;
        }
        let mut types = BTreeSet::new();
        AnnotationWalker::new(dex).walk_directory_types(class.annotations_off, &mut types)?;
        if !types.is_empty() {
            out.insert(class.class_idx, types);
        }
    }
    Ok(out)
}

/// String indices referenced outside executable code: annotations, static
/// values and debug-info parameter names. Any malformed structure is an
/// error, so the caller can disable string encoding fail-closed.
fn collect_non_code_string_refs(dex: &DexFile) -> Result<BTreeSet<u32>> {
    let mut refs = BTreeSet::new();
    let mut walker = AnnotationWalker::new(dex);
    for class in &dex.classes {
        if class.annotations_off != 0 {
            walker.walk_directory(class.annotations_off, &mut refs)?;
        }
        if class.static_values_off != 0 {
            walker.walk_encoded_array(class.static_values_off, &mut refs)?;
        }
    }
    for code in dex.code_items.values() {
        if code.debug_info_off != 0 {
            collect_debug_info_params(dex, code.debug_info_off, &mut refs)?;
        }
    }
    Ok(refs)
}

fn collect_debug_info_params(dex: &DexFile, offset: u32, refs: &mut BTreeSet<u32>) -> Result<()> {
    let mut cursor = offset as usize;
    let (_, next) = read_uleb(dex, cursor)?;
    cursor = next;
    let (param_count, next) = read_uleb(dex, cursor)?;
    cursor = next;
    for _ in 0..param_count {
        let (value, next) = read_uleb(dex, cursor)?;
        cursor = next;
        // Debug-info parameter names are stored as string index + 1; 0 means
        // "no name".
        if value > 0 {
            refs.insert(value - 1);
        }
    }
    Ok(())
}

struct AnnotationWalker<'a> {
    dex: &'a DexFile,
    steps: usize,
}

impl<'a> AnnotationWalker<'a> {
    const MAX_STEPS: usize = 1_000_000;

    fn new(dex: &'a DexFile) -> Self {
        Self { dex, steps: 0 }
    }

    fn tick(&mut self) -> Result<()> {
        self.steps = self
            .steps
            .checked_add(1)
            .ok_or_else(|| DexError::InvalidOffset {
                context: "annotation walk overflow".into(),
                offset: u32::MAX,
            })?;
        if self.steps > Self::MAX_STEPS {
            return Err(DexError::InvalidOffset {
                context: "annotation walk exceeds bounded step budget".into(),
                offset: u32::MAX,
            });
        }
        Ok(())
    }

    fn walk_directory_types(&mut self, offset: u32, types: &mut BTreeSet<String>) -> Result<()> {
        let mut cursor = offset as usize;
        let class_annotations = read_u32_at(self.dex, cursor)?;
        cursor += 4;
        if class_annotations != 0 {
            self.walk_set_types(class_annotations, types)?;
        }
        let fields_size = read_u32_at(self.dex, cursor)?;
        cursor += 4;
        let methods_size = read_u32_at(self.dex, cursor)?;
        cursor += 4;
        let parameters_size = read_u32_at(self.dex, cursor)?;
        cursor += 4;
        // Directory entries are two u32s each (index, set offset):
        // the index is a plain uint, NOT a uleb128 — real R8/d8 DEX
        // files encode consecutive entries as (0x2615, off),
        // (0x2616, off), and reading the index as a uleb consumes
        // one byte of a four-byte index and lands on a garbage
        // offset (Player: 0xf0000026). This matches the emitter
        // (`emit.rs::parse_annotation_directory`), which reads and
        // writes the same two-u32 layout.
        for _ in 0..fields_size {
            let _index = read_u32_at(self.dex, cursor)?;
            cursor += 4;
            let set_off = read_u32_at(self.dex, cursor)?;
            cursor += 4;
            self.walk_set_types(set_off, types)?;
        }
        for _ in 0..methods_size {
            let _index = read_u32_at(self.dex, cursor)?;
            cursor += 4;
            let set_off = read_u32_at(self.dex, cursor)?;
            cursor += 4;
            self.walk_set_types(set_off, types)?;
        }
        for _ in 0..parameters_size {
            let _index = read_u32_at(self.dex, cursor)?;
            cursor += 4;
            let list_off = read_u32_at(self.dex, cursor)?;
            cursor += 4;
            self.walk_ref_list_types(list_off, types)?;
        }
        Ok(())
    }

    fn walk_ref_list_types(&mut self, offset: u32, types: &mut BTreeSet<String>) -> Result<()> {
        let size = read_u32_at(self.dex, offset as usize)?;
        let mut cursor = offset as usize + 4;
        for _ in 0..size {
            let set_off = read_u32_at(self.dex, cursor)?;
            cursor += 4;
            self.walk_set_types(set_off, types)?;
        }
        Ok(())
    }

    fn walk_set_types(&mut self, offset: u32, types: &mut BTreeSet<String>) -> Result<()> {
        let size = read_u32_at(self.dex, offset as usize)?;
        let mut cursor = offset as usize + 4;
        for _ in 0..size {
            let annotation_off = read_u32_at(self.dex, cursor)?;
            cursor += 4;
            self.walk_annotation_type(annotation_off, types)?;
        }
        Ok(())
    }

    fn walk_annotation_type(&mut self, offset: u32, types: &mut BTreeSet<String>) -> Result<()> {
        self.tick()?;
        // Visibility byte, then the encoded annotation, whose first
        // uleb is the annotation's type index.
        let cursor = offset as usize + 1;
        let _ = self.walk_encoded_annotation_types(cursor, types)?;
        Ok(())
    }

    fn walk_encoded_annotation_types(
        &mut self,
        mut cursor: usize,
        types: &mut BTreeSet<String>,
    ) -> Result<usize> {
        let (type_idx, next) = read_uleb(self.dex, cursor)?;
        cursor = next;
        if let Some(descriptor) = self.dex.type_descriptor(type_idx) {
            types.insert(descriptor.to_owned());
        }
        let (size, next) = read_uleb(self.dex, cursor)?;
        cursor = next;
        for _ in 0..size {
            let (_, next) = read_uleb(self.dex, cursor)?;
            cursor = next;
            cursor = self.walk_encoded_value_types(cursor, types)?;
        }
        Ok(cursor)
    }

    fn walk_encoded_value_types(
        &mut self,
        cursor: usize,
        types: &mut BTreeSet<String>,
    ) -> Result<usize> {
        self.tick()?;
        let byte = *self.dex.bytes.get(cursor).ok_or(DexError::InvalidOffset {
            context: "encoded value".into(),
            offset: cursor as u32,
        })?;
        let value_arg = usize::from(byte >> 5);
        let value_type = byte & 0x1f;
        let mut next = cursor + 1;
        match value_type {
            0x17 => {
                let _ = self.dex.bytes.get(next..next + value_arg + 1).ok_or(
                    DexError::InvalidOffset {
                        context: "encoded value index".into(),
                        offset: cursor as u32,
                    },
                )?;
                next += value_arg + 1;
            }
            0x00 | 0x02 | 0x03 | 0x04 | 0x06 | 0x10 | 0x11 | 0x15 | 0x16 | 0x18 | 0x19 | 0x1a
            | 0x1b => {
                let _ = self.dex.bytes.get(next..next + value_arg + 1).ok_or(
                    DexError::InvalidOffset {
                        context: "encoded value payload".into(),
                        offset: cursor as u32,
                    },
                )?;
                next += value_arg + 1;
            }
            0x1c => {
                let (size, after) = read_uleb(self.dex, next)?;
                next = after;
                for _ in 0..size {
                    next = self.walk_encoded_value_types(next, types)?;
                }
            }
            0x1d => {
                next = self.walk_encoded_annotation_types(next, types)?;
            }
            0x1e | 0x1f => {}
            _ => {
                return Err(DexError::InvalidOffset {
                    context: format!("unknown encoded value type 0x{value_type:02x}"),
                    offset: cursor as u32,
                });
            }
        }
        Ok(next)
    }

    fn walk_directory(&mut self, offset: u32, refs: &mut BTreeSet<u32>) -> Result<()> {
        let mut cursor = offset as usize;
        let class_annotations = read_u32_at(self.dex, cursor)?;
        cursor += 4;
        if class_annotations != 0 {
            self.walk_set(class_annotations, refs)?;
        }
        let fields_size = read_u32_at(self.dex, cursor)?;
        cursor += 4;
        let methods_size = read_u32_at(self.dex, cursor)?;
        cursor += 4;
        let parameters_size = read_u32_at(self.dex, cursor)?;
        cursor += 4;
        // Directory entries are two u32s each (index, set offset) —
        // see `walk_directory_types`: the index is a plain uint, not
        // a uleb128.
        for _ in 0..fields_size {
            let _index = read_u32_at(self.dex, cursor)?;
            cursor += 4;
            let set_off = read_u32_at(self.dex, cursor)?;
            cursor += 4;
            self.walk_set(set_off, refs)?;
        }
        for _ in 0..methods_size {
            let _index = read_u32_at(self.dex, cursor)?;
            cursor += 4;
            let set_off = read_u32_at(self.dex, cursor)?;
            cursor += 4;
            self.walk_set(set_off, refs)?;
        }
        for _ in 0..parameters_size {
            let _index = read_u32_at(self.dex, cursor)?;
            cursor += 4;
            let list_off = read_u32_at(self.dex, cursor)?;
            cursor += 4;
            self.walk_ref_list(list_off, refs)?;
        }
        Ok(())
    }

    fn walk_ref_list(&mut self, offset: u32, refs: &mut BTreeSet<u32>) -> Result<()> {
        let size = read_u32_at(self.dex, offset as usize)?;
        let mut cursor = offset as usize + 4;
        for _ in 0..size {
            let set_off = read_u32_at(self.dex, cursor)?;
            cursor += 4;
            self.walk_set(set_off, refs)?;
        }
        Ok(())
    }

    fn walk_set(&mut self, offset: u32, refs: &mut BTreeSet<u32>) -> Result<()> {
        let size = read_u32_at(self.dex, offset as usize)?;
        let mut cursor = offset as usize + 4;
        for _ in 0..size {
            let annotation_off = read_u32_at(self.dex, cursor)?;
            cursor += 4;
            self.walk_annotation(annotation_off, refs)?;
        }
        Ok(())
    }

    fn walk_annotation(&mut self, offset: u32, refs: &mut BTreeSet<u32>) -> Result<()> {
        self.tick()?;
        // visibility byte, then the encoded annotation.
        let mut cursor = offset as usize + 1;
        cursor = self.walk_encoded_annotation(cursor, refs)?;
        let _ = cursor;
        Ok(())
    }

    fn walk_encoded_annotation(
        &mut self,
        mut cursor: usize,
        refs: &mut BTreeSet<u32>,
    ) -> Result<usize> {
        let (_, next) = read_uleb(self.dex, cursor)?;
        cursor = next;
        let (size, next) = read_uleb(self.dex, cursor)?;
        cursor = next;
        for _ in 0..size {
            let (name_idx, next) = read_uleb(self.dex, cursor)?;
            cursor = next;
            refs.insert(name_idx);
            cursor = self.walk_encoded_value(cursor, refs)?;
        }
        Ok(cursor)
    }

    fn walk_encoded_array(&mut self, offset: u32, refs: &mut BTreeSet<u32>) -> Result<()> {
        let (size, mut cursor) = read_uleb(self.dex, offset as usize)?;
        for _ in 0..size {
            cursor = self.walk_encoded_value(cursor, refs)?;
        }
        Ok(())
    }

    fn walk_encoded_value(&mut self, cursor: usize, refs: &mut BTreeSet<u32>) -> Result<usize> {
        self.tick()?;
        let byte = *self.dex.bytes.get(cursor).ok_or(DexError::InvalidOffset {
            context: "encoded value".into(),
            offset: cursor as u32,
        })?;
        let value_arg = usize::from(byte >> 5);
        let value_type = byte & 0x1f;
        let mut next = cursor + 1;
        match value_type {
            // Single-byte payload of value_arg + 1 bytes; string indices are
            // collected, other indices are skipped.
            0x17 => {
                let index = read_sized_index(self.dex, next, value_arg + 1)?;
                refs.insert(index);
                next += value_arg + 1;
            }
            0x00 | 0x02 | 0x03 | 0x04 | 0x06 | 0x10 | 0x11 | 0x15 | 0x16 | 0x18 | 0x19 | 0x1a
            | 0x1b => {
                next += value_arg + 1;
            }
            0x1c => {
                let (size, after) = read_uleb(self.dex, next)?;
                next = after;
                for _ in 0..size {
                    next = self.walk_encoded_value(next, refs)?;
                }
            }
            0x1d => {
                next = self.walk_encoded_annotation(next, refs)?;
            }
            0x1e | 0x1f => {}
            _ => {
                return Err(DexError::InvalidOffset {
                    context: format!("unknown encoded value type 0x{value_type:02x}"),
                    offset: cursor as u32,
                });
            }
        }
        Ok(next)
    }
}

fn read_u32_at(dex: &DexFile, offset: usize) -> Result<u32> {
    let bytes = dex
        .bytes
        .get(offset..offset + 4)
        .ok_or(DexError::InvalidOffset {
            context: "annotation/static-value read".into(),
            offset: offset as u32,
        })?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn read_sized_index(dex: &DexFile, offset: usize, size: usize) -> Result<u32> {
    if size == 0 || size > 4 {
        return Err(DexError::InvalidOffset {
            context: "encoded value index size".into(),
            offset: offset as u32,
        });
    }
    let bytes = dex
        .bytes
        .get(offset..offset + size)
        .ok_or(DexError::InvalidOffset {
            context: "encoded value index".into(),
            offset: offset as u32,
        })?;
    let mut value = 0_u32;
    for (position, byte) in bytes.iter().enumerate() {
        value |= u32::from(*byte) << (8 * position);
    }
    Ok(value)
}

fn read_uleb(dex: &DexFile, offset: usize) -> Result<(u32, usize)> {
    let mut result = 0_u32;
    let mut cursor = offset;
    for shift in [0_u32, 7, 14, 21, 28] {
        let byte = *dex
            .bytes
            .get(cursor)
            .ok_or(DexError::InvalidLeb128 { offset })?;
        cursor += 1;
        if shift == 28 && byte & 0xf0 != 0 {
            return Err(DexError::InvalidLeb128 { offset });
        }
        result |= u32::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok((result, cursor));
        }
    }
    Err(DexError::InvalidLeb128 { offset })
}

#[cfg(test)]
mod tests {
    use super::{encode_literal, EncodeSkip, MAX_OBFUSCATED_STRING_LEN, MIN_OBFUSCATED_STRING_LEN};
    use std::collections::BTreeSet;

    /// Decode exactly like the inline sequence in `flow.rs` does:
    /// XOR every UTF-16 unit of the encoded value with the key.
    fn decode_like_flow(
        encoded: &super::EncodedString,
    ) -> std::result::Result<String, crate::DexError> {
        String::from_utf16(
            &encoded
                .encoded
                .encode_utf16()
                .map(|unit| unit ^ u16::from(encoded.key))
                .collect::<Vec<u16>>(),
        )
        .map_err(|_| crate::DexError::InvalidInstruction {
            offset: 0,
            reason: "flow decode of an encoded literal must be valid UTF-16".into(),
        })
    }

    fn must_encode(
        value: &str,
        string_idx: u32,
        seed: u64,
        existing: &BTreeSet<&str>,
    ) -> std::result::Result<super::EncodedString, crate::DexError> {
        encode_literal(value, string_idx, seed, existing).map_err(|skip| {
            crate::DexError::InvalidInstruction {
                offset: 0,
                reason: format!("literal {value:?} must encode, skipped as {skip:?}"),
            }
        })
    }

    #[test]
    fn encoding_is_same_utf16_length_and_reversible() -> Result<(), crate::DexError> {
        let existing: BTreeSet<&str> = BTreeSet::new();
        let encoded =
            encode_literal("secret", 3, 0x4e45_584f_5241_5348, &existing).map_err(|skip| {
                crate::DexError::InvalidInstruction {
                    offset: 0,
                    reason: format!("fixture literal must be encodable: {skip:?}"),
                }
            })?;
        assert_eq!(
            encoded.encoded.encode_utf16().count(),
            "secret".encode_utf16().count()
        );
        assert_ne!(encoded.encoded, "secret");
        assert_eq!(decode_like_flow(&encoded)?, "secret");
        Ok(())
    }

    #[test]
    fn encoding_bounds_are_measured_utf16_units() -> Result<(), crate::DexError> {
        let existing: BTreeSet<&str> = BTreeSet::new();
        assert_eq!(
            encode_literal("abc", 0, 0, &existing),
            Err(EncodeSkip::TooShort)
        );
        let long = "a".repeat(MAX_OBFUSCATED_STRING_LEN + 1);
        assert_eq!(
            encode_literal(&long, 0, 0, &existing),
            Err(EncodeSkip::TooLong)
        );
        let cap = "a".repeat(MAX_OBFUSCATED_STRING_LEN);
        let encoded = must_encode(&cap, 0, 0, &existing)?;
        assert_eq!(decode_like_flow(&encoded)?, cap);
        let min = "a".repeat(MIN_OBFUSCATED_STRING_LEN);
        assert!(encode_literal(&min, 0, 0, &existing).is_ok());
        // A 33-unit literal — refused before task 3 — now encodes.
        let over_old_cap = "b".repeat(33);
        let encoded = must_encode(&over_old_cap, 5, 7, &existing)?;
        assert_eq!(decode_like_flow(&encoded)?, over_old_cap);
        Ok(())
    }

    #[test]
    fn encoding_covers_non_ascii_and_astral_literals() -> Result<(), crate::DexError> {
        let existing: BTreeSet<&str> = BTreeSet::new();
        for value in ["s€cret", "café con leche", "日本語のテキスト", "🔐vault🔐"] {
            let encoded = must_encode(value, 11, 99, &existing)?;
            assert_ne!(encoded.encoded, value);
            assert_eq!(
                encoded.encoded.encode_utf16().count(),
                value.encode_utf16().count(),
                "encoded UTF-16 length must match for {value:?}"
            );
            assert_eq!(decode_like_flow(&encoded)?, value);
        }
        Ok(())
    }

    #[test]
    fn encoding_never_produces_nul_or_collides_with_existing_values() -> Result<(), crate::DexError>
    {
        // 'ZZZZ' with a starting key of 'Z' would encode to NULs; the
        // key search must move on instead.
        let existing: BTreeSet<&str> = BTreeSet::new();
        let encoded = must_encode("ZZZZ", 0, 0, &existing)?;
        assert!(!encoded.encoded.encode_utf16().any(|unit| unit == 0));
        assert_eq!(decode_like_flow(&encoded)?, "ZZZZ");
        // A value whose only encodings collide with an existing
        // string must be skipped, never written over the other entry.
        let mut taken: BTreeSet<&str> = BTreeSet::new();
        let first = must_encode("collide-me", 4, 3, &existing)?;
        taken.insert(first.encoded.as_str());
        match encode_literal("collide-me", 4, 3, &taken) {
            Ok(second) => assert_ne!(second.encoded, first.encoded),
            Err(EncodeSkip::NoSafeKey) => {}
            Err(other) => {
                return Err(crate::DexError::InvalidInstruction {
                    offset: 0,
                    reason: format!("unexpected skip reason {other:?}"),
                });
            }
        }
        Ok(())
    }
}
