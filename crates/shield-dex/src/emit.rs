//! Full DEX re-emitter: rebuild a DEX file from the parsed model with
//! arbitrary string renames and whole-method code replacements.
//!
//! This is the replacement for the append-only rebuild in `rebuild.rs`.
//! That writer can only patch a method's `code_off` in place, so it refuses
//! any rewritten method whose new code offset needs a wider ULEB128 than the
//! original one (the round-2 failure: a DEX over ~2 MB puts appended code
//! past `2_097_151`, which needs 4 ULEB bytes where the original used 3).
//! This emitter instead re-encodes every `class_data` item from the model
//! with minimum-width ULEB128, lays the whole file out again in canonical
//! order, and recalculates every offset, so there is no append-only width
//! restriction at all.
//!
//! # Layout
//!
//! Header (`0x70`) -> `string_ids` -> `type_ids` -> `proto_ids` ->
//! `field_ids` -> `method_ids` -> `class_defs` -> data section
//! (`string_data`, `type_lists`, annotation items, encoded arrays,
//! `class_data`, code items, `debug_info`, `map_list` last). Code items,
//! type lists, annotation items and class data are 4-byte aligned;
//! `string_data` is packed. The `map_list` is regenerated from the emitted
//! layout, with entries ordered by initial offset as the format requires.
//!
//! # Map item type codes (verified)
//!
//! The type codes below were verified against the Dalvik executable format
//! specification (`source.android.com/docs/core/runtime/dex-format`, "Type
//! codes" table) and against the real Nexora Player `classes.dex`
//! (version `037`): its map lists `0x2001` with 33,564 entries whose first
//! bytes parse as a `code_item`, `0x2002` with 31,348 entries (one per
//! string), and `0x2000` with 7,428 entries (one per `class_data`).
//!
//! **Finding:** `rebuild.rs` defines `TYPE_CODE_ITEM = 0x1002`. That is
//! wrong: `0x1002` is `TYPE_ANNOTATION_SET_REF_LIST` and `TYPE_CODE_ITEM`
//! is `0x2001`. Its `patch_map_code_count` therefore bumps the
//! annotation-set-ref-list entry (count 1 in the real DEX) instead of the
//! code-item entry. This emitter uses the verified codes; `rebuild.rs` was
//! not modified (out of scope for this file).
//!
//! # What is copied, what is re-encoded
//!
//! * String data is re-encoded from the model in MUTF-8, applying
//!   `RewritePlan::renames`. String indices never change, so annotations,
//!   encoded arrays, debug info and instructions (which reference strings
//!   by index) are copied byte for byte.
//! * Type lists, annotation directories, annotation sets, encoded arrays
//!   and debug info are inventoried from the known roots and copied (only
//!   their offsets are rewritten). Their sizes are computed by parsing the
//!   encoded-value / debug-info streams; the bytes themselves are opaque
//!   to this emitter.
//! * `class_data` items are re-encoded from the model. Method `code_off`
//!   values use minimum-width ULEB128, which is the whole point of this
//!   emitter.
//! * Code items of methods that are **not** in `RewritePlan::code` are
//!   copied byte for byte, including their `tries` and catch handlers as
//!   one unit (only `debug_info_off` is relocalised). Branch offsets are
//!   relative inside the method and switch / fill-array payloads live
//!   inside the `insns`, so moving the block whole preserves them.
//! * Code items of methods in `RewritePlan::code` are built from
//!   `NewCode` (`registers_size` + `insns`), keeping the original
//!   `ins_size`/`outs_size`. A `NewCode` carries no try/catch or debug
//!   information, so a rewritten method is emitted with `tries_size = 0`
//!   and `debug_info_off = 0`; that matches what the flow pass guarantees
//!   (it refuses methods with try/catch handlers) and what `rebuild.rs`
//!   already did.
//! * `RewritePlan::drop_debug_info` / `drop_source_files` drop metadata
//!   through the emitter instead of detaching it in place: the debug-info
//!   blobs are not inventoried at all, so the regenerated `map_list`
//!   counts exactly the blobs that survive, and the output shrinks by
//!   the dropped bytes. A code item shared by several methods is dropped
//!   only when every owner asked for the drop.
//!
//! # Fail-closed behaviour
//!
//! * Versions other than `035`/`036`/`037`/`038` are refused (`039`
//!   and later are not modelled). `038` is accepted only under the
//!   map-list rule below: a `038` file that actually carries
//!   call-site or method-handle sections is still refused.
//! * A linked DEX (`link_size != 0` or `link_off != 0`) is refused.
//! * A rename or code entry that names an unknown string/method, or a
//!   code entry for a method without code, is refused.
//! * An original `map_list` entry with a type this emitter does not model
//!   (`call_site_id`, `method_handle`, hidden-API class data, anything
//!   else unknown) is refused.
//! * The output is never returned without a self-check: it is re-parsed
//!   with `DexParser::parse`, validated with `DexValidator::validate`,
//!   structurally compared with the input, and its `map_list` counts are
//!   verified against the content actually emitted. Any failure is an
//!   error, never a partial DEX.
//!
//! # Honest limits
//!
//! * Data-section bytes that are not reachable from a known root (dead
//!   code items, unreferenced blobs) are dropped: the inventory is built
//!   from the roots (`string_ids`, proto `parameters_off`, class
//!   `interfaces_off` / `annotations_off` / `static_values_off`,
//!   `class_data`, code items and their `debug_info_off`), and the
//!   `map_list` is regenerated from that inventory. The re-parse
//!   self-check proves the dropped bytes were unreachable.
//! * `class_data` is re-encoded with minimum-width ULEB128, so its bytes
//!   can differ from the input when the input used a non-minimal encoding
//!   (the parser accepts those). The structure is identical.
//! * Methods that share one code item are split when only some of them
//!   are rewritten: each rewritten method gets its own new code item and
//!   the others keep sharing the copied original.
//! * The emitter is O(n) in the size of the DEX; the only super-linear
//!   step is the `BTreeMap` lookups, and the layout is recomputed at most
//!   a few times while the `code_off` ULEB widths settle (see
//!   `emit_dex`).

use crate::checksum::refresh_integrity;
use crate::error::{DexError, Result};
use crate::flow::NewCode;
use crate::model::{ClassData, CodeItem, DexFile, DEX_HEADER_SIZE, NO_INDEX};
use crate::parser::DexParser;
use crate::validator::DexValidator;
use std::collections::{BTreeMap, BTreeSet};

/// Map item type codes, verified against the Dalvik executable format
/// specification (`source.android.com/docs/core/runtime/dex-format`,
/// "Type codes"). In particular `TYPE_CODE_ITEM` is `0x2001`, **not**
/// `0x1002` (`0x1002` is `TYPE_ANNOTATION_SET_REF_LIST`).
const TYPE_HEADER_ITEM: u16 = 0x0000;
const TYPE_STRING_ID_ITEM: u16 = 0x0001;
const TYPE_TYPE_ID_ITEM: u16 = 0x0002;
const TYPE_PROTO_ID_ITEM: u16 = 0x0003;
const TYPE_FIELD_ID_ITEM: u16 = 0x0004;
const TYPE_METHOD_ID_ITEM: u16 = 0x0005;
const TYPE_CLASS_DEF_ITEM: u16 = 0x0006;
const TYPE_MAP_LIST: u16 = 0x1000;
const TYPE_TYPE_LIST: u16 = 0x1001;
const TYPE_ANNOTATION_SET_REF_LIST: u16 = 0x1002;
const TYPE_ANNOTATION_SET_ITEM: u16 = 0x1003;
const TYPE_CLASS_DATA_ITEM: u16 = 0x2000;
const TYPE_CODE_ITEM: u16 = 0x2001;
const TYPE_STRING_DATA_ITEM: u16 = 0x2002;
const TYPE_DEBUG_INFO_ITEM: u16 = 0x2003;
const TYPE_ANNOTATION_ITEM: u16 = 0x2004;
const TYPE_ENCODED_ARRAY_ITEM: u16 = 0x2005;
const TYPE_ANNOTATIONS_DIRECTORY_ITEM: u16 = 0x2006;
const TYPE_HIDDENAPI_CLASS_DATA_ITEM: u16 = 0xF000;

/// DEX versions this emitter models. `038` is included (Phase F,
/// task 2): the modelled section set is unchanged, the original
/// version string is preserved on emit, and the map-list check in
/// `validate_inputs` still refuses any file — `038` included —
/// whose map carries call-site/method-handle (or other unmodelled)
/// sections. The measured `038` target (GhostNexoraVPN 1.0.82)
/// carries none. `039` and later remain refused (fail-closed).
const SUPPORTED_VERSIONS: [&str; 4] = ["035", "036", "037", "038"];

/// How many times the layout may be recomputed while the `code_off` ULEB
/// widths settle. The widths move monotonically (the layout only grows or
/// only shrinks between rounds), so this is reached in a handful of rounds
/// in practice; the cap exists so a pathological input fails closed
/// instead of looping.
const MAX_LAYOUT_ROUNDS: usize = 64;

/// What to rewrite in a DEX: string renames, whole-method code
/// replacements, and metadata drops. String indices and method indices
/// never change, so every other reference in the file keeps working.
///
/// The metadata drops (`drop_debug_info`, `drop_source_files`) are the
/// round-4 replacement for the old in-place metadata reducer, which
/// zeroed pointers while leaving the debug-info blobs physically present
/// (the map then had to excuse the original count — see
/// `DexRewriteVerifier`). Dropping through the emitter removes the blobs
/// themselves, so the regenerated `map_list` counts exactly the blobs
/// that survive and no dual-count exception is needed for new outputs.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RewritePlan {
    /// `string_idx` -> new string value, of any length. The string is
    /// re-encoded in MUTF-8; its index stays the same.
    pub renames: BTreeMap<u32, String>,
    /// `method_idx` -> new method body. The method must have code in the
    /// input; the new body keeps the original `ins_size`/`outs_size` and
    /// drops tries and debug info (a `NewCode` carries neither).
    pub code: BTreeMap<u32, NewCode>,
    /// `method_idx`s whose debug info is dropped: the code item is
    /// emitted with `debug_info_off = 0` and its blob is not copied.
    /// A code item shared by several methods is dropped only when
    /// *every* method sharing it is in this set — otherwise the blob is
    /// kept, because an unselected method still references it. Entries
    /// that name a method without code, or whose code has no debug info,
    /// are no-ops and are not counted as dropped.
    pub drop_debug_info: BTreeSet<u32>,
    /// Class-def positions (index into `dex.classes`, not `class_idx`)
    /// whose `source_file_idx` is emitted as `NO_INDEX`. Entries that
    /// name a class whose source file is already absent are no-ops and
    /// are not counted as dropped.
    pub drop_source_files: BTreeSet<u32>,
}

/// Opaque blobs the emitter carried from the input DEX into the output,
/// counted per map-list type. These are the items the emitter copies
/// byte for byte without understanding them (annotation items, encoded
/// arrays, debug info); the counts prove the emitter preserved them
/// instead of silently dropping them. A blob dropped on purpose
/// (`drop_debug_info`) is not counted here — it is reported separately
/// as `EmitReport::debug_info_dropped`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct OpaqueBlobCounts {
    /// `debug_info_item` blobs (0x2003) copied.
    pub debug_info: usize,
    /// `annotation_item` blobs (0x2004) copied.
    pub annotation_items: usize,
    /// `annotation_set_item` blobs (0x1003) copied.
    pub annotation_sets: usize,
    /// `annotation_set_ref_list` blobs (0x1002) copied.
    pub annotation_set_ref_lists: usize,
    /// `annotations_directory_item` blobs (0x2006) copied.
    pub annotation_directories: usize,
    /// `encoded_array_item` blobs (0x2005) copied.
    pub encoded_arrays: usize,
}

impl OpaqueBlobCounts {
    /// Total opaque blobs copied, across all types.
    #[must_use]
    pub fn total(self) -> usize {
        self.debug_info
            + self.annotation_items
            + self.annotation_sets
            + self.annotation_set_ref_lists
            + self.annotation_directories
            + self.encoded_arrays
    }
}

/// Outcome of [`emit_dex`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmitReport {
    /// Size of the emitted DEX in bytes.
    pub output_size: usize,
    /// Number of strings renamed (`plan.renames.len()`).
    pub strings_rewritten: usize,
    /// Number of methods whose code was replaced (`plan.code.len()`).
    pub methods_rewritten: usize,
    /// Number of code items in the emitted DEX.
    pub code_items: usize,
    /// Number of entries in the emitted `map_list`.
    pub map_entries: usize,
    /// Opaque blobs copied from the input into the output, per type.
    pub opaque_blobs_copied: OpaqueBlobCounts,
    /// Code items whose `debug_info_off` the plan dropped to 0.
    pub debug_info_dropped: usize,
    /// Classes whose `source_file_idx` the plan dropped to `NO_INDEX`.
    pub source_files_dropped: usize,
}

/// Re-emit a DEX with the renames and code replacements in `plan`.
///
/// The output is a complete, canonical-layout DEX: every offset is
/// recalculated, the `map_list` is regenerated, and SHA-1 / Adler-32 are
/// refreshed. The output is re-parsed and validated before it is returned;
/// on any failure this returns an error and no bytes.
pub fn emit_dex(dex: &DexFile, plan: &RewritePlan) -> Result<(Vec<u8>, EmitReport)> {
    validate_inputs(dex, plan)?;
    let inventory = collect_inventory(dex, &plan.renames, &plan.code, &plan.drop_debug_info)?;
    // Assumed ULEB widths for the new `code_off` of every method with
    // code, seeded from the original offsets. The layout depends on these
    // widths (through the `class_data` sizes) and the widths depend on the
    // layout (through the code offsets), so iterate to the fixed point.
    let mut widths: BTreeMap<u32, u8> = BTreeMap::new();
    for (method_idx, original) in &inventory.methods_with_code {
        widths.insert(*method_idx, uleb_len(*original));
    }
    let mut layout = None;
    for _ in 0..MAX_LAYOUT_ROUNDS {
        let candidate = compute_layout(dex, &inventory, &widths)?;
        let mut changed = false;
        for (method_idx, new_off) in &candidate.method_code_off {
            let needed = uleb_len(*new_off);
            if widths.get(method_idx).copied() != Some(needed) {
                widths.insert(*method_idx, needed);
                changed = true;
            }
        }
        layout = Some(candidate);
        if !changed {
            break;
        }
    }
    let layout = layout
        .ok_or_else(|| DexError::InvalidHeader("code offset layout did not converge".into()))?;
    // The last computed layout must already use the settled widths;
    // otherwise the loop above exhausted its rounds without a fixed point.
    for (method_idx, new_off) in &layout.method_code_off {
        if widths.get(method_idx).copied() != Some(uleb_len(*new_off)) {
            return Err(DexError::InvalidHeader(
                "code offset layout did not converge".into(),
            ));
        }
    }
    let bytes = emit_bytes(dex, &inventory, &layout, plan)?;
    self_check(dex, plan, &layout, &bytes)?;
    let report = EmitReport {
        output_size: bytes.len(),
        strings_rewritten: plan.renames.len(),
        methods_rewritten: plan.code.len(),
        code_items: inventory.code.len(),
        map_entries: layout.map_entries.len(),
        opaque_blobs_copied: OpaqueBlobCounts {
            debug_info: inventory.debug_infos.len(),
            annotation_items: inventory.ann_items.len(),
            annotation_sets: inventory.set_items.len(),
            annotation_set_ref_lists: inventory.ref_lists.len(),
            annotation_directories: inventory.dirs.len(),
            encoded_arrays: inventory.encoded_arrays.len(),
        },
        debug_info_dropped: inventory.debug_info_dropped,
        source_files_dropped: plan
            .drop_source_files
            .iter()
            .filter(|index| {
                dex.classes
                    .get(**index as usize)
                    .is_some_and(|class| class.source_file_idx != NO_INDEX)
            })
            .count(),
    };
    Ok((bytes, report))
}

/// Fail-closed entry checks: supported version, unlinked file, plan
/// entries that name something that exists, and an original `map_list`
/// without unmodelled section types.
fn validate_inputs(dex: &DexFile, plan: &RewritePlan) -> Result<()> {
    if !SUPPORTED_VERSIONS.contains(&dex.header.version.as_str()) {
        return Err(DexError::InvalidHeader(format!(
            "unsupported DEX version {}, only 035/036/037/038 are modelled",
            dex.header.version
        )));
    }
    if dex.header.link_size != 0 || dex.header.link_off != 0 {
        return Err(DexError::InvalidHeader(
            "linked DEX files (link_size/link_off) are not modelled".into(),
        ));
    }
    for string_idx in plan.renames.keys() {
        if usize::try_from(*string_idx).unwrap_or(usize::MAX) >= dex.strings.len() {
            return Err(DexError::InvalidIndex {
                kind: "string",
                index: *string_idx,
            });
        }
    }
    let mut with_code = BTreeMap::new();
    for data in dex.class_data.values() {
        for method in data.methods() {
            with_code.insert(method.method_idx, method.code_off);
        }
    }
    for method_idx in plan.code.keys() {
        match with_code.get(method_idx) {
            None => {
                return Err(DexError::InvalidIndex {
                    kind: "method",
                    index: *method_idx,
                });
            }
            Some(0) => {
                return Err(DexError::InvalidInstruction {
                    offset: 0,
                    reason: format!("method {method_idx} has no code to replace"),
                });
            }
            Some(code_off) => {
                if !dex.code_items.contains_key(code_off) {
                    return Err(DexError::InvalidOffset {
                        context: "code item for rewritten method".into(),
                        offset: *code_off,
                    });
                }
            }
        }
    }
    // A drop request that names nothing is a caller bug, not a no-op:
    // fail closed with the index instead of silently dropping nothing.
    // A request that names a method without code, or a class whose
    // source file is already absent, is a tolerated no-op: the report
    // counts only what was actually dropped, so the caller can tell.
    for method_idx in &plan.drop_debug_info {
        if usize::try_from(*method_idx).unwrap_or(usize::MAX) >= dex.methods.len() {
            return Err(DexError::InvalidIndex {
                kind: "method",
                index: *method_idx,
            });
        }
    }
    for class_index in &plan.drop_source_files {
        if usize::try_from(*class_index).unwrap_or(usize::MAX) >= dex.classes.len() {
            return Err(DexError::InvalidIndex {
                kind: "class",
                index: *class_index,
            });
        }
    }
    check_original_map(dex)?;
    Ok(())
}

/// Refuse an input whose `map_list` names a section type this emitter
/// does not model (call sites, method handles, hidden-API class data, or
/// anything unknown). A missing `map_list` (`map_off == 0`) is fine.
fn check_original_map(dex: &DexFile) -> Result<()> {
    if dex.header.map_off == 0 {
        return Ok(());
    }
    let map_off = dex.header.map_off as usize;
    let size = read_u32_at(&dex.bytes, map_off, "map_list size")? as usize;
    let end = map_off
        .checked_add(4)
        .and_then(|value| value.checked_add(size.checked_mul(12)?))
        .ok_or(DexError::InvalidOffset {
            context: "map_list".into(),
            offset: dex.header.map_off,
        })?;
    if end > dex.bytes.len() {
        return Err(DexError::Truncated {
            context: "map_list".into(),
            offset: map_off,
        });
    }
    for index in 0..size {
        let entry = map_off + 4 + index * 12;
        let item_type = read_u16_at(&dex.bytes, entry, "map entry type")?;
        let known = matches!(
            item_type,
            TYPE_HEADER_ITEM
                | TYPE_STRING_ID_ITEM
                | TYPE_TYPE_ID_ITEM
                | TYPE_PROTO_ID_ITEM
                | TYPE_FIELD_ID_ITEM
                | TYPE_METHOD_ID_ITEM
                | TYPE_CLASS_DEF_ITEM
                | TYPE_MAP_LIST
                | TYPE_TYPE_LIST
                | TYPE_ANNOTATION_SET_REF_LIST
                | TYPE_ANNOTATION_SET_ITEM
                | TYPE_CLASS_DATA_ITEM
                | TYPE_CODE_ITEM
                | TYPE_STRING_DATA_ITEM
                | TYPE_DEBUG_INFO_ITEM
                | TYPE_ANNOTATION_ITEM
                | TYPE_ENCODED_ARRAY_ITEM
                | TYPE_ANNOTATIONS_DIRECTORY_ITEM
        );
        if !known {
            let name = if item_type == TYPE_HIDDENAPI_CLASS_DATA_ITEM {
                "hidden-API class data"
            } else {
                "unknown"
            };
            return Err(DexError::InvalidHeader(format!(
                "unmodelled map entry type 0x{item_type:04x} ({name})"
            )));
        }
    }
    Ok(())
}

/// Minimum number of bytes in the ULEB128 encoding of `value`.
fn uleb_len(mut value: u32) -> u8 {
    let mut len = 1_u8;
    while value >= 0x80 {
        value >>= 7;
        len += 1;
    }
    len
}

/// Encode `value` as minimum-width ULEB128.
fn write_uleb(out: &mut Vec<u8>, mut value: u32) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn read_u16_at(bytes: &[u8], offset: usize, context: &'static str) -> Result<u16> {
    let slice = bytes
        .get(offset..offset + 2)
        .ok_or(DexError::InvalidOffset {
            context: context.to_owned(),
            offset: offset as u32,
        })?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_at(bytes: &[u8], offset: usize, context: &'static str) -> Result<u32> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or(DexError::InvalidOffset {
            context: context.to_owned(),
            offset: offset as u32,
        })?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Read one unsigned LEB128 (at most 5 bytes, 32-bit value). Mirrors the
/// parser: a fifth byte may only carry bits 28..=31.
fn read_uleb(bytes: &[u8], offset: usize) -> Result<(u32, usize)> {
    let mut result = 0_u32;
    let mut cursor = offset;
    for shift in [0_u32, 7, 14, 21, 28] {
        let byte = *bytes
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

/// Read one signed LEB128 (at most 5 bytes). Mirrors the parser.
fn read_sleb(bytes: &[u8], offset: usize) -> Result<(i32, usize)> {
    let mut result = 0_i32;
    let mut cursor = offset;
    let mut shift = 0_u32;
    for _ in 0..5 {
        let byte = *bytes
            .get(cursor)
            .ok_or(DexError::InvalidLeb128 { offset })?;
        cursor += 1;
        result |= i32::from(byte & 0x7f) << shift;
        shift += 7;
        if byte & 0x80 == 0 {
            if shift < 32 && byte & 0x40 != 0 {
                result |= !0_i32 << shift;
            }
            return Ok((result, cursor));
        }
    }
    Err(DexError::InvalidLeb128 { offset })
}

/// Encode one string as a `string_data_item`: ULEB128 UTF-16 length,
/// MUTF-8 bytes, `0x00` terminator. Each UTF-16 unit encodes as one byte
/// (`0x01..=0x7F`), two bytes (`0x00` or `0x80..=0x7FF`, NUL as
/// `0xC0 0x80`), or three bytes (`0x800..=0xFFFF`); astral characters
/// arrive here as surrogate pairs, each unit encoded separately.
fn encode_string_data(value: &str) -> Result<Vec<u8>> {
    let units: Vec<u16> = value.encode_utf16().collect();
    let utf16_len = u32::try_from(units.len()).map_err(|_| DexError::InvalidMutf8 {
        offset: 0,
        reason: "string is too long for a DEX string_data_item".into(),
    })?;
    let mut out = Vec::with_capacity(units.len() + 2);
    write_uleb(&mut out, utf16_len);
    for unit in units {
        match unit {
            0x0001..=0x007f => out.push(unit as u8),
            0x0000 | 0x0080..=0x07ff => {
                out.push(0xc0 | (unit >> 6) as u8);
                out.push(0x80 | (unit & 0x3f) as u8);
            }
            _ => {
                out.push(0xe0 | (unit >> 12) as u8);
                out.push(0x80 | ((unit >> 6) & 0x3f) as u8);
                out.push(0x80 | (unit & 0x3f) as u8);
            }
        }
    }
    out.push(0);
    Ok(out)
}

/// One deduplicated type list, in first-reference order.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TypeListInv {
    orig_off: u32,
    items: Vec<u16>,
}

/// One parsed annotation directory, with the offsets it references.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AnnotationDir {
    orig_off: u32,
    class_ann_off: u32,
    field_anns: Vec<(u32, u32)>,
    method_anns: Vec<(u32, u32)>,
    param_anns: Vec<(u32, u32)>,
}

/// One deduplicated opaque item: original byte span, in first-reference
/// order. The bytes are copied verbatim; only the size is computed here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SpanInv {
    orig_off: u32,
    start: usize,
    end: usize,
}

/// One code item to emit, in emission order.
#[derive(Debug, Clone, PartialEq, Eq)]
enum CodeInv {
    /// Copy the original bytes (span), patching only `debug_info_off`.
    /// Tries and catch handlers travel with the block as one unit.
    Copied {
        old_off: u32,
        start: usize,
        end: usize,
        debug_off: u32,
    },
    /// Build a fresh item from `NewCode`, keeping the original
    /// `ins_size`/`outs_size` and dropping tries and debug info.
    Rewritten {
        method_idx: u32,
        new: NewCode,
        ins_size: u16,
        outs_size: u16,
    },
}

impl CodeInv {
    fn encoded_size(&self) -> usize {
        match self {
            Self::Copied { start, end, .. } => end - start,
            Self::Rewritten { new, .. } => 16 + new.insns.len() * 2,
        }
    }
}

/// Everything the emitter needs from the input: the data-section
/// inventory reachable from the known roots, in first-reference order.
#[derive(Debug)]
struct Inventory {
    /// Encoded `string_data` per string index (renames applied).
    strings: Vec<Vec<u8>>,
    type_lists: Vec<TypeListInv>,
    /// Annotation directories, one per distinct `annotations_off`,
    /// in first-reference (class) order.
    dirs: Vec<AnnotationDir>,
    /// Annotation set ref lists (parameter annotations).
    ref_lists: Vec<SpanInv>,
    /// Annotation sets (field / method / class annotations).
    set_items: Vec<SpanInv>,
    /// Annotation items.
    ann_items: Vec<SpanInv>,
    /// Encoded arrays (`static_values_off`).
    encoded_arrays: Vec<SpanInv>,
    /// Code items in emission order.
    code: Vec<CodeInv>,
    /// Debug info blobs, in first-reference order from the code items.
    debug_infos: Vec<SpanInv>,
    /// Code items whose `debug_info_off` the plan dropped to 0.
    debug_info_dropped: usize,
    /// `method_idx` -> original `code_off`, for every method with code.
    methods_with_code: BTreeMap<u32, u32>,
}

/// Build the data-section inventory from the known roots. All sizes are
/// computed here so the layout pass can assign offsets without touching
/// the input bytes again.
///
/// `drop_debug_info` names methods whose debug info is dropped: a code
/// item shared by several methods is dropped only when *every* method
/// sharing it is in the set, so an unselected method never loses its
/// debug info to another method's drop request.
fn collect_inventory(
    dex: &DexFile,
    renames: &BTreeMap<u32, String>,
    rewritten: &BTreeMap<u32, NewCode>,
    drop_debug_info: &BTreeSet<u32>,
) -> Result<Inventory> {
    let mut strings = Vec::with_capacity(dex.strings.len());
    for (index, string) in dex.strings.iter().enumerate() {
        let value = renames
            .get(&u32::try_from(index).map_err(|_| DexError::InvalidIndex {
                kind: "string",
                index: u32::MAX,
            })?)
            .map_or(string.value.as_str(), String::as_str);
        strings.push(encode_string_data(value)?);
    }

    let mut type_lists: Vec<TypeListInv> = Vec::new();
    let mut type_list_seen: BTreeSet<u32> = BTreeSet::new();
    let add_type_list = |inventory: &mut Vec<TypeListInv>,
                         seen: &mut BTreeSet<u32>,
                         orig_off: u32,
                         items: Vec<u16>|
     -> Result<()> {
        if seen.insert(orig_off) {
            inventory.push(TypeListInv { orig_off, items });
        }
        Ok(())
    };
    for proto in &dex.protos {
        if proto.parameters_off != 0 {
            add_type_list(
                &mut type_lists,
                &mut type_list_seen,
                proto.parameters_off,
                proto.parameters.clone(),
            )?;
        }
    }
    for class in &dex.classes {
        if class.interfaces_off != 0 {
            let items = read_type_list(&dex.bytes, class.interfaces_off)?;
            add_type_list(
                &mut type_lists,
                &mut type_list_seen,
                class.interfaces_off,
                items,
            )?;
        }
    }

    let mut dirs = Vec::new();
    let mut dir_seen: BTreeSet<u32> = BTreeSet::new();
    let mut ref_lists: Vec<SpanInv> = Vec::new();
    let mut set_items: Vec<SpanInv> = Vec::new();
    let mut ann_items: Vec<SpanInv> = Vec::new();
    let mut ref_seen: BTreeSet<u32> = BTreeSet::new();
    let mut set_seen: BTreeSet<u32> = BTreeSet::new();
    let mut ann_seen: BTreeSet<u32> = BTreeSet::new();
    for class in &dex.classes {
        if class.annotations_off == 0 {
            continue;
        }
        let dir = parse_annotation_directory(&dex.bytes, class.annotations_off)?;
        // Class annotation, field and method annotation sets, then the
        // parameter ref lists, in directory order.
        let mut set_offs: Vec<u32> = Vec::new();
        if dir.class_ann_off != 0 {
            set_offs.push(dir.class_ann_off);
        }
        for (_, off) in dir.field_anns.iter().chain(dir.method_anns.iter()) {
            set_offs.push(*off);
        }
        for (_, off) in &dir.param_anns {
            let end = parse_ref_list(&dex.bytes, *off)?;
            if ref_seen.insert(*off) {
                ref_lists.push(SpanInv {
                    orig_off: *off,
                    start: *off as usize,
                    end,
                });
            }
            for entry in read_ref_list_entries(&dex.bytes, *off)? {
                set_offs.push(entry);
            }
        }
        for off in set_offs {
            let end = parse_set_item(&dex.bytes, off)?;
            if set_seen.insert(off) {
                set_items.push(SpanInv {
                    orig_off: off,
                    start: off as usize,
                    end,
                });
            }
            for entry in read_set_item_entries(&dex.bytes, off)? {
                if ann_seen.insert(entry) {
                    let end = encoded_annotation_end(&dex.bytes, entry as usize + 1)?;
                    ann_items.push(SpanInv {
                        orig_off: entry,
                        start: entry as usize,
                        end,
                    });
                }
            }
        }
        // One directory per distinct offset: several classes may share
        // the same annotations directory, and emitting it once keeps the
        // layout, the map count and the class references consistent.
        if dir_seen.insert(dir.orig_off) {
            dirs.push(dir);
        }
    }

    let mut encoded_arrays = Vec::new();
    let mut array_seen: BTreeSet<u32> = BTreeSet::new();
    for class in &dex.classes {
        if class.static_values_off == 0 {
            continue;
        }
        if array_seen.insert(class.static_values_off) {
            let end = encoded_array_end(&dex.bytes, class.static_values_off as usize)?;
            encoded_arrays.push(SpanInv {
                orig_off: class.static_values_off,
                start: class.static_values_off as usize,
                end,
            });
        }
    }

    let mut code: Vec<CodeInv> = Vec::new();
    let mut copied_seen: BTreeSet<u32> = BTreeSet::new();
    let mut methods_with_code: BTreeMap<u32, u32> = BTreeMap::new();
    let mut debug_infos: Vec<SpanInv> = Vec::new();
    let mut debug_seen: BTreeSet<u32> = BTreeSet::new();
    let mut debug_info_dropped: usize = 0;
    // Every method sharing one code item, by that item's offset. A
    // shared item is dropped only when all of its owners are in the
    // drop set; the map is built up front so the decision is the same
    // whichever owner the loop reaches first.
    let mut methods_by_code_off: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();
    for data in dex.class_data.values() {
        for method in data.methods() {
            if method.code_off != 0 {
                methods_by_code_off
                    .entry(method.code_off)
                    .or_default()
                    .insert(method.method_idx);
            }
        }
    }
    let add_debug =
        |debug_infos: &mut Vec<SpanInv>, seen: &mut BTreeSet<u32>, debug_off: u32| -> Result<()> {
            if debug_off != 0 && seen.insert(debug_off) {
                let end = debug_info_end(&dex.bytes, debug_off as usize)?;
                debug_infos.push(SpanInv {
                    orig_off: debug_off,
                    start: debug_off as usize,
                    end,
                });
            }
            Ok(())
        };
    for data in dex.class_data.values() {
        for method in data.methods() {
            if method.code_off == 0 {
                continue;
            }
            methods_with_code.insert(method.method_idx, method.code_off);
            if let Some(new) = rewritten.get(&method.method_idx) {
                let original =
                    dex.code_items
                        .get(&method.code_off)
                        .ok_or(DexError::InvalidOffset {
                            context: "code item for rewritten method".into(),
                            offset: method.code_off,
                        })?;
                if new.insns.len() > u32::MAX as usize {
                    return Err(DexError::InvalidInstruction {
                        offset: 0,
                        reason: "rewritten code item is too large".into(),
                    });
                }
                code.push(CodeInv::Rewritten {
                    method_idx: method.method_idx,
                    new: new.clone(),
                    ins_size: original.ins_size,
                    outs_size: original.outs_size,
                });
                continue;
            }
            if copied_seen.insert(method.code_off) {
                let original =
                    dex.code_items
                        .get(&method.code_off)
                        .ok_or(DexError::InvalidOffset {
                            context: "code item".into(),
                            offset: method.code_off,
                        })?;
                let (start, end) = code_item_span(&dex.bytes, original)?;
                // Drop the debug info only when every method sharing
                // this code item asked for the drop. A partially
                // selected shared item keeps its blob: the unselected
                // owner still references it, and the report counts
                // only the items actually dropped.
                let drop = original.debug_info_off != 0
                    && methods_by_code_off
                        .get(&method.code_off)
                        .is_some_and(|owners| {
                            owners.iter().all(|owner| drop_debug_info.contains(owner))
                        });
                let debug_off = if drop {
                    debug_info_dropped += 1;
                    0
                } else {
                    original.debug_info_off
                };
                code.push(CodeInv::Copied {
                    old_off: method.code_off,
                    start,
                    end,
                    debug_off,
                });
                if !drop {
                    add_debug(&mut debug_infos, &mut debug_seen, original.debug_info_off)?;
                }
            }
        }
    }

    Ok(Inventory {
        strings,
        type_lists,
        dirs,
        ref_lists,
        set_items,
        ann_items,
        encoded_arrays,
        code,
        debug_infos,
        debug_info_dropped,
        methods_with_code,
    })
}

/// Read a `type_list` (u32 count, then u16 type indices) from the input.
fn read_type_list(bytes: &[u8], offset: u32) -> Result<Vec<u16>> {
    if !offset.is_multiple_of(4) {
        return Err(DexError::InvalidOffset {
            context: "type_list alignment".into(),
            offset,
        });
    }
    let count = read_u32_at(bytes, offset as usize, "type_list size")? as usize;
    let end = (offset as usize)
        .checked_add(4)
        .and_then(|value| value.checked_add(count.checked_mul(2)?))
        .ok_or(DexError::InvalidOffset {
            context: "type_list".into(),
            offset,
        })?;
    if end > bytes.len() {
        return Err(DexError::Truncated {
            context: "type_list".into(),
            offset: offset as usize,
        });
    }
    let mut items = Vec::with_capacity(count);
    for index in 0..count {
        items.push(read_u16_at(
            bytes,
            offset as usize + 4 + index * 2,
            "type_list item",
        )?);
    }
    Ok(items)
}

/// Parse an `annotations_directory_item` at `offset`.
fn parse_annotation_directory(bytes: &[u8], offset: u32) -> Result<AnnotationDir> {
    let start = offset as usize;
    let class_ann_off = read_u32_at(bytes, start, "annotations class_annotations_off")?;
    let fields_size = read_u32_at(bytes, start + 4, "annotations fields_size")? as usize;
    let methods_size = read_u32_at(bytes, start + 8, "annotations methods_size")? as usize;
    let params_size = read_u32_at(bytes, start + 12, "annotations params_size")? as usize;
    let mut cursor = start + 16;
    let read_entries = |cursor: &mut usize, count: usize| -> Result<Vec<(u32, u32)>> {
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            let first = read_u32_at(bytes, *cursor, "annotation directory entry")?;
            let second = read_u32_at(bytes, *cursor + 4, "annotation directory entry")?;
            *cursor += 8;
            entries.push((first, second));
        }
        Ok(entries)
    };
    let field_anns = read_entries(&mut cursor, fields_size)?;
    let method_anns = read_entries(&mut cursor, methods_size)?;
    let param_anns = read_entries(&mut cursor, params_size)?;
    Ok(AnnotationDir {
        orig_off: offset,
        class_ann_off,
        field_anns,
        method_anns,
        param_anns,
    })
}

/// End offset (exclusive) of an `annotation_set_ref_list` at `offset`.
fn parse_ref_list(bytes: &[u8], offset: u32) -> Result<usize> {
    let size = read_u32_at(bytes, offset as usize, "annotation_set_ref_list size")? as usize;
    let end = (offset as usize)
        .checked_add(4)
        .and_then(|value| value.checked_add(size.checked_mul(4)?))
        .ok_or(DexError::InvalidOffset {
            context: "annotation_set_ref_list".into(),
            offset,
        })?;
    if end > bytes.len() {
        return Err(DexError::Truncated {
            context: "annotation_set_ref_list".into(),
            offset: offset as usize,
        });
    }
    Ok(end)
}

/// The set-item offsets listed in an `annotation_set_ref_list`.
fn read_ref_list_entries(bytes: &[u8], offset: u32) -> Result<Vec<u32>> {
    let size = read_u32_at(bytes, offset as usize, "annotation_set_ref_list size")? as usize;
    let mut entries = Vec::with_capacity(size);
    for index in 0..size {
        entries.push(read_u32_at(
            bytes,
            offset as usize + 4 + index * 4,
            "annotation_set_ref_list entry",
        )?);
    }
    Ok(entries)
}

/// End offset (exclusive) of an `annotation_set_item` at `offset`.
fn parse_set_item(bytes: &[u8], offset: u32) -> Result<usize> {
    parse_ref_list(bytes, offset)
}

/// The annotation-item offsets listed in an `annotation_set_item`.
fn read_set_item_entries(bytes: &[u8], offset: u32) -> Result<Vec<u32>> {
    read_ref_list_entries(bytes, offset)
}

/// End offset (exclusive) of an `encoded_array_item` at `offset`:
/// ULEB128 size followed by that many encoded values.
fn encoded_array_end(bytes: &[u8], offset: usize) -> Result<usize> {
    let (size, mut cursor) = read_uleb(bytes, offset)?;
    for _ in 0..size {
        cursor = encoded_value_end(bytes, cursor)?;
    }
    Ok(cursor)
}

/// End offset (exclusive) of an `encoded_annotation` starting at
/// `offset` (past the `visibility` byte): ULEB128 type index, ULEB128
/// size, then that many (`name_idx`, encoded value) pairs.
fn encoded_annotation_end(bytes: &[u8], offset: usize) -> Result<usize> {
    let (_, mut cursor) = read_uleb(bytes, offset)?;
    let (size, next) = read_uleb(bytes, cursor)?;
    cursor = next;
    for _ in 0..size {
        let (_, next) = read_uleb(bytes, cursor)?;
        cursor = next;
        cursor = encoded_value_end(bytes, cursor)?;
    }
    Ok(cursor)
}

/// End offset (exclusive) of one `encoded_value` at `offset`. The first
/// byte is `(value_arg << 5) | value_type` (value type in the low five
/// bits, argument in the high three); most types take `value_arg + 1`
/// payload bytes, arrays and annotations recurse, and null / boolean
/// take none.
fn encoded_value_end(bytes: &[u8], offset: usize) -> Result<usize> {
    let first = *bytes.get(offset).ok_or(DexError::Truncated {
        context: "encoded_value".into(),
        offset,
    })?;
    let value_type = first & 0x1f;
    let value_arg = usize::from(first >> 5);
    match value_type {
        // byte, short, char, int, long, float, double, method type,
        // method handle, string, type, field, method, enum: the index or
        // the value occupies value_arg + 1 bytes.
        0x00 | 0x02 | 0x03 | 0x04 | 0x06 | 0x10 | 0x11 | 0x15 | 0x16 | 0x17 | 0x18 | 0x19
        | 0x1a | 0x1b => {
            let end = offset
                .checked_add(1)
                .and_then(|value| value.checked_add(value_arg + 1))
                .ok_or(DexError::InvalidOffset {
                    context: "encoded_value".into(),
                    offset: offset as u32,
                })?;
            if end > bytes.len() {
                return Err(DexError::Truncated {
                    context: "encoded_value".into(),
                    offset,
                });
            }
            Ok(end)
        }
        0x1c => {
            // array: ULEB128 size, then that many encoded values.
            let (size, mut cursor) = read_uleb(bytes, offset + 1)?;
            for _ in 0..size {
                cursor = encoded_value_end(bytes, cursor)?;
            }
            Ok(cursor)
        }
        0x1d => encoded_annotation_end(bytes, offset + 1),
        0x1e | 0x1f => Ok(offset + 1),
        _ => Err(DexError::InvalidInstruction {
            offset: offset as u32,
            reason: format!("unknown encoded value type 0x{value_type:02x}"),
        }),
    }
}

/// End offset (exclusive) of a `debug_info_item` at `offset`: ULEB128
/// line start, ULEB128 parameter count, that many ULEB128 parameter name
/// indices, then debug opcodes until `DBG_END_SEQUENCE` (`0x00`).
/// Opcodes `0x0a..=0xff` are single-byte special opcodes.
fn debug_info_end(bytes: &[u8], offset: usize) -> Result<usize> {
    let (_, mut cursor) = read_uleb(bytes, offset)?;
    let (params, next) = read_uleb(bytes, cursor)?;
    cursor = next;
    for _ in 0..params {
        let (_, next) = read_uleb(bytes, cursor)?;
        cursor = next;
    }
    loop {
        let opcode = *bytes.get(cursor).ok_or(DexError::Truncated {
            context: "debug_info_item".into(),
            offset: cursor,
        })?;
        cursor += 1;
        match opcode {
            0x00 => break,
            0x01 | 0x06 | 0x09 => {
                let (_, next) = read_uleb(bytes, cursor)?;
                cursor = next;
            }
            0x02 => {
                let (_, next) = read_sleb(bytes, cursor)?;
                cursor = next;
            }
            0x03 => {
                for _ in 0..3 {
                    let (_, next) = read_uleb(bytes, cursor)?;
                    cursor = next;
                }
            }
            0x04 => {
                for _ in 0..4 {
                    let (_, next) = read_uleb(bytes, cursor)?;
                    cursor = next;
                }
            }
            // 0x05, 0x07 and 0x08 take no operands; any other byte is
            // likewise skipped rather than failing the scan.
            _ => {}
        }
    }
    Ok(cursor)
}

/// Byte span `[start, end)` of one code item in the input, including the
/// 16-byte header, the instructions, the alignment padding (when the
/// instruction count is odd and tries exist), the try items, and the whole
/// catch-handler list. The handler list has no explicit length, so its
/// end is found by walking it exactly as the parser does.
fn code_item_span(bytes: &[u8], code: &CodeItem) -> Result<(usize, usize)> {
    let start = code.offset as usize;
    let insns_end = start
        .checked_add(16)
        .and_then(|value| value.checked_add(code.insns_size as usize * 2))
        .ok_or(DexError::InvalidOffset {
            context: "code_item instructions".into(),
            offset: code.offset,
        })?;
    if insns_end > bytes.len() {
        return Err(DexError::Truncated {
            context: "code_item instructions".into(),
            offset: start,
        });
    }
    if code.tries_size == 0 {
        return Ok((start, insns_end));
    }
    let mut cursor = insns_end;
    if !code.insns_size.is_multiple_of(2) {
        cursor += 2;
    }
    cursor += code.tries_size as usize * 8;
    if cursor > bytes.len() {
        return Err(DexError::Truncated {
            context: "code_item try items".into(),
            offset: start,
        });
    }
    let (handler_count, mut cursor) = read_uleb(bytes, cursor)?;
    for _ in 0..handler_count {
        let (signed_size, next) = read_sleb(bytes, cursor)?;
        cursor = next;
        let typed_count = signed_size.unsigned_abs();
        for _ in 0..typed_count {
            let (_, next) = read_uleb(bytes, cursor)?;
            cursor = next;
            let (_, next) = read_uleb(bytes, cursor)?;
            cursor = next;
        }
        if signed_size <= 0 {
            let (_, next) = read_uleb(bytes, cursor)?;
            cursor = next;
        }
    }
    Ok((start, cursor))
}

/// One `map_list` entry: item type, item count, offset of the first item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MapEntry {
    item_type: u16,
    count: u32,
    offset: u32,
}

/// The complete output layout: every section offset and every relocated
/// reference, computed from the inventory and the assumed `code_off`
/// ULEB widths.
#[derive(Debug)]
struct Layout {
    string_ids_off: u32,
    type_ids_off: u32,
    proto_ids_off: u32,
    field_ids_off: u32,
    method_ids_off: u32,
    class_defs_off: u32,
    data_off: u32,
    map_off: u32,
    file_size: u32,
    string_data_off: Vec<u32>,
    proto_parameters_off: Vec<u32>,
    class_interfaces_off: Vec<u32>,
    class_annotations_off: Vec<u32>,
    class_data_off: Vec<u32>,
    class_static_values_off: Vec<u32>,
    /// `method_idx` -> new `code_off` (only methods with code).
    method_code_off: BTreeMap<u32, u32>,
    /// New offset per emitted code item, parallel to `inventory.code`.
    code_item_off: Vec<u32>,
    type_list_off: BTreeMap<u32, u32>,
    dir_off: BTreeMap<u32, u32>,
    ref_list_off: BTreeMap<u32, u32>,
    set_item_off: BTreeMap<u32, u32>,
    ann_item_off: BTreeMap<u32, u32>,
    encoded_array_off: BTreeMap<u32, u32>,
    debug_info_off: BTreeMap<u32, u32>,
    map_entries: Vec<MapEntry>,
}

fn align4(value: usize) -> usize {
    value.next_multiple_of(4)
}

/// Size of one re-encoded `class_data` item when the `code_off` of each
/// method encodes in the assumed `widths`. The encoded field/method
/// indices must be sorted ascending (as the format requires); an unsorted
/// list is refused rather than encoded with a wrapping difference.
fn class_data_encoded_size(data: &ClassData, widths: &BTreeMap<u32, u8>) -> Result<usize> {
    let mut size = uleb_len(data.static_fields.len() as u32) as usize
        + uleb_len(data.instance_fields.len() as u32) as usize
        + uleb_len(data.direct_methods.len() as u32) as usize
        + uleb_len(data.virtual_methods.len() as u32) as usize;
    for fields in [&data.static_fields, &data.instance_fields] {
        let mut previous: Option<u32> = None;
        for field in fields {
            let diff = match previous {
                None => field.field_idx,
                Some(prev) => field.field_idx.checked_sub(prev).ok_or_else(|| {
                    DexError::InvalidHeader("class_data fields are not sorted".into())
                })?,
            };
            size += uleb_len(diff) as usize + uleb_len(field.access_flags) as usize;
            previous = Some(field.field_idx);
        }
    }
    for methods in [&data.direct_methods, &data.virtual_methods] {
        let mut previous: Option<u32> = None;
        for method in methods {
            let diff = match previous {
                None => method.method_idx,
                Some(prev) => method.method_idx.checked_sub(prev).ok_or_else(|| {
                    DexError::InvalidHeader("class_data methods are not sorted".into())
                })?,
            };
            size += uleb_len(diff) as usize + uleb_len(method.access_flags) as usize;
            size += if method.code_off == 0 {
                1
            } else {
                usize::from(widths.get(&method.method_idx).copied().unwrap_or(1))
            };
            previous = Some(method.method_idx);
        }
    }
    Ok(size)
}

/// Assign every offset in canonical layout order, using the assumed
/// `code_off` widths for the `class_data` sizes. Sections with zero
/// items get offset 0 (as the format requires) and take no space.
fn compute_layout(
    dex: &DexFile,
    inventory: &Inventory,
    widths: &BTreeMap<u32, u8>,
) -> Result<Layout> {
    let mut cursor = DEX_HEADER_SIZE as usize;
    let take = |cursor: &mut usize, count: usize, item_size: usize| -> u32 {
        if count == 0 {
            return 0;
        }
        let off = *cursor;
        *cursor += count * item_size;
        off as u32
    };
    let string_ids_off = take(&mut cursor, dex.strings.len(), 4);
    let type_ids_off = take(&mut cursor, dex.types.len(), 4);
    let proto_ids_off = take(&mut cursor, dex.protos.len(), 12);
    let field_ids_off = take(&mut cursor, dex.fields.len(), 8);
    let method_ids_off = take(&mut cursor, dex.methods.len(), 8);
    let class_defs_off = take(&mut cursor, dex.classes.len(), 32);
    let data_off = cursor as u32;

    let mut map_entries: Vec<MapEntry> = Vec::new();
    let push_entry = |entries: &mut Vec<MapEntry>, item_type: u16, count: usize, off: u32| {
        if count > 0 {
            entries.push(MapEntry {
                item_type,
                count: count as u32,
                offset: off,
            });
        }
    };
    // Header and id sections, in offset order.
    map_entries.push(MapEntry {
        item_type: TYPE_HEADER_ITEM,
        count: 1,
        offset: 0,
    });
    push_entry(
        &mut map_entries,
        TYPE_STRING_ID_ITEM,
        dex.strings.len(),
        string_ids_off,
    );
    push_entry(
        &mut map_entries,
        TYPE_TYPE_ID_ITEM,
        dex.types.len(),
        type_ids_off,
    );
    push_entry(
        &mut map_entries,
        TYPE_PROTO_ID_ITEM,
        dex.protos.len(),
        proto_ids_off,
    );
    push_entry(
        &mut map_entries,
        TYPE_FIELD_ID_ITEM,
        dex.fields.len(),
        field_ids_off,
    );
    push_entry(
        &mut map_entries,
        TYPE_METHOD_ID_ITEM,
        dex.methods.len(),
        method_ids_off,
    );
    push_entry(
        &mut map_entries,
        TYPE_CLASS_DEF_ITEM,
        dex.classes.len(),
        class_defs_off,
    );

    // string_data, packed, in string order.
    let mut string_data_off = Vec::with_capacity(dex.strings.len());
    for item in &inventory.strings {
        string_data_off.push(cursor as u32);
        cursor += item.len();
    }
    if !inventory.strings.is_empty() {
        map_entries.push(MapEntry {
            item_type: TYPE_STRING_DATA_ITEM,
            count: inventory.strings.len() as u32,
            offset: string_data_off[0],
        });
    }

    // type_lists, 4-byte aligned, first-reference order.
    let mut type_list_off: BTreeMap<u32, u32> = BTreeMap::new();
    for list in &inventory.type_lists {
        cursor = align4(cursor);
        type_list_off.insert(list.orig_off, cursor as u32);
        cursor += 4 + list.items.len() * 2;
    }
    if !inventory.type_lists.is_empty() {
        // First in emission order (file order), not smallest original
        // offset: the map offset is where the section starts.
        let first = type_list_off
            .get(&inventory.type_lists[0].orig_off)
            .copied()
            .ok_or(DexError::InvalidOffset {
                context: "type_list".into(),
                offset: 0,
            })?;
        map_entries.push(MapEntry {
            item_type: TYPE_TYPE_LIST,
            count: inventory.type_lists.len() as u32,
            offset: first,
        });
    }

    // Annotation directories, ref lists, set items, annotation items:
    // each 4-byte aligned. Directories are keyed by class position.
    let mut dir_off: BTreeMap<u32, u32> = BTreeMap::new();
    for dir in &inventory.dirs {
        cursor = align4(cursor);
        let size = 16 + (dir.field_anns.len() + dir.method_anns.len() + dir.param_anns.len()) * 8;
        dir_off.insert(dir.orig_off, cursor as u32);
        cursor += size;
    }
    if !inventory.dirs.is_empty() {
        let first =
            dir_off
                .get(&inventory.dirs[0].orig_off)
                .copied()
                .ok_or(DexError::InvalidOffset {
                    context: "annotations directory".into(),
                    offset: 0,
                })?;
        map_entries.push(MapEntry {
            item_type: TYPE_ANNOTATIONS_DIRECTORY_ITEM,
            count: inventory.dirs.len() as u32,
            offset: first,
        });
    }
    let mut ref_list_off: BTreeMap<u32, u32> = BTreeMap::new();
    for item in &inventory.ref_lists {
        cursor = align4(cursor);
        ref_list_off.insert(item.orig_off, cursor as u32);
        cursor += item.end - item.start;
    }
    if !inventory.ref_lists.is_empty() {
        let first = ref_list_off
            .get(&inventory.ref_lists[0].orig_off)
            .copied()
            .ok_or(DexError::InvalidOffset {
                context: "annotation set ref list".into(),
                offset: 0,
            })?;
        map_entries.push(MapEntry {
            item_type: TYPE_ANNOTATION_SET_REF_LIST,
            count: inventory.ref_lists.len() as u32,
            offset: first,
        });
    }
    let mut set_item_off: BTreeMap<u32, u32> = BTreeMap::new();
    for item in &inventory.set_items {
        cursor = align4(cursor);
        set_item_off.insert(item.orig_off, cursor as u32);
        cursor += item.end - item.start;
    }
    if !inventory.set_items.is_empty() {
        let first = set_item_off
            .get(&inventory.set_items[0].orig_off)
            .copied()
            .ok_or(DexError::InvalidOffset {
                context: "annotation set item".into(),
                offset: 0,
            })?;
        map_entries.push(MapEntry {
            item_type: TYPE_ANNOTATION_SET_ITEM,
            count: inventory.set_items.len() as u32,
            offset: first,
        });
    }
    let mut ann_item_off: BTreeMap<u32, u32> = BTreeMap::new();
    for item in &inventory.ann_items {
        cursor = align4(cursor);
        ann_item_off.insert(item.orig_off, cursor as u32);
        cursor += item.end - item.start;
    }
    if !inventory.ann_items.is_empty() {
        let first = ann_item_off
            .get(&inventory.ann_items[0].orig_off)
            .copied()
            .ok_or(DexError::InvalidOffset {
                context: "annotation item".into(),
                offset: 0,
            })?;
        map_entries.push(MapEntry {
            item_type: TYPE_ANNOTATION_ITEM,
            count: inventory.ann_items.len() as u32,
            offset: first,
        });
    }

    // Encoded arrays, packed.
    let mut encoded_array_off: BTreeMap<u32, u32> = BTreeMap::new();
    for item in &inventory.encoded_arrays {
        encoded_array_off.insert(item.orig_off, cursor as u32);
        cursor += item.end - item.start;
    }
    if !inventory.encoded_arrays.is_empty() {
        let first = encoded_array_off
            .get(&inventory.encoded_arrays[0].orig_off)
            .copied()
            .ok_or(DexError::InvalidOffset {
                context: "encoded array".into(),
                offset: 0,
            })?;
        map_entries.push(MapEntry {
            item_type: TYPE_ENCODED_ARRAY_ITEM,
            count: inventory.encoded_arrays.len() as u32,
            offset: first,
        });
    }

    // class_data, 4-byte aligned, in class order. The sizes use the
    // assumed code_off widths; the driver iterates until they settle.
    let mut class_data_off = Vec::with_capacity(dex.classes.len());
    for class in &dex.classes {
        if class.class_data_off == 0 {
            class_data_off.push(0);
            continue;
        }
        cursor = align4(cursor);
        let data = dex
            .class_data
            .get(&class.class_idx)
            .ok_or(DexError::InvalidOffset {
                context: "class_data".into(),
                offset: class.class_data_off,
            })?;
        let size = class_data_encoded_size(data, widths)?;
        class_data_off.push(cursor as u32);
        cursor += size;
    }
    let class_data_count = class_data_off.iter().filter(|off| **off != 0).count();
    if class_data_count > 0 {
        let first = class_data_off.iter().copied().find(|off| *off != 0).ok_or(
            DexError::InvalidOffset {
                context: "class_data".into(),
                offset: 0,
            },
        )?;
        map_entries.push(MapEntry {
            item_type: TYPE_CLASS_DATA_ITEM,
            count: class_data_count as u32,
            offset: first,
        });
    }

    // Code items, 4-byte aligned, in inventory (emission) order. The
    // reverse map keeps shared code items O(n): every method that shared
    // one original item points at the single copied replacement.
    let mut methods_by_code_off: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    for (method_idx, orig_off) in &inventory.methods_with_code {
        methods_by_code_off
            .entry(*orig_off)
            .or_default()
            .push(*method_idx);
    }
    let mut code_item_off = Vec::with_capacity(inventory.code.len());
    let mut method_code_off: BTreeMap<u32, u32> = BTreeMap::new();
    for item in &inventory.code {
        cursor = align4(cursor);
        let new_off = cursor as u32;
        code_item_off.push(new_off);
        cursor += item.encoded_size();
        match item {
            CodeInv::Copied { old_off, .. } => {
                if let Some(methods) = methods_by_code_off.get(old_off) {
                    for method_idx in methods {
                        method_code_off.insert(*method_idx, new_off);
                    }
                }
            }
            CodeInv::Rewritten { method_idx, .. } => {
                method_code_off.insert(*method_idx, new_off);
            }
        }
    }
    if !inventory.code.is_empty() {
        map_entries.push(MapEntry {
            item_type: TYPE_CODE_ITEM,
            count: inventory.code.len() as u32,
            offset: code_item_off[0],
        });
    }

    // Debug info, packed, in first-reference order.
    let mut debug_info_off: BTreeMap<u32, u32> = BTreeMap::new();
    for item in &inventory.debug_infos {
        debug_info_off.insert(item.orig_off, cursor as u32);
        cursor += item.end - item.start;
    }
    if !inventory.debug_infos.is_empty() {
        let first = debug_info_off
            .get(&inventory.debug_infos[0].orig_off)
            .copied()
            .ok_or(DexError::InvalidOffset {
                context: "debug info".into(),
                offset: 0,
            })?;
        map_entries.push(MapEntry {
            item_type: TYPE_DEBUG_INFO_ITEM,
            count: inventory.debug_infos.len() as u32,
            offset: first,
        });
    }

    // map_list last, 4-byte aligned.
    cursor = align4(cursor);
    let map_off = cursor as u32;
    let map_size = 4 + (map_entries.len() + 1) * 12;
    cursor += map_size;
    map_entries.push(MapEntry {
        item_type: TYPE_MAP_LIST,
        count: 1,
        offset: map_off,
    });

    let file_size = cursor as u32;

    // Relocated references for the fixed sections and class defs.
    let proto_parameters_off: Vec<u32> = dex
        .protos
        .iter()
        .map(|proto| {
            if proto.parameters_off == 0 {
                0
            } else {
                type_list_off
                    .get(&proto.parameters_off)
                    .copied()
                    .unwrap_or(0)
            }
        })
        .collect();
    let mut class_interfaces_off = Vec::with_capacity(dex.classes.len());
    let mut class_annotations_off = Vec::with_capacity(dex.classes.len());
    let mut class_static_values_off = Vec::with_capacity(dex.classes.len());
    for class in &dex.classes {
        class_interfaces_off.push(if class.interfaces_off == 0 {
            0
        } else {
            type_list_off
                .get(&class.interfaces_off)
                .copied()
                .unwrap_or(0)
        });
        class_annotations_off.push(if class.annotations_off == 0 {
            0
        } else {
            dir_off.get(&class.annotations_off).copied().unwrap_or(0)
        });
        class_static_values_off.push(if class.static_values_off == 0 {
            0
        } else {
            encoded_array_off
                .get(&class.static_values_off)
                .copied()
                .unwrap_or(0)
        });
    }

    Ok(Layout {
        string_ids_off,
        type_ids_off,
        proto_ids_off,
        field_ids_off,
        method_ids_off,
        class_defs_off,
        data_off,
        map_off,
        file_size,
        string_data_off,
        proto_parameters_off,
        class_interfaces_off,
        class_annotations_off,
        class_data_off,
        class_static_values_off,
        method_code_off,
        code_item_off,
        type_list_off,
        dir_off,
        ref_list_off,
        set_item_off,
        ann_item_off,
        encoded_array_off,
        debug_info_off,
        map_entries,
    })
}

/// Sequential writer that refuses to overshoot a planned offset: every
/// section start is checked against the layout, so a layout/emit
/// mismatch fails closed instead of producing a shifted file.
struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    fn new(capacity: usize) -> Self {
        Self {
            buf: Vec::with_capacity(capacity),
        }
    }

    fn pad_until(&mut self, expected: usize, context: &'static str) -> Result<()> {
        if self.buf.len() > expected {
            return Err(DexError::InvalidOffset {
                context: context.to_owned(),
                offset: self.buf.len() as u32,
            });
        }
        while self.buf.len() < expected {
            self.buf.push(0);
        }
        Ok(())
    }

    fn u16(&mut self, value: u16) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    fn u32(&mut self, value: u32) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    fn bytes(&mut self, value: &[u8]) {
        self.buf.extend_from_slice(value);
    }

    fn uleb(&mut self, value: u32) {
        write_uleb(&mut self.buf, value);
    }
}

fn put_u32(buf: &mut [u8], offset: usize, value: u32) -> Result<()> {
    let dest = buf
        .get_mut(offset..offset + 4)
        .ok_or(DexError::InvalidOffset {
            context: "u32 header write".into(),
            offset: offset as u32,
        })?;
    dest.copy_from_slice(&value.to_le_bytes());
    Ok(())
}

/// Encode one `class_data` item from the model with the relocated
/// `code_off` values from the layout (minimum-width ULEB128).
fn encode_class_data(
    out: &mut Writer,
    data: &ClassData,
    code_offs: &BTreeMap<u32, u32>,
) -> Result<()> {
    out.uleb(data.static_fields.len() as u32);
    out.uleb(data.instance_fields.len() as u32);
    out.uleb(data.direct_methods.len() as u32);
    out.uleb(data.virtual_methods.len() as u32);
    for fields in [&data.static_fields, &data.instance_fields] {
        let mut previous: Option<u32> = None;
        for field in fields {
            let diff = match previous {
                None => field.field_idx,
                Some(prev) => field.field_idx.checked_sub(prev).ok_or_else(|| {
                    DexError::InvalidHeader("class_data fields are not sorted".into())
                })?,
            };
            out.uleb(diff);
            out.uleb(field.access_flags);
            previous = Some(field.field_idx);
        }
    }
    for methods in [&data.direct_methods, &data.virtual_methods] {
        let mut previous: Option<u32> = None;
        for method in methods {
            let diff = match previous {
                None => method.method_idx,
                Some(prev) => method.method_idx.checked_sub(prev).ok_or_else(|| {
                    DexError::InvalidHeader("class_data methods are not sorted".into())
                })?,
            };
            out.uleb(diff);
            out.uleb(method.access_flags);
            let code_off = if method.code_off == 0 {
                0
            } else {
                code_offs
                    .get(&method.method_idx)
                    .copied()
                    .ok_or(DexError::InvalidOffset {
                        context: "relocated code_off".into(),
                        offset: method.code_off,
                    })?
            };
            out.uleb(code_off);
            previous = Some(method.method_idx);
        }
    }
    Ok(())
}

/// Build one fresh code item from a `NewCode`, keeping the original
/// `ins_size`/`outs_size` and dropping tries and debug info (a `NewCode`
/// carries neither).
fn encode_new_code_item(new: &NewCode, ins_size: u16, outs_size: u16) -> Result<Vec<u8>> {
    let insns_size = u32::try_from(new.insns.len()).map_err(|_| DexError::InvalidInstruction {
        offset: 0,
        reason: "rewritten code item is too large".into(),
    })?;
    let mut out = Vec::with_capacity(16 + new.insns.len() * 2);
    out.extend_from_slice(&new.registers_size.to_le_bytes());
    out.extend_from_slice(&ins_size.to_le_bytes());
    out.extend_from_slice(&outs_size.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&insns_size.to_le_bytes());
    for unit in &new.insns {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    Ok(out)
}

/// Write the whole DEX in layout order, then patch the header and
/// refresh SHA-1 / Adler-32.
fn emit_bytes(
    dex: &DexFile,
    inventory: &Inventory,
    layout: &Layout,
    plan: &RewritePlan,
) -> Result<Vec<u8>> {
    let mut out = Writer::new(layout.file_size as usize);
    out.buf.resize(DEX_HEADER_SIZE as usize, 0);

    // Fixed sections. Empty sections have layout offset 0 and take no
    // space, so they are skipped entirely (padding to offset 0 would
    // overshoot the header already written).
    if !dex.strings.is_empty() {
        out.pad_until(layout.string_ids_off as usize, "string_ids")?;
        for off in &layout.string_data_off {
            out.u32(*off);
        }
    }
    if !dex.types.is_empty() {
        out.pad_until(layout.type_ids_off as usize, "type_ids")?;
        for type_id in &dex.types {
            out.u32(type_id.descriptor_idx);
        }
    }
    if !dex.protos.is_empty() {
        out.pad_until(layout.proto_ids_off as usize, "proto_ids")?;
        for (index, proto) in dex.protos.iter().enumerate() {
            out.u32(proto.shorty_idx);
            out.u32(proto.return_type_idx);
            out.u32(layout.proto_parameters_off[index]);
        }
    }
    if !dex.fields.is_empty() {
        out.pad_until(layout.field_ids_off as usize, "field_ids")?;
        for field in &dex.fields {
            out.u16(field.class_idx);
            out.u16(field.type_idx);
            out.u32(field.name_idx);
        }
    }
    if !dex.methods.is_empty() {
        out.pad_until(layout.method_ids_off as usize, "method_ids")?;
        for method in &dex.methods {
            out.u16(method.class_idx);
            out.u16(method.proto_idx);
            out.u32(method.name_idx);
        }
    }
    if !dex.classes.is_empty() {
        out.pad_until(layout.class_defs_off as usize, "class_defs")?;
        for (index, class) in dex.classes.iter().enumerate() {
            out.u32(class.class_idx);
            out.u32(class.access_flags);
            out.u32(class.superclass_idx);
            out.u32(layout.class_interfaces_off[index]);
            // A planned source-file drop writes NO_INDEX; anything else
            // keeps the class's own index, so the source file survives
            // the re-emit exactly.
            let source_file_idx = if plan
                .drop_source_files
                .contains(&u32::try_from(index).unwrap_or(u32::MAX))
            {
                NO_INDEX
            } else {
                class.source_file_idx
            };
            out.u32(source_file_idx);
            out.u32(layout.class_annotations_off[index]);
            out.u32(layout.class_data_off[index]);
            out.u32(layout.class_static_values_off[index]);
        }
    }

    // Data section.
    out.pad_until(layout.data_off as usize, "data section")?;
    for (index, item) in inventory.strings.iter().enumerate() {
        out.pad_until(layout.string_data_off[index] as usize, "string_data")?;
        out.bytes(item);
    }
    for list in &inventory.type_lists {
        let off =
            layout
                .type_list_off
                .get(&list.orig_off)
                .copied()
                .ok_or(DexError::InvalidOffset {
                    context: "type_list".into(),
                    offset: list.orig_off,
                })?;
        out.pad_until(off as usize, "type_list")?;
        out.u32(list.items.len() as u32);
        for item in &list.items {
            out.u16(*item);
        }
    }
    for dir in &inventory.dirs {
        let off = layout
            .dir_off
            .get(&dir.orig_off)
            .copied()
            .ok_or(DexError::InvalidOffset {
                context: "annotations directory".into(),
                offset: dir.orig_off,
            })?;
        out.pad_until(off as usize, "annotations directory")?;
        let class_ann = if dir.class_ann_off == 0 {
            0
        } else {
            layout
                .set_item_off
                .get(&dir.class_ann_off)
                .copied()
                .unwrap_or(0)
        };
        out.u32(class_ann);
        out.u32(dir.field_anns.len() as u32);
        out.u32(dir.method_anns.len() as u32);
        out.u32(dir.param_anns.len() as u32);
        for (index, off) in dir.field_anns.iter().chain(dir.method_anns.iter()) {
            out.u32(*index);
            out.u32(
                layout
                    .set_item_off
                    .get(off)
                    .copied()
                    .ok_or(DexError::InvalidOffset {
                        context: "annotation set item".into(),
                        offset: *off,
                    })?,
            );
        }
        for (index, off) in &dir.param_anns {
            out.u32(*index);
            out.u32(
                layout
                    .ref_list_off
                    .get(off)
                    .copied()
                    .ok_or(DexError::InvalidOffset {
                        context: "annotation set ref list".into(),
                        offset: *off,
                    })?,
            );
        }
    }
    for item in &inventory.ref_lists {
        let off =
            layout
                .ref_list_off
                .get(&item.orig_off)
                .copied()
                .ok_or(DexError::InvalidOffset {
                    context: "annotation set ref list".into(),
                    offset: item.orig_off,
                })?;
        out.pad_until(off as usize, "annotation set ref list")?;
        let entries = read_ref_list_entries(&dex.bytes, item.orig_off)?;
        out.u32(entries.len() as u32);
        for entry in entries {
            out.u32(
                layout
                    .set_item_off
                    .get(&entry)
                    .copied()
                    .ok_or(DexError::InvalidOffset {
                        context: "annotation set item".into(),
                        offset: entry,
                    })?,
            );
        }
    }
    for item in &inventory.set_items {
        let off =
            layout
                .set_item_off
                .get(&item.orig_off)
                .copied()
                .ok_or(DexError::InvalidOffset {
                    context: "annotation set item".into(),
                    offset: item.orig_off,
                })?;
        out.pad_until(off as usize, "annotation set item")?;
        let entries = read_set_item_entries(&dex.bytes, item.orig_off)?;
        out.u32(entries.len() as u32);
        for entry in entries {
            out.u32(
                layout
                    .ann_item_off
                    .get(&entry)
                    .copied()
                    .ok_or(DexError::InvalidOffset {
                        context: "annotation item".into(),
                        offset: entry,
                    })?,
            );
        }
    }
    for item in &inventory.ann_items {
        let off =
            layout
                .ann_item_off
                .get(&item.orig_off)
                .copied()
                .ok_or(DexError::InvalidOffset {
                    context: "annotation item".into(),
                    offset: item.orig_off,
                })?;
        out.pad_until(off as usize, "annotation item")?;
        out.bytes(&dex.bytes[item.start..item.end]);
    }
    for item in &inventory.encoded_arrays {
        let off = layout
            .encoded_array_off
            .get(&item.orig_off)
            .copied()
            .ok_or(DexError::InvalidOffset {
                context: "encoded array".into(),
                offset: item.orig_off,
            })?;
        out.pad_until(off as usize, "encoded array")?;
        out.bytes(&dex.bytes[item.start..item.end]);
    }
    for (index, class) in dex.classes.iter().enumerate() {
        if class.class_data_off == 0 {
            continue;
        }
        out.pad_until(layout.class_data_off[index] as usize, "class_data")?;
        let data = dex
            .class_data
            .get(&class.class_idx)
            .ok_or(DexError::InvalidOffset {
                context: "class_data".into(),
                offset: class.class_data_off,
            })?;
        encode_class_data(&mut out, data, &layout.method_code_off)?;
    }
    for (index, item) in inventory.code.iter().enumerate() {
        out.pad_until(layout.code_item_off[index] as usize, "code_item")?;
        match item {
            CodeInv::Copied {
                start,
                end,
                debug_off,
                ..
            } => {
                let mut copied = dex.bytes[*start..*end].to_vec();
                let new_debug = if *debug_off == 0 {
                    0
                } else {
                    layout.debug_info_off.get(debug_off).copied().ok_or(
                        DexError::InvalidOffset {
                            context: "debug info".into(),
                            offset: *debug_off,
                        },
                    )?
                };
                copied[8..12].copy_from_slice(&new_debug.to_le_bytes());
                out.bytes(&copied);
            }
            CodeInv::Rewritten {
                new,
                ins_size,
                outs_size,
                ..
            } => {
                let encoded = encode_new_code_item(new, *ins_size, *outs_size)?;
                out.bytes(&encoded);
            }
        }
    }
    for item in &inventory.debug_infos {
        let off =
            layout
                .debug_info_off
                .get(&item.orig_off)
                .copied()
                .ok_or(DexError::InvalidOffset {
                    context: "debug info".into(),
                    offset: item.orig_off,
                })?;
        out.pad_until(off as usize, "debug info")?;
        out.bytes(&dex.bytes[item.start..item.end]);
    }
    out.pad_until(layout.map_off as usize, "map_list")?;
    out.u32(layout.map_entries.len() as u32);
    for entry in &layout.map_entries {
        out.u16(entry.item_type);
        out.u16(0);
        out.u32(entry.count);
        out.u32(entry.offset);
    }
    if out.buf.len() != layout.file_size as usize {
        return Err(DexError::InvalidOffset {
            context: "emitted file size".into(),
            offset: out.buf.len() as u32,
        });
    }

    // Header.
    let mut bytes = out.buf;
    bytes[0..8].copy_from_slice(format!("dex\n{}\0", dex.header.version).as_bytes());
    put_u32(&mut bytes, 32, layout.file_size)?;
    put_u32(&mut bytes, 36, DEX_HEADER_SIZE)?;
    put_u32(&mut bytes, 40, dex.header.endian_tag)?;
    put_u32(&mut bytes, 44, 0)?;
    put_u32(&mut bytes, 48, 0)?;
    put_u32(&mut bytes, 52, layout.map_off)?;
    put_u32(&mut bytes, 56, dex.strings.len() as u32)?;
    put_u32(&mut bytes, 60, layout.string_ids_off)?;
    put_u32(&mut bytes, 64, dex.types.len() as u32)?;
    put_u32(&mut bytes, 68, layout.type_ids_off)?;
    put_u32(&mut bytes, 72, dex.protos.len() as u32)?;
    put_u32(&mut bytes, 76, layout.proto_ids_off)?;
    put_u32(&mut bytes, 80, dex.fields.len() as u32)?;
    put_u32(&mut bytes, 84, layout.field_ids_off)?;
    put_u32(&mut bytes, 88, dex.methods.len() as u32)?;
    put_u32(&mut bytes, 92, layout.method_ids_off)?;
    put_u32(&mut bytes, 96, dex.classes.len() as u32)?;
    put_u32(&mut bytes, 100, layout.class_defs_off)?;
    put_u32(&mut bytes, 104, layout.file_size - layout.data_off)?;
    put_u32(&mut bytes, 108, layout.data_off)?;
    refresh_integrity(&mut bytes)?;
    Ok(bytes)
}

/// Self-check, run before any bytes are returned: re-parse and validate
/// the output, compare its structure with the input, verify the emitted
/// `map_list` against the layout, and recount every data section from
/// the emitted bytes and check the map counts against that recount.
fn self_check(dex: &DexFile, plan: &RewritePlan, layout: &Layout, bytes: &[u8]) -> Result<()> {
    let reparsed = DexParser::parse(bytes)?;
    DexValidator::validate(&reparsed)?;
    verify_round_trip(dex, plan, &reparsed, bytes)?;
    verify_emitted_map(bytes, layout)?;
    verify_map_counts(bytes, &reparsed)?;
    Ok(())
}

/// `method_idx` -> code item, built in one pass (unlike
/// `DexFile::code_for_method`, which scans per call).
fn code_by_method(dex: &DexFile) -> BTreeMap<u32, &CodeItem> {
    let mut map = BTreeMap::new();
    for data in dex.class_data.values() {
        for method in data.methods() {
            if method.code_off != 0 {
                if let Some(code) = dex.code_items.get(&method.code_off) {
                    map.insert(method.method_idx, code);
                }
            }
        }
    }
    map
}

/// The re-parsed output must carry the same tables, the same class data
/// (except relocated `code_off` values), the same strings except renames,
/// and the same code except replaced methods.
fn verify_round_trip(
    original: &DexFile,
    plan: &RewritePlan,
    reparsed: &DexFile,
    reparsed_bytes: &[u8],
) -> Result<()> {
    if original.strings.len() != reparsed.strings.len() {
        return Err(DexError::UnsafeRename(
            "emitted DEX changed the string count".into(),
        ));
    }
    for (index, string) in original.strings.iter().enumerate() {
        let index_u32 = index as u32;
        let expected = plan
            .renames
            .get(&index_u32)
            .map_or(string.value.as_str(), String::as_str);
        if reparsed.strings[index].value != expected {
            return Err(DexError::UnsafeRename(format!(
                "emitted string {index} does not match the plan"
            )));
        }
    }
    if original.types != reparsed.types
        || original.fields != reparsed.fields
        || original.methods != reparsed.methods
    {
        return Err(DexError::UnsafeRename(
            "emitted DEX changed the type, field or method tables".into(),
        ));
    }
    if original.protos.len() != reparsed.protos.len() {
        return Err(DexError::UnsafeRename(
            "emitted DEX changed the proto count".into(),
        ));
    }
    for (before, after) in original.protos.iter().zip(reparsed.protos.iter()) {
        if before.shorty_idx != after.shorty_idx
            || before.return_type_idx != after.return_type_idx
            || before.parameters != after.parameters
        {
            return Err(DexError::UnsafeRename("emitted DEX changed a proto".into()));
        }
    }
    if original.classes.len() != reparsed.classes.len() {
        return Err(DexError::UnsafeRename(
            "emitted DEX changed the class count".into(),
        ));
    }
    for (index, (before, after)) in original
        .classes
        .iter()
        .zip(reparsed.classes.iter())
        .enumerate()
    {
        if before.class_idx != after.class_idx
            || before.access_flags != after.access_flags
            || before.superclass_idx != after.superclass_idx
        {
            return Err(DexError::UnsafeRename(
                "emitted DEX changed a class definition".into(),
            ));
        }
        // A planned source-file drop is the only allowed
        // `source_file_idx` change, and only to NO_INDEX.
        let index_u32 = u32::try_from(index)
            .map_err(|_| DexError::UnsafeRename("emitted class index overflows u32".into()))?;
        if before.source_file_idx != after.source_file_idx
            && !(plan.drop_source_files.contains(&index_u32) && after.source_file_idx == NO_INDEX)
        {
            return Err(DexError::UnsafeRename(
                "emitted DEX changed a class definition".into(),
            ));
        }
        let before_interfaces = if before.interfaces_off == 0 {
            Vec::new()
        } else {
            read_type_list(&original.bytes, before.interfaces_off)?
        };
        let after_interfaces = if after.interfaces_off == 0 {
            Vec::new()
        } else {
            read_type_list(reparsed_bytes, after.interfaces_off)?
        };
        if before_interfaces != after_interfaces {
            return Err(DexError::UnsafeRename(
                "emitted DEX changed a class interface list".into(),
            ));
        }
        for (before_off, after_off) in [
            (before.annotations_off, after.annotations_off),
            (before.class_data_off, after.class_data_off),
            (before.static_values_off, after.static_values_off),
        ] {
            if (before_off == 0) != (after_off == 0) {
                return Err(DexError::UnsafeRename(
                    "emitted DEX lost or gained a class data reference".into(),
                ));
            }
        }
    }
    if original.class_data.len() != reparsed.class_data.len() {
        return Err(DexError::UnsafeRename(
            "emitted DEX changed the class_data inventory".into(),
        ));
    }
    for (class_idx, before) in &original.class_data {
        let after = reparsed
            .class_data
            .get(class_idx)
            .ok_or(DexError::UnsafeRename(
                "emitted DEX lost a class_data item".into(),
            ))?;
        if before.static_fields != after.static_fields
            || before.instance_fields != after.instance_fields
        {
            return Err(DexError::UnsafeRename(
                "emitted DEX changed encoded fields".into(),
            ));
        }
        let before_methods: Vec<_> = before.methods().collect();
        let after_methods: Vec<_> = after.methods().collect();
        if before_methods.len() != after_methods.len() {
            return Err(DexError::UnsafeRename(
                "emitted DEX changed the method inventory".into(),
            ));
        }
        for (method_before, method_after) in before_methods.iter().zip(after_methods.iter()) {
            if method_before.method_idx != method_after.method_idx
                || method_before.access_flags != method_after.access_flags
                || (method_before.code_off == 0) != (method_after.code_off == 0)
            {
                return Err(DexError::UnsafeRename(
                    "emitted DEX changed a method identity".into(),
                ));
            }
        }
    }
    let before_code = code_by_method(original);
    let after_code = code_by_method(reparsed);
    if before_code.len() != after_code.len() {
        return Err(DexError::UnsafeRename(
            "emitted DEX changed the method code inventory".into(),
        ));
    }
    for (method_idx, before) in &before_code {
        let after = after_code.get(method_idx).ok_or(DexError::UnsafeRename(
            "emitted DEX lost a method code item".into(),
        ))?;
        if let Some(new) = plan.code.get(method_idx) {
            if after.insns != new.insns
                || after.registers_size != new.registers_size
                || after.ins_size != before.ins_size
                || after.outs_size != before.outs_size
                || after.tries_size != 0
                || !after.tries.is_empty()
                || !after.handlers.is_empty()
                || after.debug_info_off != 0
            {
                return Err(DexError::UnsafeRename(format!(
                    "rewritten method {method_idx} does not carry the planned code"
                )));
            }
        } else if before.insns != after.insns
            || before.registers_size != after.registers_size
            || before.ins_size != after.ins_size
            || before.outs_size != after.outs_size
            || before.tries_size != after.tries_size
            || before.tries != after.tries
            || before.handlers != after.handlers
            || ((before.debug_info_off == 0) != (after.debug_info_off == 0)
                && !(plan.drop_debug_info.contains(method_idx) && after.debug_info_off == 0))
        {
            return Err(DexError::UnsafeRename(format!(
                "unselected method {method_idx} changed its code item"
            )));
        }
    }
    Ok(())
}

/// Verify the emitted `map_list` byte for byte against the layout it was
/// built from: same entry count, same (type, count, offset) per entry in
/// the same order, offsets strictly increasing, and the header's
/// `map_off` pointing at the list.
fn verify_emitted_map(bytes: &[u8], layout: &Layout) -> Result<()> {
    let map_off = read_u32_at(bytes, 52, "map_off")? as usize;
    if map_off != layout.map_off as usize {
        return Err(DexError::InvalidHeader(format!(
            "emitted map_off {map_off} does not match the layout {}",
            layout.map_off
        )));
    }
    let size = read_u32_at(bytes, map_off, "map_list size")? as usize;
    if size != layout.map_entries.len() {
        return Err(DexError::InvalidHeader(format!(
            "emitted map_list has {size} entries, layout has {}",
            layout.map_entries.len()
        )));
    }
    let mut previous: Option<u32> = None;
    for (index, expected) in layout.map_entries.iter().enumerate() {
        let entry = map_off + 4 + index * 12;
        let item_type = read_u16_at(bytes, entry, "map entry type")?;
        let count = read_u32_at(bytes, entry + 4, "map entry count")?;
        let offset = read_u32_at(bytes, entry + 8, "map entry offset")?;
        if item_type != expected.item_type || count != expected.count || offset != expected.offset {
            return Err(DexError::InvalidHeader(format!(
                "emitted map entry {index} is ({item_type:#06x}, {count}, {offset}), expected ({:#06x}, {}, {})",
                expected.item_type, expected.count, expected.offset
            )));
        }
        if let Some(prev) = previous {
            if offset <= prev {
                return Err(DexError::InvalidHeader(
                    "emitted map_list entries are not ordered by offset".into(),
                ));
            }
        }
        previous = Some(offset);
    }
    Ok(())
}

/// Recount every data section from the emitted bytes (via a fresh
/// inventory of the re-parsed DEX) and check the emitted `map_list`
/// counts and first offsets against that recount. The map must name
/// exactly the sections the file really contains.
fn verify_map_counts(bytes: &[u8], reparsed: &DexFile) -> Result<()> {
    let empty_renames: BTreeMap<u32, String> = BTreeMap::new();
    let empty_code: BTreeMap<u32, NewCode> = BTreeMap::new();
    let empty_drops: BTreeSet<u32> = BTreeSet::new();
    let recount = collect_inventory(reparsed, &empty_renames, &empty_code, &empty_drops)?;
    let map_off = reparsed.header.map_off as usize;
    let size = read_u32_at(bytes, map_off, "map_list size")? as usize;
    let mut found: BTreeMap<u16, (u32, u32)> = BTreeMap::new();
    for index in 0..size {
        let entry = map_off + 4 + index * 12;
        let item_type = read_u16_at(bytes, entry, "map entry type")?;
        let count = read_u32_at(bytes, entry + 4, "map entry count")?;
        let offset = read_u32_at(bytes, entry + 8, "map entry offset")?;
        if found.insert(item_type, (count, offset)).is_some() {
            return Err(DexError::InvalidHeader(format!(
                "emitted map_list repeats type {item_type:#06x}"
            )));
        }
    }
    let mut expected: BTreeMap<u16, (u32, u32)> = BTreeMap::new();
    let add =
        |map: &mut BTreeMap<u16, (u32, u32)>, item_type: u16, count: usize, first: Option<u32>| {
            if count > 0 {
                if let Some(offset) = first {
                    map.insert(item_type, (count as u32, offset));
                }
            }
        };
    add(&mut expected, TYPE_HEADER_ITEM, 1, Some(0));
    add(
        &mut expected,
        TYPE_STRING_ID_ITEM,
        reparsed.strings.len(),
        Some(reparsed.header.string_ids_off),
    );
    add(
        &mut expected,
        TYPE_TYPE_ID_ITEM,
        reparsed.types.len(),
        Some(reparsed.header.type_ids_off),
    );
    add(
        &mut expected,
        TYPE_PROTO_ID_ITEM,
        reparsed.protos.len(),
        Some(reparsed.header.proto_ids_off),
    );
    add(
        &mut expected,
        TYPE_FIELD_ID_ITEM,
        reparsed.fields.len(),
        Some(reparsed.header.field_ids_off),
    );
    add(
        &mut expected,
        TYPE_METHOD_ID_ITEM,
        reparsed.methods.len(),
        Some(reparsed.header.method_ids_off),
    );
    add(
        &mut expected,
        TYPE_CLASS_DEF_ITEM,
        reparsed.classes.len(),
        Some(reparsed.header.class_defs_off),
    );
    add(
        &mut expected,
        TYPE_MAP_LIST,
        1,
        Some(reparsed.header.map_off),
    );
    add(
        &mut expected,
        TYPE_TYPE_LIST,
        recount.type_lists.len(),
        recount.type_lists.first().map(|item| item.orig_off),
    );
    add(
        &mut expected,
        TYPE_ANNOTATION_SET_REF_LIST,
        recount.ref_lists.len(),
        recount.ref_lists.first().map(|item| item.orig_off),
    );
    add(
        &mut expected,
        TYPE_ANNOTATION_SET_ITEM,
        recount.set_items.len(),
        recount.set_items.first().map(|item| item.orig_off),
    );
    add(
        &mut expected,
        TYPE_CLASS_DATA_ITEM,
        reparsed.class_data.len(),
        reparsed
            .classes
            .iter()
            .map(|class| class.class_data_off)
            .filter(|off| *off != 0)
            .min(),
    );
    // The recount runs on the re-parsed file, where every code item is
    // a copy (no plan), so the first code item in emission order is the
    // first code item in the file.
    let first_code_off = match recount.code.first() {
        Some(CodeInv::Copied { old_off, .. }) => Some(*old_off),
        Some(CodeInv::Rewritten { .. }) | None => None,
    };
    add(
        &mut expected,
        TYPE_CODE_ITEM,
        recount.code.len(),
        first_code_off,
    );
    add(
        &mut expected,
        TYPE_STRING_DATA_ITEM,
        reparsed.strings.len(),
        reparsed
            .strings
            .iter()
            .map(|string| string.data_offset)
            .min(),
    );
    add(
        &mut expected,
        TYPE_DEBUG_INFO_ITEM,
        recount.debug_infos.len(),
        recount.debug_infos.first().map(|item| item.orig_off),
    );
    add(
        &mut expected,
        TYPE_ANNOTATION_ITEM,
        recount.ann_items.len(),
        recount.ann_items.first().map(|item| item.orig_off),
    );
    add(
        &mut expected,
        TYPE_ENCODED_ARRAY_ITEM,
        recount.encoded_arrays.len(),
        recount.encoded_arrays.first().map(|item| item.orig_off),
    );
    add(
        &mut expected,
        TYPE_ANNOTATIONS_DIRECTORY_ITEM,
        recount.dirs.len(),
        recount.dirs.first().map(|dir| dir.orig_off),
    );
    if found != expected {
        return Err(DexError::InvalidHeader(format!(
            "emitted map_list does not match the emitted content: map has {} entries, recount expects {}",
            found.len(),
            expected.len()
        )));
    }
    Ok(())
}
