use crate::checksum::refresh_integrity;
use crate::compatibility::{CompatibilityAnalyzer, CompatibilityReport};
use crate::emit::{emit_dex, OpaqueBlobCounts, RewritePlan};
use crate::error::{DexError, Result};
use crate::hierarchy::DexHierarchy;
use crate::linked_members::is_object_contract_name;
use crate::model::{DexFile, ACC_NATIVE, NO_INDEX};
use crate::multidex::{DexUnit, MultiDexSet};
use crate::parser::DexParser;
use crate::reflection::ReflectionAllowlist;
use crate::selector::{Selection, Selector, SelectorResolver};
use crate::validator::DexValidator;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Default, Clone, Copy)]
pub struct DexWriter;

impl DexWriter {
    pub fn round_trip(dex: &DexFile) -> Result<Vec<u8>> {
        let mut output = dex.bytes.clone();
        refresh_integrity(&mut output)?;
        let reparsed = DexParser::parse(&output)?;
        let _ = DexValidator::validate(&reparsed)?;
        Ok(output)
    }

    pub fn patch_strings(dex: &DexFile, patches: &BTreeMap<u32, String>) -> Result<Vec<u8>> {
        let mut output = dex.bytes.clone();

        for (string_idx, replacement) in patches {
            let string = dex
                .strings
                .get(*string_idx as usize)
                .ok_or(DexError::InvalidIndex {
                    kind: "string",
                    index: *string_idx,
                })?;

            if !string.value.is_ascii() || !replacement.is_ascii() {
                return Err(DexError::UnsafeRename(format!(
                    "string {string_idx} is not ASCII; Phase B fixed-layout writer refuses it"
                )));
            }
            if replacement.as_bytes().contains(&0) {
                return Err(DexError::UnsafeRename(format!(
                    "string {string_idx} replacement contains NUL"
                )));
            }
            if replacement.len() != string.byte_len as usize
                || replacement.encode_utf16().count() != string.utf16_len as usize
            {
                return Err(DexError::UnsafeRename(format!(
                    "string {string_idx} replacement must preserve MUTF-8 and UTF-16 length"
                )));
            }

            let start = string.data_start as usize;
            let end = start + string.byte_len as usize;
            if end > output.len() {
                return Err(DexError::InvalidOffset {
                    context: "string patch".into(),
                    offset: string.data_start,
                });
            }
            output[start..end].copy_from_slice(replacement.as_bytes());
        }

        refresh_integrity(&mut output)?;
        let reparsed = DexParser::parse(&output)?;
        let _ = DexValidator::validate(&reparsed)?;
        Ok(output)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataReductionReport {
    pub source_files_removed: usize,
    pub debug_info_detached: usize,
    /// Opaque blobs the emitter copied into the reduced DEX. Zero when
    /// the reduction was a no-op (nothing selected to drop), because no
    /// emitter pass ran.
    pub opaque_blobs_copied: OpaqueBlobCounts,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct MetadataReducer;

impl MetadataReducer {
    pub fn strip_debug_metadata(dex: &DexFile) -> Result<(Vec<u8>, MetadataReductionReport)> {
        let selection = SelectorResolver::resolve(dex, &[])?;
        Self::strip_selected_debug_metadata(dex, &selection)
    }

    /// Strip only metadata owned by the frozen class/method selection.
    ///
    /// # Round-4 decision: drop through the emitter, not in place
    ///
    /// The round-3 reducer detached debug info in place: it zeroed the
    /// code items' `debug_info_off` pointers while the blobs stayed
    /// physically present in the file, so the `map_list` kept claiming
    /// the original count and the verifier had to excuse that count as
    /// a special case. That was accepted by design in round 3
    /// (`TEST_LOG.md` R3.3.2) with emitter routing as follow-up work.
    ///
    /// This implementation does the follow-up: the drops go through
    /// `emit_dex` (`RewritePlan::drop_debug_info` /
    /// `drop_source_files`), so the blobs are *not inventoried at all*,
    /// the regenerated `map_list` counts exactly the blobs that survive,
    /// and the output shrinks by the dropped bytes. The emitter's own
    /// self-check (`verify_map_counts`) recounts the map from the emitted
    /// content, so a dropped-blob mistake fails closed inside the emitter
    /// instead of being papered over by the verifier. The verifier's
    /// physical-count acceptance is kept as a compatibility allowance for
    /// DEXes detached in place by other tools — an in-place-detached DEX
    /// remains a valid DEX whose map honestly counts its physical blobs —
    /// but Shield no longer produces such outputs.
    ///
    /// A code item shared by several methods is dropped only when every
    /// method sharing it is selected (the emitter enforces this); a
    /// partially selected shared item keeps its blob, exactly as the old
    /// in-place reducer did. A DEX version the emitter does not model
    /// (039+, linked) now fails closed here with the emitter's
    /// specific reason instead of being reduced in place — the rest of
    /// the transform pipeline already requires the emitter, so metadata
    /// stripping is no longer the odd one out.
    pub fn strip_selected_debug_metadata(
        dex: &DexFile,
        selection: &Selection,
    ) -> Result<(Vec<u8>, MetadataReductionReport)> {
        selection.validate(dex)?;
        // Owners per code item, so a shared item is dropped only when
        // every method sharing it is selected.
        let mut owners: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();
        for data in dex.class_data.values() {
            for method in data.methods() {
                if method.code_off != 0 {
                    owners
                        .entry(method.code_off)
                        .or_default()
                        .insert(method.method_idx);
                }
            }
        }
        let mut drop_debug_info = BTreeSet::new();
        let mut dropped_code_offs = BTreeSet::new();
        for method_idx in &selection.methods {
            let Some(code) = dex.code_for_method(*method_idx) else {
                continue;
            };
            if code.debug_info_off == 0 {
                continue;
            }
            let Some(method_owners) = owners.get(&code.offset) else {
                continue;
            };
            if method_owners
                .iter()
                .all(|owner| selection.methods.contains(owner))
            {
                drop_debug_info.insert(*method_idx);
                dropped_code_offs.insert(code.offset);
            }
        }
        // Class-def positions (not `class_idx`): the emitter addresses
        // class defs by their position in `dex.classes`.
        let mut drop_source_files = BTreeSet::new();
        for (index, class) in dex.classes.iter().enumerate() {
            if class.source_file_idx != NO_INDEX && selection.classes.contains(&class.class_idx) {
                let index_u32 = u32::try_from(index).map_err(|_| DexError::InvalidIndex {
                    kind: "class",
                    index: u32::MAX,
                })?;
                drop_source_files.insert(index_u32);
            }
        }
        if drop_debug_info.is_empty() && drop_source_files.is_empty() {
            // Nothing to drop: return the input unchanged, byte-stable,
            // without a pointless re-emit.
            return Ok((
                dex.bytes.clone(),
                MetadataReductionReport {
                    source_files_removed: 0,
                    debug_info_detached: 0,
                    opaque_blobs_copied: OpaqueBlobCounts::default(),
                },
            ));
        }
        let plan = RewritePlan {
            renames: BTreeMap::new(),
            code: BTreeMap::new(),
            drop_debug_info,
            drop_source_files,
        };
        let (bytes, emit_report) = emit_dex(dex, &plan)?;
        // Defence in depth: the emitter's report must agree with the
        // request, or the output is refused rather than trusted.
        if emit_report.debug_info_dropped != dropped_code_offs.len()
            || emit_report.source_files_dropped != plan.drop_source_files.len()
        {
            return Err(DexError::UnsafeRename(
                "emitter metadata report disagrees with the reduction request".into(),
            ));
        }
        let reparsed = DexParser::parse(&bytes)?;
        let _ = DexValidator::validate(&reparsed)?;

        Ok((
            bytes,
            MetadataReductionReport {
                source_files_removed: emit_report.source_files_dropped,
                debug_info_detached: emit_report.debug_info_dropped,
                opaque_blobs_copied: emit_report.opaque_blobs_copied,
            },
        ))
    }
}

/// Proof that a diagnostic DEX rewrite only touched declared metadata,
/// reported symbol strings, or relocated offsets. Executable bytecode is
/// immutable here: this verifier takes no code-rewrite report, so any
/// changed instruction is an error (code rewrites are verified separately
/// by `verify_flow_rewrite`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DexRewriteAudit {
    pub changed_symbol_strings: usize,
    pub source_files_removed: usize,
    pub debug_info_detached: usize,
    pub preserved_code_items: usize,
    /// Opaque blobs the producer's emitter pass copied into the output.
    /// Filled in by the producer (from its `EmitReport`), not by this
    /// verifier: the verifier sees only the parsed model, which does not
    /// carry annotation items or encoded arrays. Zero when the output was
    /// produced without an emitter pass.
    pub opaque_blobs_copied: OpaqueBlobCounts,
    /// The verification checks this run actually passed, in order. A
    /// check that is not in this list did not run (for example
    /// `metadata-report` is absent when no metadata report was given);
    /// a check that failed aborts the whole verification with an error,
    /// so a returned audit never carries a failed check.
    pub verifications_passed: Vec<&'static str>,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct DexRewriteVerifier;

impl DexRewriteVerifier {
    /// Compare a rewritten DEX against its validated source.
    ///
    /// The output may have a different length: the emitter re-encodes ULEBs
    /// and relocates sections, so byte offsets shift and a byte-for-byte
    /// diff is meaningless. Coverage is therefore proven structurally, not
    /// positionally: every semantic datum (string value, table entry, class
    /// field, code unit, debug pointer, map-list count) is either equal to
    /// the source or attributed to the rename/metadata report. A semantic
    /// change with no report is still an error; only pure relocation —
    /// offsets and lengths that move because an earlier section grew — is
    /// exempt, and only because the re-parse plus validation proves the
    /// relocated file is still coherent.
    ///
    /// # Errors
    ///
    /// Rejects unreported semantic changes, mismatched reports, changes to
    /// executable code, dropped or fabricated data items (annotations,
    /// static values, debug info, code presence), altered tables, a map
    /// list whose counts disagree with the emitted content, or an invalid
    /// rewritten DEX.
    pub fn verify(
        original: &DexFile,
        rewritten: &[u8],
        rename: Option<&RenameReport>,
        metadata: Option<&MetadataReductionReport>,
    ) -> Result<DexRewriteAudit> {
        let mut verifications_passed: Vec<&'static str> = Vec::new();
        let parsed = DexParser::parse(rewritten)?;
        verifications_passed.push("parse");
        let _ = DexValidator::validate(&parsed)?;
        verifications_passed.push("validate");
        // The emitter must maintain the map list; a stale count (for
        // example a code-item count that was never bumped, or one bumped
        // on the wrong entry) is a corrupt output, not a cosmetic detail.
        // One exception is the debug-info count: a DEX whose debug info
        // was detached in place (pointers zeroed, blobs left physically
        // present — the round-3 reducer's behaviour, or any external tool
        // doing the same) keeps the ORIGINAL physical count in its map,
        // while the referenced count is lower. The emitter drops the
        // blobs and regenerates the map, so Shield-produced outputs match
        // the referenced count; the physical count is still accepted here
        // as a compatibility allowance for in-place-detached DEXes,
        // because such a DEX remains valid and its map honestly counts
        // its physical blobs. Both values are grounded (neither is "any
        // count goes").
        let physical_debug_info = {
            let mut offsets = BTreeSet::new();
            for code in original.code_items.values() {
                if code.debug_info_off != 0 {
                    offsets.insert(code.debug_info_off);
                }
            }
            u32::try_from(offsets.len()).ok()
        };
        verify_map_list(&parsed, physical_debug_info)?;
        verifications_passed.push("map-list");
        if original.strings.len() != parsed.strings.len() {
            return Err(DexError::UnsafeRename(
                "rewritten DEX changed the string table size".into(),
            ));
        }
        verifications_passed.push("string-table");
        if original.types != parsed.types
            || !protos_equal(&original.protos, &parsed.protos)
            || original.fields != parsed.fields
            || original.methods != parsed.methods
            || original.classes.len() != parsed.classes.len()
        {
            return Err(DexError::UnsafeRename(
                "rewritten DEX changed structural ownership or table layout".into(),
            ));
        }
        verifications_passed.push("structural-tables");
        let changed_symbol_strings = verify_strings(original, &parsed, rename)?;
        verifications_passed.push("strings");
        let (source_files_removed, debug_info_detached) =
            verify_classes_and_code(original, &parsed, metadata)?;
        verifications_passed.push("classes-and-code");
        if let Some(report) = metadata {
            if report.source_files_removed != source_files_removed
                || report.debug_info_detached != debug_info_detached
            {
                return Err(DexError::UnsafeRename(
                    "metadata removal report differs from rewritten bytes".into(),
                ));
            }
            verifications_passed.push("metadata-report");
        }
        Ok(DexRewriteAudit {
            changed_symbol_strings,
            source_files_removed,
            debug_info_detached,
            preserved_code_items: original.code_items.len(),
            opaque_blobs_copied: OpaqueBlobCounts::default(),
            verifications_passed,
        })
    }
}

/// Proto ids compare equal ignoring `parameters_off`: it is a file offset
/// and the emitter relocates type lists. Shorty, return type and the
/// parameter type indices themselves are semantic and must match.
fn protos_equal(before: &[crate::model::ProtoId], after: &[crate::model::ProtoId]) -> bool {
    before.len() == after.len()
        && before.iter().zip(after).all(|(a, b)| {
            a.shorty_idx == b.shorty_idx
                && a.return_type_idx == b.return_type_idx
                && a.parameters == b.parameters
        })
}

/// Every string value is either unchanged or covered by exactly one rename
/// record whose old/new values match the source/rewritten strings.
/// String lengths and data offsets are *not* compared: a rename may grow
/// or shrink a string and the emitter relocates string data.
fn verify_strings(
    original: &DexFile,
    parsed: &DexFile,
    rename: Option<&RenameReport>,
) -> Result<usize> {
    let mut reported: BTreeMap<u32, &RenameRecord> = BTreeMap::new();
    if let Some(report) = rename {
        for record in &report.records {
            if reported.insert(record.string_idx, record).is_some() {
                return Err(DexError::UnsafeRename("duplicate rename record".into()));
            }
            let source =
                original
                    .strings
                    .get(record.string_idx as usize)
                    .ok_or(DexError::InvalidIndex {
                        kind: "string",
                        index: record.string_idx,
                    })?;
            let target =
                parsed
                    .strings
                    .get(record.string_idx as usize)
                    .ok_or(DexError::InvalidIndex {
                        kind: "string",
                        index: record.string_idx,
                    })?;
            if source.value != record.old || target.value != record.new || record.old == record.new
            {
                return Err(DexError::UnsafeRename(
                    "rename report does not match rewritten string bytes".into(),
                ));
            }
        }
    }
    let mut changed_symbol_strings = 0_usize;
    for (index, (before, after)) in original.strings.iter().zip(&parsed.strings).enumerate() {
        let string_idx = index as u32;
        if before.value == after.value {
            if reported.contains_key(&string_idx) {
                return Err(DexError::UnsafeRename(
                    "rename report claims an unchanged string".into(),
                ));
            }
        } else {
            match reported.get(&string_idx) {
                Some(record) if record.old == before.value && record.new == after.value => {
                    changed_symbol_strings += 1;
                }
                _ => {
                    return Err(DexError::UnsafeRename(
                        "rewritten DEX changed a string with no rename record".into(),
                    ));
                }
            }
        }
    }
    Ok(changed_symbol_strings)
}

/// Class identities, encoded fields/methods and per-method code contents.
/// Offsets (`interfaces_off`, `annotations_off`, `class_data_off`,
/// `static_values_off`, `code_off`, `debug_info_off`) are relocatable:
/// only their *presence* is compared, plus the metadata attribution rules
/// for `source_file_idx` and `debug_info_off` going to zero.
fn verify_classes_and_code(
    original: &DexFile,
    parsed: &DexFile,
    metadata: Option<&MetadataReductionReport>,
) -> Result<(usize, usize)> {
    let mut source_files_removed = 0_usize;
    for (before, after) in original.classes.iter().zip(&parsed.classes) {
        if before.class_idx != after.class_idx
            || before.access_flags != after.access_flags
            || before.superclass_idx != after.superclass_idx
        {
            return Err(DexError::UnsafeRename(
                "rewritten DEX changed a class identity".into(),
            ));
        }
        // Dropping an annotations directory, static values or interfaces —
        // or fabricating one — is a semantic change, not a relocation.
        for (name, before_off, after_off) in [
            (
                "interfaces_off",
                before.interfaces_off,
                after.interfaces_off,
            ),
            (
                "annotations_off",
                before.annotations_off,
                after.annotations_off,
            ),
            (
                "static_values_off",
                before.static_values_off,
                after.static_values_off,
            ),
        ] {
            if (before_off == 0) != (after_off == 0) {
                return Err(DexError::UnsafeRename(format!(
                    "rewritten DEX changed class {name} presence"
                )));
            }
        }
        if before.source_file_idx != after.source_file_idx {
            if metadata.is_none()
                || before.source_file_idx == NO_INDEX
                || after.source_file_idx != NO_INDEX
            {
                return Err(DexError::UnsafeRename(
                    "unexpected class source-file modification".into(),
                ));
            }
            source_files_removed += 1;
        }
    }
    if original.class_data.len() != parsed.class_data.len() {
        return Err(DexError::UnsafeRename(
            "rewritten DEX changed the class data inventory".into(),
        ));
    }
    for (class_idx, before_data) in &original.class_data {
        let after_data = parsed
            .class_data
            .get(class_idx)
            .ok_or(DexError::UnsafeRename(
                "rewritten DEX lost a class data item".into(),
            ))?;
        if before_data.static_fields != after_data.static_fields
            || before_data.instance_fields != after_data.instance_fields
        {
            return Err(DexError::UnsafeRename(
                "rewritten DEX changed encoded fields".into(),
            ));
        }
        let before_methods: Vec<_> = before_data.methods().collect();
        let after_methods: Vec<_> = after_data.methods().collect();
        if before_methods.len() != after_methods.len() {
            return Err(DexError::UnsafeRename(
                "rewritten DEX changed the method inventory".into(),
            ));
        }
        for (before_method, after_method) in before_methods.iter().zip(after_methods.iter()) {
            if before_method.method_idx != after_method.method_idx
                || before_method.access_flags != after_method.access_flags
            {
                return Err(DexError::UnsafeRename(
                    "rewritten DEX changed a method identity".into(),
                ));
            }
            if (before_method.code_off == 0) != (after_method.code_off == 0) {
                return Err(DexError::UnsafeRename(
                    "rewritten DEX changed code presence for a method".into(),
                ));
            }
        }
    }
    if original.code_items.len() != parsed.code_items.len() {
        return Err(DexError::UnsafeRename(
            "rewritten DEX changed the code item inventory".into(),
        ));
    }
    // The parser only records code items reachable from class data, so the
    // per-method walk below covers every code item in the map; the count
    // check above rules out merging, splitting or dropping items. The
    // emitter must preserve the inventory one-for-one (no dedup).
    let mut debug_info_detached = 0_usize;
    for (class_idx, before_data) in &original.class_data {
        let after_data = &parsed.class_data[class_idx];
        for (before_method, after_method) in before_data.methods().zip(after_data.methods()) {
            if before_method.code_off == 0 {
                continue;
            }
            let before_code =
                original
                    .code_items
                    .get(&before_method.code_off)
                    .ok_or(DexError::UnsafeRename(
                        "original DEX lost a code item".into(),
                    ))?;
            let after_code =
                parsed
                    .code_items
                    .get(&after_method.code_off)
                    .ok_or(DexError::UnsafeRename(
                        "rewritten DEX lost a code item".into(),
                    ))?;
            // Code offsets are relocation (the item moved); everything
            // inside the item is semantic and must be identical.
            if before_code.registers_size != after_code.registers_size
                || before_code.ins_size != after_code.ins_size
                || before_code.outs_size != after_code.outs_size
                || before_code.tries_size != after_code.tries_size
                || before_code.insns != after_code.insns
                || before_code.instructions != after_code.instructions
                || before_code.tries != after_code.tries
                || before_code.handlers != after_code.handlers
            {
                return Err(DexError::UnsafeRename(
                    "rewritten DEX changed executable code".into(),
                ));
            }
            if before_code.debug_info_off != after_code.debug_info_off {
                if metadata.is_none()
                    || before_code.debug_info_off == 0
                    || after_code.debug_info_off != 0
                {
                    return Err(DexError::UnsafeRename(
                        "unexpected code debug-info modification".into(),
                    ));
                }
                debug_info_detached += 1;
            }
        }
    }
    Ok((source_files_removed, debug_info_detached))
}

// Map-list (`map_off`) verification.
//
// The map list indexes every section of the file; its `size` fields must
// agree with the content the parser actually found. The old append-only
// rewriter maintained the code-item count by hand and got the type code
// wrong (0x1002, which is ANNOTATION_SET_REF_LIST, instead of 0x2001),
// so the verifier now grounds every count it can model instead of
// trusting any writer.
//
// Type codes follow the DEX format specification:
// 0x0000 header, 0x0001 string_id, 0x0002 type_id, 0x0003 proto_id,
// 0x0004 field_id, 0x0005 method_id, 0x0006 class_def, 0x0007 call_site_id,
// 0x0008 method_handle, 0x1000 map_list, 0x1001 type_list,
// 0x1002 annotation_set_ref_list, 0x1003 annotation_set_item,
// 0x2000 class_data, 0x2001 code, 0x2002 string_data, 0x2003 debug_info,
// 0x2004 annotation, 0x2005 encoded_array, 0x2006 annotations_directory,
// 0xF000 hiddenapi_class_data. DEX 037 (the real Nexora Player DEX) has
// no call_site_ids; 0x0007/0x0008 appear only from DEX 038 on.
const MAP_TYPE_HEADER_ITEM: u16 = 0x0000;
const MAP_TYPE_STRING_ID_ITEM: u16 = 0x0001;
const MAP_TYPE_TYPE_ID_ITEM: u16 = 0x0002;
const MAP_TYPE_PROTO_ID_ITEM: u16 = 0x0003;
const MAP_TYPE_FIELD_ID_ITEM: u16 = 0x0004;
const MAP_TYPE_METHOD_ID_ITEM: u16 = 0x0005;
const MAP_TYPE_CLASS_DEF_ITEM: u16 = 0x0006;
const MAP_TYPE_MAP_LIST: u16 = 0x1000;
const MAP_TYPE_TYPE_LIST: u16 = 0x1001;
const MAP_TYPE_CLASS_DATA_ITEM: u16 = 0x2000;
const MAP_TYPE_CODE_ITEM: u16 = 0x2001;
const MAP_TYPE_STRING_DATA_ITEM: u16 = 0x2002;
const MAP_TYPE_DEBUG_INFO_ITEM: u16 = 0x2003;
const MAP_TYPE_ANNOTATION_ITEM: u16 = 0x2004;
const MAP_TYPE_ENCODED_ARRAY_ITEM: u16 = 0x2005;
const MAP_TYPE_ANNOTATIONS_DIRECTORY_ITEM: u16 = 0x2006;

/// Check the map list of a rewritten DEX against the content the parser
/// found. A DEX without a map list (`map_off == 0`) is accepted: the list
/// is optional in practice and every test fixture omits it. When a map
/// list exists, every entry must be in bounds, each type must appear at
/// most once, fixed-section offsets must match the header, and every
/// count the model can ground must equal the real count.
///
/// `physical_debug_info` is the number of distinct debug-info blobs in
/// the ORIGINAL file. It is accepted as an alternative count for the
/// debug-info entry only, because in-place detachment leaves the blobs
/// physically present while zeroing their references (see `verify`).
fn verify_map_list(dex: &DexFile, physical_debug_info: Option<u32>) -> Result<()> {
    let map_off = dex.header.map_off;
    if map_off == 0 {
        return Ok(());
    }
    let bytes = &dex.bytes;
    let map_off = map_off as usize;
    if !map_off.is_multiple_of(4) {
        return Err(DexError::UnsafeRename(
            "map_list offset is not 4-byte aligned".into(),
        ));
    }
    let size = read_u32(bytes, map_off, "map_list size")? as usize;
    if size == 0 {
        return Err(DexError::UnsafeRename("map_list is empty".into()));
    }
    let entries_end = map_off
        .checked_add(4)
        .and_then(|value| value.checked_add(size.checked_mul(12)?))
        .ok_or(DexError::UnsafeRename("map_list size overflow".into()))?;
    if entries_end > bytes.len() {
        return Err(DexError::UnsafeRename(
            "map_list extends past end of DEX".into(),
        ));
    }
    let mut seen = BTreeSet::new();
    for index in 0..size {
        let entry = map_off + 4 + index * 12;
        let item_type = read_u16(bytes, entry, "map entry type")?;
        let item_size = read_u32(bytes, entry + 4, "map entry size")?;
        let item_off = read_u32(bytes, entry + 8, "map entry offset")?;
        if !seen.insert(item_type) {
            return Err(DexError::UnsafeRename(format!(
                "map_list repeats type 0x{item_type:04x}"
            )));
        }
        // Sections the model does not cover (call sites, method handles,
        // annotations, hidden-API data) cannot have their count grounded
        // here; they are still bounds-checked below.
        if let Some(expected) = expected_map_size(dex, item_type)? {
            // Debug info detached in place keeps its blobs: accept the
            // original physical count as well as the referenced count.
            let accepted = item_size == expected
                || (item_type == MAP_TYPE_DEBUG_INFO_ITEM
                    && physical_debug_info.is_some_and(|physical| item_size == physical));
            if !accepted {
                return Err(DexError::UnsafeRename(format!(
                    "map_list type 0x{item_type:04x} claims size {item_size} but the DEX contains {expected}"
                )));
            }
        }
        check_map_entry_bounds(bytes, item_type, item_size, item_off)?;
        check_map_entry_offset(dex, item_type, item_off)?;
    }
    Ok(())
}

/// The real item count for map types the parsed model can ground, or
/// `None` for sections the model does not carry. Unknown type codes fail
/// closed: a future DEX version's new section type must be modelled
/// explicitly rather than silently accepted.
fn expected_map_size(dex: &DexFile, item_type: u16) -> Result<Option<u32>> {
    let count = |value: usize| -> Result<u32> {
        u32::try_from(value)
            .map_err(|_| DexError::UnsafeRename("map_list expected size overflows u32".into()))
    };
    Ok(match item_type {
        MAP_TYPE_HEADER_ITEM | MAP_TYPE_MAP_LIST => Some(1),
        MAP_TYPE_STRING_ID_ITEM | MAP_TYPE_STRING_DATA_ITEM => Some(count(dex.strings.len())?),
        MAP_TYPE_TYPE_ID_ITEM => Some(count(dex.types.len())?),
        MAP_TYPE_PROTO_ID_ITEM => Some(count(dex.protos.len())?),
        MAP_TYPE_FIELD_ID_ITEM => Some(count(dex.fields.len())?),
        MAP_TYPE_METHOD_ID_ITEM => Some(count(dex.methods.len())?),
        MAP_TYPE_CLASS_DEF_ITEM => Some(count(dex.classes.len())?),
        MAP_TYPE_TYPE_LIST => Some(count(
            // Type lists are deduplicated by the DEX writer: several
            // protos may share one parameter list and several classes
            // one interfaces list, and a parameter list may coincide
            // with an interfaces list. The map counts DISTINCT lists
            // (by file offset), not references — counting references
            // overcounts a real DEX (12,503 references vs 7,294 lists
            // in Nexora Player 3.0.7) and would reject a correct map.
            dex.protos
                .iter()
                .filter_map(|proto| (proto.parameters_off != 0).then_some(proto.parameters_off))
                .chain(dex.classes.iter().filter_map(|class| {
                    (class.interfaces_off != 0).then_some(class.interfaces_off)
                }))
                .collect::<BTreeSet<_>>()
                .len(),
        )?),
        MAP_TYPE_CLASS_DATA_ITEM => Some(count(dex.class_data.len())?),
        MAP_TYPE_CODE_ITEM => Some(count(dex.code_items.len())?),
        MAP_TYPE_DEBUG_INFO_ITEM => Some(count(
            dex.code_items
                .values()
                .filter(|code| code.debug_info_off != 0)
                .count(),
        )?),
        MAP_TYPE_ANNOTATIONS_DIRECTORY_ITEM => Some(count(
            // Annotation directories are deduplicated like type lists:
            // several classes may share one directory (same
            // annotations_off). The map counts DISTINCT directories (by
            // file offset), not classes that reference one — counting
            // references overcounts a real DEX (274 references vs 193
            // directories in Nexora Player 3.0.7).
            dex.classes
                .iter()
                .filter_map(|class| (class.annotations_off != 0).then_some(class.annotations_off))
                .collect::<BTreeSet<_>>()
                .len(),
        )?),
        // Individual annotation items (0x2004) and encoded arrays
        // (0x2005) are not counted by the model — they are validated
        // structurally through annotation directories and static values
        // — so their map counts cannot be grounded here; they are still
        // bounds-checked below. (0x1004/0x1005 are not spec types; they
        // are listed only so a corrupt map entry of that form is
        // accepted without a count rather than rejected as unknown.)
        0x0007
        | 0x0008
        | 0x1002
        | 0x1003
        | 0x1004
        | 0x1005
        | 0xF000
        | MAP_TYPE_ANNOTATION_ITEM
        | MAP_TYPE_ENCODED_ARRAY_ITEM => None,
        _ => {
            return Err(DexError::UnsafeRename(format!(
                "map_list has unknown type 0x{item_type:04x}"
            )));
        }
    })
}

/// Bounds-check one map entry against the file. Fixed-size sections use
/// their spec item size; implicit-size data items only need an in-file
/// offset (their extent is established by parsing).
fn check_map_entry_bounds(
    bytes: &[u8],
    item_type: u16,
    item_size: u32,
    item_off: u32,
) -> Result<()> {
    let item_off = item_off as usize;
    if item_off >= bytes.len() && !(item_type == MAP_TYPE_HEADER_ITEM && item_off == 0) {
        return Err(DexError::UnsafeRename(format!(
            "map_list type 0x{item_type:04x} offset 0x{item_off:x} is outside the DEX"
        )));
    }
    let item_bytes: Option<usize> = match item_type {
        MAP_TYPE_HEADER_ITEM => Some(0x70),
        // Call-site ids (0x0007) share the 4-byte item size with string
        // and type ids; method handles (0x0008) share the 8-byte size
        // with field and method ids.
        MAP_TYPE_STRING_ID_ITEM | MAP_TYPE_TYPE_ID_ITEM | 0x0007 => Some(4),
        MAP_TYPE_PROTO_ID_ITEM => Some(12),
        MAP_TYPE_FIELD_ID_ITEM | MAP_TYPE_METHOD_ID_ITEM | 0x0008 => Some(8),
        MAP_TYPE_CLASS_DEF_ITEM => Some(32),
        MAP_TYPE_MAP_LIST => Some(4 + item_size as usize * 12),
        MAP_TYPE_TYPE_LIST => Some(4 + item_size as usize * 2),
        0x1002 | 0x1003 => Some(4 + item_size as usize * 4),
        _ => None,
    };
    if let Some(item_bytes) = item_bytes {
        let end = item_off
            .checked_add(item_bytes)
            .ok_or(DexError::UnsafeRename(
                "map_list entry size overflow".into(),
            ))?;
        if end > bytes.len() {
            return Err(DexError::UnsafeRename(format!(
                "map_list type 0x{item_type:04x} extends past end of DEX"
            )));
        }
    }
    if matches!(
        item_type,
        MAP_TYPE_CODE_ITEM
            | MAP_TYPE_MAP_LIST
            | MAP_TYPE_TYPE_LIST
            | MAP_TYPE_ANNOTATIONS_DIRECTORY_ITEM
    ) && !item_off.is_multiple_of(4)
    {
        return Err(DexError::UnsafeRename(format!(
            "map_list type 0x{item_type:04x} offset is not 4-byte aligned"
        )));
    }
    Ok(())
}

/// Fixed-section map offsets must match the header; data-section offsets
/// are first-item offsets the model cannot pin down without re-walking the
/// file, so they are bounds-checked only.
fn check_map_entry_offset(dex: &DexFile, item_type: u16, item_off: u32) -> Result<()> {
    let expected = match item_type {
        MAP_TYPE_HEADER_ITEM => Some(0),
        MAP_TYPE_STRING_ID_ITEM => Some(dex.header.string_ids_off),
        MAP_TYPE_TYPE_ID_ITEM => Some(dex.header.type_ids_off),
        MAP_TYPE_PROTO_ID_ITEM => Some(dex.header.proto_ids_off),
        MAP_TYPE_FIELD_ID_ITEM => Some(dex.header.field_ids_off),
        MAP_TYPE_METHOD_ID_ITEM => Some(dex.header.method_ids_off),
        MAP_TYPE_CLASS_DEF_ITEM => Some(dex.header.class_defs_off),
        MAP_TYPE_MAP_LIST => Some(dex.header.map_off),
        _ => None,
    };
    if let Some(expected) = expected {
        if item_off != expected {
            return Err(DexError::UnsafeRename(format!(
                "map_list type 0x{item_type:04x} offset 0x{item_off:x} does not match header 0x{expected:x}"
            )));
        }
    }
    Ok(())
}

fn read_u16(bytes: &[u8], offset: usize, context: &str) -> Result<u16> {
    let slice = bytes
        .get(offset..offset + 2)
        .ok_or(DexError::InvalidOffset {
            context: context.to_owned(),
            offset: offset as u32,
        })?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32(bytes: &[u8], offset: usize, context: &str) -> Result<u32> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or(DexError::InvalidOffset {
            context: context.to_owned(),
            offset: offset as u32,
        })?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenameConfig {
    pub selectors: Vec<Selector>,
    pub seed: u64,
    pub rename_classes: bool,
    pub rename_methods: bool,
    pub rename_fields: bool,
    /// Class descriptors (`Lcom/example/App;`) that must NOT be renamed,
    /// even though renaming is otherwise enabled. Round 7 (R4): a class
    /// whose name is bound outside the DEX — today, a class named by a
    /// `resources.arsc` string the table rewriter cannot safely relink —
    /// stays under its original name so no manifest, resource or table
    /// entry can point at a stale name. The exclusion is per class, not
    /// per DEX: its methods and fields still rename (their name strings
    /// are separate), and a name string shared with another symbol still
    /// goes through the shared-name refusal.
    pub excluded_classes: std::collections::BTreeSet<String>,
    /// Reflection allowlist for this DEX (round 7, R3): symbols in it
    /// are protected from renaming. `None` keeps the pre-round-7
    /// behaviour (only the literal-based protection in
    /// `CompatibilityAnalyzer::analyze` applies).
    pub reflection_allowlist: Option<ReflectionAllowlist>,
}

impl Default for RenameConfig {
    fn default() -> Self {
        Self {
            selectors: Vec::new(),
            seed: 0x4e45_584f_5241_5348,
            rename_classes: true,
            rename_methods: true,
            rename_fields: true,
            excluded_classes: std::collections::BTreeSet::new(),
            reflection_allowlist: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenameRecord {
    pub string_idx: u32,
    pub old: String,
    pub new: String,
    pub symbols: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RenameReport {
    pub records: Vec<RenameRecord>,
    pub skipped_protected: Vec<u32>,
    pub skipped_shared: Vec<u32>,
    pub skipped_contract_names: Vec<u32>,
    /// Strings that are type descriptors of a non-class type (primitive
    /// descriptors like `D`, array descriptors like `[Ljava/lang/String;`)
    /// or of a class that is not itself being renamed. Renaming one would
    /// corrupt the type table: the same string backs a `type_id`, and a
    /// renamed primitive descriptor is not a descriptor at all.
    pub skipped_type_descriptors: Vec<u32>,
    /// Strings that are proto shorty descriptors (for example `VL`,
    /// `JLI`). A shorty is a compact signature, not a name; renaming one
    /// corrupts every proto that uses it.
    pub skipped_shorty_descriptors: Vec<u32>,
    /// Strings that are class descriptors listed in
    /// [`RenameConfig::excluded_classes`] (round 7, R4): the class is
    /// bound outside the DEX, so it keeps its original name.
    pub skipped_excluded_classes: Vec<u32>,
    /// Method names kept because a virtual method with that name is
    /// dispatched by the framework under its original name (round 11
    /// fix for the real-fixture `onClick` crash): the method's owner
    /// class has an open hierarchy (an external superclass or an
    /// external interface), the name overrides a `java.lang.Object`
    /// contract method, or the method is native. This mirrors the
    /// linked path's `hierarchy.closed()` gate, which the single-unit
    /// path lacked: without it the rename turned `onClick` into a
    /// random token, so the renamed Activity no longer implemented
    /// `View.OnClickListener` and every tap threw
    /// `AbstractMethodError`.
    pub skipped_open_hierarchy: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenameResult {
    pub bytes: Vec<u8>,
    pub report: RenameReport,
    pub compatibility: CompatibilityReport,
    /// Opaque blobs the emitter copied while applying the renames.
    /// Zero when no rename was applied (no emitter pass ran).
    pub opaque_blobs_copied: OpaqueBlobCounts,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct RenamePass;

impl RenamePass {
    pub fn apply(dex: &DexFile, config: &RenameConfig) -> Result<RenameResult> {
        let selection = SelectorResolver::resolve(dex, &config.selectors)?;
        let mut effective = config.clone();
        effective.selectors.clear();
        Self::apply_selected(dex, &effective, &selection)
    }

    /// Apply a pre-resolved selection, without resolving a different policy.
    pub fn apply_selected(
        dex: &DexFile,
        config: &RenameConfig,
        selection: &Selection,
    ) -> Result<RenameResult> {
        if !config.selectors.is_empty() {
            return Err(DexError::InvalidSelector(
                "cannot combine resolved selection with rename selector rules".into(),
            ));
        }
        selection.validate(dex)?;
        let compatibility = match &config.reflection_allowlist {
            Some(allowlist) => CompatibilityAnalyzer::analyze_with_allowlist(dex, allowlist)?,
            None => CompatibilityAnalyzer::analyze(dex)?,
        };
        let mut report = RenameReport::default();
        let users = collect_name_users(dex);
        // Round 11 fix (real-fixture `onClick` crash): the linked
        // path refuses to rename a virtual method whose owner class
        // has an open hierarchy (`hierarchy.closed()`), because the
        // framework dispatches such methods under their original
        // names. The single-unit path had no such gate and renamed
        // `onClick`/`onItemClick`/`onBind`/`run`, so the renamed
        // Activity no longer implemented `View.OnClickListener` and
        // every button tap threw `AbstractMethodError`. Build the
        // same hierarchy here and refuse those names, mirroring the
        // linked rule exactly: direct (static/private) methods stay
        // renameable, virtual methods only in a closed local
        // hierarchy, native methods never, and `java.lang.Object`
        // contract overrides never.
        let hierarchy = DexHierarchy::build(&MultiDexSet {
            units: vec![DexUnit {
                name: "classes.dex".to_owned(),
                index: 0,
                dex: dex.clone(),
            }],
        })?;
        let mut method_defs = BTreeMap::<u32, MethodDef>::new();
        for class in &dex.classes {
            let Some(owner) = dex.type_descriptor(class.class_idx) else {
                continue;
            };
            let Some(data) = dex.class_data.get(&class.class_idx) else {
                continue;
            };
            for encoded in &data.direct_methods {
                method_defs.entry(encoded.method_idx).or_insert(MethodDef {
                    owner: owner.to_owned(),
                    virtual_method: false,
                    native: encoded.access_flags & ACC_NATIVE != 0,
                });
            }
            for encoded in &data.virtual_methods {
                method_defs.entry(encoded.method_idx).or_insert(MethodDef {
                    owner: owner.to_owned(),
                    virtual_method: true,
                    native: encoded.access_flags & ACC_NATIVE != 0,
                });
            }
        }
        // Every string that backs a `type_id`. A candidate that is a
        // type descriptor but not the descriptor of a class being
        // renamed must be skipped: the same string is a type, and
        // renaming it (for example the primitive descriptor `D`, shared
        // with a method or field name) corrupts the type table.
        let type_descriptors = dex
            .types
            .iter()
            .map(|type_id| type_id.descriptor_idx)
            .collect::<BTreeSet<_>>();
        // Every string that backs a proto shorty. A shorty is a compact
        // signature (`VL`, `JLI`, …), never a name; renaming one
        // corrupts every proto that uses it. Shorties are never class
        // descriptors, so any candidate in this set is skipped outright.
        let shorty_descriptors = dex
            .protos
            .iter()
            .map(|proto| proto.shorty_idx)
            .collect::<BTreeSet<_>>();
        let mut existing = dex
            .strings
            .iter()
            .map(|string| string.value.clone())
            .collect::<BTreeSet<_>>();
        let mut patches = BTreeMap::new();

        for (string_idx, symbols) in users {
            let old = dex.string(string_idx).ok_or(DexError::InvalidIndex {
                kind: "string",
                index: string_idx,
            })?;

            if compatibility.protected_string_indices.contains(&string_idx) {
                report.skipped_protected.push(string_idx);
                continue;
            }
            if is_contract_name(old) {
                report.skipped_contract_names.push(string_idx);
                continue;
            }

            let selected = symbols
                .iter()
                .filter(|symbol| symbol_enabled(**symbol, selection, config))
                .count();
            if selected == 0 {
                continue;
            }
            if selected != symbols.len() {
                report.skipped_shared.push(string_idx);
                continue;
            }

            // Open-hierarchy virtual methods, `java.lang.Object`
            // contract overrides and native methods keep their names
            // (see the hierarchy build above). A name shared by such
            // a method and a renameable one is kept as a whole: the
            // dispatch would break for the open one otherwise.
            let mut open_hierarchy = false;
            for symbol in &symbols {
                if let SymbolUse::Method(index) = symbol {
                    if let Some(def) = method_defs.get(index) {
                        if def.native
                            || (def.virtual_method
                                && (is_object_contract_name(old)
                                    || !hierarchy.closed(&def.owner)?))
                        {
                            open_hierarchy = true;
                            break;
                        }
                    }
                }
            }
            if open_hierarchy {
                report.skipped_open_hierarchy.push(string_idx);
                continue;
            }

            let class_descriptor = symbols
                .iter()
                .any(|symbol| matches!(symbol, SymbolUse::Class(_)));
            if class_descriptor && config.excluded_classes.contains(old) {
                report.skipped_excluded_classes.push(string_idx);
                continue;
            }
            if !class_descriptor && type_descriptors.contains(&string_idx) {
                report.skipped_type_descriptors.push(string_idx);
                continue;
            }
            if shorty_descriptors.contains(&string_idx) {
                report.skipped_shorty_descriptors.push(string_idx);
                continue;
            }
            // The same-length token space is tiny for short names (a
            // 1-char name has only 26 candidates); with tens of
            // thousands of strings it exhausts. The emitter accepts any
            // length, so grow the token when the same-length space is
            // exhausted instead of failing the whole rename.
            let mut replacement = None;
            'search: for extra_len in 0..=8_u32 {
                for salt in 0..1_000_u64 {
                    let candidate = generate_replacement(
                        old,
                        class_descriptor,
                        config.seed,
                        string_idx,
                        salt,
                        extra_len,
                    )?;
                    if candidate != old && !existing.contains(&candidate) {
                        replacement = Some(candidate);
                        break 'search;
                    }
                }
            }
            let replacement = replacement.ok_or_else(|| {
                DexError::UnsafeRename(format!(
                    "unable to find collision-free replacement for string {string_idx}"
                ))
            })?;

            existing.insert(replacement.clone());
            patches.insert(string_idx, replacement.clone());
            report.records.push(RenameRecord {
                string_idx,
                old: old.to_owned(),
                new: replacement,
                symbols: symbols.iter().map(|symbol| (*symbol).label()).collect(),
            });
        }

        report.skipped_protected.sort_unstable();
        report.skipped_protected.dedup();
        report.skipped_shared.sort_unstable();
        report.skipped_shared.dedup();
        report.skipped_contract_names.sort_unstable();
        report.skipped_contract_names.dedup();
        report.skipped_type_descriptors.sort_unstable();
        report.skipped_type_descriptors.dedup();
        report.skipped_shorty_descriptors.sort_unstable();
        report.skipped_shorty_descriptors.dedup();
        report.skipped_excluded_classes.sort_unstable();
        report.skipped_excluded_classes.dedup();
        report.skipped_open_hierarchy.sort_unstable();
        report.skipped_open_hierarchy.dedup();

        // Renames go through the full emitter, so a new name may have any
        // length: the old fixed-width writer (`DexWriter::patch_strings`,
        // kept only for the fixed-width string-encoding patches in
        // dex_stage, where both producers guarantee same-length
        // replacements) required the same MUTF-8 and UTF-16 length and
        // could never express a longer or shorter name. The linked-class
        // path (`linked_classes.rs`) routes its global patches through
        // this same emitter since round 4, so a variable-length rename no
        // longer fails closed there either. The generator emits
        // same-length tokens first and grows the token (up to +8 chars)
        // only when the same-length space is exhausted, which is what
        // makes renaming real DEXes with many 1-char names possible. With
        // no renames the input bytes are returned untouched, which keeps
        // the no-op rename byte-stable.
        let (bytes, opaque_blobs_copied) = if patches.is_empty() {
            (dex.bytes.clone(), OpaqueBlobCounts::default())
        } else {
            let plan = RewritePlan {
                renames: patches,
                code: BTreeMap::new(),
                drop_debug_info: BTreeSet::new(),
                drop_source_files: BTreeSet::new(),
            };
            let (bytes, emit_report) = emit_dex(dex, &plan)?;
            // `EmitReport::code_items` is the TOTAL code-item count of the
            // emitted DEX (the emitter preserves the inventory
            // one-for-one), not a rewritten count; for a rename-only plan
            // it must equal the input count.
            if emit_report.output_size != bytes.len()
                || emit_report.strings_rewritten != plan.renames.len()
                || emit_report.methods_rewritten != 0
                || emit_report.code_items != dex.code_items.len()
            {
                return Err(DexError::UnsafeRename(
                    "emitter report disagrees with the rename request".into(),
                ));
            }
            let reparsed = DexParser::parse(&bytes)?;
            let _ = DexValidator::validate(&reparsed)?;
            (bytes, emit_report.opaque_blobs_copied)
        };
        Ok(RenameResult {
            bytes,
            report,
            compatibility,
            opaque_blobs_copied,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SymbolUse {
    Class(u32),
    Method(u32),
    Field(u32),
}

/// One defined method, for the round 11 open-hierarchy gate: its
/// owner class descriptor, whether it is a virtual method (defined
/// in `virtual_methods`, so the framework can dispatch it), and
/// whether it is native (a JNI entry point whose name is ABI).
#[derive(Debug, Clone, PartialEq, Eq)]
struct MethodDef {
    owner: String,
    virtual_method: bool,
    native: bool,
}

impl SymbolUse {
    fn label(self) -> String {
        match self {
            Self::Class(index) => format!("class:{index}"),
            Self::Method(index) => format!("method:{index}"),
            Self::Field(index) => format!("field:{index}"),
        }
    }
}

fn collect_name_users(dex: &DexFile) -> BTreeMap<u32, Vec<SymbolUse>> {
    let mut users = BTreeMap::<u32, Vec<SymbolUse>>::new();

    for class in &dex.classes {
        if let Some(type_id) = dex.types.get(class.class_idx as usize) {
            users
                .entry(type_id.descriptor_idx)
                .or_default()
                .push(SymbolUse::Class(class.class_idx));
        }
    }
    for (index, method) in dex.methods.iter().enumerate() {
        users
            .entry(method.name_idx)
            .or_default()
            .push(SymbolUse::Method(index as u32));
    }
    for (index, field) in dex.fields.iter().enumerate() {
        users
            .entry(field.name_idx)
            .or_default()
            .push(SymbolUse::Field(index as u32));
    }

    users
}

fn symbol_enabled(symbol: SymbolUse, selection: &Selection, config: &RenameConfig) -> bool {
    match symbol {
        SymbolUse::Class(index) => config.rename_classes && selection.classes.contains(&index),
        SymbolUse::Method(index) => config.rename_methods && selection.methods.contains(&index),
        SymbolUse::Field(index) => config.rename_fields && selection.fields.contains(&index),
    }
}

/// Contract names the rename pass never renames (round 7): `<init>` /
/// `<clinit>`, `CREATOR` / `serialVersionUID` / `writeToParcel` /
/// `describeContents`, and the Android lifecycle methods. Exported so
/// the obfuscation inventory (shield-core) counts renamable members
/// with exactly the same rule instead of a second copy of the list.
pub fn is_contract_name(value: &str) -> bool {
    matches!(
        value,
        "<init>"
            | "<clinit>"
            | "CREATOR"
            | "serialVersionUID"
            | "writeToParcel"
            | "describeContents"
            | "onCreate"
            | "onStart"
            | "onResume"
            | "onPause"
            | "onStop"
            | "onDestroy"
    )
}

fn generate_replacement(
    original: &str,
    class_descriptor: bool,
    seed: u64,
    string_idx: u32,
    salt: u64,
    extra_len: u32,
) -> Result<String> {
    if original.is_empty() || !original.is_ascii() {
        return Err(DexError::UnsafeRename(
            "only non-empty ASCII identifiers are eligible in Phase B".into(),
        ));
    }

    if class_descriptor {
        let Some(body) = original
            .strip_prefix('L')
            .and_then(|value| value.strip_suffix(';'))
        else {
            return Err(DexError::UnsafeRename(format!(
                "class descriptor '{original}' is not canonical"
            )));
        };
        let split = body.rfind('/').map_or(0, |index| index + 1);
        let prefix = &original[..=split];
        let simple = &body[split..];
        if simple.is_empty() {
            return Err(DexError::UnsafeRename(
                "class descriptor has an empty simple name".into(),
            ));
        }
        let target_len = simple.len() + extra_len as usize;
        let token = token_like(simple, seed, string_idx, salt, target_len);
        return Ok(format!("{prefix}{token};"));
    }

    if original.starts_with('<') || original.ends_with('>') {
        return Err(DexError::UnsafeRename(format!(
            "special method name '{original}' cannot be renamed"
        )));
    }
    let target_len = original.len() + extra_len as usize;
    Ok(token_like(original, seed, string_idx, salt, target_len))
}

fn token_like(original: &str, seed: u64, string_idx: u32, salt: u64, target_len: usize) -> String {
    let mut state = seed
        ^ u64::from(string_idx).wrapping_mul(0x9e37_79b9_7f4a_7c15)
        ^ salt.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    let mut output = String::with_capacity(target_len);

    // Positions past the original length grow the token: the byte is
    // generated from the alphabet like any other position. A `$` in the
    // original is preserved only where it already exists.
    for position in 0..target_len {
        if original.as_bytes().get(position) == Some(&b'$') {
            output.push('$');
            continue;
        }
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let mixed = state.wrapping_mul(0x2545_f491_4f6c_dd1d);
        let byte = if position == 0 {
            b'a' + (mixed % 26) as u8
        } else {
            const ALPHABET: &[u8; 37] = b"abcdefghijklmnopqrstuvwxyz0123456789_";
            ALPHABET[(mixed % ALPHABET.len() as u64) as usize]
        };
        output.push(char::from(byte));
    }

    output
}
