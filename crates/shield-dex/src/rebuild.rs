//! DEX rebuilding through the full DEX emitter (`crate::emit`).
//!
//! The old append-only rewriter is gone. It patched each rewritten method's
//! `code_off` in place, which only worked while the new offset encoded in
//! exactly the same number of ULEB128 bytes as the old one; any DEX larger
//! than ~2 MB failed at the first rewritten method ("rewritten code offset
//! ... does not fit the original ULEB width"). The emitter re-encodes the
//! whole DEX — ULEBs, string data, class data, code items, map list — so
//! rewritten code and renamed strings may have any length, and offsets are
//! recomputed instead of patched.
//!
//! This module is now a thin wrapper: it builds the emitter plan, calls
//! `emit_dex`, cross-checks the report against the request, and re-parses
//! plus validates the emitted bytes before returning them. Fail-closed
//! behaviour comes from the emitter; the wrapper adds defence in depth
//! (a report that disagrees with the request, or bytes that do not re-parse,
//! are refused here, never passed on).
//!
//! Historical note (doc-agent finding, verified against the DEX spec in
//! round 3): the deleted append-only rewriter's `patch_map_code_count`
//! searched the map list for `TYPE_CODE_ITEM = 0x1002`, but 0x1002 is
//! `TYPE_ANNOTATION_SET_REF_LIST`; the real code-item type is 0x2001
//! (confirmed against the DEX format reference and against the real Nexora
//! Player classes.dex, whose map carries `0x2001 size 33564` and a
//! separate `0x1002 size 1`). Had it ever run against a map-bearing DEX
//! it would have bumped the annotation-set-ref-list count instead of the
//! code-item count. It never did: every test fixture uses `map_off == 0`,
//! so the map branch was unreachable in tests, and the one real run
//! (round 2, Nexora Player) aborted at the ULEB patch, which precedes the
//! map patch in the old code — no emitted output carries a corrupted map
//! count. The bug dies with the deleted code; the new verifier
//! (`DexRewriteVerifier`) checks map-list counts against the emitted DEX
//! instead of trusting any writer to maintain them.

use crate::emit::{emit_dex, EmitReport, OpaqueBlobCounts, RewritePlan};
use crate::error::{DexError, Result};
use crate::flow::NewCode;
use crate::model::DexFile;
use crate::parser::DexParser;
use crate::validator::DexValidator;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RebuildReport {
    pub methods_rewritten: usize,
    pub code_items_appended: usize,
    /// Signed output-minus-input size in bytes. Negative when the emitter
    /// compacts the DEX (for example by dropping dead bytes): the old
    /// append-only rewriter could only grow the file, so this was `usize`;
    /// a full emitter may shrink it, and saturating at zero would hide
    /// that, so the field is `isize`.
    pub bytes_grown: isize,
    /// Opaque blobs the emitter copied from the input into the output.
    /// Zero when no emitter pass ran (empty `new_code` returns the input
    /// bytes unchanged).
    pub opaque_blobs_copied: OpaqueBlobCounts,
}

/// Rewrite methods through the DEX emitter.
///
/// `new_code` maps method index -> rewritten body. Methods absent from the
/// map are left untouched. The emitter re-encodes ULEBs and relocates
/// sections, so — unlike the old append-only rewriter — there is no ULEB
/// width restriction on the new code offsets, and the output length may
/// differ from the input length in either direction.
///
/// Report mapping (note the emitter's contract carefully):
/// `methods_rewritten` and `strings_rewritten` count plan entries, so
/// they map directly. `EmitReport::code_items`, however, counts the
/// *total* code items in the emitted DEX, not the rewritten ones — a
/// direct mapping to `code_items_appended` would misreport the total as
/// the number appended. The appended count is therefore derived from the
/// request (distinct original code offsets among `new_code`; methods that
/// share one code item share one rewritten copy), and the report's total
/// is cross-checked against the input inventory instead: the emitter
/// preserves the code-item inventory one-for-one.
pub fn rebuild_with_code(
    dex: &DexFile,
    new_code: &BTreeMap<u32, NewCode>,
) -> Result<(Vec<u8>, RebuildReport)> {
    rebuild_with_code_and_renames(dex, new_code, &BTreeMap::new())
}

/// Rewrite methods and string values through the DEX emitter in one
/// pass (Phase F task 3). `renames` maps string index -> new value
/// of any length (index-stable); the string-encoding layer routes
/// its encoded literals here instead of the fixed-width
/// `DexWriter::patch_strings`, because a non-ASCII literal's
/// encoded MUTF-8 byte length may differ from the original's. With
/// both maps empty the input bytes are returned untouched.
pub fn rebuild_with_code_and_renames(
    dex: &DexFile,
    new_code: &BTreeMap<u32, NewCode>,
    renames: &BTreeMap<u32, String>,
) -> Result<(Vec<u8>, RebuildReport)> {
    if new_code.is_empty() && renames.is_empty() {
        return Ok((
            dex.bytes.clone(),
            RebuildReport {
                methods_rewritten: 0,
                code_items_appended: 0,
                bytes_grown: 0,
                opaque_blobs_copied: OpaqueBlobCounts::default(),
            },
        ));
    }
    let plan = RewritePlan {
        renames: renames.clone(),
        code: new_code.clone(),
        drop_debug_info: BTreeSet::new(),
        drop_source_files: BTreeSet::new(),
    };
    let (bytes, report) = emit_dex(dex, &plan)?;
    check_emit_report(dex, new_code, renames, &bytes, &report)?;
    let reparsed = DexParser::parse(&bytes)?;
    let _ = DexValidator::validate(&reparsed)?;
    let bytes_grown = bytes.len() as isize - dex.bytes.len() as isize;
    Ok((
        bytes,
        RebuildReport {
            methods_rewritten: report.methods_rewritten,
            code_items_appended: distinct_code_items(dex, new_code)?,
            bytes_grown,
            opaque_blobs_copied: report.opaque_blobs_copied,
        },
    ))
}

/// Distinct original code offsets owned by the rewritten methods: the
/// number of code items the rewrite actually replaces, sharing preserved.
fn distinct_code_items(dex: &DexFile, new_code: &BTreeMap<u32, NewCode>) -> Result<usize> {
    let mut offsets = BTreeSet::new();
    for method_idx in new_code.keys() {
        let encoded = dex
            .encoded_method(*method_idx)
            .ok_or(DexError::InvalidIndex {
                kind: "method",
                index: *method_idx,
            })?;
        if encoded.code_off == 0 {
            return Err(DexError::InvalidIndex {
                kind: "method",
                index: *method_idx,
            });
        }
        offsets.insert(encoded.code_off);
    }
    Ok(offsets.len())
}

/// Cross-check the emitter's report against the request and its own bytes.
/// The emitter is the authority on the emitted DEX, but a report that
/// disagrees with the request (wrong method count, phantom string rewrites)
/// or with the bytes it produced means the emitter misbehaved, and the
/// output is refused rather than trusted.
fn check_emit_report(
    dex: &DexFile,
    new_code: &BTreeMap<u32, NewCode>,
    renames: &BTreeMap<u32, String>,
    bytes: &[u8],
    report: &EmitReport,
) -> Result<()> {
    if report.output_size != bytes.len() {
        return Err(DexError::UnsafeRename(format!(
            "emitter report output_size {} does not match emitted {} bytes",
            report.output_size,
            bytes.len()
        )));
    }
    if report.strings_rewritten != renames.len() {
        return Err(DexError::UnsafeRename(format!(
            "emitter rewrote {} strings for {} requested",
            report.strings_rewritten,
            renames.len()
        )));
    }
    if report.methods_rewritten != new_code.len() {
        return Err(DexError::UnsafeRename(format!(
            "emitter rewrote {} methods for {} requested",
            report.methods_rewritten,
            new_code.len()
        )));
    }
    // `EmitReport::code_items` is the TOTAL code-item count of the emitted
    // DEX: the emitter preserves the inventory one-for-one, so it must
    // equal the input count, not the number of rewritten methods.
    if report.code_items != dex.code_items.len() {
        return Err(DexError::UnsafeRename(format!(
            "emitter code_items {} does not match input code item count {}",
            report.code_items,
            dex.code_items.len()
        )));
    }
    Ok(())
}
