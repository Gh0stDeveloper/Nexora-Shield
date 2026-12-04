//! Append-only DEX rebuilding for rewritten code items.
//!
//! The fixed-layout writer can only patch bytes in place, but flow
//! flattening and inline string decoding grow method bodies. This module
//! applies those grown bodies without relocating anything that already
//! exists in the file:
//!
//! * each new code item is appended at the end of the file (4-byte aligned);
//! * the owning method's `code_off` inside its `class_data` item is patched
//!   in place, which is only possible when the new offset encodes in exactly
//!   the same number of ULEB128 bytes as the old one (otherwise the method
//!   is refused — the file is never left half-patched);
//! * the header `file_size`/`data_size` and, when a map list exists, the
//!   code-item count are updated in place;
//! * SHA-1/Adler-32 are refreshed.
//!
//! Everything else in the file — string data, type lists, annotations,
//! static values, debug info, existing code items — is byte-identical, so
//! the transform is safe for DEX files whose annotations and debug info this
//! crate does not model. Methods that share one code item share one appended
//! copy. Unreferenced original code items stay in the file as dead bytes;
//! they are no longer reachable from any `class_data`.

use crate::checksum::refresh_integrity;
use crate::error::{DexError, Result};
use crate::flow::NewCode;
use crate::model::DexFile;
use std::collections::BTreeMap;

const TYPE_CODE_ITEM: u16 = 0x1002;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RebuildReport {
    pub methods_rewritten: usize,
    pub code_items_appended: usize,
    pub bytes_grown: usize,
}

/// Append rewritten code items to a DEX and repoint their methods.
///
/// `new_code` maps method index -> rewritten body. Methods absent from the
/// map are left untouched. Any method whose new `code_off` would need a
/// different ULEB128 width refuses the whole rebuild.
pub fn rebuild_with_code(
    dex: &DexFile,
    new_code: &BTreeMap<u32, NewCode>,
) -> Result<(Vec<u8>, RebuildReport)> {
    if new_code.is_empty() {
        return Ok((
            dex.bytes.clone(),
            RebuildReport {
                methods_rewritten: 0,
                code_items_appended: 0,
                bytes_grown: 0,
            },
        ));
    }
    // Locate every encoded method's code_off ULEB in the original bytes.
    let locations = locate_code_offsets(dex)?;
    let mut bytes = dex.bytes.clone();
    // One appended item per distinct original code offset (methods that
    // share a code item share the rewritten copy).
    let mut appended: BTreeMap<u32, u32> = BTreeMap::new();
    let mut methods_rewritten = 0_usize;
    let mut patches: Vec<(usize, usize, u32)> = Vec::new();
    for (method_idx, code) in new_code {
        let Some(location) = locations.get(method_idx) else {
            return Err(DexError::InvalidIndex {
                kind: "method",
                index: *method_idx,
            });
        };
        methods_rewritten += 1;
        let offset = if let Some(offset) = appended.get(&location.old_code_off) {
            *offset
        } else {
            let at = align4(bytes.len());
            let item = encode_code_item(code, dex, *method_idx)?;
            while bytes.len() < at {
                bytes.push(0);
            }
            bytes.extend_from_slice(&item);
            let at_u32 = u32::try_from(at).map_err(|_| DexError::InvalidOffset {
                context: "appended code offset".into(),
                offset: u32::MAX,
            })?;
            appended.insert(location.old_code_off, at_u32);
            at_u32
        };
        patches.push((location.uleb_start, location.uleb_len, offset));
    }
    let grown = bytes.len() - dex.bytes.len();
    // Patch code_off values in place (same ULEB width, checked).
    for (start, width, new_offset) in patches {
        let encoded = encode_uleb_fixed(new_offset, width).ok_or_else(|| {
            DexError::UnsafeRename(format!(
                "rewritten code offset {new_offset} does not fit the original ULEB width {width}"
            ))
        })?;
        bytes[start..start + width].copy_from_slice(&encoded);
    }
    // Header: file_size and data_size grow with the appended items.
    let file_size = u32::try_from(bytes.len()).map_err(|_| DexError::InvalidOffset {
        context: "rebuilt DEX file size".into(),
        offset: u32::MAX,
    })?;
    write_u32(&mut bytes, 32, file_size)?;
    let data_size = file_size
        .checked_sub(dex.header.data_off)
        .ok_or(DexError::InvalidOffset {
            context: "rebuilt DEX data size".into(),
            offset: dex.header.data_off,
        })?;
    write_u32(&mut bytes, 104, data_size)?;
    // Map list: bump the code-item count when a map exists.
    if dex.header.map_off != 0 {
        patch_map_code_count(&mut bytes, dex, appended.len())?;
    }
    refresh_integrity(&mut bytes)?;
    Ok((
        bytes,
        RebuildReport {
            methods_rewritten,
            code_items_appended: appended.len(),
            bytes_grown: grown,
        },
    ))
}

struct CodeOffsetLocation {
    uleb_start: usize,
    uleb_len: usize,
    old_code_off: u32,
}

/// Walk every class_data item and record the byte range of each encoded
/// method's code_off ULEB, in the same order the parser reads them (direct
/// methods, then virtual methods, per class).
fn locate_code_offsets(dex: &DexFile) -> Result<BTreeMap<u32, CodeOffsetLocation>> {
    let mut locations = BTreeMap::new();
    for class in &dex.classes {
        if class.class_data_off == 0 {
            continue;
        }
        let Some(data) = dex.class_data.get(&class.class_idx) else {
            continue;
        };
        let mut cursor = class.class_data_off as usize;
        let (_, next) = read_uleb(&dex.bytes, cursor)?;
        cursor = next;
        let (_, next) = read_uleb(&dex.bytes, cursor)?;
        cursor = next;
        let (_, next) = read_uleb(&dex.bytes, cursor)?;
        cursor = next;
        let (_, next) = read_uleb(&dex.bytes, cursor)?;
        cursor = next;
        for field in data.static_fields.iter().chain(data.instance_fields.iter()) {
            let _ = field;
            let (_, next) = read_uleb(&dex.bytes, cursor)?;
            cursor = next;
            let (_, next) = read_uleb(&dex.bytes, cursor)?;
            cursor = next;
        }
        for method in data.methods() {
            let (_, next) = read_uleb(&dex.bytes, cursor)?;
            cursor = next;
            let (_, next) = read_uleb(&dex.bytes, cursor)?;
            cursor = next;
            let start = cursor;
            let (code_off, next) = read_uleb(&dex.bytes, cursor)?;
            cursor = next;
            locations.insert(
                method.method_idx,
                CodeOffsetLocation {
                    uleb_start: start,
                    uleb_len: cursor - start,
                    old_code_off: code_off,
                },
            );
        }
    }
    Ok(locations)
}

/// Encode one appended code item: 16-byte header (no tries, no debug info)
/// followed by the new instructions.
fn encode_code_item(code: &NewCode, dex: &DexFile, method_idx: u32) -> Result<Vec<u8>> {
    let original = dex
        .code_for_method(method_idx)
        .ok_or(DexError::InvalidIndex {
            kind: "method",
            index: method_idx,
        })?;
    let mut item = Vec::with_capacity(16 + code.insns.len() * 2);
    item.extend_from_slice(&code.registers_size.to_le_bytes());
    item.extend_from_slice(&original.ins_size.to_le_bytes());
    item.extend_from_slice(&original.outs_size.to_le_bytes());
    item.extend_from_slice(&0_u16.to_le_bytes());
    item.extend_from_slice(&0_u32.to_le_bytes());
    item.extend_from_slice(
        &(u32::try_from(code.insns.len()).map_err(|_| DexError::InvalidInstruction {
            offset: 0,
            reason: "rewritten code item is too large".into(),
        })?)
        .to_le_bytes(),
    );
    for unit in &code.insns {
        item.extend_from_slice(&unit.to_le_bytes());
    }
    Ok(item)
}

fn patch_map_code_count(bytes: &mut [u8], dex: &DexFile, appended: usize) -> Result<()> {
    let map_off = dex.header.map_off as usize;
    let size = read_u32(bytes, map_off, "map_list size")? as usize;
    for index in 0..size {
        let entry = map_off + 4 + index * 12;
        let item_type = read_u16(bytes, entry, "map entry type")?;
        if item_type != TYPE_CODE_ITEM {
            continue;
        }
        let count = read_u32(bytes, entry + 4, "map code count")?;
        let updated = count
            .checked_add(
                u32::try_from(appended).map_err(|_| DexError::InvalidOffset {
                    context: "map code count".into(),
                    offset: u32::MAX,
                })?,
            )
            .ok_or(DexError::InvalidOffset {
                context: "map code count overflow".into(),
                offset: u32::MAX,
            })?;
        write_u32(bytes, entry + 4, updated)?;
        return Ok(());
    }
    Err(DexError::InvalidOffset {
        context: "map list has no code item entry".into(),
        offset: dex.header.map_off,
    })
}

/// Encode `value` as ULEB128 in exactly `width` bytes. Returns `None` when
/// the value needs more bytes (never emit an overlong encoding).
fn encode_uleb_fixed(value: u32, width: usize) -> Option<Vec<u8>> {
    if width == 0 || width > 5 {
        return None;
    }
    let mut encoded = Vec::with_capacity(width);
    let mut remaining = value;
    for position in 0..width {
        let mut byte = (remaining & 0x7f) as u8;
        remaining >>= 7;
        if position + 1 < width {
            byte |= 0x80;
        }
        encoded.push(byte);
    }
    if remaining != 0 {
        return None;
    }
    Some(encoded)
}

fn align4(value: usize) -> usize {
    value.next_multiple_of(4)
}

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

fn write_u32(bytes: &mut [u8], offset: usize, value: u32) -> Result<()> {
    let destination = bytes
        .get_mut(offset..offset + 4)
        .ok_or(DexError::InvalidOffset {
            context: "u32 write".into(),
            offset: offset as u32,
        })?;
    destination.copy_from_slice(&value.to_le_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::encode_uleb_fixed;

    #[test]
    fn fixed_width_uleb_never_goes_overlong() {
        assert_eq!(encode_uleb_fixed(300, 2), Some(vec![0xac, 0x02]));
        assert_eq!(encode_uleb_fixed(300, 1), None);
        assert_eq!(encode_uleb_fixed(0, 1), Some(vec![0x00]));
        assert_eq!(encode_uleb_fixed(0x3fff, 2), Some(vec![0xff, 0x7f]));
        assert_eq!(encode_uleb_fixed(0x4000, 2), None);
    }
}
