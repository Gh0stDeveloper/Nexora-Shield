//! Minimal DER reader for X.509 certificate parsing (round 11 Fase D, tarea 3).
//!
//! This is a *parser*, not a cryptographic primitive: it walks the
//! length-prefixed TLV structure of a DER blob and hands the caller
//! byte slices. It understands exactly what the local key
//! attestation verifier needs — SEQUENCE / SET, INTEGER,
//! ENUMERATED, OCTET STRING, BIT STRING, OID, UTCTime,
//! GeneralizedTime, context tags `[0]`–`[30]` — and rejects
//! everything else (indefinite lengths, multi-byte tag numbers,
//! truncated input, trailing bytes where a single value is
//! expected). Signature verification itself lives in [`crate::ec`]
//! and [`crate::rsa`]; nothing here decides trust.
//!
//! DER is canonical by construction, so a strict reader is the
//! right shape: any deviation from the expected layout is a
//! malformed certificate, never something to repair.

/// One DER value: its tag byte, the value bytes, and the total
/// encoded length (header + value) so a caller can walk a
/// concatenation of values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tlv<'a> {
    /// Raw tag byte (class + constructed bit + tag number).
    pub tag: u8,
    /// Value bytes (without header).
    pub value: &'a [u8],
    /// Total encoded length in bytes, header included.
    pub total_len: usize,
    /// The whole encoded value (header + value), for byte equality.
    pub raw: &'a [u8],
}

impl Tlv<'_> {
    /// True for constructed values (SEQUENCE, SET, explicit `[n]`).
    #[must_use]
    pub const fn is_constructed(self) -> bool {
        self.tag & 0x20 != 0
    }
}

/// Read one DER value from the front of `input`, returning the
/// value and the unconsumed remainder.
pub fn read_tlv(input: &[u8]) -> Result<(Tlv<'_>, &[u8]), DerError> {
    let &[tag, first_len, ..] = input else {
        return Err(DerError::Truncated);
    };
    if tag & 0x1f == 0x1f {
        // Multi-byte tag number: not needed for X.509 here.
        return Err(DerError::UnsupportedTag);
    }
    let (value_len, header_len) = if first_len & 0x80 == 0 {
        (usize::from(first_len), 2)
    } else {
        let len_bytes = usize::from(first_len & 0x7f);
        if len_bytes == 0 || len_bytes > 4 {
            // Indefinite length (0) or absurdly long length.
            return Err(DerError::UnsupportedLength);
        }
        let Some(len_start) = input.get(2..2 + len_bytes) else {
            return Err(DerError::Truncated);
        };
        let mut value_len = 0_usize;
        for &byte in len_start {
            value_len = (value_len << 8) | usize::from(byte);
        }
        // DER requires the shortest length form.
        if value_len < 0x80 || value_len >> ((len_bytes - 1) * 8) == 0 {
            return Err(DerError::NonMinimalLength);
        }
        (value_len, 2 + len_bytes)
    };
    let total_len = header_len
        .checked_add(value_len)
        .ok_or(DerError::TooLarge)?;
    let Some(value) = input.get(header_len..total_len) else {
        return Err(DerError::Truncated);
    };
    Ok((
        Tlv {
            tag,
            value,
            total_len,
            raw: &input[..total_len],
        },
        &input[total_len..],
    ))
}

/// Read exactly one DER value; trailing bytes are an error.
pub fn read_single_tlv(input: &[u8]) -> Result<Tlv<'_>, DerError> {
    let (value, rest) = read_tlv(input)?;
    if !rest.is_empty() {
        return Err(DerError::TrailingBytes);
    }
    Ok(value)
}

/// Read the children of a constructed value, in order.
pub fn children(value: Tlv<'_>) -> Result<Vec<Tlv<'_>>, DerError> {
    if !value.is_constructed() {
        return Err(DerError::NotConstructed);
    }
    let mut out = Vec::new();
    let mut rest = value.value;
    while !rest.is_empty() {
        let (child, next) = read_tlv(rest)?;
        out.push(child);
        rest = next;
    }
    Ok(out)
}

/// The expected tag of `value`, or an error naming the mismatch.
pub fn expect_tag(value: Tlv<'_>, tag: u8) -> Result<Tlv<'_>, DerError> {
    if value.tag != tag {
        return Err(DerError::UnexpectedTag {
            expected: tag,
            found: value.tag,
        });
    }
    Ok(value)
}

/// Decode an OID value (tag 0x06) into its arc numbers.
pub fn oid_arcs(value: Tlv<'_>) -> Result<Vec<u32>, DerError> {
    expect_tag(value, 0x06)?;
    let bytes = value.value;
    if bytes.is_empty() {
        return Err(DerError::MalformedOid);
    }
    let mut arcs = vec![u32::from(bytes[0] / 40), u32::from(bytes[0] % 40)];
    let mut current: u32 = 0;
    let mut in_arc = false;
    for &byte in &bytes[1..] {
        // Base-128, big-endian, minimal (no leading 0x80).
        if !in_arc && byte == 0x80 {
            return Err(DerError::MalformedOid);
        }
        in_arc = true;
        current = current
            .checked_shl(7)
            .and_then(|shifted| shifted.checked_add(u32::from(byte & 0x7f)))
            .ok_or(DerError::MalformedOid)?;
        if byte & 0x80 == 0 {
            arcs.push(current);
            current = 0;
            in_arc = false;
        }
    }
    if in_arc {
        return Err(DerError::MalformedOid);
    }
    Ok(arcs)
}

/// Decode an INTEGER value (tag 0x02) as big-endian bytes without
/// the sign padding: a leading 0x00 byte is stripped when the next
/// byte has its high bit set.
pub fn integer_bytes(value: Tlv<'_>) -> Result<&'_ [u8], DerError> {
    expect_tag(value, 0x02)?;
    let bytes = value.value;
    if bytes.is_empty() {
        return Err(DerError::MalformedInteger);
    }
    if bytes.len() > 1 && bytes[0] == 0x00 && bytes[1] & 0x80 != 0 {
        return Ok(&bytes[1..]);
    }
    if bytes[0] & 0x80 != 0 {
        // Negative INTEGER: never valid in a certificate field we read.
        return Err(DerError::MalformedInteger);
    }
    Ok(bytes)
}

/// Decode an INTEGER value that must fit in a `u32`.
pub fn integer_u32(value: Tlv<'_>) -> Result<u32, DerError> {
    let bytes = integer_bytes(value)?;
    if bytes.len() > 4 {
        return Err(DerError::MalformedInteger);
    }
    let mut out = 0_u32;
    for &byte in bytes {
        out = (out << 8) | u32::from(byte);
    }
    Ok(out)
}

/// Decode an ENUMERATED value (tag 0x0a) as a `u32`.
pub fn enumerated_u32(value: Tlv<'_>) -> Result<u32, DerError> {
    expect_tag(value, 0x0a)?;
    let bytes = value.value;
    if bytes.is_empty() || bytes.len() > 4 || bytes[0] & 0x80 != 0 {
        return Err(DerError::MalformedInteger);
    }
    let mut out = 0_u32;
    for &byte in bytes {
        out = (out << 8) | u32::from(byte);
    }
    Ok(out)
}

/// Decode an OCTET STRING value (tag 0x04).
pub fn octet_string(value: Tlv<'_>) -> Result<&'_ [u8], DerError> {
    expect_tag(value, 0x04)?;
    Ok(value.value)
}

/// Decode a BIT STRING value (tag 0x03): the first byte is the
/// count of unused bits in the final byte; the rest is the payload.
pub fn bit_string(value: Tlv<'_>) -> Result<(u8, &'_ [u8]), DerError> {
    expect_tag(value, 0x03)?;
    let &[unused, ref payload @ ..] = value.value else {
        return Err(DerError::MalformedBitString);
    };
    if unused > 7 {
        return Err(DerError::MalformedBitString);
    }
    Ok((unused, payload))
}

/// Days from civil date, Howard Hinnant's algorithm (public
/// domain): days since 1970-01-01 for a proleptic Gregorian date.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let yoe = year - era * 400;
    let mp = i64::from(if month > 2 { month - 3 } else { month + 9 });
    let doy = (153 * mp + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn parse_time_digits(digits: &[u8], full_year: bool) -> Result<u64, DerError> {
    let need = if full_year { 14 } else { 12 };
    if digits.len() != need || !digits.iter().all(u8::is_ascii_digit) {
        return Err(DerError::MalformedTime);
    }
    let field =
        |at: usize| -> u32 { u32::from(digits[at] - b'0') * 10 + u32::from(digits[at + 1] - b'0') };
    let year: i64 = if full_year {
        i64::from(field(0)) * 100 + i64::from(field(2))
    } else {
        let yy = i64::from(field(0));
        if yy < 50 {
            2000 + yy
        } else {
            1900 + yy
        }
    };
    let month = field(if full_year { 4 } else { 2 });
    let day = field(if full_year { 6 } else { 4 });
    let hour = field(if full_year { 8 } else { 6 });
    let minute = field(if full_year { 10 } else { 8 });
    let second = field(if full_year { 12 } else { 10 });
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return Err(DerError::MalformedTime);
    }
    let days = days_from_civil(year, month, day);
    let seconds = days
        .checked_mul(86_400)
        .and_then(|d| {
            d.checked_add(i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second))
        })
        .ok_or(DerError::MalformedTime)?;
    u64::try_from(seconds).map_err(|_| DerError::MalformedTime)
}

/// Decode a UTCTime (tag 0x17, `YYMMDDHHMMSSZ`) or
/// GeneralizedTime (tag 0x18, `YYYYMMDDHHMMSSZ`) as Unix seconds.
/// Only the UTC `Z` form is accepted.
pub fn time_unix(value: Tlv<'_>) -> Result<u64, DerError> {
    match value.tag {
        0x17 => {
            let digits = value
                .value
                .strip_suffix(b"Z")
                .ok_or(DerError::MalformedTime)?;
            parse_time_digits(digits, false)
        }
        0x18 => {
            let digits = value
                .value
                .strip_suffix(b"Z")
                .ok_or(DerError::MalformedTime)?;
            parse_time_digits(digits, true)
        }
        _ => Err(DerError::UnexpectedTag {
            expected: 0x17,
            found: value.tag,
        }),
    }
}

/// What went wrong while reading DER. The verifier maps every
/// variant to one generic rejection — the distinction exists so
/// tests can pin the exact failure, not so callers can act on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DerError {
    /// Input ended mid-value.
    Truncated,
    /// Tag number needs more than one byte.
    UnsupportedTag,
    /// Indefinite length, or a length field longer than 4 bytes.
    UnsupportedLength,
    /// Length not in the shortest form DER requires.
    NonMinimalLength,
    /// Declared length overflows `usize`.
    TooLarge,
    /// Bytes follow a value that must stand alone.
    TrailingBytes,
    /// `children` called on a primitive value.
    NotConstructed,
    /// Tag differs from the expected one.
    UnexpectedTag {
        /// Tag the caller asked for.
        expected: u8,
        /// Tag actually present.
        found: u8,
    },
    /// OID body is empty, non-minimal or truncated mid-arc.
    MalformedOid,
    /// INTEGER is empty, negative, or otherwise unusable.
    MalformedInteger,
    /// BIT STRING is empty or names more than 7 unused bits.
    MalformedBitString,
    /// Time is not `Z`-suffixed UTC with valid fields.
    MalformedTime,
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn short_and_long_lengths_round_trip() {
        let (value, rest) = read_tlv(&[0x30, 0x03, 0x02, 0x01, 0x05, 0x00]).unwrap();
        assert_eq!(value.tag, 0x30);
        assert_eq!(value.value, [0x02, 0x01, 0x05]);
        assert_eq!(value.total_len, 5);
        assert_eq!(rest, [0x00]);
        // Long form: 0x81 0x80 == 128 bytes.
        let mut input = vec![0x04, 0x81, 0x80];
        input.extend([0xAB; 128]);
        let (value, rest) = read_tlv(&input).unwrap();
        assert_eq!(value.value.len(), 128);
        assert_eq!(rest, b"");
    }

    #[test]
    fn non_minimal_and_indefinite_lengths_rejected() {
        // 0x81 0x05 encodes 5 in long form: not DER.
        assert_eq!(
            read_tlv(&[0x04, 0x81, 0x05, 1, 2, 3, 4, 5]).unwrap_err(),
            DerError::NonMinimalLength
        );
        assert_eq!(
            read_tlv(&[0x04, 0x80, 0x00]).unwrap_err(),
            DerError::UnsupportedLength
        );
        assert_eq!(read_tlv(&[0x04]).unwrap_err(), DerError::Truncated);
    }

    #[test]
    fn oid_arcs_decode() {
        // 1.2.840.113549.1.1.11 (sha256WithRSAEncryption).
        let oid = read_single_tlv(&[
            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b,
        ])
        .unwrap();
        assert_eq!(oid_arcs(oid).unwrap(), [1, 2, 840, 11_3549, 1, 1, 11]);
    }

    #[test]
    fn utc_time_decodes_to_unix() {
        // 2026-12-09T16:47:52Z.
        let time = read_single_tlv(b"\x17\x0d261209164752Z").unwrap();
        assert_eq!(time_unix(time).unwrap(), 1_796_834_872);
        // 2049-01-01T00:00:00Z (YY 49 -> 2049).
        let time = read_single_tlv(b"\x17\x0d490101000000Z").unwrap();
        assert_eq!(time_unix(time).unwrap(), 2_493_072_000);
        // 1950-01-01T00:00:00Z (YY 50 -> 1950) is before the epoch:
        // the conversion fails instead of wrapping.
        let time = read_single_tlv(b"\x17\x0d500101000000Z").unwrap();
        assert_eq!(time_unix(time).unwrap_err(), DerError::MalformedTime);
    }
}
