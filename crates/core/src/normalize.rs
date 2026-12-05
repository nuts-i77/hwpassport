//! Normalization rules shared by every platform.

use crate::model::State;
use alloc::format;
use alloc::string::{String, ToString};

/// Normalize a raw firmware string:
/// * decode as UTF-8 (invalid sequences are replaced, the raw form is kept
///   by the caller),
/// * strip leading / trailing whitespace and NUL padding.
///
/// Internal characters and case are preserved: the raw source is identical on
/// every OS, so no case-folding is needed (and folding could hide real
/// differences between serial numbers).
pub fn firmware_string(bytes: &[u8]) -> String {
    let s = String::from_utf8_lossy(bytes);
    s.trim_matches(|c: char| c.is_whitespace() || c == '\0').to_string()
}

/// Well-known filler strings written by BIOS vendors instead of real data.
const PLACEHOLDERS: &[&str] = &[
    "to be filled by o.e.m.",
    "to be filled by oem",
    "to be filled by o.e.m",
    "default string",
    "default",
    "not specified",
    "not applicable",
    "not available",
    "not present",
    "none",
    "n/a",
    "na",
    "unknown",
    "oem",
    "o.e.m.",
    "system serial number",
    "system product name",
    "system version",
    "system manufacturer",
    "system sku",
    "base board serial number",
    "base board product name",
    "chassis serial number",
    "chassis manufacture",
    "chassis version",
    "serial number",
    "serialnumber",
    "sn",
    "asset tag",
    "asset-1234567890",
    "no asset tag",
    "no asset information",
    "0123456789",
    "123456789",
    "1234567890",
    "9876543210",
    "x.x",
    "type1productconfigid",
    "type1family",
    "type2 - board serial number",
    "empty",
];

/// Classify an already-normalized text value.
pub fn classify_text(s: &str) -> State {
    if s.is_empty() {
        return State::Absent;
    }
    let lower = s.to_lowercase();
    if PLACEHOLDERS.iter().any(|p| *p == lower) {
        return State::Placeholder;
    }
    // "00000000", "FFFFFFFF", "........", "        " (after trim: nothing) ...
    let mut chars = s.chars();
    let first = chars.next().unwrap_or(' ');
    if s.chars().count() >= 4 && s.chars().all(|c| c == first) {
        return State::Placeholder;
    }
    State::Present
}

/// Lowercase hex encoding.
pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Decode lowercase/uppercase hex. Returns `None` on odd length or bad digits.
pub fn unhex(s: &str) -> Option<alloc::vec::Vec<u8>> {
    let b = s.as_bytes();
    if b.len() % 2 != 0 {
        return None;
    }
    fn nib(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    }
    b.chunks(2).map(|p| Some(nib(p[0])? << 4 | nib(p[1])?)).collect()
}

/// Format a 16-byte SMBIOS UUID.
///
/// Since SMBIOS 2.6 the first three fields are little-endian
/// (RFC 4122 "wire format" otherwise). Returns the canonical lowercase form.
pub fn smbios_uuid(b: &[u8; 16], little_endian_fields: bool) -> String {
    let (f1, f2, f3) = if little_endian_fields {
        (
            [b[3], b[2], b[1], b[0]],
            [b[5], b[4]],
            [b[7], b[6]],
        )
    } else {
        ([b[0], b[1], b[2], b[3]], [b[4], b[5]], [b[6], b[7]])
    };
    format!(
        "{}-{}-{}-{}-{}",
        hex(&f1),
        hex(&f2),
        hex(&f3),
        hex(&b[8..10]),
        hex(&b[10..16])
    )
}

/// Normalize a MAC address given in any common notation
/// (`AA-BB-CC-DD-EE-FF`, `aa:bb:cc:dd:ee:ff`, `aabb.ccdd.eeff`, `AABBCCDDEEFF`)
/// to `aa:bb:cc:dd:ee:ff`. Returns `None` if it is not 48 bits of hex.
pub fn mac_address(s: &str) -> Option<String> {
    let digits: String = s
        .chars()
        .filter(|c| !matches!(c, ':' | '-' | '.' | ' '))
        .collect();
    if digits.len() != 12 || !digits.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let d = digits.to_ascii_lowercase();
    let mut out = String::with_capacity(17);
    for (i, pair) in d.as_bytes().chunks(2).enumerate() {
        if i > 0 {
            out.push(':');
        }
        out.push(pair[0] as char);
        out.push(pair[1] as char);
    }
    Some(out)
}

/// Normalize a 16-bit PCI / USB style ID given as `VEN_10DE`, `0x10de`,
/// `10DE` or a number, to `10de`.
pub fn hex_id16(s: &str) -> Option<String> {
    let t = s.trim();
    let t = t
        .strip_prefix("VEN_")
        .or_else(|| t.strip_prefix("DEV_"))
        .or_else(|| t.strip_prefix("ven_"))
        .or_else(|| t.strip_prefix("dev_"))
        .unwrap_or(t);
    let t = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).unwrap_or(t);
    let v = u16::from_str_radix(t, 16).ok()?;
    Some(format!("{v:04x}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strings_are_trimmed_not_folded() {
        assert_eq!(firmware_string(b"  ABC12345 \0\0"), "ABC12345");
        assert_eq!(firmware_string(b"Samsung SSD"), "Samsung SSD");
    }

    #[test]
    fn placeholder_detection() {
        assert_eq!(classify_text("To Be Filled By O.E.M."), State::Placeholder);
        assert_eq!(classify_text("Default string"), State::Placeholder);
        assert_eq!(classify_text("00000000"), State::Placeholder);
        assert_eq!(classify_text(""), State::Absent);
        assert_eq!(classify_text("PF2ABCDE"), State::Present);
    }

    #[test]
    fn uuid_byte_order() {
        let b = [
            0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        assert_eq!(smbios_uuid(&b, true), "00112233-4455-6677-8899-aabbccddeeff");
        assert_eq!(smbios_uuid(&b, false), "33221100-5544-7766-8899-aabbccddeeff");
    }

    #[test]
    fn os_notations_converge() {
        assert_eq!(mac_address("AA-BB-CC-DD-EE-FF"), mac_address("aa:bb:cc:dd:ee:ff"));
        assert_eq!(mac_address("AA-BB-CC-DD-EE-FF").unwrap(), "aa:bb:cc:dd:ee:ff");
        assert_eq!(hex_id16("VEN_10DE"), hex_id16("0x10de"));
        assert_eq!(hex_id16("VEN_10DE").unwrap(), "10de");
        assert_eq!(mac_address("zz:bb:cc:dd:ee:ff"), None);
    }
}
