//! PCI Vital Product Data (VPD), parsed exactly as PACCOR does.
//!
//! The goal is identical strings, so this deliberately reproduces PACCOR's
//! parser (`PcieLib/PcieDevice.cs`, `ParseVpd`) including its deviations from
//! the PCI specification:
//!
//! * a tag byte of `0x0F` ends the data (the specification's end tag is
//!   `0x78`, which is just skipped as a small resource);
//! * small resource length = `tag & 0x3` (the specification uses `& 0x7`);
//! * only the read-only section (`0x90`, VPD-R) is read; MN, PN and SN are
//!   taken case-insensitively, the last occurrence wins;
//! * keyword data is decoded as ASCII without any trimming (bytes above 0x7F
//!   become U+FFFD);
//! * the RV checksum sums every byte from the start of the buffer through the
//!   RV data byte; if the sum is not zero, MN/PN/SN collected so far are
//!   cleared and parsing continues;
//! * truncated structures make the whole VPD invalid; PACCOR then drops the
//!   PCI device from its output.

use alloc::string::String;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Vpd {
    pub mn: String,
    pub pn: String,
    pub sn: String,
    /// `false` when PACCOR would reject the data (and skip the device).
    pub valid: bool,
}

fn ascii(b: &[u8]) -> String {
    b.iter().map(|&c| if c < 0x80 { c as char } else { '\u{FFFD}' }).collect()
}

/// Parse VPD bytes as read from `/sys/bus/pci/devices/*/vpd`.
pub fn parse(data: &[u8]) -> Vpd {
    let mut v = Vpd { valid: true, ..Default::default() };
    let mut pos = 0usize;
    let mut tag = 0u8;
    let mut len = 0usize;
    while pos < data.len() {
        tag = data[pos];
        if tag == 0x0F {
            return v;
        }
        let large = tag & 0x80 != 0;
        if large {
            if pos + 3 > data.len() {
                v.valid = false;
                return v;
            }
            len = u16::from_le_bytes([data[pos + 1], data[pos + 2]]) as usize;
        } else {
            len = (tag & 0x3) as usize;
        }
        if tag == 0x90 {
            break;
        }
        pos += 1 + len + if large { 2 } else { 0 };
    }
    if tag != 0x90 || pos >= data.len() {
        return v;
    }
    let tag_end = pos + 3 + len;
    if tag_end > data.len() {
        v.valid = false;
        return v;
    }
    pos += 3;
    while pos < tag_end {
        if pos + 3 > data.len() || pos + 3 > tag_end {
            v.valid = false;
            return v;
        }
        let kw = [data[pos].to_ascii_uppercase(), data[pos + 1].to_ascii_uppercase()];
        let klen = data[pos + 2] as usize;
        let start = pos + 3;
        let end = start + klen;
        if end > data.len() {
            v.valid = false;
            return v;
        }
        let value = &data[start..end];
        match &kw {
            b"MN" => v.mn = ascii(value),
            b"PN" => v.pn = ascii(value),
            b"SN" => v.sn = ascii(value),
            b"RV" => {
                if pos + 4 > data.len() || pos + 4 > tag_end {
                    v.valid = false;
                    return v;
                }
                let sum = data[..=pos + 3].iter().fold(0u8, |s, &b| s.wrapping_add(b));
                if sum != 0 {
                    v.mn.clear();
                    v.pn.clear();
                    v.sn.clear();
                }
            }
            _ => {}
        }
        pos = end;
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    /// Identifier string + VPD-R { PN, MN, SN, RV(correct checksum) } + end.
    fn sample(with_rv: bool, fix_checksum: bool) -> Vec<u8> {
        let mut d = Vec::new();
        let id = b"Example NIC";
        d.push(0x82);
        d.extend_from_slice(&(id.len() as u16).to_le_bytes());
        d.extend_from_slice(id);
        let mut r = Vec::new();
        for (k, val) in [(b"PN", &b"X710-DA2 "[..]), (b"EC", b"A1"), (b"MN", b"8086"), (b"SN", b"TESTSN0001")] {
            r.extend_from_slice(k);
            r.push(val.len() as u8);
            r.extend_from_slice(val);
        }
        if with_rv {
            r.extend_from_slice(b"RV");
            r.push(1);
            r.push(0); // checksum byte, fixed below
        }
        let start = d.len();
        d.push(0x90);
        d.extend_from_slice(&(r.len() as u16).to_le_bytes());
        d.extend_from_slice(&r);
        if with_rv {
            let rv_pos = d.len() - 1;
            let sum = d[..rv_pos].iter().fold(0u8, |s, &b| s.wrapping_add(b));
            d[rv_pos] = if fix_checksum { 0u8.wrapping_sub(sum) } else { 0u8.wrapping_sub(sum).wrapping_add(1) };
        }
        let _ = start;
        d.push(0x78);
        d
    }

    #[test]
    fn keywords_untrimmed_and_checksum() {
        let v = parse(&sample(true, true));
        assert!(v.valid);
        assert_eq!((v.mn.as_str(), v.pn.as_str(), v.sn.as_str()), ("8086", "X710-DA2 ", "TESTSN0001"));
        // A wrong RV checksum clears the values but keeps the device valid.
        let v = parse(&sample(true, false));
        assert!(v.valid);
        assert!(v.mn.is_empty() && v.pn.is_empty() && v.sn.is_empty());
        // No RV at all: values are kept.
        assert_eq!(parse(&sample(false, false)).sn, "TESTSN0001");
    }

    #[test]
    fn malformed_and_missing() {
        // Truncated inside VPD-R: invalid (PACCOR skips the device).
        let mut d = sample(false, false);
        d.truncate(d.len() - 6);
        assert!(!parse(&d).valid);
        // Only an identifier string: valid, no values.
        let v = parse(&[0x82, 2, 0, b'I', b'D', 0x78]);
        assert!(v.valid && v.mn.is_empty());
        // 0x0F stops immediately.
        assert_eq!(parse(&[0x0F, 0x90]), Vpd { valid: true, ..Default::default() });
        // Lower-case keywords are accepted.
        let d = [0x90, 7, 0, b's', b'n', 4, b'A', b'B', b'C', b'D'];
        assert_eq!(parse(&d).sn, "ABCD");
    }
}
