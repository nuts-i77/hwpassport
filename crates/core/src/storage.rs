//! Storage device identification from raw Identify data.
//!
//! * NVMe: Identify Controller data structure (CNS 01h, 4096 bytes)
//! * ATA:  IDENTIFY DEVICE data (512 bytes, 256 little-endian words)
//!
//! Both OS front-ends obtain these exact bytes from the device
//! (Windows: IOCTL_STORAGE_QUERY_PROPERTY protocol-specific query,
//!  Linux: NVME_IOCTL_ADMIN_CMD / HDIO_GET_IDENTITY), so the parsing here
//! is shared.

use crate::model::{Attribute, Category, Component, State, Value};
use crate::normalize::{classify_text, firmware_string, hex};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

fn text_attr(name: &str, cat: Category, source: String, raw: &[u8]) -> Attribute {
    let v = firmware_string(raw);
    let state = classify_text(&v);
    let mut a = Attribute::new(name, cat, state, source);
    let r = String::from_utf8_lossy(raw);
    if r != v.as_str() {
        a.raw = Some(String::from(r));
    }
    if state != State::Absent {
        a.value = Some(Value::Text(v));
    }
    if state == State::Placeholder {
        a.note = Some(String::from("placeholder value; not usable for identification"));
    }
    a
}

/// Key used for the component id. Serial numbers are the only identifier
/// that is stable across OSes (device numbering such as PhysicalDrive0 /
/// nvme0 / sda is OS-specific).
fn key_from(serial: &[u8], fallback: usize) -> String {
    let s = firmware_string(serial);
    if classify_text(&s) == State::Present {
        s
    } else {
        format!("#{fallback}")
    }
}

// ---------------------------------------------------------------- NVMe

pub fn nvme_component_id(identify: &[u8], index: usize) -> String {
    format!("nvme[{}]", key_from(identify.get(4..24).unwrap_or(&[]), index))
}

/// Parse NVMe Identify Controller data.
pub fn nvme_identify(identify: &[u8], index: usize, source: &str) -> Component {
    use Category::*;
    let mut c = Component::new(nvme_component_id(identify, index), "nvme");
    let src = |off: usize| format!("{source}:identify_ctrl@{off:#x}");
    if identify.len() < 512 {
        c.attributes.push(Attribute::unavailable("model", Product, src(24), "identify data truncated"));
        return c;
    }
    let w = |o: usize| u16::from_le_bytes([identify[o], identify[o + 1]]);
    c.attributes.push(Attribute::present("pci_vendor_id", Product, src(0), Value::Text(format!("{:04x}", w(0)))));
    c.attributes.push(Attribute::present(
        "pci_subsystem_vendor_id",
        Product,
        src(2),
        Value::Text(format!("{:04x}", w(2))),
    ));
    c.attributes.push(text_attr("serial_number", Identity, src(4), &identify[4..24]));
    c.attributes.push(text_attr("model", Product, src(24), &identify[24..64]));
    c.attributes.push(text_attr("firmware_revision", Mutable, src(64), &identify[64..72]));
    // IEEE OUI, stored least-significant byte first
    let oui = [identify[75], identify[74], identify[73]];
    c.attributes.push(Attribute::present("ieee_oui", Product, src(73), Value::Text(hex(&oui))));
    // Total NVM capacity (bytes, 128-bit); 0 = not reported
    let mut cap = [0u8; 16];
    cap.copy_from_slice(&identify[280..296]);
    let cap = u128::from_le_bytes(cap);
    c.attributes.push(if cap == 0 {
        Attribute::absent("total_capacity_bytes", Configuration, src(280), "TNVMCAP not reported (0)")
    } else {
        Attribute::present("total_capacity_bytes", Configuration, src(280), Value::Integer(cap as u64))
    });
    // NVMe specification version (VER), major.minor.tertiary
    let ver = u32::from_le_bytes([identify[80], identify[81], identify[82], identify[83]]);
    c.attributes.push(if ver == 0 {
        Attribute::absent("nvme_version", Mutable, src(80), "VER not reported (NVMe < 1.2)")
    } else {
        Attribute::present("nvme_version", Mutable, src(80), Value::Text(format!("{ver:08x}")))
            .with_note("MJR(2 bytes) MNR(1) TER(1)")
    });
    // FRU Globally Unique Identifier (NVMe 1.3+), stored as-is
    let fguid = &identify[112..128];
    c.attributes.push(if fguid.iter().all(|&b| b == 0) {
        Attribute::absent("fguid", Identity, src(112), "FGUID not reported (all zero)")
    } else {
        Attribute::present("fguid", Identity, src(112), Value::Text(hex(fguid)))
    });
    if identify.len() >= 1024 {
        c.attributes.push(text_attr("subnqn", Identity, src(768), &identify[768..1024]));
    } else {
        c.attributes.push(Attribute::unavailable("subnqn", Identity, src(768), "identify data shorter than 1024 bytes"));
    }
    c
}

// ---------------------------------------------------------------- ATA

/// ATA strings store two characters per word, high byte first.
fn ata_string(id: &[u8], first_word: usize, last_word: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for w in first_word..=last_word {
        out.push(id[w * 2 + 1]);
        out.push(id[w * 2]);
    }
    out
}

pub fn ata_component_id(identify: &[u8], index: usize) -> String {
    let serial = if identify.len() >= 512 { ata_string(identify, 10, 19) } else { Vec::new() };
    format!("ata[{}]", key_from(&serial, index))
}

/// Parse ATA IDENTIFY DEVICE data.
pub fn ata_identify(identify: &[u8], index: usize, source: &str) -> Component {
    use Category::*;
    let mut c = Component::new(ata_component_id(identify, index), "ata");
    let src = |w: usize| format!("{source}:identify_device@w{w}");
    if identify.len() < 512 {
        c.attributes.push(Attribute::unavailable("model", Product, src(27), "identify data truncated"));
        return c;
    }
    let word = |w: usize| u16::from_le_bytes([identify[w * 2], identify[w * 2 + 1]]);
    c.attributes.push(text_attr("serial_number", Identity, src(10), &ata_string(identify, 10, 19)));
    c.attributes.push(text_attr("firmware_revision", Mutable, src(23), &ata_string(identify, 23, 26)));
    c.attributes.push(text_attr("model", Product, src(27), &ata_string(identify, 27, 46)));

    // Capacity: 48-bit LBA count (words 100-103) if supported, else words 60-61.
    let lba48 = word(83) & (1 << 10) != 0;
    let sectors: u64 = if lba48 {
        (0..4).map(|i| u64::from(word(100 + i)) << (16 * i)).sum()
    } else {
        u64::from(word(60)) | u64::from(word(61)) << 16
    };
    // Logical sector size (words 117-118, in words) if word 106 says so.
    let w106 = word(106);
    let sector_bytes: u64 = if w106 & 0xC000 == 0x4000 && w106 & (1 << 12) != 0 {
        (u64::from(word(117)) | u64::from(word(118)) << 16) * 2
    } else {
        512
    };
    c.attributes.push(Attribute::present(
        "capacity_bytes",
        Configuration,
        src(if lba48 { 100 } else { 60 }),
        Value::Integer(sectors * sector_bytes),
    ));

    // World Wide Name (words 108-111), valid if word 87 bit 8 (and 87 is valid)
    let w87 = word(87);
    if w87 & 0xC000 == 0x4000 && w87 & (1 << 8) != 0 {
        let wwn: u64 = (0..4).map(|i| u64::from(word(108 + i)) << (16 * (3 - i))).sum();
        c.attributes.push(Attribute::present("wwn", Identity, src(108), Value::Text(format!("{wwn:016x}"))));
    } else {
        c.attributes.push(Attribute::absent("wwn", Identity, src(108), "WWN not supported by device"));
    }

    // Nominal media rotation rate (word 217): 1 = non-rotating (SSD)
    let rr = word(217);
    c.attributes.push(match rr {
        0 | 0xFFFF => Attribute::absent("rotation_rate", Product, src(217), "not reported"),
        v => Attribute::present("rotation_rate", Product, src(217), Value::Integer(v.into()))
            .with_note(if v == 1 { "1 = non-rotating media (SSD)" } else { "rpm" }),
    });

    // Nominal form factor (word 168 bits 3:0): 0 = not reported,
    // 1 = 5.25", 2 = 3.5", 3 = 2.5", 4 = 1.8", 5 = <1.8", 6 = mSATA, 7 = M.2 ...
    let ff = word(168) & 0x000F;
    c.attributes.push(if ff == 0 {
        Attribute::absent("form_factor", Product, src(168), "nominal form factor not reported")
    } else {
        Attribute::present("form_factor", Product, src(168), Value::Integer(ff.into()))
    });
    c
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn put_ata_str(id: &mut [u8], first_word: usize, s: &str, words: usize) {
        let mut b: Vec<u8> = s.bytes().collect();
        b.resize(words * 2, b' ');
        for (i, pair) in b.chunks(2).enumerate() {
            id[(first_word + i) * 2] = pair[1];
            id[(first_word + i) * 2 + 1] = pair[0];
        }
    }

    #[test]
    fn ata_parse() {
        let mut id = vec![0u8; 512];
        put_ata_str(&mut id, 10, "TESTSN0001", 10);
        put_ata_str(&mut id, 23, "R0427ANR", 4);
        put_ata_str(&mut id, 27, "TS512GMTS430S", 20);
        // LBA48 supported, 1000215216 sectors
        id[83 * 2 + 1] = 0x04; // bit 10
        let n: u64 = 1_000_215_216;
        for i in 0..4 {
            let w = ((n >> (16 * i)) & 0xFFFF) as u16;
            id[(100 + i) * 2..(100 + i) * 2 + 2].copy_from_slice(&w.to_le_bytes());
        }
        id[217 * 2] = 1;
        let c = ata_identify(&id, 0, "test");
        assert_eq!(c.id, "ata[TESTSN0001]");
        assert_eq!(c.attr("model").unwrap().value, Some(Value::Text("TS512GMTS430S".into())));
        assert_eq!(c.attr("firmware_revision").unwrap().value, Some(Value::Text("R0427ANR".into())));
        assert_eq!(c.attr("capacity_bytes").unwrap().value, Some(Value::Integer(n * 512)));
        assert_eq!(c.attr("wwn").unwrap().state, State::Absent);
        assert_eq!(c.attr("rotation_rate").unwrap().value, Some(Value::Integer(1)));
    }

    #[test]
    fn nvme_parse() {
        let mut id = vec![0u8; 4096];
        id[0..2].copy_from_slice(&0x144du16.to_le_bytes());
        id[2..4].copy_from_slice(&0x144du16.to_le_bytes());
        let mut put = |off: usize, len: usize, s: &str| {
            let mut b: Vec<u8> = s.bytes().collect();
            b.resize(len, b' ');
            id[off..off + len].copy_from_slice(&b);
        };
        put(4, 20, "S6B0NL0W123456A");
        put(24, 40, "Samsung SSD 990 PRO 2TB");
        put(64, 8, "4B2QJXD7");
        id[73] = 0x38;
        id[74] = 0x25;
        id[75] = 0x00;
        id[280..288].copy_from_slice(&2_000_398_934_016u64.to_le_bytes());
        let c = nvme_identify(&id, 0, "test");
        assert_eq!(c.id, "nvme[S6B0NL0W123456A]");
        assert_eq!(c.attr("model").unwrap().value, Some(Value::Text("Samsung SSD 990 PRO 2TB".into())));
        assert_eq!(c.attr("ieee_oui").unwrap().value, Some(Value::Text("002538".into())));
        assert_eq!(c.attr("pci_vendor_id").unwrap().value, Some(Value::Text("144d".into())));
        assert_eq!(c.attr("total_capacity_bytes").unwrap().value, Some(Value::Integer(2_000_398_934_016)));
    }

    #[test]
    fn placeholder_serial_falls_back_to_index() {
        let id = vec![0u8; 512];
        assert_eq!(ata_component_id(&id, 3), "ata[#3]");
    }
}
