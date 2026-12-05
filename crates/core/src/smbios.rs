//! Raw SMBIOS table parser and extractor (DMTF DSP0134).
//!
//! The input is the raw structure table exactly as provided by firmware:
//! * Windows: `GetSystemFirmwareTable('RSMB')` (after the 8-byte header)
//! * Linux:   `/sys/firmware/dmi/tables/DMI`
//! * UEFI:    the table pointed to by the SMBIOS(3) configuration table entry
//!
//! Because all three expose the *same bytes*, parsing them with this single
//! parser yields identical results regardless of the OS.

use crate::model::{Attribute, Category, Component, State, Value};
use crate::normalize::{classify_text, firmware_string, hex, smbios_uuid};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmbiosVersion {
    pub major: u8,
    pub minor: u8,
    pub docrev: u8,
}

impl SmbiosVersion {
    pub fn new(major: u8, minor: u8, docrev: u8) -> Self {
        SmbiosVersion { major, minor, docrev }
    }
    pub fn at_least(&self, major: u8, minor: u8) -> bool {
        (self.major, self.minor) >= (major, minor)
    }
}

impl fmt::Display for SmbiosVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.docrev)
    }
}

/// One SMBIOS structure (formatted area + string set).
#[derive(Debug, Clone)]
pub struct Structure<'a> {
    pub ty: u8,
    pub handle: u16,
    /// Byte offset of the structure within the table.
    pub offset: usize,
    /// The whole structure: formatted area + string set + double NUL.
    pub raw: &'a [u8],
    /// Formatted area including the 4-byte header.
    pub formatted: &'a [u8],
    pub strings: Vec<&'a [u8]>,
}

/// Result of reading a string-reference field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrField<'a> {
    /// The structure is too short to contain this field (older spec version).
    Undefined,
    /// String number 0: "no string".
    NoString,
    /// String number points outside the string set (firmware bug).
    BadIndex(u8),
    Value(&'a [u8]),
}

impl<'a> Structure<'a> {
    pub fn byte(&self, off: usize) -> Option<u8> {
        self.formatted.get(off).copied()
    }
    pub fn bytes(&self, off: usize, n: usize) -> Option<&'a [u8]> {
        self.formatted.get(off..off.checked_add(n)?)
    }
    pub fn word(&self, off: usize) -> Option<u16> {
        self.bytes(off, 2).map(|b| u16::from_le_bytes([b[0], b[1]]))
    }
    pub fn dword(&self, off: usize) -> Option<u32> {
        self.bytes(off, 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    pub fn qword(&self, off: usize) -> Option<u64> {
        self.bytes(off, 8).map(|b| {
            let mut a = [0u8; 8];
            a.copy_from_slice(b);
            u64::from_le_bytes(a)
        })
    }
    pub fn string(&self, off: usize) -> StrField<'a> {
        match self.byte(off) {
            None => StrField::Undefined,
            Some(0) => StrField::NoString,
            Some(i) => match self.strings.get(i as usize - 1) {
                Some(s) => StrField::Value(s),
                None => StrField::BadIndex(i),
            },
        }
    }
}

#[derive(Debug, Clone)]
pub struct Table<'a> {
    pub structures: Vec<Structure<'a>>,
    pub warnings: Vec<String>,
}

/// Parse a raw SMBIOS structure table. Never panics; problems are reported
/// in `warnings` and parsing stops at the first malformed structure.
pub fn parse(data: &[u8]) -> Table<'_> {
    let mut structures = Vec::new();
    let mut warnings = Vec::new();
    let mut i = 0usize;
    loop {
        if i + 4 > data.len() {
            if i < data.len() && data[i..].iter().any(|&b| b != 0) {
                warnings.push(format!("{} trailing bytes at offset {i:#x}", data.len() - i));
            }
            break;
        }
        let ty = data[i];
        let len = data[i + 1] as usize;
        let handle = u16::from_le_bytes([data[i + 2], data[i + 3]]);
        if len < 4 || i + len > data.len() {
            warnings.push(format!(
                "malformed structure (type {ty}, length {len}) at offset {i:#x}; parsing stopped"
            ));
            break;
        }
        let sstart = i + len;
        let mut j = sstart;
        let end = loop {
            if j + 1 >= data.len() {
                break None;
            }
            if data[j] == 0 && data[j + 1] == 0 {
                break Some(j);
            }
            j += 1;
        };
        let Some(end) = end else {
            warnings.push(format!(
                "unterminated string set (type {ty}) at offset {i:#x}; parsing stopped"
            ));
            break;
        };
        let region = &data[sstart..end];
        let strings = if region.is_empty() {
            Vec::new()
        } else {
            region.split(|&b| b == 0).collect()
        };
        structures.push(Structure {
            ty,
            handle,
            offset: i,
            raw: &data[i..end + 2],
            formatted: &data[i..sstart],
            strings,
        });
        i = end + 2;
        if ty == 127 {
            break;
        }
    }
    Table { structures, warnings }
}

// ---------------------------------------------------------------------------
// Raw structure records (kept in the report for byte-level cross-OS diffing)
// ---------------------------------------------------------------------------

/// One raw SMBIOS structure as stored in a report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawStructure {
    #[serde(rename = "type")]
    pub ty: u8,
    pub handle: u16,
    /// Offset of the structure within the table.
    pub offset: u32,
    /// Length of the formatted area (bytes before the string set).
    pub formatted_len: u8,
    /// Whole structure (formatted area + strings + terminator), lowercase hex.
    pub hex: String,
}

impl RawStructure {
    pub fn bytes(&self) -> Vec<u8> {
        crate::normalize::unhex(&self.hex).unwrap_or_default()
    }
}

/// Structure types interpreted by [`extract`]; differences elsewhere cannot
/// change any extracted attribute.
pub const EXTRACTED_TYPES: &[u8] = &[0, 1, 2, 3, 4, 17, 43];

/// Human-readable name of a structure type (DSP0134).
pub fn type_name(ty: u8) -> &'static str {
    match ty {
        0 => "BIOS Information",
        1 => "System Information",
        2 => "Baseboard Information",
        3 => "System Enclosure",
        4 => "Processor Information",
        7 => "Cache Information",
        8 => "Port Connector Information",
        9 => "System Slots",
        10 => "On Board Devices",
        11 => "OEM Strings",
        12 => "System Configuration Options",
        13 => "BIOS Language Information",
        14 => "Group Associations",
        15 => "System Event Log",
        16 => "Physical Memory Array",
        17 => "Memory Device",
        18 => "32-bit Memory Error Information",
        19 => "Memory Array Mapped Address",
        20 => "Memory Device Mapped Address",
        21 => "Built-in Pointing Device",
        22 => "Portable Battery",
        24 => "Hardware Security",
        26 => "Voltage Probe",
        27 => "Cooling Device",
        28 => "Temperature Probe",
        29 => "Electrical Current Probe",
        32 => "System Boot Information",
        34 => "Management Device",
        41 => "Onboard Devices Extended Information",
        43 => "TPM Device",
        44 => "Processor Additional Information",
        45 => "Firmware Inventory Information",
        126 => "Inactive",
        127 => "End-of-Table",
        128..=255 => "OEM-specific",
        _ => "Other",
    }
}

pub fn raw_structures(table: &Table<'_>) -> Vec<RawStructure> {
    table
        .structures
        .iter()
        .map(|s| RawStructure {
            ty: s.ty,
            handle: s.handle,
            offset: s.offset as u32,
            formatted_len: s.formatted.len() as u8,
            hex: hex(s.raw),
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Extraction into normalized components
// ---------------------------------------------------------------------------

struct Ctx<'s, 'a> {
    s: &'s Structure<'a>,
    out: Component,
}

impl<'s, 'a> Ctx<'s, 'a> {
    fn new(s: &'s Structure<'a>, id: String, class: &str) -> Self {
        Ctx { s, out: Component::new(id, class) }
    }
    fn src(&self, off: usize) -> String {
        format!("smbios:t{}@{off:#04x}", self.s.ty)
    }
    fn push(&mut self, a: Attribute) {
        self.out.attributes.push(a);
    }
    fn undefined(&mut self, name: &str, cat: Category, off: usize) {
        let src = self.src(off);
        self.push(Attribute::unavailable(
            name,
            cat,
            src,
            "field not defined in this structure (older SMBIOS version)",
        ));
    }

    fn text(&mut self, off: usize, name: &str, cat: Category) {
        let src = self.src(off);
        let a = match self.s.string(off) {
            StrField::Undefined => {
                return self.undefined(name, cat, off);
            }
            StrField::NoString => Attribute::absent(name, cat, src, "no string (index 0)"),
            StrField::BadIndex(i) => Attribute::unavailable(
                name,
                cat,
                src,
                &format!("string index {i} out of range (firmware defect)"),
            ),
            StrField::Value(raw) => {
                let v = firmware_string(raw);
                let state = classify_text(&v);
                let mut a = Attribute::new(name, cat, state, src);
                let raw_s = String::from_utf8_lossy(raw);
                if raw_s != v.as_str() {
                    a.raw = Some(String::from(raw_s));
                }
                if state != State::Absent {
                    a.value = Some(Value::Text(v));
                } else {
                    a.note = Some(String::from("empty string"));
                }
                if state == State::Placeholder {
                    a.note = Some(String::from("firmware placeholder value; not usable for identification"));
                }
                a
            }
        };
        self.push(a);
    }

    fn int(&mut self, name: &str, cat: Category, off: usize, v: Option<u64>) {
        match v {
            Some(v) => {
                let src = self.src(off);
                self.push(Attribute::present(name, cat, src, Value::Integer(v)));
            }
            None => self.undefined(name, cat, off),
        }
    }
    fn byte(&mut self, off: usize, name: &str, cat: Category) {
        let v = self.s.byte(off).map(u64::from);
        self.int(name, cat, off, v);
    }
    fn word(&mut self, off: usize, name: &str, cat: Category) {
        let v = self.s.word(off).map(u64::from);
        self.int(name, cat, off, v);
    }
}

fn type_label(ty: u8) -> &'static str {
    match ty {
        0 => "bios",
        1 => "system",
        2 => "baseboard",
        3 => "chassis",
        4 => "processor",
        17 => "memory",
        43 => "tpm",
        _ => "other",
    }
}

/// Convert a parsed table into normalized components.
pub fn extract(table: &Table<'_>, version: SmbiosVersion) -> Vec<Component> {
    let mut out = Vec::new();
    let mut counters = [0usize; 256];
    for s in &table.structures {
        let idx = counters[s.ty as usize];
        counters[s.ty as usize] += 1;
        let c = match s.ty {
            0 => Some(bios(s)),
            1 => Some(system(s, version)),
            2 => Some(baseboard(s, idx)),
            3 => Some(chassis(s, idx)),
            4 => Some(processor(s, idx)),
            17 => Some(memory(s, idx)),
            43 => Some(tpm(s, idx)),
            _ => None,
        };
        if let Some(c) = c {
            out.push(c);
        }
    }
    out
}

fn indexed(ty: u8, idx: usize) -> String {
    format!("{}[{idx}]", type_label(ty))
}

fn bios(s: &Structure<'_>) -> Component {
    use Category::*;
    let mut c = Ctx::new(s, String::from("bios"), "bios");
    c.text(0x04, "vendor", Product);
    c.text(0x05, "version", Mutable);
    c.text(0x08, "release_date", Mutable);
    // ROM size: 64K * (n+1); 0xFF => extended size at 0x18 (3.1+)
    match s.byte(0x09) {
        Some(0xFF) => match s.word(0x18) {
            Some(ext) => {
                let unit: u64 = if ext & 0xC000 == 0x4000 { 1 << 30 } else { 1 << 20 };
                let v = u64::from(ext & 0x3FFF) * unit;
                c.int("rom_size_bytes", Configuration, 0x18, Some(v));
            }
            None => c.undefined("rom_size_bytes", Configuration, 0x18),
        },
        Some(n) => c.int("rom_size_bytes", Configuration, 0x09, Some((u64::from(n) + 1) * 65536)),
        None => c.undefined("rom_size_bytes", Configuration, 0x09),
    }
    c.byte(0x14, "bios_major_release", Mutable);
    c.byte(0x15, "bios_minor_release", Mutable);
    for (off, name) in [(0x16, "ec_major_release"), (0x17, "ec_minor_release")] {
        match s.byte(off) {
            // 0xFF: "the system does not have field-upgradeable embedded controller firmware"
            Some(0xFF) => {
                let src = c.src(off);
                c.push(Attribute::absent(name, Mutable, src, "0xFF: no upgradeable embedded controller firmware"));
            }
            _ => c.byte(off, name, Mutable),
        }
    }
    c.out
}

fn system(s: &Structure<'_>, v: SmbiosVersion) -> Component {
    use Category::*;
    let mut c = Ctx::new(s, String::from("system"), "system");
    c.text(0x04, "manufacturer", Product);
    c.text(0x05, "product_name", Product);
    c.text(0x06, "version", Product);
    c.text(0x07, "serial_number", Identity);
    match s.bytes(0x08, 16) {
        None => c.undefined("uuid", Identity, 0x08),
        Some(b) => {
            let mut a = [0u8; 16];
            a.copy_from_slice(b);
            let src = c.src(0x08);
            let attr = if a.iter().all(|&x| x == 0) {
                Attribute::absent("uuid", Identity, src, "all-zero UUID: not present (settable)")
            } else if a.iter().all(|&x| x == 0xFF) {
                Attribute::absent("uuid", Identity, src, "all-FF UUID: not present")
            } else {
                let le = v.at_least(2, 6);
                let mut at = Attribute::present("uuid", Identity, src, Value::Text(smbios_uuid(&a, le)));
                at.raw = Some(hex(&a));
                if !le {
                    at.note = Some(String::from("SMBIOS < 2.6: fields interpreted as big-endian"));
                }
                at
            };
            c.push(attr);
        }
    }
    c.text(0x19, "sku_number", Product);
    c.text(0x1A, "family", Product);
    c.out
}

fn baseboard(s: &Structure<'_>, idx: usize) -> Component {
    use Category::*;
    let mut c = Ctx::new(s, indexed(2, idx), "baseboard");
    c.text(0x04, "manufacturer", Product);
    c.text(0x05, "product", Product);
    c.text(0x06, "version", Product);
    c.text(0x07, "serial_number", Identity);
    c.text(0x08, "asset_tag", Mutable);
    c.out
}

fn chassis(s: &Structure<'_>, idx: usize) -> Component {
    use Category::*;
    let mut c = Ctx::new(s, indexed(3, idx), "chassis");
    c.text(0x04, "manufacturer", Product);
    let ty = s.byte(0x05).map(|b| u64::from(b & 0x7F));
    c.int("chassis_type", Product, 0x05, ty);
    c.text(0x06, "version", Product);
    c.text(0x07, "serial_number", Identity);
    c.text(0x08, "asset_tag", Mutable);
    c.out
}

fn processor(s: &Structure<'_>, idx: usize) -> Component {
    use Category::*;
    let mut c = Ctx::new(s, indexed(4, idx), "processor");
    c.text(0x04, "socket", Configuration);
    let populated = s.byte(0x18).map(|st| st & 0x40 != 0);
    match populated {
        Some(p) => {
            let src = c.src(0x18);
            c.push(Attribute::present("populated", Configuration, src, Value::Bool(p)));
            if !p {
                return c.out;
            }
        }
        None => c.undefined("populated", Configuration, 0x18),
    }
    c.byte(0x05, "processor_type", Product);
    let family = match s.byte(0x06) {
        Some(0xFE) => s.word(0x28).map(u64::from),
        other => other.map(u64::from),
    };
    c.int("family", Product, 0x06, family);
    c.text(0x07, "manufacturer", Product);
    match s.qword(0x08) {
        Some(id) => {
            let src = c.src(0x08);
            c.push(Attribute::present(
                "processor_id",
                Product,
                src,
                Value::Text(format!("{id:016x}")),
            ));
        }
        None => c.undefined("processor_id", Product, 0x08),
    }
    c.text(0x10, "version", Product);
    c.word(0x14, "max_speed_mhz", Configuration);
    c.word(0x16, "current_speed_mhz", Dynamic);
    c.text(0x20, "serial_number", Identity);
    c.text(0x21, "asset_tag", Mutable);
    c.text(0x22, "part_number", Product);
    let cores = match s.byte(0x23) {
        Some(0xFF) => s.word(0x2A).map(u64::from),
        other => other.map(u64::from),
    };
    c.int("core_count", Configuration, 0x23, cores);
    let enabled = match s.byte(0x24) {
        Some(0xFF) => s.word(0x2C).map(u64::from),
        other => other.map(u64::from),
    };
    c.int("core_enabled", Mutable, 0x24, enabled);
    let threads = match s.byte(0x25) {
        Some(0xFF) => s.word(0x2E).map(u64::from),
        other => other.map(u64::from),
    };
    c.int("thread_count", Configuration, 0x25, threads);
    c.out
}

fn memory(s: &Structure<'_>, idx: usize) -> Component {
    use Category::*;
    let mut c = Ctx::new(s, indexed(17, idx), "memory");
    c.text(0x10, "locator", Configuration);
    c.text(0x11, "bank_locator", Configuration);

    let size_src = c.src(0x0C);
    let size = match s.word(0x0C) {
        None => Err("field not defined"),
        Some(0) => {
            let src = c.src(0x0C);
            c.push(Attribute::present("populated", Configuration, src, Value::Bool(false)));
            return c.out;
        }
        Some(0xFFFF) => Err("size unknown"),
        Some(0x7FFF) => match s.dword(0x1C) {
            Some(ext) => Ok(u64::from(ext & 0x7FFF_FFFF) << 20),
            None => Err("extended size not defined"),
        },
        Some(v) if v & 0x8000 != 0 => Ok(u64::from(v & 0x7FFF) << 10),
        Some(v) => Ok(u64::from(v) << 20),
    };
    c.push(Attribute::present("populated", Configuration, size_src.clone(), Value::Bool(true)));
    match size {
        Ok(b) => c.push(Attribute::present("size_bytes", Configuration, size_src, Value::Integer(b))),
        Err(e) => c.push(Attribute::unavailable("size_bytes", Configuration, size_src, e)),
    }
    c.byte(0x12, "memory_type", Product);
    c.word(0x15, "rated_speed_mts", Product);
    c.text(0x17, "manufacturer", Product);
    c.text(0x18, "serial_number", Identity);
    c.text(0x19, "asset_tag", Mutable);
    c.text(0x1A, "part_number", Product);
    c.word(0x20, "configured_speed_mts", Mutable);
    c.out
}

fn tpm(s: &Structure<'_>, idx: usize) -> Component {
    use Category::*;
    let mut c = Ctx::new(s, indexed(43, idx), "tpm");
    match s.bytes(0x04, 4) {
        Some(b) => {
            let v = firmware_string(b);
            let src = c.src(0x04);
            let mut a = Attribute::new("vendor_id", Product, classify_text(&v), src);
            a.raw = Some(hex(b));
            if !v.is_empty() {
                a.value = Some(Value::Text(v));
            }
            c.push(a);
        }
        None => c.undefined("vendor_id", Product, 0x04),
    }
    c.byte(0x08, "spec_major", Product);
    c.byte(0x09, "spec_minor", Product);
    let fw = match (s.dword(0x0A), s.dword(0x0E)) {
        (Some(a), Some(b)) => Some(format!("{a:08x}.{b:08x}")),
        _ => None,
    };
    match fw {
        Some(f) => {
            let src = c.src(0x0A);
            c.push(Attribute::present("firmware_version", Mutable, src, Value::Text(f)));
        }
        None => c.undefined("firmware_version", Mutable, 0x0A),
    }
    c.text(0x12, "description", Product);
    c.out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use alloc::vec;

    /// Build one structure: header + body + strings.
    pub fn st(ty: u8, handle: u16, body: &[u8], strings: &[&str]) -> Vec<u8> {
        let mut v = vec![ty, (4 + body.len()) as u8];
        v.extend_from_slice(&handle.to_le_bytes());
        v.extend_from_slice(body);
        if strings.is_empty() {
            v.extend_from_slice(&[0, 0]);
        } else {
            for s in strings {
                v.extend_from_slice(s.as_bytes());
                v.push(0);
            }
            v.push(0);
        }
        v
    }

    pub fn sample_table() -> Vec<u8> {
        let mut t = Vec::new();
        // Type 1: manufacturer=1, product=2, version=0, serial=3, uuid, wake, sku=0, family=4
        let mut body = vec![1, 2, 0, 3];
        body.extend_from_slice(&[
            0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ]);
        body.extend_from_slice(&[6, 0, 4]);
        t.extend(st(1, 1, &body, &["ACME", "Box 9000", "SN-001  ", "To Be Filled By O.E.M."]));
        // Type 17 populated: 16 GiB via 0x7FFF + ext
        let mut m = vec![0u8; 0x28 - 4];
        let set = |m: &mut Vec<u8>, off: usize, b: &[u8]| m[off - 4..off - 4 + b.len()].copy_from_slice(b);
        set(&mut m, 0x0C, &0x7FFFu16.to_le_bytes());
        set(&mut m, 0x10, &[1, 2]);
        set(&mut m, 0x12, &[0x22]);
        set(&mut m, 0x17, &[3, 4, 0, 5]);
        set(&mut m, 0x1C, &16384u32.to_le_bytes());
        t.extend(st(17, 2, &m, &["DIMM_A1", "BANK 0", "Samsung", "12345678", "M471A2K43"]));
        // Type 17 empty slot
        let mut e = vec![0u8; 0x28 - 4];
        set(&mut e, 0x10, &[1]);
        t.extend(st(17, 3, &e, &["DIMM_B1"]));
        // End of table
        t.extend(st(127, 0xFFFF, &[], &[]));
        t
    }

    #[test]
    fn parse_and_extract() {
        let raw = sample_table();
        let table = parse(&raw);
        assert!(table.warnings.is_empty(), "{:?}", table.warnings);
        assert_eq!(table.structures.len(), 4);
        let comps = extract(&table, SmbiosVersion::new(3, 4, 0));

        let sys = &comps[0];
        assert_eq!(sys.id, "system");
        let serial = sys.attr("serial_number").unwrap();
        assert_eq!(serial.value, Some(Value::Text("SN-001".into())));
        assert_eq!(serial.raw.as_deref(), Some("SN-001  "));
        assert_eq!(sys.attr("version").unwrap().state, State::Absent);
        assert_eq!(sys.attr("family").unwrap().state, State::Placeholder);
        assert_eq!(
            sys.attr("uuid").unwrap().value,
            Some(Value::Text("00112233-4455-6677-8899-aabbccddeeff".into()))
        );

        let m0 = &comps[1];
        assert_eq!(m0.id, "memory[0]");
        assert_eq!(m0.attr("size_bytes").unwrap().value, Some(Value::Integer(16 << 30)));
        assert_eq!(m0.attr("serial_number").unwrap().value, Some(Value::Text("12345678".into())));

        let m1 = &comps[2];
        assert_eq!(m1.attr("populated").unwrap().value, Some(Value::Bool(false)));
        assert!(m1.attr("serial_number").is_none());
    }

    #[test]
    fn short_structure_reports_unavailable_not_empty() {
        // SMBIOS 2.0-style type 1 (8 bytes: no UUID, no SKU)
        let mut raw = st(1, 1, &[1, 2, 0, 0], &["A", "B"]);
        raw.extend(st(127, 2, &[], &[]));
        let t = parse(&raw);
        let c = extract(&t, SmbiosVersion::new(2, 0, 0));
        let uuid = c[0].attr("uuid").unwrap();
        assert_eq!(uuid.state, State::Unavailable);
        assert_eq!(uuid.value, None);
    }

    #[test]
    fn truncated_table_does_not_panic() {
        let raw = sample_table();
        for n in 0..raw.len() {
            let t = parse(&raw[..n]);
            let _ = extract(&t, SmbiosVersion::new(3, 0, 0));
        }
    }
}
