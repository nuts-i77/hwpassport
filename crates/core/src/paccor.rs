//! Export a report as a PACCOR hardware-manifest ("componentlist") JSON.
//!
//! Target: the strings produced by PACCOR's own collectors (the .NET
//! `SmbiosHardwareManifestPlugin`, `PcieHardwareManifestPlugin` and
//! `StorageHardwareManifestPlugin` in nsacyber/paccor), so that
//! `paccor validate --components-json` can match a certificate built from
//! this output against a fresh PACCOR collection.
//!
//! * SMBIOS components are rebuilt from the raw structures embedded in the
//!   report, with the plugin's own rules (no trimming, uppercase hex, the
//!   same class-value packing and FIELDREPLACEABLE tests).
//! * PCIe / storage components are assembled from normalized attributes.
//! * Everything that cannot be reproduced exactly is listed in the returned
//!   warnings instead of being guessed silently.
//!
//! Empty strings are omitted, as protobuf JSON does for proto3 defaults.

use crate::model::{Component, Report, State, Value};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use serde::Serialize;

/// Component-class registry OIDs (tcgRegistryComponentClass 2.23.133.18.3).
/// .3 (DMTF/SMBIOS) and .4 (PCIe) were confirmed against the output of
/// PACCOR 2.0r19 `SmbiosCli` / `PcieCli`; .5 (Disk) follows the declaration
/// order Tcg(.1) Ietf(.2) Dmtf(.3) Pcie(.4) Disk(.5) in PACCOR's OID table.
pub const REGISTRY_SMBIOS: &str = "2.23.133.18.3.3";
pub const REGISTRY_PCIE: &str = "2.23.133.18.3.4";
pub const REGISTRY_STORAGE: &str = "2.23.133.18.3.5";

/// Which PACCOR collector to reproduce. PACCOR itself does not produce the
/// same PCIe strings on both OSes: on Windows the subsystem IDs of PCI
/// bridges come from the PnP hardware ID (SUBSYS_), on Linux they are left
/// empty for any non-type-0 configuration header, and VPD is read on Linux
/// only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flavor {
    Linux,
    Windows,
}

impl Flavor {
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "linux" => Some(Flavor::Linux),
            "windows" => Some(Flavor::Windows),
            _ => None,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Flavor::Linux => "linux",
            Flavor::Windows => "windows",
        }
    }
}

fn empty(s: &str) -> bool {
    s.is_empty()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Manifest {
    #[serde(rename = "PLATFORM")]
    pub platform: Platform,
    #[serde(rename = "COMPONENTS")]
    pub components: Vec<ComponentIdentifier>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Platform {
    #[serde(rename = "PLATFORMMANUFACTURERSTR", skip_serializing_if = "empty")]
    pub manufacturer: String,
    #[serde(rename = "PLATFORMMODEL", skip_serializing_if = "empty")]
    pub model: String,
    #[serde(rename = "PLATFORMVERSION", skip_serializing_if = "empty")]
    pub version: String,
    #[serde(rename = "PLATFORMSERIAL", skip_serializing_if = "empty")]
    pub serial: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ComponentClass {
    #[serde(rename = "COMPONENTCLASSREGISTRY")]
    pub registry: String,
    #[serde(rename = "COMPONENTCLASSVALUE")]
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Address {
    #[serde(rename = "ETHERNETMAC", skip_serializing_if = "Option::is_none")]
    pub ethernet: Option<String>,
    #[serde(rename = "WLANMAC", skip_serializing_if = "Option::is_none")]
    pub wlan: Option<String>,
    #[serde(rename = "BLUETOOTHMAC", skip_serializing_if = "Option::is_none")]
    pub bluetooth: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ComponentIdentifier {
    #[serde(rename = "COMPONENTCLASS")]
    pub class: ComponentClass,
    #[serde(rename = "MANUFACTURER", skip_serializing_if = "empty")]
    pub manufacturer: String,
    #[serde(rename = "MODEL", skip_serializing_if = "empty")]
    pub model: String,
    #[serde(rename = "SERIAL", skip_serializing_if = "empty")]
    pub serial: String,
    #[serde(rename = "REVISION", skip_serializing_if = "empty")]
    pub revision: String,
    #[serde(rename = "FIELDREPLACEABLE", skip_serializing_if = "empty")]
    pub field_replaceable: String,
    #[serde(rename = "ADDRESSES", skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<Address>,
    /// hwpassport component this entry came from (not part of PACCOR's
    /// format; never serialized).
    #[serde(skip)]
    pub origin: String,
}

impl ComponentIdentifier {
    fn new(registry: &str, value: String, origin: String) -> Self {
        ComponentIdentifier {
            class: ComponentClass { registry: registry.into(), value },
            manufacturer: String::new(),
            model: String::new(),
            serial: String::new(),
            revision: String::new(),
            field_replaceable: String::new(),
            addresses: Vec::new(),
            origin,
        }
    }
}

fn upper_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02X}")).collect()
}

// ---------------------------------------------------------------- SMBIOS

/// A structure split the way PACCOR's `SmbiosTable` sees it.
struct Table {
    data: Vec<u8>,
    strings: Vec<String>,
}

impl Table {
    fn from_raw(bytes: &[u8], formatted_len: usize) -> Option<Table> {
        let data = bytes.get(..formatted_len)?.to_vec();
        let mut strings = Vec::new();
        let mut rest = &bytes[formatted_len..];
        while let Some(end) = rest.iter().position(|&b| b == 0) {
            if end == 0 {
                break;
            }
            strings.push(String::from_utf8_lossy(&rest[..end]).to_string());
            rest = &rest[end + 1..];
        }
        Some(Table { data, strings })
    }
    /// `SmbiosTable.Valid`: more than 3 bytes and the length byte matches.
    fn valid(&self) -> bool {
        self.data.len() > 3 && self.data[1] as usize == self.data.len()
    }
    fn value(&self, off: usize, len: usize) -> String {
        match self.data.get(off..off + len) {
            Some(b) => upper_hex(b),
            None => "00".repeat(len),
        }
    }
    fn strref(&self, off: usize, warnings: &mut Vec<String>, what: &str) -> String {
        match self.data.get(off) {
            None | Some(0) => String::new(),
            Some(&i) => match self.strings.get(i as usize - 1) {
                Some(s) => s.clone(),
                None => {
                    warnings.push(format!("{what}: string index {i} out of range (PACCOR would fail on this table)"));
                    String::new()
                }
            },
        }
    }
    /// `BitField(table, off, mask, test)`: `(b & mask) != test`.
    fn bitfield(&self, off: usize, mask: u8, test: u8) -> bool {
        self.data.get(off).map(|&b| b & mask != test).unwrap_or(false)
    }
}

fn smbios_components(report: &Report, out: &mut Vec<ComponentIdentifier>, w: &mut Vec<String>) {
    let tf = |b: bool| String::from(if b { "true" } else { "false" });
    for rs in &report.raw_smbios {
        let Some(t) = Table::from_raw(&rs.bytes(), rs.formatted_len as usize) else {
            w.push(format!("smbios handle {:#06x}: truncated raw structure", rs.handle));
            continue;
        };
        if !t.valid() {
            continue;
        }
        let ty = t.data[0];
        let what = format!("smbios type {ty} handle {:#06x}", rs.handle);
        let origin = format!("smbios:t{ty}/{:#06x}", rs.handle);
        let tyh = t.value(0x00, 1);
        let c = match ty {
            0x00 => {
                let mut c = ComponentIdentifier::new(REGISTRY_SMBIOS, format!("00{tyh}{}", t.value(0x12, 2)), origin);
                c.manufacturer = t.strref(0x04, w, &what);
                c.model = t.strref(0x05, w, &what);
                c.revision = t.value(0x14, 2);
                c
            }
            0x01 => {
                let mut c = ComponentIdentifier::new(REGISTRY_SMBIOS, format!("00{tyh}0000"), origin);
                c.manufacturer = t.strref(0x04, w, &what);
                c.model = t.strref(0x05, w, &what);
                c.serial = t.strref(0x07, w, &what);
                c.revision = t.strref(0x06, w, &what);
                c
            }
            0x02 => {
                let mut c = ComponentIdentifier::new(REGISTRY_SMBIOS, format!("00{tyh}00{}", t.value(0x0D, 1)), origin);
                c.manufacturer = t.strref(0x04, w, &what);
                c.model = t.strref(0x05, w, &what);
                c.serial = t.strref(0x07, w, &what);
                c.revision = t.strref(0x06, w, &what);
                c.field_replaceable = tf(t.bitfield(0x09, 0x1C, 0));
                c
            }
            0x03 => {
                let mut c = ComponentIdentifier::new(REGISTRY_SMBIOS, format!("00{tyh}00{}", t.value(0x05, 1)), origin);
                c.manufacturer = t.strref(0x04, w, &what);
                c.model = t.value(0x05, 1);
                c.serial = t.strref(0x07, w, &what);
                c.revision = t.strref(0x06, w, &what);
                c
            }
            0x04 => {
                let mut c = ComponentIdentifier::new(REGISTRY_SMBIOS, format!("00{tyh}00{}", t.value(0x05, 1)), origin);
                c.manufacturer = t.strref(0x07, w, &what);
                c.model = t.value(0x06, 1);
                c.serial = t.strref(0x20, w, &what);
                c.revision = t.strref(0x10, w, &what);
                c.field_replaceable = tf(t.bitfield(0x19, 0xFF, 0x06));
                c
            }
            0x11 => {
                if t.value(0x0C, 2) == "0000" {
                    continue; // empty slot
                }
                let mut c = ComponentIdentifier::new(REGISTRY_SMBIOS, format!("00{tyh}00{}", t.value(0x12, 1)), origin);
                c.manufacturer = t.strref(0x17, w, &what);
                c.model = t.strref(0x1A, w, &what);
                c.serial = t.strref(0x18, w, &what);
                c.revision = t.strref(0x2B, w, &what);
                c
            }
            0x27 => {
                let mut c = ComponentIdentifier::new(REGISTRY_SMBIOS, format!("00{tyh}0000"), origin);
                c.manufacturer = t.strref(0x07, w, &what);
                c.model = t.strref(0x0A, w, &what);
                c.serial = t.strref(0x08, w, &what);
                c.revision = t.strref(0x0B, w, &what);
                c.field_replaceable = tf(t.bitfield(0x0E, 0x01, 0));
                c
            }
            0x2B => {
                let mut c = ComponentIdentifier::new(REGISTRY_SMBIOS, format!("00{tyh}0000"), origin);
                c.manufacturer = t.value(0x04, 4);
                c.model = t.value(0x08, 2);
                c.revision = t.value(0x0A, 8);
                c
            }
            _ => continue,
        };
        out.push(c);
    }
}

// ---------------------------------------------------------------- helpers

fn text<'a>(c: &'a Component, name: &str) -> Option<&'a str> {
    match c.attr(name) {
        Some(a) if a.state == State::Present || a.state == State::Placeholder => match &a.value {
            Some(Value::Text(s)) => Some(s),
            _ => None,
        },
        _ => None,
    }
}

fn int(c: &Component, name: &str) -> Option<u64> {
    match c.attr(name) {
        Some(a) if a.state == State::Present => match a.value {
            Some(Value::Integer(i)) => Some(i),
            _ => None,
        },
        _ => None,
    }
}

fn state(c: &Component, name: &str) -> Option<State> {
    c.attr(name).map(|a| a.state)
}

/// DSN as PACCOR prints it. The report holds the capability as a
/// little-endian u64 (lspci notation). PACCOR on Linux prints that value
/// (bytes reversed from config space); PACCOR on Windows prints the bytes of
/// DEVPKEY_PciDevice_SerialNumber in memory order, i.e. the reverse.
/// Windows form confirmed against PcieCli.exe; Linux form from PACCOR's
/// source (PcieCli on Linux aborted on the test machine).
fn paccor_dsn(dsn: &str, flavor: Flavor) -> String {
    let up = dsn.to_ascii_uppercase();
    match (flavor, u64::from_str_radix(dsn, 16)) {
        (Flavor::Windows, Ok(v)) => format!("{:016X}", v.swap_bytes()),
        _ => up,
    }
}

/// PACCOR's `PcieId.Hex`: empty for an all-zero / missing ID.
fn pcie_id(v: Option<&str>) -> String {
    match v {
        Some(s) if s.chars().any(|c| c != '0') => s.to_ascii_uppercase(),
        _ => String::new(),
    }
}

fn once(w: &mut Vec<String>, msg: &str) {
    if !w.iter().any(|x| x == msg) {
        w.push(msg.into());
    }
}

// ---------------------------------------------------------------- PCIe

fn pcie_components(report: &Report, flavor: Flavor, out: &mut Vec<ComponentIdentifier>, w: &mut Vec<String>) {
    for c in report.components.iter().filter(|c| c.class == "pci") {
        let class = text(c, "class_code").map(|s| s.to_ascii_uppercase()).unwrap_or_default();
        if class.is_empty() {
            w.push(format!("{}: class code unknown; COMPONENTCLASSVALUE incomplete", c.id));
        }
        let header = match (flavor, int(c, "header_type")) {
            // PACCOR on Windows builds a mock config space from cfgmgr32
            // properties whose header-type byte stays 0, so every device -
            // bridges included - gets the SUBSYS_ of its hardware ID.
            (Flavor::Windows, _) => 0,
            (Flavor::Linux, Some(h)) => (h & 0x7) as u8,
            (Flavor::Linux, None) => {
                once(
                    w,
                    "pcie: configuration header type not in the report (Windows); inferred from the class code (0604/0609 = PCI bridge, 0607 = CardBus)",
                );
                match class.get(..4) {
                    Some("0604") | Some("0609") => 1,
                    Some("0607") => 2,
                    _ => 0,
                }
            }
        };
        let (ssvid, ssid) = if header == 0 {
            (pcie_id(text(c, "subsystem_vendor_id")), pcie_id(text(c, "subsystem_id")))
        } else {
            (String::new(), String::new())
        };
        // VPD (MN / PN / SN): PACCOR reads it on Linux only and drops a device
        // whose VPD it cannot parse.
        let (mn, pn, sn) = if flavor == Flavor::Linux {
            if c.attr("vpd_valid").and_then(|a| a.value.as_ref()) == Some(&Value::Bool(false)) {
                w.push(format!("{}: malformed VPD; PACCOR (Linux) omits this device, so it is omitted here too", c.id));
                continue;
            }
            if !matches!(state(c, "vpd_mn"), Some(State::Present | State::Absent)) {
                once(
                    w,
                    "pcie: VPD not in the report (Windows / UEFI, Linux without root, or hwpassport < 0.11); PACCOR on Linux appends MN / PN / SN after the last ':' for devices with VPD",
                );
            }
            let v = |n: &str| text(c, n).unwrap_or_default().to_string();
            (v("vpd_mn"), v("vpd_pn"), v("vpd_sn"))
        } else {
            (String::new(), String::new(), String::new())
        };
        let mut e = ComponentIdentifier::new(REGISTRY_PCIE, format!("00{class}"), c.id.clone());
        e.manufacturer = format!("{}:{ssvid}:{mn}", pcie_id(text(c, "vendor_id")));
        e.model = format!("{}:{ssid}:{pn}", pcie_id(text(c, "device_id")));
        e.revision = text(c, "revision").map(|s| s.to_ascii_uppercase()).unwrap_or_default();
        match (state(c, "device_serial_number"), text(c, "device_serial_number")) {
            (_, Some(dsn)) => e.serial = format!("{}:{sn}", paccor_dsn(dsn, flavor)),
            (Some(State::Absent), _) => {
                if !sn.is_empty() {
                    e.serial = format!(":{sn}");
                }
            }
            _ => once(
                w,
                "pcie: Device Serial Number not in the report (needs root on Linux; not published by Windows 10, or hwpassport < 0.8). PACCOR adds SERIAL for devices with a DSN where its OS exposes it",
            ),
        }
        // Permanent MAC of network functions (PACCOR: classes 0200 / 0280 / 0D11).
        let nic = report.component(&c.id.replacen("pci[", "nic[", 1));
        if let Some(mac) = nic.and_then(|n| text(n, "permanent_mac")) {
            let hexmac: String = mac.split(':').collect::<String>().to_ascii_uppercase();
            let a = match class.get(..4) {
                Some("0200") => Some(Address { ethernet: Some(hexmac), wlan: None, bluetooth: None }),
                Some("0280") => Some(Address { ethernet: None, wlan: Some(hexmac), bluetooth: None }),
                Some("0D11") => Some(Address { ethernet: None, wlan: None, bluetooth: Some(hexmac) }),
                _ => None,
            };
            e.addresses.extend(a);
        } else if matches!(class.get(..4), Some("0200") | Some("0280") | Some("0D11")) {
            w.push(format!(
                "{}: permanent MAC not in the report (no NIC entry, or not readable here, e.g. no UEFI network driver): PACCOR adds it as an address",
                c.id
            ));
        }
        out.push(e);
    }
}

// ---------------------------------------------------------------- storage

fn storage_components(report: &Report, out: &mut Vec<ComponentIdentifier>, w: &mut Vec<String>) {
    for c in report.components.iter().filter(|c| c.class == "ata") {
        // PACCOR always appends the nibble as two hex digits; "not reported"
        // is 0 -> "00" (confirmed: PACCOR 2.0r19 StorageCli gives 00000000
        // for a SATA SSD without a nominal form factor).
        let ff = match (state(c, "form_factor"), int(c, "form_factor")) {
            (_, Some(f)) => format!("0{:X}", f & 0xF),
            (Some(State::Absent), _) => String::from("00"),
            _ => {
                w.push(format!("{}: form factor unavailable; COMPONENTCLASSVALUE incomplete", c.id));
                String::new()
            }
        };
        once(
            w,
            "ata: form factor taken from IDENTIFY word 168; PACCOR reads the Capabilities log page (same nominal form factor when both are reported)",
        );
        let wwn = match text(c, "wwn") {
            Some(x) => x.to_ascii_uppercase(),
            None => {
                w.push(format!("{}: WWN not reported; using zeros as PACCOR does for an empty WWN field", c.id));
                "0".repeat(16)
            }
        };
        let mut e = ComponentIdentifier::new(REGISTRY_STORAGE, format!("000000{ff}"), c.id.clone());
        e.manufacturer = wwn[1..7].to_string();
        e.model = text(c, "model").unwrap_or_default().into();
        e.serial = format!("{}:{}", text(c, "serial_number").unwrap_or_default(), &wwn[7..16]);
        e.revision = text(c, "firmware_revision").unwrap_or_default().into();
        out.push(e);
    }
    for c in report.components.iter().filter(|c| c.class == "nvme") {
        // "02" + the controller's PCI class code; NVMe = 010802 (confirmed
        // against PACCOR 2.0r19 StorageCli: WDC SN730 -> 02010802).
        let mut e = ComponentIdentifier::new(REGISTRY_STORAGE, String::from("02010802"), c.id.clone());
        let up = |n: &str| text(c, n).map(|s| s.to_ascii_uppercase()).unwrap_or_default();
        e.manufacturer = format!("{}:{}:{}", up("pci_vendor_id"), up("pci_subsystem_vendor_id"), up("ieee_oui"));
        e.model = text(c, "model").unwrap_or_default().into();
        let fguid = match text(c, "fguid") {
            Some(f) => f.to_ascii_uppercase(),
            None => "0".repeat(32),
        };
        e.serial = format!(
            "{fguid}:{}:{}",
            text(c, "serial_number").unwrap_or_default(),
            text(c, "subnqn").unwrap_or_default()
        );
        let ver = match text(c, "nvme_version") {
            Some(v) => v.to_ascii_uppercase(),
            None => "0".repeat(8),
        };
        e.revision = format!("{ver}:{}", text(c, "firmware_revision").unwrap_or_default());
        if c.attr("subnqn").map(|a| a.state) == Some(State::Unavailable) || c.attr("fguid").is_none() {
            w.push(format!("{}: report predates NVMe FGUID/SUBNQN/VER collection; re-collect for an exact SERIAL/REVISION", c.id));
        }
        out.push(e);
    }
}

// ---------------------------------------------------------------- platform

fn platform(report: &Report, w: &mut Vec<String>) -> Platform {
    let sys = report.component("system");
    let field = |name: &str, key: &str, w: &mut Vec<String>, required: bool| -> String {
        let a = sys.and_then(|s| s.attr(name));
        match a.map(|a| (a.state, &a.value)) {
            Some((State::Present, Some(Value::Text(v)))) => v.clone(),
            Some((State::Placeholder, Some(Value::Text(v)))) => {
                w.push(format!("{key}: firmware placeholder value '{v}' (not a real identifier)"));
                v.clone()
            }
            _ if required => {
                w.push(format!("{key}: not available; 'Not Specified' used (as PACCOR's scripts do)"));
                String::from("Not Specified")
            }
            _ => {
                w.push(format!("{key}: not available; omitted"));
                String::new()
            }
        }
    };
    Platform {
        manufacturer: field("manufacturer", "PLATFORMMANUFACTURERSTR", w, true),
        model: field("product_name", "PLATFORMMODEL", w, true),
        version: field("version", "PLATFORMVERSION", w, true),
        serial: field("serial_number", "PLATFORMSERIAL", w, false),
    }
}

/// Build the PACCOR manifest. Order follows PACCOR's `allcomponents`:
/// SMBIOS, then PCIe, then storage.
pub fn export(report: &Report, flavor: Flavor) -> (Manifest, Vec<String>) {
    let mut w = Vec::new();
    if report.raw_smbios.is_empty() {
        w.push("report has no raw SMBIOS structures (collected with --no-raw or by hwpassport 0.1): SMBIOS components omitted".into());
    }
    let platform = platform(report, &mut w);
    let mut components = Vec::new();
    smbios_components(report, &mut components, &mut w);
    pcie_components(report, flavor, &mut components, &mut w);
    w.push(format!(
        "PCIe strings follow PACCOR's {} collector (bridge subsystem IDs {}); PACCOR on the other OS differs for PCI bridges",
        flavor.as_str(),
        if flavor == Flavor::Windows { "taken from SUBSYS_" } else { "left empty" }
    ));
    storage_components(report, &mut components, &mut w);
    (Manifest { platform, components }, w)
}

/// EK certificate DER usable as PACCOR's `--holder-cert`, if the report has
/// a binding-ready one.
pub fn holder_cert(report: &Report) -> Option<Vec<u8>> {
    let b = crate::tpm::ek_binding(report);
    if b.status == crate::tpm::Binding::Ready {
        b.cert_der
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::smbios;

    fn report_from_table(t: &[u8]) -> Report {
        use crate::model::{Environment, ToolInfo};
        let table = smbios::parse(t);
        Report {
            schema: crate::SCHEMA.into(),
            tool: ToolInfo { name: "t".into(), version: "0".into() },
            collected_at: "".into(),
            environment: Environment { os: "test".into(), os_detail: None, arch: "x".into(), elevated: None },
            sources: alloc::vec![],
            components: smbios::extract(&table, smbios::SmbiosVersion::new(3, 4, 0)),
            raw_smbios: smbios::raw_structures(&table),
            attachments: alloc::vec![],
        }
    }

    #[test]
    fn smbios_rules() {
        let r = report_from_table(&smbios::tests::sample_table());
        let (m, _w) = export(&r, Flavor::Linux);
        // The sample table has a type 1 and a populated type 17.
        let sys = m.components.iter().find(|c| c.class.value == "00010000").expect("system component");
        assert_eq!(sys.class.registry, REGISTRY_SMBIOS);
        let ram = m.components.iter().find(|c| c.class.value.starts_with("0011")).expect("memory component");
        assert_eq!(ram.manufacturer, "Samsung");
        assert_eq!(ram.serial, "12345678");
        assert_eq!(ram.model, "M471A2K43");
        let json = serde_json::to_string(&m).unwrap();
        assert!(json.contains("\"COMPONENTCLASSREGISTRY\":\"2.23.133.18.3.3\""));
        assert!(!json.contains("\"SERIAL\":\"\""), "empty strings must be omitted");
    }

    #[test]
    fn bridge_subsystem_by_flavor() {
        use crate::model::{Attribute, Category};
        let mut r = report_from_table(&smbios::tests::sample_table());
        let mut c = Component::new("pci[00:1c.0]".into(), "pci");
        let t = |n: &str, v: &str| Attribute::present(n, Category::Product, "t".into(), Value::Text(v.into()));
        c.attributes.push(t("vendor_id", "8086"));
        c.attributes.push(t("device_id", "06b8"));
        c.attributes.push(t("subsystem_vendor_id", "1462"));
        c.attributes.push(t("subsystem_id", "7c77"));
        c.attributes.push(t("revision", "f0"));
        c.attributes.push(t("class_code", "060400"));
        c.attributes.push(Attribute::present("header_type", Category::Product, "t".into(), Value::Integer(1)));
        r.components.push(c);
        let get = |f| export(&r, f).0.components.into_iter().find(|c| c.class.registry == REGISTRY_PCIE).unwrap();
        let l = get(Flavor::Linux);
        assert_eq!((l.manufacturer.as_str(), l.model.as_str(), l.revision.as_str()), ("8086::", "06B8::", "F0"));
        let w = get(Flavor::Windows);
        assert_eq!((w.manufacturer.as_str(), w.model.as_str()), ("8086:1462:", "06B8:7C77:"));
        assert_eq!(w.class.value, "00060400");
    }

    #[test]
    fn vpd_is_appended_for_linux_only() {
        use crate::pci::{Bdf, PciRaw};
        let mut d = alloc::vec![0x90u8, 0, 0];
        for (k, v) in [(b"MN", &b"8086"[..]), (b"PN", b"X710-DA2"), (b"SN", b"TESTSN0001")] {
            d.extend_from_slice(k);
            d.push(v.len() as u8);
            d.extend_from_slice(v);
        }
        let n = (d.len() - 3) as u16;
        d[1..3].copy_from_slice(&n.to_le_bytes());
        let raw = |vpd| PciRaw {
            bdf: Bdf { bus: 1, device: 0, function: 0 },
            vendor_id: 0x8086,
            device_id: 0x1572,
            subsystem_vendor_id: Some(0x8086),
            subsystem_id: Some(0x0007),
            revision: Some(1),
            class_code: Some(0x020000),
            header_type: Some(0),
            dsn: Some(None),
            vpd,
            path: Some("00:01.0/00.0".into()),
            source: "t".into(),
        };
        let mut r = report_from_table(&smbios::tests::sample_table());
        r.components.push(crate::pci::extract(&raw(Some(Some(d.clone())))));
        let get = |r: &Report, f| export(r, f).0.components.into_iter().find(|c| c.class.registry == REGISTRY_PCIE).unwrap();
        let l = get(&r, Flavor::Linux);
        assert_eq!((l.manufacturer.as_str(), l.model.as_str(), l.serial.as_str()), ("8086:8086:8086", "1572:0007:X710-DA2", ":TESTSN0001"));
        let w = get(&r, Flavor::Windows);
        assert_eq!((w.manufacturer.as_str(), w.model.as_str(), w.serial.as_str()), ("8086:8086:", "1572:0007:", ""));
        // Malformed VPD: PACCOR (Linux) drops the device.
        let mut bad = d.clone();
        bad.truncate(bad.len() - 4);
        let mut r2 = report_from_table(&smbios::tests::sample_table());
        r2.components.push(crate::pci::extract(&raw(Some(Some(bad)))));
        assert!(export(&r2, Flavor::Linux).0.components.iter().all(|c| c.class.registry != REGISTRY_PCIE));
    }

    #[test]
    fn bitfield_semantics() {
        let t = Table { data: alloc::vec![4, 0x1A, 0, 0, 0, 0, 0, 0, 0, 0x08], strings: alloc::vec![] };
        assert!(t.bitfield(0x09, 0x1C, 0)); // replaceable flag set
        let t2 = Table { data: alloc::vec![4, 0x1A, 0, 0, 0, 0, 0, 0, 0, 0x01], strings: alloc::vec![] };
        assert!(!t2.bitfield(0x09, 0x1C, 0));
        assert_eq!(t.value(0x40, 2), "0000");
    }
}
