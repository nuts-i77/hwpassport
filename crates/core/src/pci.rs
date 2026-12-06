//! PCI device identification.
//!
//! Only numeric IDs are used (never display names). Both OS front-ends feed
//! the same [`PciRaw`] structure:
//! * Linux: sysfs numeric attribute files (`vendor`, `device`, `class`, ...)
//! * Windows: the PnP device instance ID (`PCI\VEN_8086&DEV_1570&SUBSYS_...&REV_21`)
//!   and compatible IDs (`...&CC_020000`), plus bus number / address.

use crate::model::{Attribute, Category, Component, Value};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// PCI location (domain is assumed 0: Windows does not expose it uniformly).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Bdf {
    pub bus: u8,
    pub device: u8,
    pub function: u8,
}

impl Bdf {
    /// `bb:dd.f`, lowercase hex, as used by lspci.
    pub fn to_string(&self) -> String {
        format!("{:02x}:{:02x}.{:x}", self.bus, self.device, self.function)
    }
    /// Parse `0000:bb:dd.f` or `bb:dd.f`.
    pub fn parse(s: &str) -> Option<Bdf> {
        let s = s.trim();
        let rest = match s.matches(':').count() {
            2 => s.split_once(':')?.1,
            1 => s,
            _ => return None,
        };
        let (bus, df) = rest.split_once(':')?;
        let (dev, func) = df.split_once('.')?;
        Some(Bdf {
            bus: u8::from_str_radix(bus, 16).ok()?,
            device: u8::from_str_radix(dev, 16).ok()?,
            function: u8::from_str_radix(func, 16).ok()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PciRaw {
    pub bdf: Bdf,
    pub vendor_id: u16,
    pub device_id: u16,
    pub subsystem_vendor_id: Option<u16>,
    pub subsystem_id: Option<u16>,
    pub revision: Option<u8>,
    /// 24-bit class code (base class, sub class, prog-if).
    pub class_code: Option<u32>,
    /// Configuration header type (bits 6:0 of offset 0x0E): 0 = endpoint, 1 = PCI bridge.
    pub header_type: Option<u8>,
    /// PCIe Device Serial Number capability: None = not readable here,
    /// Some(None) = capability absent, Some(Some(v)) = the 64-bit DSN.
    pub dsn: Option<Option<u64>>,
    /// Raw VPD: None = not readable here (Windows, no root, read error),
    /// Some(None) = the device has no VPD, Some(Some(bytes)) = VPD contents.
    pub vpd: Option<Option<Vec<u8>>>,
    /// Topology path from the root bus (see [`location_key`]); `None` if the
    /// OS front-end could not determine it.
    pub path: Option<String>,
    /// Prefix for attribute `source`, e.g. `sysfs:0000:00:1f.6` or `pnp:PCI\VEN_...`.
    pub source: String,
}

/// Stable identifier of a PCI function: its topology path
/// `rb:dd.f/dd.f/...` (root-bus number and device.function of the root-bus
/// device, then device.function of each hop below it). Unlike the bus
/// number, which the OS assigns to buses behind hot-plug bridges (e.g.
/// Thunderbolt: Windows `06:00.0`, Linux `3a:00.0` for the same function),
/// the path is fixed by the hardware topology. Falls back to the location.
pub fn location_key(raw: &PciRaw) -> String {
    raw.path.clone().unwrap_or_else(|| raw.bdf.to_string())
}

/// Numeric sort key for a location key or bus address (`00:1c.4/00.0`).
pub fn sort_key(key: &str) -> Vec<u32> {
    key.split(['/', ':', '.']).map(|p| u32::from_str_radix(p, 16).unwrap_or(u32::MAX)).collect()
}

fn hop(d: u8, f: u8) -> String {
    format!("{d:02x}.{f:x}")
}

/// Topology path from a canonical Linux sysfs device path, e.g.
/// `/sys/devices/pci0000:00/0000:00:1c.4/0000:02:00.0/0000:03:02.0/0000:3a:00.0`
/// -> `00:1c.4/00.0/02.0/00.0`. `None` unless the path ends in a PCI function
/// (a USB network adapter, for instance, ends in a USB interface).
pub fn path_from_sysfs(real: &str) -> Option<String> {
    let mut parts = Vec::new();
    let mut started = false;
    for seg in real.split('/') {
        if seg.starts_with("pci") && seg.contains(':') {
            started = true;
            parts.clear();
            continue;
        }
        if !started {
            continue;
        }
        match Bdf::parse(seg) {
            Some(b) => parts.push(b),
            None => return None,
        }
    }
    let first = parts.first()?;
    let mut s = first.to_string();
    for b in &parts[1..] {
        s.push('/');
        s.push_str(&hop(b.device, b.function));
    }
    Some(s)
}

/// Hops of a Windows location path `PCIROOT(0)#PCI(1C04)#PCI(0000)`:
/// (root token, [(device, function)]). ACPI-form paths return `None`.
pub fn parse_location_path(loc: &str) -> Option<(String, Vec<(u8, u8)>)> {
    let mut it = loc.split('#');
    let root = it.next()?;
    if !root.to_ascii_uppercase().starts_with("PCIROOT(") {
        return None;
    }
    let mut hops = Vec::new();
    for p in it {
        let inner = p.strip_prefix("PCI(")?.strip_suffix(')')?;
        if inner.len() != 4 {
            return None;
        }
        hops.push((u8::from_str_radix(&inner[0..2], 16).ok()?, u8::from_str_radix(&inner[2..4], 16).ok()?));
    }
    (!hops.is_empty()).then(|| (String::from(root), hops))
}

/// Format a topology path from the root-bus number and the hops.
pub fn format_path(root_bus: u8, hops: &[(u8, u8)]) -> Option<String> {
    let (d, f) = hops.first()?;
    let mut s = format!("{root_bus:02x}:{}", hop(*d, *f));
    for (d, f) in &hops[1..] {
        s.push('/');
        s.push_str(&hop(*d, *f));
    }
    Some(s)
}

/// Parse a Windows PnP instance ID or hardware/compatible ID.
/// Returns (vendor, device, subsys_id, subsys_vendor, revision).
pub fn parse_windows_pci_id(id: &str) -> Option<(u16, u16, Option<u16>, Option<u16>, Option<u8>)> {
    let upper = id.to_ascii_uppercase();
    let body = upper.strip_prefix("PCI\\")?;
    let body = body.split('\\').next()?;
    let (mut ven, mut dev, mut ssid, mut ssvid, mut rev) = (None, None, None, None, None);
    for part in body.split('&') {
        if let Some(v) = part.strip_prefix("VEN_") {
            ven = u16::from_str_radix(v, 16).ok();
        } else if let Some(v) = part.strip_prefix("DEV_") {
            dev = u16::from_str_radix(v, 16).ok();
        } else if let Some(v) = part.strip_prefix("SUBSYS_") {
            // SUBSYS_<subsystem id:4><subsystem vendor:4>
            if v.len() == 8 {
                ssid = u16::from_str_radix(&v[0..4], 16).ok();
                ssvid = u16::from_str_radix(&v[4..8], 16).ok();
            }
        } else if let Some(v) = part.strip_prefix("REV_") {
            rev = u8::from_str_radix(v, 16).ok();
        }
    }
    Some((ven?, dev?, ssid, ssvid, rev))
}

/// Find `CC_xxxxxx` (24-bit class code) in a list of compatible IDs.
pub fn class_from_compatible_ids(ids: &[String]) -> Option<u32> {
    ids.iter().find_map(|id| {
        let u = id.to_ascii_uppercase();
        let i = u.find("CC_")?;
        let v: String = u[i + 3..].chars().take_while(|c| c.is_ascii_hexdigit()).collect();
        (v.len() == 6).then(|| u32::from_str_radix(&v, 16).ok()).flatten()
    })
}

fn h16(v: u16) -> Value {
    Value::Text(format!("{v:04x}"))
}

pub fn component_id(key: &str) -> String {
    format!("pci[{key}]")
}

pub fn extract(raw: &PciRaw) -> Component {
    use Category::*;
    let mut c = Component::new(component_id(&location_key(raw)), "pci");
    let src = |f: &str| format!("{}#{f}", raw.source);
    c.attributes.push(
        Attribute::present("bus_address", OsDependent, src("location"), Value::Text(raw.bdf.to_string()))
            .with_note("bus numbers behind hot-plug bridges are assigned by the OS"),
    );
    c.attributes.push(Attribute::present("vendor_id", Product, src("vendor"), h16(raw.vendor_id)));
    c.attributes.push(Attribute::present("device_id", Product, src("device"), h16(raw.device_id)));
    let opt16 = |c: &mut Component, name: &str, f: &str, v: Option<u16>| {
        c.attributes.push(match v {
            Some(v) => Attribute::present(name, Product, src(f), h16(v)),
            None => Attribute::unavailable(name, Product, src(f), "not reported by this source"),
        })
    };
    opt16(&mut c, "subsystem_vendor_id", "subsystem_vendor", raw.subsystem_vendor_id);
    opt16(&mut c, "subsystem_id", "subsystem_device", raw.subsystem_id);
    c.attributes.push(match raw.revision {
        Some(r) => Attribute::present("revision", Product, src("revision"), Value::Text(format!("{r:02x}"))),
        None => Attribute::unavailable("revision", Product, src("revision"), "not reported by this source"),
    });
    c.attributes.push(match raw.class_code {
        Some(cc) => Attribute::present("class_code", Product, src("class"), Value::Text(format!("{cc:06x}"))),
        None => Attribute::unavailable("class_code", Product, src("class"), "not reported by this source"),
    });
    c.attributes.push(match raw.header_type {
        Some(h) => Attribute::present("header_type", Product, src("config@0x0e"), Value::Integer(h.into())),
        None => Attribute::unavailable("header_type", Product, src("config@0x0e"), "configuration space not readable by this source"),
    });
    c.attributes.push(match raw.dsn {
        Some(Some(v)) => Attribute::present("device_serial_number", Identity, src("config:dsn"), Value::Text(format!("{v:016x}"))),
        Some(None) => Attribute::absent("device_serial_number", Identity, src("config:dsn"), "no Device Serial Number capability"),
        None => Attribute::unavailable(
            "device_serial_number",
            Identity,
            src("config:dsn"),
            "extended configuration space not readable by this source",
        ),
    });
    push_vpd(&mut c, raw, &src);
    c
}

/// VPD keywords MN / PN / SN (exact PACCOR strings, not trimmed) and whether
/// PACCOR would accept the VPD at all (`vpd_valid`).
fn push_vpd(c: &mut Component, raw: &PciRaw, src: &dyn Fn(&str) -> String) {
    use Category::*;
    const NAMES: [(&str, Category); 3] = [("vpd_mn", Product), ("vpd_pn", Product), ("vpd_sn", Identity)];
    match &raw.vpd {
        None => {
            for (n, cat) in NAMES {
                c.attributes.push(Attribute::unavailable(n, cat, src("vpd"), "VPD not readable by this source"));
            }
        }
        Some(None) => {
            for (n, cat) in NAMES {
                c.attributes.push(Attribute::absent(n, cat, src("vpd"), "device has no VPD"));
            }
        }
        Some(Some(bytes)) => {
            let v = crate::vpd::parse(bytes);
            for ((n, cat), val) in NAMES.into_iter().zip([&v.mn, &v.pn, &v.sn]) {
                c.attributes.push(if val.is_empty() {
                    Attribute::absent(n, cat, src("vpd"), "keyword not present (or cleared by a wrong RV checksum)")
                } else {
                    Attribute::present(n, cat, src("vpd"), Value::Text(val.clone()))
                });
            }
            c.attributes.push(
                Attribute::present("vpd_valid", Configuration, src("vpd"), Value::Bool(v.valid))
                    .with_note("false: malformed VPD; PACCOR omits this device"),
            );
        }
    }
}

/// Header type and Device Serial Number from a raw configuration space
/// dump (`config` file). 64 bytes (unprivileged) give only the header type;
/// 256 bytes mean no extended space; 4096 bytes are walked for DSN (0x0003).
pub fn parse_config(config: &[u8]) -> (Option<u8>, Option<Option<u64>>) {
    let header = config.get(0x0E).map(|b| b & 0x7F);
    if config.len() < 0x100 {
        return (header, None);
    }
    if config.len() < 0x1000 {
        return (header, Some(None));
    }
    let rd = |o: usize| u32::from_le_bytes([config[o], config[o + 1], config[o + 2], config[o + 3]]);
    let mut pos = 0x100usize;
    for _ in 0..64 {
        let h = rd(pos);
        if h == 0 || h == 0xFFFF_FFFF {
            break;
        }
        if h & 0xFFFF == 0x0003 && pos + 12 <= config.len() {
            let mut b = [0u8; 8];
            b.copy_from_slice(&config[pos + 4..pos + 12]);
            return (header, Some(Some(u64::from_le_bytes(b))));
        }
        let next = (h >> 20) as usize;
        if next < 0x100 || next + 4 > config.len() {
            break;
        }
        pos = next;
    }
    (header, Some(None))
}

/// Sort by location so component order is identical on every OS.
pub fn extract_all(mut raws: Vec<PciRaw>) -> Vec<Component> {
    raws.sort_by_key(|r| sort_key(&location_key(r)));
    raws.iter().map(extract).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    use alloc::vec;

    #[test]
    fn windows_instance_id() {
        let (v, d, ssid, ssvid, rev) =
            parse_windows_pci_id("PCI\\VEN_8086&DEV_1570&SUBSYS_9CEB1019&REV_21\\3&11583659&0&FE").unwrap();
        assert_eq!((v, d, ssid, ssvid, rev), (0x8086, 0x1570, Some(0x9ceb), Some(0x1019), Some(0x21)));
        assert!(parse_windows_pci_id("USB\\VID_1234").is_none());
    }

    #[test]
    fn class_code_from_compat() {
        let ids = vec!["PCI\\VEN_8086&DEV_1570&REV_21".to_string(), "PCI\\VEN_8086&CC_020000".to_string()];
        assert_eq!(class_from_compatible_ids(&ids), Some(0x020000));
    }

    #[test]
    fn bdf_roundtrip() {
        let b = Bdf::parse("0000:00:1f.6").unwrap();
        assert_eq!(b, Bdf { bus: 0, device: 0x1f, function: 6 });
        assert_eq!(b.to_string(), "00:1f.6");
        assert_eq!(Bdf::parse("02:00.0").unwrap().bus, 2);
    }

    #[test]
    fn same_numbers_same_component() {
        let lin = PciRaw {
            bdf: Bdf { bus: 0, device: 0x1f, function: 6 },
            vendor_id: 0x8086,
            device_id: 0x1570,
            subsystem_vendor_id: Some(0x1019),
            subsystem_id: Some(0x9ceb),
            revision: Some(0x21),
            class_code: Some(0x020000),
            header_type: None,
            dsn: None,
            path: Some("00:1f.6".into()),
            vpd: None,
            source: "sysfs:0000:00:1f.6".into(),
        };
        let mut win = lin.clone();
        win.source = "pnp:PCI\\VEN_8086".into();
        let (a, b) = (extract(&lin), extract(&win));
        assert_eq!(a.id, b.id);
        for (x, y) in a.attributes.iter().zip(b.attributes.iter()) {
            assert_eq!(x.value, y.value);
        }
    }
}

#[cfg(test)]
mod path_tests {
    use super::*;

    #[test]
    fn same_function_same_path_on_both_oses() {
        // Thunderbolt USB controller: Linux bus 3a, Windows bus 06.
        let lin = path_from_sysfs("/sys/devices/pci0000:00/0000:00:1c.4/0000:02:00.0/0000:03:02.0/0000:3a:00.0").unwrap();
        let (_, hops) = parse_location_path("PCIROOT(0)#PCI(1C04)#PCI(0000)#PCI(0200)#PCI(0000)").unwrap();
        let win = format_path(0, &hops).unwrap();
        assert_eq!(lin, "00:1c.4/00.0/02.0/00.0");
        assert_eq!(lin, win);
        assert_eq!(path_from_sysfs("/sys/devices/pci0000:00/0000:00:1f.6").unwrap(), "00:1f.6");
        // USB adapter: not a PCI function.
        assert!(path_from_sysfs("/sys/devices/pci0000:00/0000:00:14.0/usb1/1-2/1-2:1.0").is_none());
        assert!(parse_location_path("ACPI(_SB_)#ACPI(PCI0)#ACPI(RP05)").is_none());
        assert!(sort_key("00:1c.4/00.0") > sort_key("00:1c.0"));
        assert!(sort_key("00:1f.6") > sort_key("00:1c.4/00.0/02.0/00.0"));
    }
}
