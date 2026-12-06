//! PCI enumeration (numeric IDs only).

use hwpassport_core::model::{Component, SourceRecord, SourceStatus};
use hwpassport_core::pci::{self as core_pci, Bdf, PciRaw};

/// (OS device identifier, location key) pairs, used to attach NICs to
/// their PCI function (`pci::location_key`).
pub type PciIndex = Vec<(String, String)>;

pub fn collect() -> (Vec<Component>, SourceRecord, PciIndex) {
    let (raws, index, method, warnings, err) = os::read();
    let n = raws.len();
    let rec = SourceRecord {
        name: "pci".into(),
        method: method.into(),
        status: if err.is_some() && n == 0 { SourceStatus::Failed } else { SourceStatus::Ok },
        version: None,
        bytes: None,
        sha256: None,
        detail: Some(err.unwrap_or_else(|| format!("{n} functions"))),
        warnings,
    };
    (core_pci::extract_all(raws), rec, index)
}

#[cfg(target_os = "linux")]
mod os {
    use super::*;
    use std::fs;

    const ROOT: &str = "/sys/bus/pci/devices";

    fn hex_file(dir: &str, f: &str) -> Option<u32> {
        let s = fs::read_to_string(format!("{dir}/{f}")).ok()?;
        let s = s.trim();
        u32::from_str_radix(s.trim_start_matches("0x"), 16).ok()
    }

    /// `/sys/bus/pci/devices/*/vpd` (root only; the kernel applies its quirk
    /// list of devices whose VPD must not be accessed). Some devices expose
    /// the file but fail on read (e.g. a Realtek RTL8125: ENODEV); that is
    /// recorded as unavailable, not as "no VPD". PACCOR itself aborts its
    /// whole PCIe collection in that case.
    fn read_vpd(dir: &str, name: &str, warnings: &mut Vec<String>) -> Option<Option<Vec<u8>>> {
        let path = format!("{dir}/vpd");
        if fs::metadata(&path).is_err() {
            return Some(None);
        }
        match fs::read(&path) {
            Ok(b) if b.is_empty() => Some(None),
            Ok(b) => Some(Some(b)),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => None,
            Err(e) => {
                warnings.push(format!("{name}: VPD read failed ({e}); recorded as unavailable"));
                None
            }
        }
    }

    pub fn read() -> (Vec<PciRaw>, PciIndex, &'static str, Vec<String>, Option<String>) {
        let method = "sysfs /sys/bus/pci/devices/*/{vendor,device,subsystem_*,class,revision,config,vpd}";
        let mut raws = Vec::new();
        let mut index = Vec::new();
        let mut warnings = Vec::new();
        let entries = match fs::read_dir(ROOT) {
            Ok(e) => e,
            Err(e) => return (raws, index, method, warnings, Some(format!("{ROOT}: {e}"))),
        };
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            let Some(bdf) = Bdf::parse(&name) else { continue };
            if !name.starts_with("0000:") {
                warnings.push(format!("{name}: non-zero PCI domain, recorded without domain"));
            }
            let dir = format!("{ROOT}/{name}");
            // Topology path from the canonical sysfs location (bus numbers
            // behind hot-plug bridges are OS-assigned; the path is not).
            let path = fs::canonicalize(&dir).ok().and_then(|p| core_pci::path_from_sysfs(&p.to_string_lossy()));
            if path.is_none() {
                warnings.push(format!("{name}: topology path unavailable; keyed by bus address"));
            }
            // `config` is 64 bytes unprivileged, 256 / 4096 bytes as root.
            let cfg = fs::read(format!("{dir}/config")).map(|b| core_pci::parse_config(&b)).unwrap_or((None, None));
            let (Some(v), Some(d)) = (hex_file(&dir, "vendor"), hex_file(&dir, "device")) else {
                warnings.push(format!("{name}: vendor/device unreadable"));
                continue;
            };
            raws.push(PciRaw {
                bdf,
                vendor_id: v as u16,
                device_id: d as u16,
                subsystem_vendor_id: hex_file(&dir, "subsystem_vendor").map(|x| x as u16),
                subsystem_id: hex_file(&dir, "subsystem_device").map(|x| x as u16),
                revision: hex_file(&dir, "revision").map(|x| x as u8),
                class_code: hex_file(&dir, "class"),
                header_type: cfg.0,
                dsn: cfg.1,
                vpd: read_vpd(&dir, &name, &mut warnings),
                path: path.clone(),
                source: format!("sysfs:{name}"),
            });
            index.push((name, path.unwrap_or_else(|| bdf.to_string())));
        }
        (raws, index, method, warnings, None)
    }
}

#[cfg(windows)]
mod os {
    use super::*;
    use crate::win::{multi_sz, wide};
    use windows_sys::Win32::Devices::DeviceAndDriverInstallation::*;

    fn prop_u32(dev: u32, prop: u32) -> Option<u32> {
        let mut v: u32 = 0;
        let mut len: u32 = 4;
        let mut ty: u32 = 0;
        let r = unsafe {
            CM_Get_DevNode_Registry_PropertyW(dev, prop, &mut ty, &mut v as *mut u32 as *mut _, &mut len, 0)
        };
        (r == CR_SUCCESS).then_some(v)
    }

    fn prop_multi_sz(dev: u32, prop: u32) -> Vec<String> {
        let mut len: u32 = 0;
        let mut ty: u32 = 0;
        unsafe { CM_Get_DevNode_Registry_PropertyW(dev, prop, &mut ty, std::ptr::null_mut(), &mut len, 0) };
        if len == 0 {
            return Vec::new();
        }
        let mut buf = vec![0u16; (len as usize + 1) / 2 + 1];
        let r = unsafe {
            CM_Get_DevNode_Registry_PropertyW(dev, prop, &mut ty, buf.as_mut_ptr() as *mut _, &mut len, 0)
        };
        if r != CR_SUCCESS {
            return Vec::new();
        }
        multi_sz(&buf)
    }

    /// PCIe Device Serial Number as exposed by the Windows PCI bus driver
    /// (`DEVPKEY_PciDevice_SerialNumber`, {3ab22e31-8264-4b4e-9af5-a8d2d8e33e62} 0x28,
    /// DEVPROP_TYPE_UINT64). The bus driver reads it from the DSN extended
    /// capability, so no raw configuration-space access is needed.
    /// `Some(None)` = property not present (device has no DSN capability).
    fn device_serial_number(dev: u32) -> Option<Option<u64>> {
        use windows_sys::core::GUID;
        use windows_sys::Win32::Devices::Properties::{DEVPROPKEY, DEVPROP_TYPE_UINT64};
        let key = DEVPROPKEY {
            fmtid: GUID::from_u128(0x3ab22e31_8264_4b4e_9af5_a8d2d8e33e62),
            pid: 0x28,
        };
        let mut buf = [0u8; 8];
        let mut len: u32 = 8;
        let mut ty: u32 = 0;
        let r = unsafe { CM_Get_DevNode_PropertyW(dev, &key, &mut ty, buf.as_mut_ptr(), &mut len, 0) };
        match r {
            // The UINT64 holds the same value Linux reads from the DSN
            // capability (lower DW at +4, upper DW at +8, i.e. a little-endian
            // u64; lspci prints it the same way). Verified on the same
            // machine: a Realtek RTL8125 gave the same value on both OSes.
            CR_SUCCESS if ty == DEVPROP_TYPE_UINT64 && len == 8 => Some(Some(u64::from_le_bytes(buf))),
            CR_NO_SUCH_VALUE => Some(None),
            _ => None,
        }
    }

    /// All present device instance IDs under an enumerator (e.g. "PCI").
    pub fn present_ids(enumerator: &str) -> Result<Vec<String>, String> {
        let filter = wide(enumerator);
        let flags = CM_GETIDLIST_FILTER_ENUMERATOR | CM_GETIDLIST_FILTER_PRESENT;
        let mut len: u32 = 0;
        let r = unsafe { CM_Get_Device_ID_List_SizeW(&mut len, filter.as_ptr(), flags) };
        if r != CR_SUCCESS {
            return Err(format!("CM_Get_Device_ID_List_Size failed (CONFIGRET {r})"));
        }
        let mut buf = vec![0u16; len as usize + 1];
        let r = unsafe { CM_Get_Device_ID_ListW(filter.as_ptr(), buf.as_mut_ptr(), len, flags) };
        if r != CR_SUCCESS {
            return Err(format!("CM_Get_Device_ID_List failed (CONFIGRET {r})"));
        }
        Ok(multi_sz(&buf))
    }

    pub fn read() -> (Vec<PciRaw>, PciIndex, &'static str, Vec<String>, Option<String>) {
        let method = "cfgmgr32: PnP instance ID + CM_DRP_{COMPATIBLEIDS,BUSNUMBER,ADDRESS} + DEVPKEY_PciDevice_SerialNumber";
        let mut raws = Vec::new();
        let mut locs: Vec<Option<(String, (String, Vec<(u8, u8)>))>> = Vec::new();
        let mut index = Vec::new();
        let mut warnings = Vec::new();
        let ids = match present_ids("PCI") {
            Ok(v) => v,
            Err(e) => return (raws, index, method, warnings, Some(e)),
        };
        for id in ids {
            let Some((ven, dev, ssid, ssvid, rev)) = core_pci::parse_windows_pci_id(&id) else {
                warnings.push(format!("{id}: unparsable instance ID"));
                continue;
            };
            let wid = wide(&id);
            let mut devinst: u32 = 0;
            let r = unsafe { CM_Locate_DevNodeW(&mut devinst, wid.as_ptr(), CM_LOCATE_DEVNODE_NORMAL) };
            if r != CR_SUCCESS {
                warnings.push(format!("{id}: CM_Locate_DevNode failed ({r})"));
                continue;
            }
            let (Some(bus), Some(addr)) = (prop_u32(devinst, CM_DRP_BUSNUMBER), prop_u32(devinst, CM_DRP_ADDRESS)) else {
                warnings.push(format!("{id}: bus number / address unavailable"));
                continue;
            };
            let bdf = Bdf { bus: bus as u8, device: (addr >> 16) as u8, function: (addr & 0xFFFF) as u8 };
            let compat = prop_multi_sz(devinst, CM_DRP_COMPATIBLEIDS);
            raws.push(PciRaw {
                bdf,
                vendor_id: ven,
                device_id: dev,
                subsystem_vendor_id: ssvid,
                subsystem_id: ssid,
                revision: rev,
                class_code: core_pci::class_from_compatible_ids(&compat),
                // cfgmgr32 does not expose the raw configuration space.
                header_type: None,
                dsn: device_serial_number(devinst),
                // No user-mode API for VPD on Windows (PACCOR does not read it either).
                vpd: None,
                path: None,
                source: format!("pnp:{}", id.split('\\').take(2).collect::<Vec<_>>().join("\\")),
            });
            let loc = prop_multi_sz(devinst, CM_DRP_LOCATION_PATHS).into_iter().find_map(|l| core_pci::parse_location_path(&l).map(|p| (l, p)));
            locs.push(loc);
            index.push((id.to_ascii_uppercase(), String::new()));
        }
        // Topology path: the hops come from the location path; the root-bus
        // number is the bus of the device at the first hop (firmware-assigned,
        // so identical on every OS).
        for i in 0..raws.len() {
            let path = locs[i].as_ref().and_then(|(l, (_, hops))| {
                let first: String = l.split('#').take(2).collect::<Vec<_>>().join("#");
                let root_dev = (0..raws.len()).find(|&j| locs[j].as_ref().is_some_and(|(lj, _)| lj.eq_ignore_ascii_case(&first)))?;
                core_pci::format_path(raws[root_dev].bdf.bus, hops)
            });
            if path.is_none() {
                warnings.push(format!("{}: topology path unavailable; keyed by bus address", raws[i].source));
            }
            raws[i].path = path;
            index[i].1 = core_pci::location_key(&raws[i]);
        }
        // DEVPKEY_PciDevice_SerialNumber is not published by every Windows
        // version (verified: Windows 10 22H2 has it on no device, while Linux
        // reads a DSN from two of them; Windows 11 publishes it). When no
        // device carries it, its absence says nothing about the hardware, so
        // the DSN is "not readable here" rather than "no capability".
        if !raws.is_empty() && raws.iter().all(|r| !matches!(r.dsn, Some(Some(_)))) {
            for r in raws.iter_mut() {
                r.dsn = None;
            }
            warnings.push(
                "DEVPKEY_PciDevice_SerialNumber is present on no device (not published by this Windows version?): Device Serial Numbers recorded as unavailable".into(),
            );
        }
        (raws, index, method, warnings, None)
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
mod os {
    use super::*;
    pub fn read() -> (Vec<PciRaw>, PciIndex, &'static str, Vec<String>, Option<String>) {
        (Vec::new(), Vec::new(), "none", Vec::new(), Some("unsupported OS".into()))
    }
}
