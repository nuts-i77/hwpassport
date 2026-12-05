//! Physical network adapters and their permanent MAC addresses.

use crate::pci::PciIndex;
use hwpassport_core::model::{Component, SourceRecord, SourceStatus};
use hwpassport_core::nic::{self as core_nic, NicRaw};

pub fn collect(pci: &PciIndex) -> (Vec<Component>, SourceRecord) {
    let (raws, method, warnings, err) = os::read(pci);
    let mut comps: Vec<Component> = raws.iter().map(core_nic::extract).collect();
    comps.sort_by(|a, b| a.id.cmp(&b.id));
    let n = comps.len();
    (
        comps,
        SourceRecord {
            name: "nic".into(),
            method: method.into(),
            status: if err.is_some() { SourceStatus::Failed } else { SourceStatus::Ok },
            version: None,
            bytes: None,
            sha256: None,
            detail: Some(err.unwrap_or_else(|| format!("{n} physical adapter(s)"))),
            warnings,
        },
    )
}

#[cfg(target_os = "linux")]
mod os {
    use super::*;
    use std::fs;

    const SIOCETHTOOL: u64 = 0x8946;
    const ETHTOOL_GPERMADDR: u32 = 0x20;

    #[repr(C)]
    struct PermAddr {
        cmd: u32,
        size: u32,
        data: [u8; 32],
    }
    #[repr(C)]
    struct IfReq {
        name: [u8; 16],
        data: *mut PermAddr,
        _pad: [u8; 16],
    }

    fn perm_addr(ifname: &str) -> Result<Option<[u8; 6]>, String> {
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
        if fd < 0 {
            return Err(format!("socket: {}", std::io::Error::last_os_error()));
        }
        let mut pa = PermAddr { cmd: ETHTOOL_GPERMADDR, size: 32, data: [0; 32] };
        let mut req = IfReq { name: [0; 16], data: &mut pa, _pad: [0; 16] };
        let n = ifname.len().min(15);
        req.name[..n].copy_from_slice(&ifname.as_bytes()[..n]);
        let r = unsafe { libc::ioctl(fd, SIOCETHTOOL as _, &mut req) };
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(fd) };
        if r < 0 {
            return Err(format!("ETHTOOL_GPERMADDR: {err}"));
        }
        if pa.size != 6 {
            return Ok(None);
        }
        let mut m = [0u8; 6];
        m.copy_from_slice(&pa.data[..6]);
        Ok(Some(m))
    }

    fn parse_mac(s: &str) -> Option<[u8; 6]> {
        let v: Vec<u8> = s.trim().split(':').filter_map(|p| u8::from_str_radix(p, 16).ok()).collect();
        (v.len() == 6).then(|| {
            let mut m = [0u8; 6];
            m.copy_from_slice(&v);
            m
        })
    }

    pub fn read(_pci: &PciIndex) -> (Vec<NicRaw>, &'static str, Vec<String>, Option<String>) {
        let method = "SIOCETHTOOL ETHTOOL_GPERMADDR; /sys/class/net/*/device";
        let mut out = Vec::new();
        let mut warnings = Vec::new();
        let es = match fs::read_dir("/sys/class/net") {
            Ok(e) => e,
            Err(e) => return (out, method, warnings, Some(format!("/sys/class/net: {e}"))),
        };
        let mut names: Vec<String> = es.flatten().map(|e| e.file_name().to_string_lossy().to_string()).collect();
        names.sort();
        for name in names {
            let base = format!("/sys/class/net/{name}");
            // Physical adapters have a backing device.
            let Ok(dev) = fs::read_link(format!("{base}/device")) else { continue };
            // Same location key as the PCI component (topology path).
            let pci = fs::canonicalize(format!("{base}/device"))
                .ok()
                .and_then(|p| hwpassport_core::pci::path_from_sysfs(&p.to_string_lossy()))
                .or_else(|| {
                    let bdf = dev.file_name().and_then(|f| hwpassport_core::pci::Bdf::parse(&f.to_string_lossy()))?;
                    _pci.iter().find(|(n, _)| hwpassport_core::pci::Bdf::parse(n) == Some(bdf)).map(|(_, k)| k.clone())
                });
            let wireless = fs::metadata(format!("{base}/wireless")).is_ok() || fs::metadata(format!("{base}/phy80211")).is_ok();
            let permanent_mac = match perm_addr(&name) {
                Ok(m) => m,
                Err(e) => {
                    warnings.push(format!("{name}: {e}"));
                    None
                }
            };
            out.push(NicRaw {
                pci,
                permanent_mac,
                current_mac: fs::read_to_string(format!("{base}/address")).ok().and_then(|s| parse_mac(&s)),
                wireless: Some(wireless),
                os_name: name,
                source: "linux:ethtool".into(),
            });
        }
        (out, method, warnings, None)
    }
}

#[cfg(windows)]
mod os {
    use super::*;
    use crate::win::wide;
    use windows_sys::core::GUID;
    use windows_sys::Win32::NetworkManagement::IpHelper::{FreeMibTable, GetIfTable2, MIB_IF_TABLE2};
    use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ};

    const IF_TYPE_ETHERNET: u32 = 6;
    const IF_TYPE_IEEE80211: u32 = 71;

    fn guid_string(g: &GUID) -> String {
        format!(
            "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
            g.data1, g.data2, g.data3, g.data4[0], g.data4[1], g.data4[2], g.data4[3], g.data4[4], g.data4[5], g.data4[6], g.data4[7]
        )
    }

    /// PnP instance ID of the adapter behind a network interface GUID.
    fn pnp_instance_id(guid: &str) -> Option<String> {
        let key = wide(&format!(
            "SYSTEM\\CurrentControlSet\\Control\\Network\\{{4D36E972-E325-11CE-BFC1-08002BE10318}}\\{guid}\\Connection"
        ));
        let val = wide("PnPInstanceId");
        let mut buf = vec![0u16; 512];
        let mut len: u32 = (buf.len() * 2) as u32;
        let r = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                key.as_ptr(),
                val.as_ptr(),
                RRF_RT_REG_SZ,
                std::ptr::null_mut(),
                buf.as_mut_ptr() as *mut _,
                &mut len,
            )
        };
        if r != 0 {
            return None;
        }
        let s = String::from_utf16_lossy(&buf[..(len as usize / 2)]);
        Some(s.trim_end_matches('\0').to_string())
    }

    pub fn read(pci: &PciIndex) -> (Vec<NicRaw>, &'static str, Vec<String>, Option<String>) {
        let method = "GetIfTable2 (MIB_IF_ROW2.PermanentPhysicalAddress) + PnPInstanceId -> PCI location";
        let mut out = Vec::new();
        let mut warnings = Vec::new();
        let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        let r = unsafe { GetIfTable2(&mut table) };
        if r != 0 || table.is_null() {
            return (out, method, warnings, Some(format!("GetIfTable2 failed ({r})")));
        }
        let rows = unsafe {
            let t = &*table;
            std::slice::from_raw_parts(t.Table.as_ptr(), t.NumEntries as usize)
        };
        // One physical adapter can expose several "hardware" interfaces
        // (e.g. Wi-Fi Direct virtual ports). Group by PnP device and keep one.
        let mut by_dev: Vec<(String, NicRaw)> = Vec::new();
        for row in rows {
            let flags = row.InterfaceAndOperStatusFlags._bitfield;
            let hardware = flags & 0x01 != 0;
            let filter = flags & 0x02 != 0;
            if !hardware || filter || (row.Type != IF_TYPE_ETHERNET && row.Type != IF_TYPE_IEEE80211) {
                continue;
            }
            let guid = guid_string(&row.InterfaceGuid);
            let Some(pnp) = pnp_instance_id(&guid) else {
                warnings.push(format!("{guid}: skipped (no PnP device behind the interface)"));
                continue;
            };
            let upnp = pnp.to_ascii_uppercase();
            let pci_key = pci.iter().find(|(pid, _)| *pid == upnp).map(|(_, k)| k.clone());
            let mac = |b: &[u8; 32], len: u32| -> Option<[u8; 6]> {
                (len == 6).then(|| {
                    let mut m = [0u8; 6];
                    m.copy_from_slice(&b[..6]);
                    m
                })
            };
            let alias_len = row.Alias.iter().position(|&c| c == 0).unwrap_or(row.Alias.len());
            // A disconnected / radio-off adapter may report PhysicalAddressLength 0
            // while the burned-in address is still filled in.
            let perm_len = if row.PhysicalAddressLength == 0
                && row.PermanentPhysicalAddress[..6].iter().any(|&b| b != 0)
                && row.PermanentPhysicalAddress[6..].iter().all(|&b| b == 0)
            {
                6
            } else {
                row.PhysicalAddressLength
            };
            let cand = NicRaw {
                pci: pci_key,
                permanent_mac: mac(&row.PermanentPhysicalAddress, perm_len),
                current_mac: mac(&row.PhysicalAddress, row.PhysicalAddressLength),
                wireless: Some(row.Type == IF_TYPE_IEEE80211),
                os_name: String::from_utf16_lossy(&row.Alias[..alias_len]),
                source: "win:iphlpapi".into(),
            };
            match by_dev.iter_mut().find(|(p, _)| *p == upnp) {
                Some((_, cur)) => {
                    if rank(&cand) > rank(cur) {
                        warnings.push(format!("{pnp}: extra interface '{}' ignored", cur.os_name));
                        *cur = cand;
                    } else {
                        warnings.push(format!("{pnp}: extra interface '{}' ignored", cand.os_name));
                    }
                }
                None => by_dev.push((upnp, cand)),
            }
        }
        unsafe { FreeMibTable(table as *const _) };
        out.extend(by_dev.into_iter().map(|(_, n)| n));
        (out, method, warnings, None)
    }

    /// Prefer the interface carrying the burned-in (universally administered) address.
    fn rank(n: &NicRaw) -> u8 {
        match n.permanent_mac {
            Some(m) if m.iter().any(|&b| b != 0) && m[0] & 0x02 == 0 => 2,
            Some(m) if m.iter().any(|&b| b != 0) => 1,
            _ => 0,
        }
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
mod os {
    use super::*;
    pub fn read(_pci: &PciIndex) -> (Vec<NicRaw>, &'static str, Vec<String>, Option<String>) {
        (Vec::new(), "none", Vec::new(), Some("unsupported OS".into()))
    }
}
