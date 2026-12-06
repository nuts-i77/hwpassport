//! Phase U2: PCI, NVMe and ATA through UEFI protocols. Raw bytes only;
//! parsing is `hwpassport-core`, exactly as on Windows / Linux.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::time::Duration;
use hwpassport_core::model::{Component, SourceRecord, SourceStatus};
use hwpassport_core::pci::{self as core_pci, Bdf, PciRaw};
use hwpassport_core::storage as core_storage;
use uefi::boot::{self, OpenProtocolAttributes, OpenProtocolParams, ScopedProtocol, SearchType};
use uefi::proto::ata::pass_thru::AtaPassThru;
use uefi::proto::ata::AtaRequestBuilder;
use uefi::proto::nvme::pass_thru::NvmePassThru;
use uefi::proto::nvme::{NvmeQueueType, NvmeRequestBuilder};
use uefi::proto::pci::root_bridge::PciRootBridgeIo;
use uefi::proto::pci::PciIoAddress;
use uefi::proto::ProtocolPointer;
use uefi::Handle;

fn rec(name: &str, method: &str) -> SourceRecord {
    SourceRecord {
        name: name.into(),
        method: method.into(),
        status: SourceStatus::Ok,
        version: None,
        bytes: None,
        sha256: None,
        detail: None,
        warnings: vec![],
    }
}

/// Open a protocol without taking it away from its drivers (GET_PROTOCOL).
/// `open_protocol_exclusive` would disconnect e.g. the PCI bus driver from
/// a root bridge, so it must not be used for these.
fn get<P: ProtocolPointer + ?Sized>(h: Handle) -> uefi::Result<ScopedProtocol<P>> {
    // SAFETY: the protocol is only read while the application runs; no
    // driver is disconnected and nothing is uninstalled meanwhile.
    unsafe {
        boot::open_protocol::<P>(
            OpenProtocolParams { handle: h, agent: boot::image_handle(), controller: None },
            OpenProtocolAttributes::GetProtocol,
        )
    }
}

/// Like the UEFI shell's `connect -r`: firmware with "fast boot" may not
/// have started the NVMe / AHCI drivers before running an application.
/// Returns the number of handles that were connected.
pub fn connect_all() -> usize {
    let Ok(handles) = boot::locate_handle_buffer(SearchType::AllHandles) else { return 0 };
    handles.iter().filter(|h| boot::connect_controller(**h, &[], None, true).is_ok()).count()
}

// --------------------------------------------------------------------- PCI

pub const PCI_METHOD: &str =
    "EFI_PCI_ROOT_BRIDGE_IO_PROTOCOL: bus scan, raw configuration space (4 KiB incl. extended)";

fn read_config(rb: &mut ScopedProtocol<PciRootBridgeIo>, a: PciIoAddress) -> (Vec<u8>, bool) {
    let mut cfg = Vec::with_capacity(4096);
    for off in (0..256u32).step_by(4) {
        let v = rb.pci().read_one::<u32>(a.with_register(off as u8)).unwrap_or(0xFFFF_FFFF);
        cfg.extend_from_slice(&v.to_le_bytes());
    }
    // Extended space (PCIe, ECAM). A failing read means "not readable here",
    // which is different from "no extended capabilities".
    let mut ext_ok = true;
    for off in (256..4096u32).step_by(4) {
        match rb.pci().read_one::<u32>(a.with_extended_register(off)) {
            Ok(v) => cfg.extend_from_slice(&v.to_le_bytes()),
            Err(_) => {
                ext_ok = false;
                break;
            }
        }
    }
    if !ext_ok {
        cfg.truncate(256);
    }
    (cfg, ext_ok)
}

/// Subsystem IDs as Linux exposes them: type 0 header at 0x2C/0x2E; PCI
/// bridges from the Subsystem Vendor ID capability (0x0D); CardBus at 0x40.
fn subsystem(cfg: &[u8], header: u8) -> (Option<u16>, Option<u16>) {
    let w = |o: usize| cfg.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]));
    match header {
        0 => (w(0x2C), w(0x2E)),
        2 => (w(0x40), w(0x42)),
        _ => {
            let has_caps = cfg.get(0x06).is_some_and(|s| s & 0x10 != 0);
            let mut p = if has_caps { cfg.get(0x34).copied().unwrap_or(0) as usize & 0xFC } else { 0 };
            for _ in 0..48 {
                if p < 0x40 || p + 8 > 256 {
                    break;
                }
                if cfg[p] == 0x0D {
                    return (w(p + 4), w(p + 6));
                }
                p = cfg[p + 1] as usize & 0xFC;
            }
            (Some(0), Some(0))
        }
    }
}

/// A PCI function as needed by the NIC mapping: hops below the root bus,
/// location key (`pci[...]` id body) and class code.
pub struct PciFn {
    pub hops: Vec<(u8, u8)>,
    pub key: String,
    pub class: u32,
}

pub fn collect_pci() -> (Vec<Component>, SourceRecord, Vec<PciFn>) {
    let mut fns = Vec::new();
    let mut r = rec("pci", PCI_METHOD);
    let handles = match boot::find_handles::<PciRootBridgeIo>() {
        Ok(h) => h,
        Err(e) => {
            r.status = SourceStatus::Unsupported;
            r.detail = Some(format!("no PCI root bridge ({:?})", e.status()));
            return (Vec::new(), r, fns);
        }
    };
    let mut raws = Vec::new();
    for h in handles {
        let mut rb = match get::<PciRootBridgeIo>(h) {
            Ok(p) => p,
            Err(e) => {
                r.warnings.push(format!("open root bridge: {:?}", e.status()));
                continue;
            }
        };
        let seg = rb.segment_nr();
        if seg != 0 {
            r.warnings.push(format!("segment {seg}: recorded without segment number"));
        }
        let tree = match rb.enumerate() {
            Ok(t) => t,
            Err(e) => {
                r.warnings.push(format!("segment {seg}: enumeration failed ({:?})", e.status()));
                continue;
            }
        };
        for &a in tree.iter() {
            let (cfg, ext_ok) = read_config(&mut rb, a);
            let id = u32::from_le_bytes([cfg[0], cfg[1], cfg[2], cfg[3]]);
            if id == 0xFFFF_FFFF || id == 0 {
                continue;
            }
            // Topology path: walk the bridges up to the root bus.
            let mut hops = vec![(a.dev, a.fun)];
            let mut cur = a;
            let mut root_bus = a.bus;
            for _ in 0..32 {
                match tree.parent_for(cur) {
                    Some(p) => {
                        hops.push((p.dev, p.fun));
                        root_bus = p.bus;
                        cur = p;
                    }
                    None => break,
                }
            }
            hops.reverse();
            let class = u32::from(cfg[0x0B]) << 16 | u32::from(cfg[0x0A]) << 8 | u32::from(cfg[0x09]);
            let header = cfg[0x0E] & 0x7F;
            let (ssvid, ssid) = subsystem(&cfg, header);
            let (hdr, dsn) = if ext_ok { core_pci::parse_config(&cfg) } else { (Some(header), None) };
            raws.push(PciRaw {
                bdf: Bdf { bus: a.bus, device: a.dev, function: a.fun },
                vendor_id: u16::from_le_bytes([cfg[0], cfg[1]]),
                device_id: u16::from_le_bytes([cfg[2], cfg[3]]),
                subsystem_vendor_id: ssvid,
                subsystem_id: ssid,
                revision: Some(cfg[0x08]),
                class_code: Some(class),
                header_type: hdr,
                dsn,
                // VPD is not read in UEFI: unlike Linux (which keeps a quirk
                // list), there is no protection against devices that hang
                // the bus on VPD access.
                vpd: None,
                path: core_pci::format_path(root_bus, &hops),
                source: format!("uefi:pci {:02x}:{:02x}.{:x}", a.bus, a.dev, a.fun),
            });
            if !ext_ok {
                r.warnings.push(format!("{:02x}:{:02x}.{:x}: extended configuration space not readable", a.bus, a.dev, a.fun));
            }
            let raw = raws.last().unwrap();
            fns.push(PciFn { hops: hops.clone(), key: core_pci::location_key(raw), class });
        }
    }
    r.detail = Some(format!("{} functions", raws.len()));
    (core_pci::extract_all(raws), r, fns)
}

// ----------------------------------------------------------------- storage

pub const NVME_METHOD: &str = "EFI_NVM_EXPRESS_PASS_THRU_PROTOCOL (Admin Identify CNS=1)";
pub const ATA_METHOD: &str = "EFI_ATA_PASS_THRU_PROTOCOL (IDENTIFY DEVICE, PIO data-in)";

/// Same sanity rule as the Windows CSMI path.
fn ata_valid(id: &[u8]) -> bool {
    if id.len() < 512 || id.iter().all(|&b| b == 0) || id[1] & 0x80 != 0 {
        return false;
    }
    id[510] != 0xA5 || id.iter().fold(0u8, |s, &b| s.wrapping_add(b)) == 0
}

pub fn collect_storage() -> (Vec<Component>, Vec<SourceRecord>) {
    let mut comps: Vec<Component> = Vec::new();
    let mut nvme = rec("nvme", NVME_METHOD);
    let mut ata = rec("ata", ATA_METHOD);
    let (mut n_nvme, mut n_ata) = (0usize, 0usize);
    let push = |comps: &mut Vec<Component>, c: Component, w: &mut Vec<String>| {
        if comps.iter().any(|x| x.id == c.id) {
            w.push(format!("{}: reachable through more than one controller handle; duplicate ignored", c.id));
        } else {
            comps.push(c);
        }
    };

    for h in boot::find_handles::<NvmePassThru>().unwrap_or_default() {
        let Ok(pt) = get::<NvmePassThru>(h) else { continue };
        // Only physical controllers (a RAID driver also installs a logical one).
        if pt.mode().attributes.bits() & 0x1 == 0 {
            continue;
        }
        let req = match NvmeRequestBuilder::new(pt.io_align(), 0x06, NvmeQueueType::ADMIN)
            .with_timeout(Duration::from_secs(5))
            .with_cdw10(1)
            .with_transfer_buffer(4096)
        {
            Ok(b) => b.build(),
            Err(_) => continue,
        };
        match pt.controller().execute_command(req) {
            Ok(resp) => match resp.transfer_buffer() {
                Some(buf) if buf.len() >= 4096 => {
                    let c = core_storage::nvme_identify(&buf[..4096], n_nvme, "uefi:nvme");
                    n_nvme += 1;
                    push(&mut comps, c, &mut nvme.warnings);
                }
                _ => nvme.warnings.push("Identify returned no data".into()),
            },
            Err(e) => nvme.warnings.push(format!("Identify failed ({:?})", e.status())),
        }
    }

    for h in boot::find_handles::<AtaPassThru>().unwrap_or_default() {
        let Ok(pt) = get::<AtaPassThru>(h) else { continue };
        if pt.mode().attributes.bits() & 0x1 == 0 {
            continue;
        }
        let align = pt.io_align();
        for mut dev in pt.iter_devices() {
            let (port, pmp) = (dev.port(), dev.port_multiplier_port());
            let req = match AtaRequestBuilder::read_pio(align, 0xEC)
                .and_then(|b| b.with_timeout(Duration::from_secs(5)).with_device_head(0xE0).with_read_buffer(512))
            {
                Ok(b) => b.build(),
                Err(_) => continue,
            };
            match dev.execute_command(req) {
                Ok(resp) => match resp.read_buffer() {
                    Some(buf) if ata_valid(buf) => {
                        let c = core_storage::ata_identify(&buf[..512], n_ata, "uefi:ata");
                        n_ata += 1;
                        push(&mut comps, c, &mut ata.warnings);
                    }
                    // ATAPI (optical) devices reject IDENTIFY DEVICE.
                    _ => ata.warnings.push(format!("port {port}/{pmp:#x}: no ATA IDENTIFY data (ATAPI or empty)")),
                },
                Err(e) => ata.warnings.push(format!("port {port}/{pmp:#x}: IDENTIFY failed ({:?})", e.status())),
            }
        }
    }
    nvme.detail = Some(format!("{n_nvme} NVMe device(s)"));
    ata.detail = Some(format!("{n_ata} ATA/SATA device(s)"));
    comps.sort_by(|a, b| a.id.cmp(&b.id));
    (comps, vec![nvme, ata])
}

// --------------------------------------------------------------------- NIC

pub const NIC_METHOD: &str =
    "EFI_SIMPLE_NETWORK_PROTOCOL Mode.PermanentAddress, mapped to PCI through the device path";

/// PCI hops (device, function) of a handle's device path.
fn pci_hops(h: Handle) -> Option<Vec<(u8, u8)>> {
    use uefi::proto::device_path::{DevicePath, DeviceSubType, DeviceType};
    let dp = get::<DevicePath>(h).ok()?;
    let hops: Vec<(u8, u8)> = dp
        .node_iter()
        .filter(|n| n.device_type() == DeviceType::HARDWARE && n.sub_type() == DeviceSubType::HARDWARE_PCI)
        .filter_map(|n| n.data().get(..2).map(|d| (d[1], d[0]))) // PCI node: Function, Device
        .collect();
    (!hops.is_empty()).then_some(hops)
}

/// Every PCI network function (class 02xxxx) becomes a NIC component, keyed
/// like the PCI component. Its permanent MAC comes from the firmware's
/// network driver if there is one; otherwise it is recorded as unavailable
/// (many Wi-Fi cards, or "network stack" disabled in setup) instead of the
/// NIC being left out.
pub fn collect_nic(pci: &[PciFn]) -> (Vec<Component>, SourceRecord) {
    use hwpassport_core::nic::{self as core_nic, NicRaw};
    use uefi::proto::network::snp::SimpleNetwork;
    let mut r = rec("nic", NIC_METHOD);
    let mut raws: Vec<NicRaw> = Vec::new();
    let mac6 = |b: [u8; 32], n: u32| -> Option<[u8; 6]> {
        (n == 6).then(|| {
            let mut m = [0u8; 6];
            m.copy_from_slice(&b[..6]);
            m
        })
    };
    let mut snp: Vec<(Option<String>, Option<[u8; 6]>, Option<[u8; 6]>)> = Vec::new();
    for h in boot::find_handles::<SimpleNetwork>().unwrap_or_default() {
        let Ok(p) = get::<SimpleNetwork>(h) else { continue };
        let m = p.mode();
        let key = pci_hops(h).and_then(|hops| pci.iter().find(|f| f.hops == hops).map(|f| f.key.clone()));
        snp.push((key, mac6(m.permanent_address.octets(), m.hw_address_size), mac6(m.current_address.octets(), m.hw_address_size)));
    }
    let mut no_driver = 0;
    for f in pci.iter().filter(|f| f.class >> 16 == 0x02) {
        let found = snp.iter().find(|(k, _, _)| k.as_deref() == Some(f.key.as_str()));
        if found.is_none() {
            no_driver += 1;
        }
        raws.push(NicRaw {
            pci: Some(f.key.clone()),
            permanent_mac: found.and_then(|x| x.1),
            current_mac: found.and_then(|x| x.2),
            wireless: Some(f.class >> 8 == 0x0280),
            os_name: String::new(),
            source: if found.is_some() { "uefi:snp".into() } else { "uefi:snp (no UEFI network driver for this function)".into() },
        });
    }
    // Network adapters that are not PCI functions (e.g. USB).
    for (k, perm, cur) in snp.iter().filter(|(k, _, _)| k.is_none()) {
        let _ = k;
        if raws.iter().any(|x| x.permanent_mac.is_some() && x.permanent_mac == *perm) {
            continue;
        }
        raws.push(NicRaw { pci: None, permanent_mac: *perm, current_mac: *cur, wireless: None, os_name: String::new(), source: "uefi:snp".into() });
    }
    if no_driver > 0 {
        r.warnings.push(format!(
            "{no_driver} PCI network function(s) without a UEFI network driver: permanent MAC recorded as unavailable (enable the UEFI network stack in firmware setup to read it)"
        ));
    }
    r.detail = Some(format!("{} adapter(s), {} with a UEFI network driver", raws.len(), raws.len() - no_driver));
    let mut comps: Vec<Component> = raws.iter().map(core_nic::extract).collect();
    comps.sort_by(|a, b| a.id.cmp(&b.id));
    (comps, r)
}
