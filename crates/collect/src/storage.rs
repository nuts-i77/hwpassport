//! Storage Identify data acquisition (NVMe Identify Controller, ATA IDENTIFY DEVICE).
//!
//! Only the raw Identify bytes are read here; parsing is in
//! `hwpassport_core::storage`. Both OSes return the device's own data, so the
//! normalized result is comparable.

use hwpassport_core::model::{Component, SourceRecord, SourceStatus};
use hwpassport_core::storage as core_storage;

pub enum Identify {
    Nvme(Vec<u8>),
    Ata(Vec<u8>),
}

pub struct Device {
    /// OS device path (`\\.\PhysicalDrive0`, `/dev/nvme0`, `/dev/sda`).
    pub path: String,
    pub data: Identify,
    /// Short source tag when the data came through a non-default path
    /// (e.g. Intel RST passthrough); `None` = the OS default method.
    pub via: Option<&'static str>,
}

pub struct ReadResult {
    pub devices: Vec<Device>,
    pub warnings: Vec<String>,
    pub denied: bool,
}

pub fn collect() -> (Vec<Component>, Vec<SourceRecord>) {
    let r = os::read();
    let mut comps = Vec::new();
    let (mut n_nvme, mut n_ata) = (0usize, 0usize);
    let mut warnings = r.warnings.clone();
    for d in &r.devices {
        let c = match &d.data {
            Identify::Nvme(b) => core_storage::nvme_identify(b, n_nvme, d.via.unwrap_or(os::NVME_METHOD_SHORT)),
            Identify::Ata(b) => core_storage::ata_identify(b, n_ata, d.via.unwrap_or(os::ATA_METHOD_SHORT)),
        };
        // The same disk can be reachable through two paths (e.g. a SATA
        // port seen both as a PhysicalDrive and through CSMI): keep the first.
        if comps.iter().any(|x: &Component| x.id == c.id && !c.id.contains('#')) {
            warnings.push(format!("{}: {} already collected through another path; duplicate ignored", d.path, c.id));
            continue;
        }
        match &d.data {
            Identify::Nvme(_) => n_nvme += 1,
            Identify::Ata(_) => n_ata += 1,
        }
        comps.push(c);
    }
    comps.sort_by(|a, b| a.id.cmp(&b.id));
    let status = |n: usize| {
        if n > 0 {
            SourceStatus::Ok
        } else if r.denied {
            SourceStatus::AccessDenied
        } else {
            SourceStatus::Ok
        }
    };
    let rec = |name: &str, method: &str, n: usize, kind: &str| SourceRecord {
        name: name.into(),
        method: method.into(),
        status: status(n),
        version: None,
        bytes: None,
        sha256: None,
        detail: Some(if n == 0 && r.denied {
            "access denied (run as Administrator / root)".into()
        } else {
            format!("{n} {kind} device(s)")
        }),
        warnings: warnings.clone(),
    };
    let recs = vec![
        rec("nvme", os::NVME_METHOD, n_nvme, "NVMe"),
        SourceRecord { warnings: vec![], ..rec("ata", os::ATA_METHOD, n_ata, "ATA/SATA") },
    ];
    (comps, recs)
}

// ---------------------------------------------------------------- Windows

#[cfg(windows)]
mod os {
    use super::*;
    use crate::win::wide;
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING};
    use windows_sys::Win32::System::IO::DeviceIoControl;

    pub const NVME_METHOD: &str = "IOCTL_STORAGE_QUERY_PROPERTY (StorageAdapterProtocolSpecificProperty, NVMe Identify CNS=1)";
    pub const ATA_METHOD: &str =
        "IOCTL_STORAGE_QUERY_PROPERTY (StorageDeviceProtocolSpecificProperty, ATA IDENTIFY); Intel RST RAID: CSMI STP passthrough (ATA IDENTIFY)";
    pub const NVME_METHOD_SHORT: &str = "win:nvme";
    pub const ATA_METHOD_SHORT: &str = "win:ata";

    const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002D_1400;
    const STORAGE_DEVICE_PROPERTY: u32 = 0;
    const STORAGE_ADAPTER_PROTOCOL_SPECIFIC_PROPERTY: u32 = 49;
    const STORAGE_DEVICE_PROTOCOL_SPECIFIC_PROPERTY: u32 = 50;
    const PROTOCOL_TYPE_ATA: u32 = 2;
    const PROTOCOL_TYPE_NVME: u32 = 3;
    const DATA_TYPE_IDENTIFY: u32 = 1;
    const BUS_ATA: u32 = 3;
    const BUS_SATA: u32 = 11;
    const BUS_NVME: u32 = 17;
    const SPSD_LEN: usize = 40; // sizeof(STORAGE_PROTOCOL_SPECIFIC_DATA)

    struct Handle(isize);
    impl Drop for Handle {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0 as _) };
        }
    }

    fn ioctl(h: &Handle, input: &[u8], out: &mut [u8]) -> Result<usize, u32> {
        ioctl_code(h, IOCTL_STORAGE_QUERY_PROPERTY, input, out)
    }

    fn ioctl_code(h: &Handle, code: u32, input: &[u8], out: &mut [u8]) -> Result<usize, u32> {
        let mut ret: u32 = 0;
        let ok = unsafe {
            DeviceIoControl(
                h.0 as _,
                code,
                input.as_ptr() as *const _,
                input.len() as u32,
                out.as_mut_ptr() as *mut _,
                out.len() as u32,
                &mut ret,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            Err(unsafe { GetLastError() })
        } else {
            Ok(ret as usize)
        }
    }

    fn put(buf: &mut [u8], off: usize, v: u32) {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn get(buf: &[u8], off: usize) -> u32 {
        u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
    }

    fn bus_type(h: &Handle) -> Result<u32, u32> {
        let mut q = [0u8; 12];
        put(&mut q, 0, STORAGE_DEVICE_PROPERTY); // PropertyId, QueryType=0 (standard)
        let mut out = [0u8; 1024];
        ioctl(h, &q, &mut out)?;
        Ok(get(&out, 28)) // STORAGE_DEVICE_DESCRIPTOR.BusType
    }

    /// Protocol-specific Identify query; returns the raw data block.
    fn identify(h: &Handle, property: u32, protocol: u32, request: u32, len: usize) -> Result<Vec<u8>, u32> {
        // STORAGE_PROPERTY_QUERY { PropertyId, QueryType, AdditionalParameters = STORAGE_PROTOCOL_SPECIFIC_DATA }
        let mut buf = vec![0u8; 8 + SPSD_LEN + len];
        put(&mut buf, 0, property);
        put(&mut buf, 4, 0);
        let s = 8;
        put(&mut buf, s, protocol); // ProtocolType
        put(&mut buf, s + 4, DATA_TYPE_IDENTIFY); // DataType
        put(&mut buf, s + 8, request); // ProtocolDataRequestValue
        put(&mut buf, s + 12, 0); // ProtocolDataRequestSubValue
        put(&mut buf, s + 16, SPSD_LEN as u32); // ProtocolDataOffset
        put(&mut buf, s + 20, len as u32); // ProtocolDataLength
        let input = buf.clone();
        ioctl(h, &input, &mut buf)?;
        // Output: STORAGE_PROTOCOL_DATA_DESCRIPTOR { Version, Size, ProtocolSpecificData }
        let off = get(&buf, 8 + 16) as usize;
        let dlen = get(&buf, 8 + 20) as usize;
        let start = 8 + off;
        if dlen < len.min(512) || start + dlen > buf.len() {
            return Err(0xFFFF_FFFF);
        }
        Ok(buf[start..start + dlen].to_vec())
    }

    fn open(path: &str) -> Result<Handle, u32> {
        let w = wide(path);
        let h = unsafe {
            CreateFileW(
                w.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE {
            Err(unsafe { GetLastError() })
        } else {
            Ok(Handle(h as isize))
        }
    }

    // ------------------------------------------------ Intel RST (RAID mode)
    //
    // In RAID mode the Intel RST driver (iaStorAC / iaStorAVC) presents
    // every disk as BusTypeRAID and does not implement the protocol-specific
    // Identify queries. SATA disks are read through CSMI on the controller's
    // SCSI port (\.ScsiN:): GET_PHY_INFO + STP_PASSTHRU with ATA IDENTIFY
    // (layouts as in smartmontools / CrystalDiskInfo). Linux sees the same
    // disks through ahci, so the result stays comparable across OSes.
    //
    // NVMe SSDs remapped behind RST are deliberately NOT read: Intel's
    // vendor passthrough ("IntelNvm") exists on Windows only, and Linux
    // cannot reach a remapped NVMe device at all, so the value could never
    // be cross-checked (design rule: only data obtainable on every OS).

    const IOCTL_SCSI_GET_ADDRESS: u32 = 0x0004_1018;
    const IOCTL_SCSI_MINIPORT: u32 = 0x0004_D008;
    const BUS_RAID: u32 = 8;
    const SRB_HDR: usize = 28; // SRB_IO_CONTROL
    const CSMI_GET_PHY_INFO: u32 = 20;
    const CSMI_STP_PASSTHRU: u32 = 25;
    const CSMI_PHY_INFO_LEN: usize = 2080;
    const CSMI_STP_DATA_OFF: usize = 164; // header 28 + parameters 44 + status 92
    pub const CSMI_ATA_SHORT: &str = "win:rst-csmi";

    fn srb_header(buf: &mut [u8], signature: &[u8; 8], timeout: u32, code: u32) {
        let total = buf.len();
        put(buf, 0, SRB_HDR as u32);
        buf[4..12].copy_from_slice(signature);
        put(buf, 12, timeout);
        put(buf, 16, code);
        put(buf, 20, 0);
        put(buf, 24, (total - SRB_HDR) as u32);
    }

    /// SCSI address of a disk: (port, path, target, lun).
    fn scsi_address(h: &Handle) -> Result<(u8, u8, u8, u8), u32> {
        let mut out = [0u8; 8];
        ioctl_code(h, IOCTL_SCSI_GET_ADDRESS, &[], &mut out)?;
        Ok((out[4], out[5], out[6], out[7]))
    }

    /// ATA IDENTIFY DEVICE sanity check (word 0 bit 15 = 0 for ATA devices,
    /// integrity word 255 when signed with A5h).
    /// IOCTL_ATA_PASS_THROUGH with IDENTIFY DEVICE (ECh). ATA_PASS_THROUGH_EX
    /// on x64: Length@0 AtaFlags@2 PathId@4 TargetId@5 Lun@6
    /// DataTransferLength@8 TimeOutValue@12 DataBufferOffset@24 (u64)
    /// PreviousTaskFile@32 CurrentTaskFile@40; size 48, data follows.
    fn ata_pass_through_identify(h: &Handle) -> Result<Vec<u8>, u32> {
        const IOCTL_ATA_PASS_THROUGH: u32 = 0x0004_D02C;
        const HDR: usize = 48;
        let mut buf = vec![0u8; HDR + 512];
        buf[0..2].copy_from_slice(&(HDR as u16).to_le_bytes());
        buf[2..4].copy_from_slice(&(0x01u16 | 0x02).to_le_bytes()); // DRDY_REQUIRED | DATA_IN
        put(&mut buf, 8, 512);
        put(&mut buf, 12, 10); // seconds
        buf[24..32].copy_from_slice(&(HDR as u64).to_le_bytes());
        buf[40 + 6] = 0xEC; // CurrentTaskFile: command register
        let input = buf.clone();
        ioctl_code(h, IOCTL_ATA_PASS_THROUGH, &input, &mut buf)?;
        let id = buf[HDR..HDR + 512].to_vec();
        if !ata_identify_valid(&id) {
            return Err(0xFFFF_FFFE);
        }
        Ok(id)
    }

    fn ata_identify_valid(id: &[u8]) -> bool {
        if id.len() < 512 || id.iter().all(|&b| b == 0) || id[1] & 0x80 != 0 {
            return false;
        }
        if id[510] == 0xA5 {
            return id.iter().fold(0u8, |s, &b| s.wrapping_add(b)) == 0;
        }
        true
    }

    /// Enumerate SATA devices behind a CSMI-capable controller (Intel RST
    /// in RAID mode) and IDENTIFY each one.
    fn csmi_scan(port: u32, r: &mut ReadResult) -> bool {
        let dev = format!("\\\\.\\Scsi{port}:");
        let Ok(h) = open(&dev) else { return false };
        let mut buf = vec![0u8; CSMI_PHY_INFO_LEN];
        srb_header(&mut buf, b"CSMISAS\0", 60, CSMI_GET_PHY_INFO);
        let input = buf.clone();
        if ioctl_code(&h, IOCTL_SCSI_MINIPORT, &input, &mut buf).is_err() || get(&buf, 20) != 0 {
            return false; // not a CSMI controller
        }
        let n = (buf[28] as usize).min(32);
        for i in 0..n {
            let e = 32 + 64 * i;
            let ent = &buf[e..e + 64];
            let attached = &ent[36..64];
            // attached device type (0 = none) and target protocol SATA (0x01) / STP (0x04)
            if attached[0] == 0 || attached[3] & 0x05 == 0 {
                continue;
            }
            let mut p = vec![0u8; CSMI_STP_DATA_OFF + 512];
            srb_header(&mut p, b"CSMISAS\0", 60, CSMI_STP_PASSTHRU);
            let q = 28;
            p[q] = ent[20]; // bPhyIdentifier (Identify)
            p[q + 1] = ent[28]; // bPortIdentifier
            p[q + 2] = 0; // negotiated link rate
            p[q + 4..q + 12].copy_from_slice(&attached[12..20]); // destination SAS address
            p[q + 16] = 0x27; // FIS type: register host-to-device
            p[q + 17] = 0x80; // C bit (command)
            p[q + 18] = 0xEC; // IDENTIFY DEVICE
            put(&mut p, q + 36, 0x10 | 0x01); // uFlags: PIO | READ
            put(&mut p, q + 40, 512); // uDataLength
            let input = p.clone();
            let path = format!("{dev} phy {}", ent[20]);
            match ioctl_code(&h, IOCTL_SCSI_MINIPORT, &input, &mut p) {
                Ok(_) if get(&p, 20) == 0 && ata_identify_valid(&p[CSMI_STP_DATA_OFF..]) => {
                    r.devices.push(Device { path, data: Identify::Ata(p[CSMI_STP_DATA_OFF..].to_vec()), via: Some(CSMI_ATA_SHORT) })
                }
                Ok(_) => r.warnings.push(format!("{path}: CSMI IDENTIFY returned code {:#x} / invalid data", get(&p, 20))),
                Err(e) => r.warnings.push(format!("{path}: CSMI STP passthrough failed (error {e})")),
            }
        }
        true
    }

    pub fn read() -> ReadResult {
        let mut r = ReadResult { devices: vec![], warnings: vec![], denied: false };
        let mut raid_ports: Vec<u8> = Vec::new();
        for n in 0..32 {
            let path = format!("\\\\.\\PhysicalDrive{n}");
            let h = match open(&path) {
                Ok(h) => h,
                Err(5) => {
                    r.denied = true;
                    r.warnings.push(format!("{path}: access denied"));
                    continue;
                }
                Err(_) => continue,
            };
            let bus = match bus_type(&h) {
                Ok(b) => b,
                Err(e) => {
                    r.warnings.push(format!("{path}: StorageDeviceProperty failed (error {e})"));
                    continue;
                }
            };
            let res = match bus {
                BUS_NVME => identify(&h, STORAGE_ADAPTER_PROTOCOL_SPECIFIC_PROPERTY, PROTOCOL_TYPE_NVME, 1, 4096)
                    .map(Identify::Nvme),
                BUS_SATA | BUS_ATA => {
                    // Some storahci configurations reject the protocol-specific
                    // ATA query (ERROR_INVALID_FUNCTION); fall back to ATA
                    // pass-through IDENTIFY DEVICE (as PACCOR does).
                    identify(&h, STORAGE_DEVICE_PROTOCOL_SPECIFIC_PROPERTY, PROTOCOL_TYPE_ATA, 0, 512)
                        .or_else(|e1| ata_pass_through_identify(&h).map_err(|e2| {
                            r.warnings.push(format!("{path}: ATA protocol query failed (error {e1:#x}) and ATA pass-through failed (error {e2:#x})"));
                            e2
                        }))
                        .map(Identify::Ata)
                }
                BUS_RAID => {
                    // Intel RST: SATA members are read through CSMI below (a
                    // RAID volume's PhysicalDrive is the volume, not a device).
                    let addr = match scsi_address(&h) {
                        Ok(a) => a,
                        Err(e) => {
                            r.warnings.push(format!("{path}: RAID bus, IOCTL_SCSI_GET_ADDRESS failed (error {e})"));
                            continue;
                        }
                    };
                    if !raid_ports.contains(&addr.0) {
                        raid_ports.push(addr.0);
                    }
                    r.warnings.push(format!(
                        "{path}: RAID bus (port {} target {}): SATA disks behind it are read through CSMI; an RST-remapped NVMe SSD is not collected (not reachable from Linux)",
                        addr.0, addr.2
                    ));
                    continue;
                }
                other => {
                    r.warnings.push(format!("{path}: bus type {other} not handled (USB/SCSI ...)"));
                    continue;
                }
            };
            match res {
                Ok(data) => r.devices.push(Device { path, data, via: None }),
                Err(e) => r.warnings.push(format!("{path}: Identify query failed (error {e:#x})")),
            }
        }
        for port in raid_ports {
            if !csmi_scan(u32::from(port), &mut r) {
                r.warnings.push(format!("\\\\.\\Scsi{port}: CSMI not supported by the RAID driver; SATA disks behind it not read"));
            }
        }
        r
    }
}

// ---------------------------------------------------------------- Linux

#[cfg(target_os = "linux")]
mod os {
    use super::*;
    use std::fs;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;

    pub const NVME_METHOD: &str = "NVME_IOCTL_ADMIN_CMD (Identify CNS=1) on /dev/nvmeN";
    pub const ATA_METHOD: &str = "SG_IO ATA PASS-THROUGH(16) IDENTIFY DEVICE on /dev/sdX (libata)";
    pub const NVME_METHOD_SHORT: &str = "linux:nvme";
    pub const ATA_METHOD_SHORT: &str = "linux:ata";

    #[repr(C)]
    struct NvmeAdminCmd {
        opcode: u8,
        flags: u8,
        rsvd1: u16,
        nsid: u32,
        cdw2: u32,
        cdw3: u32,
        metadata: u64,
        addr: u64,
        metadata_len: u32,
        data_len: u32,
        cdw10: u32,
        cdw11: u32,
        cdw12: u32,
        cdw13: u32,
        cdw14: u32,
        cdw15: u32,
        timeout_ms: u32,
        result: u32,
    }
    const NVME_IOCTL_ADMIN_CMD: u64 = 0xC048_4E41; // _IOWR('N', 0x41, 72 bytes)

    #[repr(C)]
    struct SgIoHdr {
        interface_id: i32,
        dxfer_direction: i32,
        cmd_len: u8,
        mx_sb_len: u8,
        iovec_count: u16,
        dxfer_len: u32,
        dxferp: *mut u8,
        cmdp: *const u8,
        sbp: *mut u8,
        timeout: u32,
        flags: u32,
        pack_id: i32,
        usr_ptr: *mut u8,
        status: u8,
        masked_status: u8,
        msg_status: u8,
        sb_len_wr: u8,
        host_status: u16,
        driver_status: u16,
        resid: i32,
        duration: u32,
        info: u32,
    }
    const SG_IO: u64 = 0x2285;
    const SG_DXFER_FROM_DEV: i32 = -3;

    fn open(path: &str) -> std::io::Result<fs::File> {
        fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(path)
    }

    fn nvme_identify(path: &str) -> std::io::Result<Vec<u8>> {
        let f = open(path)?;
        let mut buf = vec![0u8; 4096];
        let mut cmd = NvmeAdminCmd {
            opcode: 0x06,
            flags: 0,
            rsvd1: 0,
            nsid: 0,
            cdw2: 0,
            cdw3: 0,
            metadata: 0,
            addr: buf.as_mut_ptr() as u64,
            metadata_len: 0,
            data_len: 4096,
            cdw10: 1,
            cdw11: 0,
            cdw12: 0,
            cdw13: 0,
            cdw14: 0,
            cdw15: 0,
            timeout_ms: 5000,
            result: 0,
        };
        let r = unsafe { libc::ioctl(f.as_raw_fd(), NVME_IOCTL_ADMIN_CMD as _, &mut cmd) };
        if r != 0 {
            return Err(if r < 0 { std::io::Error::last_os_error() } else { std::io::Error::other(format!("NVMe status {r:#x}")) });
        }
        Ok(buf)
    }

    fn ata_identify(path: &str) -> std::io::Result<Vec<u8>> {
        let f = open(path)?;
        let mut buf = vec![0u8; 512];
        let mut sense = [0u8; 32];
        // ATA PASS-THROUGH (16): PIO Data-In, T_DIR=from device, BYT_BLOK=1, T_LENGTH=sector count
        let cdb: [u8; 16] = [0x85, 4 << 1, 0x0E, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0xEC, 0];
        let mut hdr = SgIoHdr {
            interface_id: b'S' as i32,
            dxfer_direction: SG_DXFER_FROM_DEV,
            cmd_len: 16,
            mx_sb_len: sense.len() as u8,
            iovec_count: 0,
            dxfer_len: 512,
            dxferp: buf.as_mut_ptr(),
            cmdp: cdb.as_ptr(),
            sbp: sense.as_mut_ptr(),
            timeout: 5000,
            flags: 0,
            pack_id: 0,
            usr_ptr: std::ptr::null_mut(),
            status: 0,
            masked_status: 0,
            msg_status: 0,
            sb_len_wr: 0,
            host_status: 0,
            driver_status: 0,
            resid: 0,
            duration: 0,
            info: 0,
        };
        let r = unsafe { libc::ioctl(f.as_raw_fd(), SG_IO as _, &mut hdr) };
        if r < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // With CK_COND=0 a successful command returns no sense; tolerate the
        // "ATA pass-through information available" recovered-error sense.
        let ok_sense = hdr.sb_len_wr == 0 || (sense[1] & 0x0F) == 0x01 || (sense[2] & 0x0F) == 0x01;
        if hdr.status != 0 && !ok_sense || hdr.host_status != 0 || buf.iter().all(|&b| b == 0) {
            return Err(std::io::Error::other(format!(
                "SG_IO status {:#x} host {:#x} driver {:#x}",
                hdr.status, hdr.host_status, hdr.driver_status
            )));
        }
        Ok(buf)
    }

    fn note(r: &mut ReadResult, path: &str, e: std::io::Error) {
        if e.kind() == std::io::ErrorKind::PermissionDenied {
            r.denied = true;
        }
        r.warnings.push(format!("{path}: {e}"));
    }

    pub fn read() -> ReadResult {
        let mut r = ReadResult { devices: vec![], warnings: vec![], denied: false };
        // NVMe controllers
        if let Ok(es) = fs::read_dir("/sys/class/nvme") {
            let mut names: Vec<String> = es.flatten().map(|e| e.file_name().to_string_lossy().to_string()).collect();
            names.sort();
            for n in names {
                let path = format!("/dev/{n}");
                match nvme_identify(&path) {
                    Ok(b) => r.devices.push(Device { path, data: Identify::Nvme(b), via: None }),
                    Err(e) => note(&mut r, &path, e),
                }
            }
        }
        // libata disks (SCSI vendor field "ATA")
        if let Ok(es) = fs::read_dir("/sys/block") {
            let mut names: Vec<String> = es
                .flatten()
                .map(|e| e.file_name().to_string_lossy().to_string())
                .filter(|n| n.starts_with("sd"))
                .collect();
            names.sort();
            for n in names {
                let vendor = fs::read_to_string(format!("/sys/block/{n}/device/vendor")).unwrap_or_default();
                if vendor.trim() != "ATA" {
                    continue;
                }
                let path = format!("/dev/{n}");
                match ata_identify(&path) {
                    Ok(b) => r.devices.push(Device { path, data: Identify::Ata(b), via: None }),
                    Err(e) => note(&mut r, &path, e),
                }
            }
        }
        r
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
mod os {
    use super::*;
    pub const NVME_METHOD: &str = "none";
    pub const ATA_METHOD: &str = "none";
    pub const NVME_METHOD_SHORT: &str = "none";
    pub const ATA_METHOD_SHORT: &str = "none";
    pub fn read() -> ReadResult {
        ReadResult { devices: vec![], warnings: vec!["unsupported OS".into()], denied: false }
    }
}
