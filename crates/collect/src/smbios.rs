//! Raw SMBIOS acquisition. Only bytes are read here; interpretation is done
//! by `hwpassport_core::smbios`.

use crate::SourceError;
use hwpassport_core::model::SourceStatus;
use hwpassport_core::smbios::SmbiosVersion;
use std::path::Path;

pub struct RawSmbios {
    pub version: SmbiosVersion,
    pub table: Vec<u8>,
    pub method: String,
}

#[cfg(windows)]
mod os {
    use super::*;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemFirmwareTable(
            provider: u32,
            table_id: u32,
            buffer: *mut u8,
            size: u32,
        ) -> u32;
        fn GetLastError() -> u32;
    }

    const RSMB: u32 = u32::from_be_bytes(*b"RSMB");
    pub const METHOD: &str = "GetSystemFirmwareTable('RSMB')";

    pub fn read() -> Result<RawSmbios, SourceError> {
        // SAFETY: a null buffer with size 0 only queries the required size.
        let need = unsafe { GetSystemFirmwareTable(RSMB, 0, std::ptr::null_mut(), 0) };
        if need == 0 {
            let e = unsafe { GetLastError() };
            return Err(SourceError::new(SourceStatus::Failed, format!("{METHOD} failed (Win32 error {e})")));
        }
        let mut buf = vec![0u8; need as usize];
        // SAFETY: buf has exactly `need` writable bytes.
        let got = unsafe { GetSystemFirmwareTable(RSMB, 0, buf.as_mut_ptr(), need) };
        if got == 0 || got > need {
            let e = unsafe { GetLastError() };
            return Err(SourceError::new(SourceStatus::Failed, format!("{METHOD} failed (Win32 error {e})")));
        }
        buf.truncate(got as usize);
        // struct RawSMBIOSData { u8 Used20CallingMethod, SMBIOSMajorVersion,
        //   SMBIOSMinorVersion, DmiRevision; u32 Length; u8 SMBIOSTableData[]; }
        if buf.len() < 8 {
            return Err(SourceError::new(SourceStatus::Failed, "RawSMBIOSData header truncated".into()));
        }
        let len = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]) as usize;
        let end = (8 + len).min(buf.len());
        Ok(RawSmbios {
            version: SmbiosVersion::new(buf[1], buf[2], buf[3]),
            table: buf[8..end].to_vec(),
            method: METHOD.into(),
        })
    }
}

#[cfg(target_os = "linux")]
mod os {
    use super::*;
    use std::io::ErrorKind;

    const ENTRY: &str = "/sys/firmware/dmi/tables/smbios_entry_point";
    const DMI: &str = "/sys/firmware/dmi/tables/DMI";
    pub const METHOD: &str = "/sys/firmware/dmi/tables/{smbios_entry_point,DMI}";

    fn io_err(path: &str, e: std::io::Error) -> SourceError {
        match e.kind() {
            ErrorKind::PermissionDenied => SourceError::new(
                SourceStatus::AccessDenied,
                format!("{path}: permission denied (run as root)"),
            ),
            ErrorKind::NotFound => SourceError::new(
                SourceStatus::Unsupported,
                format!("{path}: not found (kernel without DMI sysfs, or no SMBIOS)"),
            ),
            _ => SourceError::new(SourceStatus::Failed, format!("{path}: {e}")),
        }
    }

    /// Parse the entry point structure to obtain the SMBIOS version.
    pub fn parse_entry_point(ep: &[u8]) -> Option<SmbiosVersion> {
        if ep.len() >= 10 && &ep[0..5] == b"_SM3_" {
            Some(SmbiosVersion::new(ep[7], ep[8], ep[9]))
        } else if ep.len() >= 8 && &ep[0..4] == b"_SM_" {
            Some(SmbiosVersion::new(ep[6], ep[7], 0))
        } else if ep.len() >= 15 && &ep[0..5] == b"_DMI_" {
            Some(SmbiosVersion::new(ep[14] >> 4, ep[14] & 0x0F, 0))
        } else {
            None
        }
    }

    pub fn read() -> Result<RawSmbios, SourceError> {
        let ep = std::fs::read(ENTRY).map_err(|e| io_err(ENTRY, e))?;
        let version = parse_entry_point(&ep).ok_or_else(|| {
            SourceError::new(SourceStatus::Failed, format!("{ENTRY}: unknown entry point anchor"))
        })?;
        let table = std::fs::read(DMI).map_err(|e| io_err(DMI, e))?;
        Ok(RawSmbios { version, table, method: METHOD.into() })
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
mod os {
    use super::*;
    pub const METHOD: &str = "none";
    pub fn read() -> Result<RawSmbios, SourceError> {
        Err(SourceError::new(SourceStatus::Unsupported, "raw SMBIOS acquisition not supported on this OS".into()))
    }
}

pub use os::METHOD;

/// Read the raw SMBIOS table from the running OS.
pub fn read() -> Result<RawSmbios, SourceError> {
    os::read()
}

// ---------------------------------------------------------------------------
// Dump files: capture the raw table on one machine / OS, analyze anywhere.
// Layout: b"HWPSMB01" | major | minor | docrev | 0 | u32 LE length | table
// ---------------------------------------------------------------------------

const MAGIC: &[u8; 8] = b"HWPSMB01";

pub fn write_dump(raw: &RawSmbios, path: &Path) -> std::io::Result<()> {
    let mut v = Vec::with_capacity(16 + raw.table.len());
    v.extend_from_slice(MAGIC);
    v.extend_from_slice(&[raw.version.major, raw.version.minor, raw.version.docrev, 0]);
    v.extend_from_slice(&(raw.table.len() as u32).to_le_bytes());
    v.extend_from_slice(&raw.table);
    std::fs::write(path, v)
}

pub fn read_dump(path: &Path) -> Result<RawSmbios, SourceError> {
    let d = std::fs::read(path)
        .map_err(|e| SourceError::new(SourceStatus::Failed, format!("{}: {e}", path.display())))?;
    if d.len() < 16 || &d[0..8] != MAGIC {
        return Err(SourceError::new(
            SourceStatus::Failed,
            format!("{}: not a hwpassport SMBIOS dump", path.display()),
        ));
    }
    let len = u32::from_le_bytes([d[12], d[13], d[14], d[15]]) as usize;
    let end = (16 + len).min(d.len());
    Ok(RawSmbios {
        version: SmbiosVersion::new(d[8], d[9], d[10]),
        table: d[16..end].to_vec(),
        method: format!("dump file {}", path.display()),
    })
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    #[test]
    fn entry_points() {
        let mut sm3 = [0u8; 24];
        sm3[..5].copy_from_slice(b"_SM3_");
        sm3[7] = 3;
        sm3[8] = 6;
        let v = super::os::parse_entry_point(&sm3).unwrap();
        assert_eq!((v.major, v.minor), (3, 6));
    }
}
