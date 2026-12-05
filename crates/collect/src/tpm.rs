//! TPM 2.0 transport. Only moves bytes; commands and parsing live in
//! `hwpassport_core::tpm`, so every OS issues exactly the same commands.

use crate::SourceError;
use hwpassport_core::model::{Component, SourceRecord, SourceStatus};
use hwpassport_core::tpm as core_tpm;

pub fn collect() -> (Vec<Component>, SourceRecord) {
    let mut rec = SourceRecord {
        name: "tpm".into(),
        method: os::METHOD.into(),
        status: SourceStatus::Ok,
        version: None,
        bytes: None,
        sha256: None,
        detail: None,
        warnings: vec![],
    };
    let mut dev = match os::Device::open() {
        Ok(d) => d,
        Err(e) => {
            rec.status = e.status;
            rec.detail = Some(e.message);
            return (Vec::new(), rec);
        }
    };
    let mut t = |cmd: &[u8]| dev.submit(cmd);
    let data = core_tpm::probe(&mut t);
    if let Err(e) = &data.properties {
        rec.warnings.push(format!("GetCapability: {e}"));
    }
    for s in &data.slots {
        if let core_tpm::Probe::Error(e) = &s.public {
            rec.warnings.push(format!("EK {} ({:#010x}): {e}", s.label, s.handle));
        }
        if let core_tpm::Probe::Error(e) = &s.cert {
            rec.warnings.push(format!("EK cert {} ({:#010x}): {e}", s.label, s.cert_index));
        }
    }
    rec.version = Some("2.0".into());
    rec.detail = Some(core_tpm::summary(&data));
    (core_tpm::extract(&data, os::SOURCE), rec)
}

const MAX_RESPONSE: usize = 4096;

#[cfg(target_os = "linux")]
mod os {
    use super::*;
    use std::fs::{File, OpenOptions};
    use std::io::{ErrorKind, Read, Write};

    pub const METHOD: &str = "/dev/tpmrm0 (raw TPM2 commands: GetCapability, ReadPublic, NV_ReadPublic, NV_Read)";
    pub const SOURCE: &str = "tpmrm0";

    pub struct Device(File);

    impl Device {
        pub fn open() -> Result<Self, SourceError> {
            let mut last = None;
            for p in ["/dev/tpmrm0", "/dev/tpm0"] {
                match OpenOptions::new().read(true).write(true).open(p) {
                    Ok(f) => return Ok(Device(f)),
                    Err(e) => last = Some((p, e)),
                }
            }
            let (p, e) = last.unwrap();
            let status = match e.kind() {
                ErrorKind::NotFound => SourceStatus::Unsupported,
                ErrorKind::PermissionDenied => SourceStatus::AccessDenied,
                _ => SourceStatus::Failed,
            };
            Err(SourceError::new(status, format!("{p}: {e}")))
        }

        pub fn submit(&mut self, cmd: &[u8]) -> Result<Vec<u8>, String> {
            self.0.write_all(cmd).map_err(|e| format!("write: {e}"))?;
            let mut buf = vec![0u8; MAX_RESPONSE];
            let n = self.0.read(&mut buf).map_err(|e| format!("read: {e}"))?;
            buf.truncate(n);
            Ok(buf)
        }
    }
}

#[cfg(windows)]
mod os {
    use super::*;
    use windows_sys::Win32::System::TpmBaseServices::*;

    pub const METHOD: &str = "TBS Tbsip_Submit_Command (raw TPM2 commands: GetCapability, ReadPublic, NV_ReadPublic, NV_Read)";
    pub const SOURCE: &str = "tbs";

    pub struct Device(*mut core::ffi::c_void);

    impl Device {
        pub fn open() -> Result<Self, SourceError> {
            let mut p: TBS_CONTEXT_PARAMS2 = unsafe { std::mem::zeroed() };
            p.version = TPM_VERSION_20;
            p.Anonymous.asUINT32 = 0b100; // includeTpm20
            let mut h: *mut core::ffi::c_void = std::ptr::null_mut();
            let r = unsafe { Tbsi_Context_Create(&p as *const _ as *const TBS_CONTEXT_PARAMS, &mut h) };
            if r != 0 {
                let status = match r {
                    0x8028_400F => SourceStatus::Unsupported, // TBS_E_TPM_NOT_FOUND
                    0x8028_4012 => SourceStatus::AccessDenied, // TBS_E_ACCESS_DENIED
                    _ => SourceStatus::Failed,
                };
                return Err(SourceError::new(status, format!("Tbsi_Context_Create failed ({r:#010x})")));
            }
            Ok(Device(h))
        }

        pub fn submit(&mut self, cmd: &[u8]) -> Result<Vec<u8>, String> {
            let mut buf = vec![0u8; MAX_RESPONSE];
            let mut len = buf.len() as u32;
            let r = unsafe {
                Tbsip_Submit_Command(
                    self.0,
                    TBS_COMMAND_LOCALITY_ZERO,
                    TBS_COMMAND_PRIORITY_NORMAL,
                    cmd.as_ptr(),
                    cmd.len() as u32,
                    buf.as_mut_ptr(),
                    &mut len,
                )
            };
            if r != 0 {
                return Err(format!("Tbsip_Submit_Command failed ({r:#010x})"));
            }
            buf.truncate(len as usize);
            Ok(buf)
        }
    }

    impl Drop for Device {
        fn drop(&mut self) {
            unsafe { Tbsip_Context_Close(self.0) };
        }
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
mod os {
    use super::*;
    pub const METHOD: &str = "none";
    pub const SOURCE: &str = "none";
    pub struct Device;
    impl Device {
        pub fn open() -> Result<Self, SourceError> {
            Err(SourceError::new(SourceStatus::Unsupported, "unsupported OS".into()))
        }
        pub fn submit(&mut self, _cmd: &[u8]) -> Result<Vec<u8>, String> {
            Err("unsupported".into())
        }
    }
}
