//! hwpassport UEFI application (pre-OS collection front-end).
//!
//! Like the Windows / Linux front-ends, this file only *acquires raw data*
//! (SMBIOS table bytes, CPUID registers, TPM response bytes) through UEFI
//! services and hands everything to `hwpassport-core`. The report it writes
//! is the same JSON schema, so `hwpassport diff` / `export-paccor` on
//! Windows or Linux work on it unchanged.
//!
//! Phase U1: SMBIOS, CPUID, TPM 2.0. Phase U2: PCI, NVMe, ATA. Phase U3: NIC
//! (see `hw`).
//!
//! Output: `\hwpassport\uefi-<date>-<time>.json` and `...-smbios.bin` (the
//! `dump-smbios` format) on the volume this application was started from.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::time::Duration;
use hwpassport_core::model::{Environment, Report, SourceRecord, SourceStatus, ToolInfo};
use hwpassport_core::smbios::SmbiosVersion;
use hwpassport_core::{cpuid as core_cpuid, normalize, smbios as core_smbios, tpm as core_tpm, SCHEMA};
use sha2::{Digest, Sha256};
use uefi::fs::{FileSystem, PathBuf};
use uefi::prelude::*;
use uefi::proto::tcg::v2::Tcg;
use uefi::table::cfg::ConfigTableEntry;
use uefi::{boot, println, runtime, system, CString16};

const VERSION: &str = env!("CARGO_PKG_VERSION");

mod hw;

const PLANNED: &[(&str, &str)] = &[];

fn sha256_hex(data: &[u8]) -> String {
    normalize::hex(&Sha256::digest(data))
}

fn record(name: &str, method: &str, status: SourceStatus, detail: String) -> SourceRecord {
    SourceRecord {
        name: name.into(),
        method: method.into(),
        status,
        version: None,
        bytes: None,
        sha256: None,
        detail: Some(detail),
        warnings: vec![],
    }
}

// ------------------------------------------------------------------ SMBIOS

struct RawSmbios {
    version: SmbiosVersion,
    table: Vec<u8>,
    method: &'static str,
}

/// Copy `len` bytes of physical memory (identity-mapped under boot services).
fn copy_phys(addr: u64, len: usize) -> Vec<u8> {
    // SAFETY: UEFI boot services identity-map memory; the address and length
    // come from the firmware's own SMBIOS entry point.
    unsafe { core::slice::from_raw_parts(addr as usize as *const u8, len) }.to_vec()
}

/// SMBIOS 3.x entry point (`_SM3_`) is preferred, like Linux; otherwise the
/// 2.x entry point (`_SM_` + `_DMI_`).
fn read_smbios() -> Result<RawSmbios, String> {
    let find = |guid| {
        system::with_config_table(|t: &[ConfigTableEntry]| t.iter().find(|e| e.guid == guid).map(|e| e.address as u64))
    };
    if let Some(ep) = find(ConfigTableEntry::SMBIOS3_GUID) {
        let e = copy_phys(ep, 24);
        if &e[0..5] != b"_SM3_" {
            return Err("SMBIOS3 entry point anchor not found".into());
        }
        let max = u32::from_le_bytes([e[12], e[13], e[14], e[15]]) as usize;
        let addr = u64::from_le_bytes(e[16..24].try_into().unwrap());
        return Ok(RawSmbios {
            version: SmbiosVersion::new(e[7], e[8], e[9]),
            table: copy_phys(addr, max),
            method: "UEFI configuration table (SMBIOS3_TABLE_GUID, _SM3_ entry point)",
        });
    }
    if let Some(ep) = find(ConfigTableEntry::SMBIOS_GUID) {
        let e = copy_phys(ep, 31);
        if &e[0..4] != b"_SM_" || &e[16..21] != b"_DMI_" {
            return Err("SMBIOS entry point anchor not found".into());
        }
        let len = u16::from_le_bytes([e[22], e[23]]) as usize;
        let addr = u32::from_le_bytes([e[24], e[25], e[26], e[27]]) as u64;
        return Ok(RawSmbios {
            version: SmbiosVersion::new(e[6], e[7], 0),
            table: copy_phys(addr, len),
            method: "UEFI configuration table (SMBIOS_TABLE_GUID, _SM_ entry point)",
        });
    }
    Err("no SMBIOS configuration table".into())
}

/// Same layout as `hwpassport dump-smbios`: b"HWPSMB01" | major | minor | docrev | 0 | u32 len | table.
fn smbios_dump(raw: &RawSmbios) -> Vec<u8> {
    let mut v = Vec::with_capacity(16 + raw.table.len());
    v.extend_from_slice(b"HWPSMB01");
    v.extend_from_slice(&[raw.version.major, raw.version.minor, raw.version.docrev, 0]);
    v.extend_from_slice(&(raw.table.len() as u32).to_le_bytes());
    v.extend_from_slice(&raw.table);
    v
}

// ------------------------------------------------------------------- CPUID

fn read_cpuid() -> core_cpuid::CpuidRaw {
    use core::arch::x86_64::__cpuid;
    #[allow(unused_unsafe)]
    let r = |leaf| unsafe { __cpuid(leaf) };
    let l0 = r(0);
    let mut vendor = [0u8; 12];
    vendor[0..4].copy_from_slice(&l0.ebx.to_le_bytes());
    vendor[4..8].copy_from_slice(&l0.edx.to_le_bytes());
    vendor[8..12].copy_from_slice(&l0.ecx.to_le_bytes());
    let leaf1 = (l0.eax >= 1).then(|| {
        let x = r(1);
        [x.eax, x.ebx, x.ecx, x.edx]
    });
    let brand = (r(0x8000_0000).eax >= 0x8000_0004).then(|| {
        let mut b = [0u8; 48];
        for (i, leaf) in (0x8000_0002u32..=0x8000_0004).enumerate() {
            let x = r(leaf);
            for (j, reg) in [x.eax, x.ebx, x.ecx, x.edx].iter().enumerate() {
                b[i * 16 + j * 4..i * 16 + j * 4 + 4].copy_from_slice(&reg.to_le_bytes());
            }
        }
        b
    });
    core_cpuid::CpuidRaw { vendor, max_leaf: l0.eax, leaf1, brand }
}

// --------------------------------------------------------------------- TPM

const TPM_METHOD: &str =
    "EFI_TCG2_PROTOCOL.SubmitCommand (raw TPM2 commands: GetCapability, ReadPublic, NV_ReadPublic, NV_Read)";
const TPM_SOURCE: &str = "tcg2";

fn collect_tpm() -> (Vec<hwpassport_core::model::Component>, SourceRecord) {
    let mut rec = record("tpm", TPM_METHOD, SourceStatus::Ok, String::new());
    let handle = match boot::get_handle_for_protocol::<Tcg>() {
        Ok(h) => h,
        Err(e) => {
            rec.status = SourceStatus::Unsupported;
            rec.detail = Some(format!("EFI_TCG2_PROTOCOL not found ({:?}): no TPM 2.0, or TPM disabled in firmware", e.status()));
            return (Vec::new(), rec);
        }
    };
    let mut tcg = match boot::open_protocol_exclusive::<Tcg>(handle) {
        Ok(t) => t,
        Err(e) => {
            rec.status = SourceStatus::Failed;
            rec.detail = Some(format!("open EFI_TCG2_PROTOCOL failed ({:?})", e.status()));
            return (Vec::new(), rec);
        }
    };
    let mut t = |cmd: &[u8]| -> Result<Vec<u8>, String> {
        let mut out = vec![0u8; 4096];
        tcg.submit_command(cmd, &mut out).map_err(|e| format!("SubmitCommand: {:?}", e.status()))?;
        if out.len() < 10 {
            return Err("short response".into());
        }
        let size = u32::from_be_bytes([out[2], out[3], out[4], out[5]]) as usize;
        if size < 10 || size > out.len() {
            return Err(format!("bad response size {size}"));
        }
        out.truncate(size);
        Ok(out)
    };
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
    (core_tpm::extract(&data, TPM_SOURCE), rec)
}

// -------------------------------------------------------------------- time

/// RTC time. UEFI does not reliably say whether the RTC holds UTC or local
/// time (Windows keeps it in local time), so a `Z` is written only when the
/// firmware reports a zero offset.
fn now() -> (String, String) {
    match runtime::get_time() {
        Ok(t) => {
            let base = format!(
                "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
                t.year(),
                t.month(),
                t.day(),
                t.hour(),
                t.minute(),
                t.second()
            );
            let stamp = format!("{:04}{:02}{:02}-{:02}{:02}{:02}", t.year(), t.month(), t.day(), t.hour(), t.minute(), t.second());
            let full = match t.time_zone() {
                Some(0) => format!("{base}Z"),
                _ => base,
            };
            (full, stamp)
        }
        Err(_) => ("unknown".into(), "unknown".into()),
    }
}

// -------------------------------------------------------------------- main

fn collect(at: String) -> (Report, Option<Vec<u8>>) {
    let mut sources = Vec::new();
    let mut components = Vec::new();
    let mut raw_structs = Vec::new();
    let mut dump = None;

    match read_smbios() {
        Ok(raw) => {
            let table = core_smbios::parse(&raw.table);
            components.extend(core_smbios::extract(&table, raw.version));
            raw_structs = core_smbios::raw_structures(&table);
            sources.push(SourceRecord {
                name: "smbios".into(),
                method: raw.method.into(),
                status: SourceStatus::Ok,
                version: Some(raw.version.to_string()),
                bytes: Some(raw.table.len() as u64),
                sha256: Some(sha256_hex(&raw.table)),
                detail: Some(format!("{} structures", table.structures.len())),
                warnings: table.warnings.clone(),
            });
            dump = Some(smbios_dump(&raw));
        }
        Err(e) => sources.push(record("smbios", "UEFI configuration table", SourceStatus::Failed, e)),
    }

    let c = read_cpuid();
    let mut rec = record("cpuid", "CPUID instruction", SourceStatus::Ok, format!("max basic leaf {:#x}", c.max_leaf));
    rec.warnings = vec![];
    components.push(core_cpuid::extract(&c));
    sources.push(rec);

    // Phase U2: start the storage drivers first (fast boot may skip them).
    let connected = hw::connect_all();
    let (pci_comps, mut pci_rec, pci_fns) = hw::collect_pci();
    pci_rec.warnings.push(format!("ConnectController(recursive) succeeded on {connected} handle(s) before scanning"));
    components.extend(pci_comps);
    sources.push(pci_rec);
    let (st_comps, st_recs) = hw::collect_storage();
    components.extend(st_comps);
    sources.extend(st_recs);
    let (nic_comps, nic_rec) = hw::collect_nic(&pci_fns);
    components.extend(nic_comps);
    sources.push(nic_rec);

    let (tpm_comps, tpm_rec) = collect_tpm();
    components.extend(tpm_comps);
    sources.push(tpm_rec);

    for (name, detail) in PLANNED {
        sources.push(record(name, "-", SourceStatus::NotImplemented, (*detail).into()));
    }

    let fw = system::firmware_vendor().to_string();
    let report = Report {
        schema: SCHEMA.into(),
        tool: ToolInfo { name: "hwpassport".into(), version: VERSION.into() },
        collected_at: at,
        environment: Environment {
            os: "uefi".into(),
            os_detail: Some(format!(
                "{fw} (firmware revision {:#x}), UEFI {}",
                system::firmware_revision(),
                system::uefi_revision()
            )),
            arch: "x86_64".into(),
            elevated: None,
        },
        sources,
        components,
        raw_smbios: raw_structs,
        attachments: Vec::new(),
    };
    (report, dump)
}

fn save(name: &str, data: &[u8]) -> Result<String, String> {
    let fs = boot::get_image_file_system(boot::image_handle()).map_err(|e| format!("file system: {:?}", e.status()))?;
    let mut fs = FileSystem::new(fs);
    // uefi::fs paths are relative to the volume root and must not start
    // with a separator (a leading '\' is an empty component).
    let to_path = |s: &str| -> Result<PathBuf, String> {
        CString16::try_from(s).map(PathBuf::from).map_err(|_| format!("invalid path {s}"))
    };
    let dir = to_path("hwpassport")?;
    fs.create_dir_all(&dir).map_err(|e| format!("create \\hwpassport: {e:?}"))?;
    let rel = format!("hwpassport\\{name}");
    fs.write(&to_path(&rel)?, data).map_err(|e| format!("write \\{rel}: {e:?}"))?;
    Ok(format!("\\{rel}"))
}

fn wait_key() {
    println!();
    println!("Press any key to exit (continues automatically in 60 seconds).");
    let _ = system::with_stdin(|i| i.reset(false));
    for _ in 0..600 {
        if system::with_stdin(|i| matches!(i.read_key(), Ok(Some(_)))) {
            return;
        }
        boot::stall(Duration::from_millis(100));
    }
}

#[entry]
fn main() -> Status {
    let _ = system::with_stdout(|o| o.clear());
    println!("hwpassport {VERSION} (UEFI) - read-only hardware collection");
    let (at, stamp) = now();
    let (report, dump) = collect(at);
    for s in &report.sources {
        println!(
            "  {:<7} {:<16} {}",
            s.name,
            s.status.as_str(),
            s.detail.as_deref().unwrap_or("")
        );
    }
    let b = core_tpm::ek_binding(&report);
    println!("PF binding: {} - {}", b.status.as_str(), b.detail);
    let json = match serde_json::to_vec_pretty(&report) {
        Ok(j) => j,
        Err(_) => {
            println!("ERROR: JSON serialization failed");
            wait_key();
            return Status::ABORTED;
        }
    };
    let mut ok = true;
    match save(&format!("uefi-{stamp}.json"), &json) {
        Ok(p) => println!("wrote {p}: {} components", report.components.len()),
        Err(e) => {
            ok = false;
            println!("ERROR: {e}");
        }
    }
    if let Some(d) = dump {
        match save(&format!("uefi-{stamp}-smbios.bin"), &d) {
            Ok(p) => println!("wrote {p}"),
            Err(e) => {
                ok = false;
                println!("ERROR: {e}");
            }
        }
    }
    wait_key();
    if ok {
        Status::SUCCESS
    } else {
        Status::ABORTED
    }
}
