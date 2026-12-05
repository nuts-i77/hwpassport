//! hwpassport-collect: the only place with OS-specific code.
//!
//! Each acquisition function returns *raw* data (bytes / registers). All
//! interpretation is delegated to `hwpassport-core`, so a report produced on
//! Windows and one produced on Linux for the same machine are comparable
//! attribute by attribute.

use hwpassport_core::model::{Environment, Report, SourceRecord, SourceStatus, ToolInfo};
use hwpassport_core::{cpuid as core_cpuid, normalize, smbios as core_smbios, SCHEMA};
use sha2::{Digest, Sha256};
use std::path::PathBuf;

pub mod cpuid;
pub mod nic;
pub mod pci;
pub mod smbios;
pub mod storage;
pub mod time;
pub mod tpm;
#[cfg(windows)]
mod win;

#[derive(Debug, Clone)]
pub struct SourceError {
    pub status: SourceStatus,
    pub message: String,
}

impl SourceError {
    pub fn new(status: SourceStatus, message: String) -> Self {
        SourceError { status, message }
    }
}

impl std::fmt::Display for SourceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.message, self.status.as_str())
    }
}

#[derive(Debug, Clone, Default)]
pub struct CollectOptions {
    /// Parse a previously captured SMBIOS dump instead of the live table.
    pub smbios_dump: Option<PathBuf>,
}

pub const OS_NAME: &str = if cfg!(windows) {
    "windows"
} else if cfg!(target_os = "linux") {
    "linux"
} else {
    "unknown"
};

/// Sources on the roadmap that this version does not read yet. They are
/// listed in every report so that consumers never mistake "not collected"
/// for "not present".
pub const PLANNED_SOURCES: &[(&str, &str)] = &[];

fn sha256_hex(data: &[u8]) -> String {
    normalize::hex(&Sha256::digest(data))
}

fn failed(name: &str, method: &str, e: SourceError) -> SourceRecord {
    SourceRecord {
        name: name.into(),
        method: method.into(),
        status: e.status,
        version: None,
        bytes: None,
        sha256: None,
        detail: Some(e.message),
        warnings: vec![],
    }
}

fn environment() -> Environment {
    Environment {
        os: OS_NAME.into(),
        os_detail: os_detail(),
        arch: std::env::consts::ARCH.into(),
        elevated: elevated(),
    }
}

#[cfg(target_os = "linux")]
fn os_detail() -> Option<String> {
    let s = std::fs::read_to_string("/etc/os-release").ok()?;
    s.lines()
        .find_map(|l| l.strip_prefix("PRETTY_NAME="))
        .map(|v| v.trim_matches('"').to_string())
}
#[cfg(not(target_os = "linux"))]
fn os_detail() -> Option<String> {
    None
}

#[cfg(target_os = "linux")]
fn elevated() -> Option<bool> {
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = s.lines().find(|l| l.starts_with("Uid:"))?;
    let euid = line.split_whitespace().nth(2)?;
    Some(euid == "0")
}
#[cfg(not(target_os = "linux"))]
fn elevated() -> Option<bool> {
    None
}

/// Collect everything this version supports into a [`Report`].
pub fn collect(opts: &CollectOptions) -> Report {
    let mut sources = Vec::new();
    let mut components = Vec::new();
    let mut raw_smbios = Vec::new();

    // --- SMBIOS -----------------------------------------------------------
    let raw = match &opts.smbios_dump {
        Some(p) => smbios::read_dump(p),
        None => smbios::read(),
    };
    match raw {
        Ok(raw) => {
            let table = core_smbios::parse(&raw.table);
            components.extend(core_smbios::extract(&table, raw.version));
            raw_smbios = core_smbios::raw_structures(&table);
            sources.push(SourceRecord {
                name: "smbios".into(),
                method: raw.method.clone(),
                status: SourceStatus::Ok,
                version: Some(raw.version.to_string()),
                bytes: Some(raw.table.len() as u64),
                sha256: Some(sha256_hex(&raw.table)),
                detail: Some(format!("{} structures", table.structures.len())),
                warnings: table.warnings.clone(),
            });
        }
        Err(e) => sources.push(failed("smbios", smbios::METHOD, e)),
    }

    // --- CPUID ------------------------------------------------------------
    // CPUID describes the CPU executing this process, so it is skipped when
    // analyzing an SMBIOS dump from another machine.
    if opts.smbios_dump.is_none() {
        match cpuid::read() {
            Ok(r) => {
                components.push(core_cpuid::extract(&r));
                sources.push(SourceRecord {
                    name: "cpuid".into(),
                    method: "CPUID instruction".into(),
                    status: SourceStatus::Ok,
                    version: None,
                    bytes: None,
                    sha256: None,
                    detail: Some(format!("max basic leaf {:#x}", r.max_leaf)),
                    warnings: vec![],
                });
            }
            Err(e) => sources.push(failed("cpuid", "CPUID instruction", e)),
        }

        // --- PCI / storage / NIC (Phase 2) ---------------------------------
        let (pci_comps, pci_rec, pci_index) = pci::collect();
        components.extend(pci_comps);
        sources.push(pci_rec);
        let (st_comps, st_recs) = storage::collect();
        components.extend(st_comps);
        sources.extend(st_recs);
        let (nic_comps, nic_rec) = nic::collect(&pci_index);
        components.extend(nic_comps);
        sources.push(nic_rec);

        // --- TPM 2.0 (Phase 3) ---------------------------------------------
        let (tpm_comps, tpm_rec) = tpm::collect();
        components.extend(tpm_comps);
        sources.push(tpm_rec);
    }

    for (name, detail) in PLANNED_SOURCES {
        sources.push(SourceRecord {
            name: (*name).into(),
            method: "-".into(),
            status: SourceStatus::NotImplemented,
            version: None,
            bytes: None,
            sha256: None,
            detail: Some((*detail).into()),
            warnings: vec![],
        });
    }

    Report {
        schema: SCHEMA.into(),
        tool: ToolInfo { name: "hwpassport".into(), version: env!("CARGO_PKG_VERSION").into() },
        collected_at: time::now_rfc3339(),
        environment: environment(),
        sources,
        components,
        raw_smbios,
        attachments: Vec::new(),
    }
}

/// One row of `hwpassport capabilities`.
pub struct Capability {
    pub source: String,
    pub method: String,
    pub status: SourceStatus,
    pub detail: String,
}

/// Probe which sources are readable in the current environment.
pub fn capabilities() -> Vec<Capability> {
    let report = collect(&CollectOptions::default());
    report
        .sources
        .into_iter()
        .map(|s| {
            let mut detail = s.detail.unwrap_or_default();
            if let Some(v) = &s.version {
                detail = format!("v{v} / {detail}");
            }
            if !s.warnings.is_empty() {
                detail = format!("{detail} ({} warning(s))", s.warnings.len());
            }
            Capability { source: s.name, method: s.method, status: s.status, detail }
        })
        .collect()
}
