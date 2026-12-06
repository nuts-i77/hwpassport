//! hwpassport-core
//!
//! OS-independent core of Hardware Passport. Everything in this crate is
//! `no_std` + `alloc` so the same parsing / normalization / comparison logic
//! can be shared by the Windows, Linux and (future) UEFI front-ends.
//!
//! The rule of the project: **OS-specific code only acquires raw bytes**
//! (raw SMBIOS table, CPUID registers, PCI config space, Identify data ...).
//! Interpreting and normalizing those bytes happens here, exactly once.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod compare;
pub mod cpuid;
pub mod model;
pub mod nic;
pub mod paccor;
pub mod normalize;
pub mod pci;
pub mod smbios;
pub mod storage;
pub mod tpm;
pub mod vpd;
pub mod x509;

/// Identifier of the report format produced by this crate.
pub const SCHEMA: &str = "hwpassport.report/v0";
