# Changelog

All notable changes are listed here. The project follows
[Semantic Versioning](https://semver.org/); while the version is 0.x, minor
versions may change the report format or command-line behaviour.

## [0.10.0] — unreleased (first public version)

### Collection
- Windows, Linux (static musl binary) and UEFI (`hwpassport.efi`) front-ends
  sharing one `no_std` core.
- SMBIOS (raw table + structures), CPUID, PCI (IDs, class, header type,
  Device Serial Number), NVMe Identify, ATA IDENTIFY, NIC permanent MAC,
  TPM 2.0 properties, EK public keys and EK certificates.
- PCI functions are identified by topology path from the root bus
  (`pci[00:1c.0/00.0/02.0/00.0]`); the bus number is kept as the OS-dependent
  attribute `bus_address`. **Reports from earlier development versions use bus
  numbers and cannot be matched by `diff`.**
- Windows: Intel RST RAID-mode SATA disks through CSMI; ATA pass-through
  fallback when the protocol-specific query is rejected. NVMe SSDs remapped
  by RST are not collected (Linux cannot see them).
- Windows 10 does not publish the PCIe Device Serial Number: it is recorded as
  `unavailable`, not `absent`.
- UEFI: SMBIOS configuration tables, CPUID, `EFI_TCG2_PROTOCOL`, PCI root
  bridge configuration space, NVMe and ATA pass-through, Simple Network
  Protocol (NICs without a UEFI driver are recorded with an unavailable MAC).

### Comparison
- `diff` verdicts `consistent` / `consistent_with_changes` /
  `partially_verified` / `inconsistent`; unavailable values are never a match.
- Components whose source the other report did not try to read
  (`not_implemented`) are "not collected", summarized per source.
- Byte-level comparison of raw SMBIOS structures (informational).
- `profile --portable` classifies attributes as certify / track / exclude.

### Platform Certificates
- `export-paccor`: PACCOR 2.0r19-compatible component list; `--paccor-os`
  selects PACCOR's Windows or Linux strings. Verified with `paccor certgen` /
  `paccor validate`.
- `pf-check`, `attach-ek-cert`, `verify-cert`: offline EK binding check, EK
  certificate attachment and X.509 chain verification (RSA PKCS#1 v1.5 with
  SHA-256/384/512, SHA-1 with a warning; ECDSA P-256/P-384/P-521). Checked
  against all certificates of Microsoft's TrustedTpm.cab.

### Project
- Dual licensed under MIT OR Apache-2.0.

## Development history

Versions 0.1 – 0.9 were internal development builds. Their design decisions
and real-hardware verification results are recorded (in Japanese) in
[docs/development-notes.ja.md](docs/development-notes.ja.md).

[0.10.0]: #0100--unreleased-first-public-version
