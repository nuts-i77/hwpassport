# Hardware Passport (hwpassport)

[日本語版 README](README.ja.md)

**Collect hardware identity from raw firmware and device data, the same way on
Windows, Linux and UEFI, and verify that every environment reports the same
physical machine.**

hwpassport is built for creating and checking
[TCG Platform Certificates](https://trustedcomputinggroup.org/resource/tcg-platform-certificate-profile/)
(the certificate that binds a machine's component list to its TPM): the
component data must be identical no matter which OS – or no OS at all – it was
collected from, and anything that cannot be read must never be mistaken for a
match.

- **One parser, three front-ends.** OS-specific code only fetches raw bytes
  (SMBIOS table, CPUID registers, PCI configuration space, NVMe / ATA Identify
  data, TPM responses). Parsing, normalization and comparison happen once, in a
  `no_std` core shared by the Windows, Linux and UEFI builds.
- **Honest results.** Every attribute carries a state (`present`,
  `placeholder`, `absent`, `unavailable`) and its exact source (e.g.
  `smbios:t1@0x07`). Comparisons distinguish `match`, `mismatch`,
  `unverifiable`, `placeholder_match`, `no_value` and `only_left/right`;
  *unavailable is never a match*.
- **PACCOR-compatible output.** `export-paccor` writes the component list in the
  exact strings produced by the collectors of
  [PACCOR](https://github.com/nsacyber/paccor), so certificates created with
  PACCOR validate against hwpassport data and vice versa.
- **Offline EK handling.** Check that a report can bind a certificate to its
  TPM, attach EK certificates obtained elsewhere, and verify EK certificate
  chains against a local CA set — no network access needed at the site.

> hwpassport is an independent project. It is not affiliated with or endorsed
> by the Trusted Computing Group, the PACCOR project or the NSA.

## Status

Version 0.11. Verified on two real machines (an Intel PTT mini PC and a desktop
with an Infineon discrete TPM, NVMe, SATA and Thunderbolt) across Windows 10/11,
Linux (SystemRescue) and UEFI. See [docs/development-notes.ja.md](docs/development-notes.ja.md)
(Japanese) for the full verification log.

| Source | Windows | Linux | UEFI |
|---|---|---|---|
| SMBIOS | `GetSystemFirmwareTable('RSMB')` | `/sys/firmware/dmi/tables` | SMBIOS3 / SMBIOS configuration table |
| CPUID | ✅ | ✅ | ✅ |
| PCI (IDs, class, DSN, header type) | cfgmgr32 properties | sysfs + `config` | `EFI_PCI_ROOT_BRIDGE_IO_PROTOCOL` (raw config space) |
| PCI VPD (MN / PN / SN) | – (no API) | sysfs `vpd` | – (not read, see below) |
| NVMe Identify | `IOCTL_STORAGE_QUERY_PROPERTY` | `NVME_IOCTL_ADMIN_CMD` | `EFI_NVM_EXPRESS_PASS_THRU_PROTOCOL` |
| ATA IDENTIFY | protocol query / ATA pass-through / CSMI (Intel RST RAID) | `SG_IO` ATA pass-through | `EFI_ATA_PASS_THRU_PROTOCOL` |
| NIC permanent MAC | `GetIfTable2` | `ETHTOOL_GPERMADDR` | `EFI_SIMPLE_NETWORK_PROTOCOL` (only NICs with a UEFI driver) |
| TPM 2.0 (EK, EK certificate) | TBS | `/dev/tpmrm0` | `EFI_TCG2_PROTOCOL` |

Known limitations:

- Windows does not expose PCI configuration space: the header type is
  `unavailable`, and Windows 10 does not publish the PCIe Device Serial Number
  (Windows 11 does).
- NVMe SSDs hidden behind Intel RST RAID ("remapped") are not collected: Linux
  cannot see them, so the value could never be cross-checked.
- In UEFI, NICs without a firmware network driver (most Wi-Fi cards, USB
  adapters) report the MAC as `unavailable`.
- PCI Vital Product Data (VPD) is read on Linux only. Windows has no API for it, and the UEFI build does not access it: some devices hang on VPD access and, unlike Linux, UEFI has no quirk list to avoid them.
- RSASSA-PSS signatures are not supported in EK chain verification.

## Install / build

Prebuilt binaries for Windows, Linux and UEFI (x86_64, not code-signed) are on the
[Releases](https://github.com/nuts-i77/hwpassport/releases) page, with SHA-256
checksums. To build from source, use a recent stable Rust (tested with 1.100).

```sh
cargo test
cargo build --release                       # hwpassport (host OS)
```

Static Linux binary (works on any distribution, can be cross-built from Windows):

```sh
rustup target add x86_64-unknown-linux-musl
CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
  cargo build --release --target x86_64-unknown-linux-musl
```

UEFI application (`hwpassport.efi`, not part of the default build):

```sh
rustup target add x86_64-unknown-uefi
cargo build --release -p hwpassport-uefi --target x86_64-unknown-uefi
```

On Windows with the GNU toolchain, use a build directory whose path is ASCII
only (`CARGO_TARGET_DIR`), because the MinGW linker cannot write to paths with
non-ASCII characters.

## Usage

Run as Administrator (Windows) or root (Linux) for storage and full PCI data;
SMBIOS, CPUID, PCI IDs, NIC and TPM also work unprivileged on Windows.

```sh
hwpassport capabilities                         # which sources are readable here
hwpassport collect -o windows.json              # collect a report
hwpassport diff windows.json linux.json         # compare two reports (--all, --json)
hwpassport profile --portable a.json b.json     # attributes fit for a certificate
hwpassport dump-smbios -o smbios.bin            # save the raw SMBIOS table
hwpassport collect --smbios-dump smbios.bin     # analyze a saved table anywhere
hwpassport pf-check report.json --ca-dir ca/    # can this report bind to its TPM?
hwpassport attach-ek-cert report.json ek.der --ca-dir ca/ -o report-ek.json
hwpassport verify-cert cert.der --ca-dir ca/    # verify any certificate chain
hwpassport export-paccor report.json --paccor-os linux -o components.json --holder-cert-out ek.pem
```

The step-by-step field procedure is in [dist/verification-procedure.md](dist/verification-procedure.md).

### Cross-OS verification

Collect on the same machine from each environment and `diff` the reports.

| Verdict (exit code) | Meaning |
|---|---|
| `consistent` (0) | All strict attributes (identity / product / configuration) match |
| `consistent_with_changes` (1) | Strict attributes match; mutable or OS-dependent ones changed (e.g. BIOS update) |
| `partially_verified` (1) | No contradiction, but some strict attributes could not be read on one side |
| `inconsistent` (1) | A strict attribute differs, or a component exists on one side only |

Components a front-end did not try to read (source `not_implemented`) are
reported as "not collected", not as missing. Raw SMBIOS structures are also
compared byte by byte for information; OEM-specific bytes may differ between
boots (e.g. after a cold boot versus a reboot) without affecting the verdict.

**PCI identity.** PCI functions are keyed by their topology path from the root
bus, e.g. `pci[00:1c.0/00.0/02.0/00.0]`, not by bus number: buses behind
hot-plug bridges (Thunderbolt) are numbered by the OS, so the same device can
be `06:00.0` on Windows and `3a:00.0` on Linux. The bus number is kept as the
OS-dependent attribute `bus_address`.

### UEFI

Copy `hwpassport.efi` to a USB stick and start it from the firmware boot menu
or a boot manager (for example a GRUB entry with
`chainloader /EFI/hwpassport/hwpassport.efi`). It writes
`\hwpassport\uefi-<date>-<time>.json` and an SMBIOS dump to the volume it was
started from, and nothing anywhere else. The report is the same format as on
Windows and Linux.

- The binary is unsigned: Secure Boot must be disabled for the collection, or
  the binary signed for your platform. [docs/secure-boot-signing.md](docs/secure-boot-signing.md)
  describes signing it with your own key enrolled as a Machine Owner Key
  (shim / MokManager), with scripts in `tools/secureboot/` (not yet tested on
  real hardware).
- Before scanning, all controllers are connected (like the UEFI shell's
  `connect -r`) so that storage drivers are available even with fast boot.
- NIC MAC addresses need a firmware network driver; on AMI Aptio, for example,
  "Launch PXE OpROM" loads it for onboard LAN.

### PACCOR export

`export-paccor` converts a report to a PACCOR hardware manifest
(`paccor certgen --components-json`). PACCOR itself produces different strings
on Windows and Linux (PCI bridge subsystem IDs, Device Serial Number byte
order, VPD), so choose the collector to match with `--paccor-os linux|windows`
(default `linux`). Everything that cannot be reproduced exactly is printed as a
warning. With `--paccor-os linux`, the VPD keywords MN / PN / SN read on Linux are
appended exactly as PACCOR does (untrimmed, including its RV checksum rule),
and a device with malformed VPD is omitted like PACCOR omits it. warning. Verified against PACCOR 2.0r19: identical strings for SMBIOS, PCIe,
NVMe, SATA and PLATFORM, and `paccor validate` accepts certificates built from
the export.

### EK certificates offline

- `pf-check` exits 0 only if the report has an EK and the certificate for that
  EK (and, with `--ca-dir`, a trusted chain).
- Firmware TPMs such as Intel PTT do not store the EK certificate; obtain it
  outside the site and add it with `attach-ek-cert`, which accepts it only if
  its public key equals an EK in the report. Attachments are kept apart from
  observed data.
- `--ca-dir` takes a folder of CA certificates; only self-signed certificates
  are trust anchors and no CA is built in. Microsoft's `TrustedTpm.cab`,
  extracted, works as is (all 2,586 certificates of the 2026-11 bundle were
  checked).
- Supported signatures: RSA PKCS#1 v1.5 with SHA-256/384/512 (SHA-1 is accepted
  with a warning) and ECDSA P-256/P-384/P-521 with SHA-256/384/512.

## Report format

A report is JSON with the tool version, environment, a record per source
(method, status, warnings, SHA-256 of raw tables) and a list of components,
each a list of attributes:

```json
{ "name": "serial_number", "category": "identity", "state": "present",
  "value": "S6B0NL0W123456A", "source": "linux:nvme:identify_ctrl@0x4" }
```

Categories: `identity` (identifies one part), `product` (identifies a model),
`configuration`, `mutable` (may change legitimately, e.g. firmware version),
`os_dependent`, `dynamic` (never certified).

## Privacy

Reports, SMBIOS dumps and PACCOR exports contain serial numbers, UUIDs, MAC
addresses and EK certificates of the machine they were collected on. Treat them
as sensitive and do not attach them to public issues.

## Repository layout

```
crates/core     no_std parser, normalizer, comparator, PACCOR export, X.509
crates/collect  Windows / Linux raw data acquisition
crates/cli      the hwpassport command
crates/uefi     the UEFI application
dist/           field verification procedure (English / Japanese)
docs/           development and verification notes (Japanese)
tools/          helper scripts (PACCOR output comparison, USB preparation, Secure Boot signing)
```

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).
Changes are listed in [CHANGELOG.md](CHANGELOG.md).

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option. Unless you explicitly state otherwise, any contribution
intentionally submitted for inclusion in this work, as defined in the
Apache-2.0 license, shall be dual licensed as above, without any additional
terms or conditions.

Third-party material is listed in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
