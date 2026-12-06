# Cross-OS consistency verification procedure (hwpassport v0.11)

[日本語版](検証手順.md)

Collect from **one and the same PC** under both Windows and Linux (and
optionally UEFI), then compare the results. Comparing results taken on two
different PCs only shows that they are different hardware.

Terms used below: **TPM** Trusted Platform Module; **EK** the TPM's
endorsement key, whose certificate identifies the TPM; **DSN** PCIe Device
Serial Number; **VPD** PCIe Vital Product Data; **PACCOR** the TCG Platform
Certificate tool (github.com/nsacyber/paccor); **RST** Intel Rapid Storage
Technology; **CSMI** the storage management interface of RST; **VBS**
Windows Virtualization-Based Security.

## What you need

- The PC to verify. It must be able to start both Windows and Linux.
  - Linux can be installed (dual boot) or a USB live system (Ubuntu,
    SystemRescue, ...).
  - Linux in a virtual machine does not work: it reads the virtual SMBIOS.
- A USB stick with this folder:
  - `hwpassport.exe`: Windows
  - `hwpassport-linux`: Linux (statically linked, runs on any distribution)
  - `hwpassport.efi`: UEFI (optional, see 4c)
  - `ca\`: CA certificates of the TPM manufacturers you trust (for `pf-check`,
    see 4). An extracted Microsoft `TrustedTpm.cab` can be used as is.
  - `ek.der` / `ek.pem`: only for firmware TPMs (Intel PTT etc.), the EK
    certificate obtained outside the site (see 4)

## 1. Collect on Windows

Open PowerShell **as Administrator** and run in the folder on the USB stick.

```powershell
.\hwpassport.exe --version
.\hwpassport.exe capabilities
.\hwpassport.exe collect -o windows.json
.\hwpassport.exe dump-smbios -o windows-smbios.bin
```

Without Administrator rights, SMBIOS, CPUID, PCI, NIC and TPM are still read,
but NVMe / ATA report `access_denied` and their disks are missing from the
report. The comparison then shows them as `R-ONLY` / `L-ONLY` and the verdict
becomes `inconsistent`. Always collect as Administrator.

## 2. Collect on Linux

Start the same PC in Linux and run in the folder on the USB stick. **Root is
required.**

```sh
chmod +x hwpassport-linux
./hwpassport-linux --version
sudo ./hwpassport-linux capabilities
sudo ./hwpassport-linux collect -o linux.json
sudo ./hwpassport-linux dump-smbios -o linux-smbios.bin
```

Check that `--version` prints the same version on both OSes.

> If the USB stick is mounted read-only, write to a writable location such as
> `-o /tmp/linux.json` and copy the files to the stick afterwards. If the
> program cannot be started from the stick (e.g. `Permission denied` on a
> `noexec` mount), copy `hwpassport-linux` to `/tmp` and run it from there.

## 3. Compare (on Windows or Linux)

```powershell
.\hwpassport.exe diff windows.json linux.json
.\hwpassport.exe diff windows.json linux.json --all
.\hwpassport.exe profile --portable windows.json linux.json
```

`diff` lists only differences and attributes that could not be verified;
`--all` also lists the matching ones. Row markers:

| Marker | Meaning |
|---|---|
| `OK` | match (shown with `--all`) |
| `DIFF` | values differ |
| `??` | could not be verified (unavailable on one side), never counted as a match |
| `PH=` | the same firmware placeholder (e.g. `To Be Filled By O.E.M.`) on both sides |
| `none` | absent on both sides |
| `L-ONLY` / `R-ONLY` | present in the left / right report only |

A line `?? <class>: N component(s) not collected by LEFT/RIGHT` summarizes
components that one report did not try to read (source `not_implemented`).

Exit codes: 0 = `consistent`, 1 = any other verdict (not necessarily a
failure, see below), 2 = usage or file error.

## 4. What to check

The usual result of a Windows-vs-Linux comparison is **`partially_verified`**:
Windows cannot read PCI configuration space, so every `pci[..].header_type`
is `??` on the Windows side. That is expected and is not a mismatch.

| Item | Expected | If it differs, suspect |
|---|---|---|
| `raw SMBIOS table` (first lines) | `byte-identical (N structures)` | `N of M structures differ` lists each differing byte. Differences in OEM structures (type 219 etc.) and in type 4 offset +0x16 (current CPU speed) are normal, see below |
| `VERDICT` | `partially_verified` (Windows-vs-Linux), `consistent` only if everything could be read on both sides | `inconsistent`: check the attributes and sources on the `DIFF` and `L-ONLY` / `R-ONLY` lines. A component on one side only may just lack a driver on the other OS (e.g. a USB Wi-Fi adapter) |
| `cpu.*` | match | `hypervisor_present` comes from Windows VBS / Hyper-V; it is shown as `DIFF` but is OS-dependent and not a mismatch (verdict at most `consistent_with_changes`) |
| `processor[0].current_speed_mhz` | may differ | dynamic value |
| `pci[..]`, `ata[..]`, `nvme[..]` | all match. PCI components are identified by their topology path from the root bus; `bus_address` is OS-dependent and may differ | On one side only: driver not loaded or insufficient rights (check `capabilities`) |
| `pci[..].header_type` | `??` (`<unavailable>` on Windows) | Windows cannot read PCI configuration space. Not a mismatch |
| `pci[..].device_serial_number` (DSN) | match | `??` with Windows 10, which does not publish the DSN (Windows 11 does). Linux needs root |
| `tpm2.*`, `tpm2.ek[..]`, `tpm2.ek_cert[..]` | match | EK certificate `absent` on both sides is normal for firmware TPMs (Intel PTT etc.). `matches_ek_public_key` = `false` means the certificate does not belong to this TPM |
| `nic[..].permanent_mac` | match | `os_interface_name` (`Ethernet` vs `enp0s31f6` etc.) and `current_mac` are OS-dependent: shown as `DIFF`, not mismatches |
| Raw SMBIOS OEM structures (type 219 etc.) | may differ | Some models change them with the previous power transition (reboot, shutdown, leaving firmware setup). Attributes are not affected |
| Raw SMBIOS type 4 +0x16 | may differ | current CPU speed (dynamic) |

If unexplained raw SMBIOS bytes differ, bring back both `.bin` files so that
the differing bytes can be analyzed.

### Binding to the TPM

Check whether a Platform Certificate can be bound to the TPM:

```powershell
.\hwpassport.exe pf-check windows.json --ca-dir .\ca
```

- Exit code 0 means `PF binding : ready` and, because `--ca-dir` was given,
  a trusted chain: the output shows
  `chain      : trusted (N CA certificate(s) loaded from .\ca)`. Without
  `--ca-dir` the chain is not verified.
- The `ca` folder holds the root and intermediate CA certificates of the TPM
  manufacturers you trust; only self-signed certificates are trust anchors.
- To verify any certificate file directly (for example the ECC EK
  certificate): `.\hwpassport.exe verify-cert cert.der --ca-dir .\ca`.
  RSASSA-PSS signatures are not supported and are reported as `invalid`.
- For `ek_certificate_missing` (firmware TPMs), attach the EK certificate
  (DER / PEM) obtained outside the site. **Always pass `--ca-dir`**: without
  it only the public key is compared and the chain is not checked.

  ```powershell
  .\hwpassport.exe attach-ek-cert windows.json ek.der --ca-dir .\ca -o windows-ek.json
  ```

  Certificates whose public key does not match the EK, or whose chain cannot
  be verified, are rejected.

### PCs with Intel RST (SATA mode "RAID" in firmware setup)

- On Windows, SATA disks are read through CSMI (Administrator required). Linux
  sees them as normal SATA disks, so both OSes can be compared.
- NVMe SSDs hidden ("remapped") by RST are **not collected**. Linux cannot see
  the device at all (`dmesg` shows `Found N remapped NVMe devices`), so it
  could never be cross-checked. Windows prints a warning.
- To include such NVMe SSDs, switch the SATA mode to AHCI in firmware setup.
  This can affect how the installed OS boots, so plan the change.

## 4b. PACCOR export (component list for the Platform Certificate)

```powershell
.\hwpassport.exe export-paccor windows.json --paccor-os linux -o components.json --holder-cert-out ek.pem
```

- The output can be passed to
  `paccor certgen --components-json components.json --holder-cert ek.pem ...`.
- Set `--paccor-os` to **the OS on which PACCOR will validate the
  certificate** (default `linux`). PACCOR itself changes some strings by OS
  (PCI bridge subsystem IDs, DSN byte order). Either format can be produced
  from a report taken on either OS.
- Anything that may not match is printed as `warning:` (PCIe VPD not in a
  Windows / UEFI report, no DSN on Windows 10, a NIC MAC that could not be
  read, ...). For `--paccor-os linux`, collect on Linux as root so that VPD is
  included.
- `--holder-cert-out` works only when there is an EK certificate (`pf-check`
  reports `ready`).

## 4c. UEFI collection (optional, without starting an OS)

- Put `hwpassport.efi` on the USB stick and start it from the firmware boot
  menu. With a SystemRescue stick, add a menu entry to the file
  `boot/grub/custom.cfg` on the stick:

  ```
  menuentry 'hwpassport: UEFI hardware collection (read-only)' {
      insmod chain
      chainloader /EFI/hwpassport/hwpassport.efi
  }
  ```

- It does not start while Secure Boot is enabled: disable Secure Boot for the
  collection, or sign the binary for the platform.
- Results are written to the volume `hwpassport.efi` was started from (the USB
  stick), as `\hwpassport\uefi-<date>-<time>.json` and
  `\hwpassport\uefi-<date>-<time>-smbios.bin`. SMBIOS, CPUID, TPM, PCI, NVMe,
  ATA and NIC are collected.
- NIC MAC addresses are read only when a UEFI network driver is loaded;
  otherwise they are recorded as unavailable. On the AMI Aptio firmware tested,
  setting "Launch PXE OpROM" (Boot tab) to Enabled loaded it for the onboard
  LAN; the setting name differs between vendors. Wi-Fi usually has no UEFI
  driver and stays unavailable.
- Compare with the Windows / Linux tool, e.g.
  `.\hwpassport.exe diff E:\hwpassport\uefi-....json windows.json`. Values
  that UEFI could not read (e.g. a Wi-Fi MAC) appear as `??` and make the
  verdict `partially_verified`. A network adapter visible to one environment
  only (e.g. a USB Wi-Fi adapter without a UEFI driver) appears as `L-ONLY` /
  `R-ONLY` and makes it `inconsistent`.

## 5. Files to bring back

- `windows.json`, `linux.json`
- `windows-smbios.bin`, `linux-smbios.bin`
- The output of `--version` and `capabilities` on each OS (a screenshot is fine)
- The output of `diff` and `pf-check` (e.g. `... > diff.txt`)
- (When using PACCOR) `components.json`
- (When using UEFI) `uefi-....json` and `uefi-...-smbios.bin`

These files contain serial numbers, UUIDs, MAC addresses and EK certificates of
the verified PC. Handle them with care.
