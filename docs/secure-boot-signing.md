# Running hwpassport with Secure Boot enabled (MOK signing)

Status: **preparation only. Not tested on real hardware.** This document describes a
possible "option 2": sign `hwpassport.efi` with your own key and enroll that key on each
PC so the firmware accepts it with Secure Boot ON. Today hwpassport only runs with
Secure Boot OFF.

Japanese version: `docs/secure-boot-signing.ja.md`. Helper scripts: `tools/secureboot/`.

## 1. Background (brief)

- **Secure Boot**: UEFI firmware only starts EFI binaries whose signature chains to a key in
  its trust database (`db`). The default `db` contains Microsoft keys.
- **shim**: a small Microsoft-signed first-stage loader used by Linux distributions. It
  trusts the distribution's own key, which is compiled into shim, and additional keys
  listed in the **MOK** list.
- **MOK (Machine Owner Key)**: a key the machine owner adds to the MOK list stored in NVRAM.
  Binaries signed with it load under shim with Secure Boot on. Source:
  [shim README](https://github.com/rhboot/shim/blob/main/README.md) ("MOK" and "MokManager"
  are described in the shim BUILDING and testplan documents, see section 9).
- **MokManager** (`mmx64.efi`): a small UEFI program, shipped with shim, that runs at boot
  when a MOK change is pending. It asks for the one-time password set when the change was
  queued, then applies the change. Source for behaviour: unverified in this session beyond
  the shim build documentation ("the install target includes MokManager").
- **mokutil**: Linux tool that queues MOK changes (`--import`, `--delete`) and lists the
  keys ([mokutil man page](https://manpages.ubuntu.com/manpages/noble/man1/mokutil.1.html)).
  A queued change takes effect only after MokManager runs at the next reboot.

## 2. One-time key generation

Run once. Keep the output offline.

```sh
tools/secureboot/make-mok-key.sh "PF Cert Local MOK 2026" <dir>
```

```powershell
tools/secureboot/make-mok-key.ps1 -CN "PF Cert Local MOK 2026" -OutDir <dir>
```

Produces:

| File | Format | Use |
|---|---|---|
| `MOK.key` | PEM, RSA 2048, unencrypted | **Private key.** Signing only. Never copy to the USB stick or into the repository. |
| `MOK.crt` | PEM X.509 | Certificate for signing tools |
| `MOK.cer` | DER X.509 | Enrollment (`mokutil --import`). Copy to the USB stick if needed. |

Certificate properties: RSA 2048, SHA-256, 10-year validity, `CA:FALSE`,
`keyUsage=digitalSignature`, `extendedKeyUsage=codeSigning`. The codeSigning EKU is what
shim's `ENABLE_CODESIGN_EKU` option requires ([shim BUILDING](https://github.com/rhboot/shim/blob/main/BUILDING)).

Keep the private key offline and backed up in two places you control. If it leaks, anyone
can sign binaries that your PCs will trust; if it is lost, you cannot sign new builds with
the same enrolled key (you would enroll a new one on each PC).

## 3. Signing hwpassport.efi

Build as usual:

```
cargo build --release -p hwpassport-uefi --target x86_64-unknown-uefi
```

Sign (the input is never modified; the output must be a new file):

```sh
tools/secureboot/sign-efi.sh hwpassport.efi MOK.key MOK.crt hwpassport.signed.efi   # Linux, sbsigntools
```

```powershell
tools/secureboot/sign-efi.ps1 -In hwpassport.efi -Key MOK.key -Cert MOK.crt -Out hwpassport.signed.efi   # Windows, osslsigncode
```

Both scripts print the SHA-256 of the signed file. Record it with the USB build.
Signing is a single step per build; rebuilding `hwpassport.efi` requires re-signing.

## 4. Boot chain options

Secure Boot checks each binary in the chain. Only the options below are considered here.

### Option (a): Microsoft-signed shim as the loader, your signed file as the second stage (recommended to try first)

Layout on the USB EFI System Partition (ESP) (`EFI/BOOT/` is the removable-media path):

```
EFI/BOOT/BOOTX64.EFI   <- a Microsoft-signed shimx64.efi (from a distribution package)
EFI/BOOT/mmx64.efi     <- MokManager from the same distribution package
EFI/BOOT/grubx64.efi   <- your signed hwpassport.signed.efi, renamed
```

shim loads a second stage named `grubx64.efi` from its own directory (name taken from shim's
default; verify against the shim version you use). It verifies that file against its
built-in vendor key and the MOK list. Your MOK-signed file passes after enrollment.
Source for shim's MOK-based verification: [shim README](https://github.com/rhboot/shim/blob/main/README.md).

Caveats:
- The file is not GRUB. hwpassport does not expect to be started by a bootloader that
  passes it a loaded-image handle in a specific way. Whether it still finds its own device
  and writes to `\hwpassport\` under this layout is **unverified**.
- Distribution shim binaries can be swapped out in later releases; pin the exact version
  and its SHA-256 used in your USB build.
- The shim from a distribution is trusted by Microsoft; you do not sign shim yourself.

### Option (b): distribution shim + signed GRUB, chainload hwpassport from GRUB

Under Secure Boot, GRUB's `chainloader` command verifies the target image through the
shim lock protocol (the `shim_lock` verifier), so a MOK-signed `hwpassport.signed.efi`
can be chainloaded when GRUB itself was started by shim and Secure Boot is enabled
([GNU GRUB manual, UEFI secure boot and shim](https://www.gnu.org/software/grub/manual/grub/html_node/UEFI-secure-boot-and-shim.html)).
GRUB's lockdown mode also restricts some commands when Secure Boot is on.

Conditions:
- The GRUB binary must be the distribution's signed `grubx64.efi` (or your own build
  signed by a key shim trusts). An unsigned GRUB does not get the shim lock protocol.
- The boot entry in `boot/grub/custom.cfg` (`chainloader /EFI/hwpassport/hwpassport.efi`)
  must point to the **signed** file.

### Does SystemRescue's boot media support Secure Boot?

**Not established. Treat as unsupported unless you verify it yourself.**

- The SystemRescue site describes the ISO as bootable from CD/DVD or USB; the pages we read
  did not mention Secure Boot, shim, or signed bootloaders
  ([system-rescue.org](https://system-rescue.org/)).
- A SystemRescue sources issue reports that with Secure Boot and shim, GRUB drops to its
  command line instead of showing the menu, and that loading the config manually fails with
  "prohibited by secure boot policy". Its status was not visible; there were no maintainer
  replies on the page ([gitlab issue 420](https://gitlab.com/systemrescue/systemrescue-sources/-/issues/420)).

Therefore, with the stock SystemRescue USB, option (b) is **not** expected to work with
Secure Boot on. Option (a) avoids GRUB entirely and does not depend on SystemRescue.
A possible variant is to build the USB around a distribution's signed shim and GRUB and
place `custom.cfg` there. This was **not tested**.

## 5. Enrolling the key on each PC

Enrollment must be done **once per PC**, with physical access (a keyboard at the console).
It queues a change that MokManager applies at the next boot.

### Method A: mokutil from a Linux on that PC

1. Boot any Linux on the target PC (with Secure Boot still enabled is fine).
2. Copy `MOK.cer` to the PC.
3. Queue the import:
   ```sh
   sudo mokutil --import MOK.cer
   ```
   mokutil asks for a one-time password (common practice; **the man page we read does not
   confirm the password prompt**, verify on your mokutil version). Remember it.
4. Reboot. The blue MokManager screen appears. Choose **Enroll MOK**, **Continue**,
   **Yes**, enter the password, then **Reboot**.

### Method B: "Enroll key from disk" in MokManager

MokManager's menu offers **Enroll key from disk**, which can read `MOK.cer` from a USB
stick. The catch: MokManager normally starts only when a MOK change is pending, and that
pending request is stored in the PC's NVRAM. Without a Linux on the PC, there is no standard
way to queue the request, so this method is **not a standalone route** in the flow described
here. Starting `mmx64.efi` directly from the firmware boot menu is **unverified**.

If you use it: put `MOK.cer` on a FAT USB stick, let MokManager start, choose
**Enroll key from disk**, select `MOK.cer`, confirm, and reboot.

Method A is the documented route. Neither method was tested on hardware.

## 6. Verification steps

On the target PC after enrollment, from a Linux shell:

```sh
mokutil --sb-state        # expect: SecureBoot enabled
mokutil --list-enrolled   # expect the PF Cert MOK subject (CN) listed
```

Then boot the USB with Secure Boot ON and check that hwpassport starts and writes its
output to `\hwpassport\` on the USB. Compare the file SHA-256 with the one printed at
signing time.

## 7. Removing the key

From Linux on the PC:

```sh
sudo mokutil --delete MOK.cer
```

Reboot and confirm removal in MokManager (**Delete MOK**). Enrollment and removal both
need the MokManager step at the next boot.

Alternatively, clear all MOK keys from the firmware (usually "Reset to setup mode" or
"Restore default keys" in the Secure Boot menu). Note that this may also reset other keys.

## 8. Risks and caveats

- **Secured-core PCs and "Allow Microsoft 3rd party UEFI CA" disabled**: loading a
  Microsoft-signed shim needs the Microsoft 3rd-party CA in `db`. Enterprise or Secured-core
  policies can remove it. **Unverified for your models.**
- **SBAT revocations**: shim's SBAT mechanism blocks old shim builds with known
  vulnerabilities. A shim that was fine yesterday can be refused after an update. Always
  use the current shim.
- **Microsoft UEFI CA 2011 to 2023 transition**: Microsoft says the KEK CA 2011 expires
  June 2026 and that expiry does not invalidate binaries already signed with it, but devices
  without the 2023 certificate may fail to boot newly signed shims. Since 2025 Microsoft has
  returned shim submissions signed with both the 2011 and 2023 certificates, according to
  LWN's report ([Microsoft support](https://support.microsoft.com/help/5062710),
  [Microsoft Tech Community](https://techcommunity.microsoft.com/t5/hardware-dev-center/signing-with-the-new-2023-microsoft-uefi-certificates-what/ba-p/4455787),
  [LWN](https://lwn.net/Articles/1079808/)). The current state on your PCs must be checked
  (e.g. `mokutil --list-enrolled` or firmware DB); **this was not verified on hardware.**
  Firmware reset to defaults that lack the 2023 certificate can block Windows boot
  components too (Microsoft's warning).
- **Physical presence**: enrollment needs someone at the PC once. There is no remote path.
- **Secure Boot off**: hwpassport still runs with it off, as today. Nothing here changes that.
- **Measured boot (PCR7)**: loading MOK-signed binaries and shim changes the TPM PCR values
  (shim extends PCRs with digests of the images it loads, per its README). **hwpassport does
  not read PCRs**, so this has no effect on its output. Any future attestation use would need
  a separate review.
- **Key compromise**: a leaked `MOK.key` lets anyone run signed code on enrolled PCs. Delete
  the enrollment (section 7) on any PC if the key may be exposed.
- **Trust of the USB**: only the signature is checked. The file on the USB can be replaced by
  anyone with write access to it; compare SHA-256 values.

## 9. What was NOT tested on real hardware

- No real PC was booted with Secure Boot on. No enrollment was performed.
- sbsign/sbverify and osslsigncode were not installed; the signing step has not been run.
  The generated keys were checked with openssl only.
- Whether hwpassport works when loaded as `grubx64.efi` under shim (option a) is unknown.
- Whether SystemRescue's boot path supports Secure Boot is unknown (see section 4).
- The shim/MokManager behaviour described above is from the shim documentation and common
  distribution practice; the BUILDING and testplan documents were not read in full.

## 10. Sources

- shim README: https://github.com/rhboot/shim/blob/main/README.md
- shim BUILDING (VENDOR_CERT_FILE, ENABLE_SHIM_CERT, ENABLE_CODESIGN_EKU, MokManager):
  https://github.com/rhboot/shim/blob/main/BUILDING
- mokutil man page: https://manpages.ubuntu.com/manpages/noble/man1/mokutil.1.html
- GNU GRUB manual, UEFI secure boot and shim:
  https://www.gnu.org/software/grub/manual/grub/html_node/UEFI-secure-boot-and-shim.html
- SystemRescue: https://system-rescue.org/
- SystemRescue sources issue 420 (GRUB under Secure Boot):
  https://gitlab.com/systemrescue/systemrescue-sources/-/issues/420
- Microsoft, Secure Boot certificate expiration and CA updates: https://support.microsoft.com/help/5062710
- Microsoft Tech Community, signing with the 2023 certificates:
  https://techcommunity.microsoft.com/t5/hardware-dev-center/signing-with-the-new-2023-microsoft-uefi-certificates-what/ba-p/4455787
- LWN, shim and the 2023 certificates: https://lwn.net/Articles/1079808/
- Fedora self-signing notes (pesign/efitools approach, for comparison):
  https://fedoraproject.org/wiki/User:Pjones/SecureBootSelfSigning
