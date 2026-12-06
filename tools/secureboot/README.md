# tools/secureboot

Helper scripts for signing `hwpassport.efi` with your own Machine Owner Key (MOK)
so it can run with Secure Boot enabled. Background, boot-chain options and the
enrollment procedure are in `docs/secure-boot-signing.md` (English) and
`docs/secure-boot-signing.ja.md` (Japanese).

| Script | Platform | Purpose |
|---|---|---|
| `make-mok-key.sh` | Linux / macOS / Git Bash | Create `MOK.key`, `MOK.crt`, `MOK.cer` (openssl) |
| `make-mok-key.ps1` | Windows PowerShell 5.1+ | Same, using openssl from PATH or Git for Windows |
| `sign-efi.sh` | Linux (sbsigntools) | Sign with `sbsign`, verify with `sbverify` |
| `sign-efi.ps1` | Windows | Sign with `osslsigncode` (not bundled, not downloaded by the script) |

All scripts refuse to overwrite existing output files and never modify their input.

## 1. Create the key (once)

```sh
./make-mok-key.sh "PF Cert Local MOK 2026" ~/secure-keys/pf-mok
```

```powershell
.\make-mok-key.ps1 -CN "PF Cert Local MOK 2026" -OutDir "$HOME\secure-keys\pf-mok"
```

Outputs: `MOK.key` (private, keep offline and secret), `MOK.crt` (PEM), `MOK.cer` (DER,
used for enrollment). Validity 10 years, `extendedKeyUsage=codeSigning`.
Do not put `MOK.key` in the project directory or in any git repository.

## 2. Sign the binary

Linux:

```sh
./sign-efi.sh hwpassport.efi ~/secure-keys/pf-mok/MOK.key ~/secure-keys/pf-mok/MOK.crt hwpassport.signed.efi
```

Windows (after installing osslsigncode, see the header of `sign-efi.ps1`):

```powershell
.\sign-efi.ps1 -In hwpassport.efi -Key "$HOME\secure-keys\pf-mok\MOK.key" -Cert "$HOME\secure-keys\pf-mok\MOK.crt" -Out hwpassport.signed.efi
```

Both print the SHA-256 of the signed file. Record it with the release.

## 3. Enroll on each PC

See the enrollment section of `docs/secure-boot-signing.md`. In short:
`mokutil --import MOK.cer` on a Linux running on that PC, then reboot and confirm
in MokManager, or use "Enroll key from disk" in MokManager directly.

## Requirements

- openssl 1.1.1 or later (for `make-mok-key.*`)
- sbsigntools (`sbsign`, `sbverify`) for `sign-efi.sh`
- osslsigncode for `sign-efi.ps1`

## Testing status

- `make-mok-key.sh`: generated keys under Git Bash with openssl 3.5.7; checked CN,
  validity, codeSigning EKU, key/cert match, and overwrite refusal.
- `make-mok-key.ps1`: generated keys via Windows PowerShell 5.1 with Git's openssl;
  overwrite refusal checked.
- `sign-efi.sh` and `sign-efi.ps1`: parsed and argument/guard paths checked. The actual
  signing step has NOT been run (sbsign and osslsigncode were not installed).
