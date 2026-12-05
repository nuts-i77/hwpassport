# Security policy

## Reporting a vulnerability

Please report vulnerabilities **privately** through GitHub's
"Report a vulnerability" (Security Advisories) on this repository, not in a
public issue. Reports in English or Japanese are welcome.

Please include the affected version, the environment (Windows / Linux / UEFI),
and steps or input to reproduce. Do not include real reports or SMBIOS dumps
unless they are needed; redact serial numbers and other identifiers.

## Scope

Of particular interest:

- X.509 chain verification accepting an invalid chain or signature
  (`pf-check`, `attach-ek-cert`, `verify-cert`).
- Comparison results that report `match` / `consistent` for data that was not
  actually read or does not match.
- Parsing of untrusted input (reports, certificates, SMBIOS dumps, device
  responses) causing crashes or excessive resource use.
- The UEFI application writing anywhere other than its own `\hwpassport\`
  folder, or the collectors changing device or firmware state.

## Design notes

- Collection is read-only: property queries, sysfs reads and read-only device
  commands (NVMe Identify, ATA IDENTIFY DEVICE) only. TPM access is limited to GetCapability, ReadPublic,
  NV_ReadPublic and NV_Read.
- In UEFI, the application connects drivers to controllers (like
  `connect -r`) before scanning. It opens protocols with GET_PROTOCOL and does
  not disconnect drivers.
- No trust anchor is built in: only self-signed certificates in the CA folder
  you provide are trusted. SHA-1 signatures are accepted for older TPM CAs but
  always produce a warning.
- The UEFI binary is not signed. Secure Boot must be disabled for it to run,
  or you must sign it for your platform.
