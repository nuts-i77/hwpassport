# Third-party notices

## Test certificates

`crates/core/testdata/` contains four public CA certificates of Infineon
Technologies AG, published at `http://pki.infineon.com/` and referenced from
the Authority Information Access extension of Infineon OPTIGA™ TPM endorsement
key certificates:

- `OptigaRsaRootCA.crt`: Infineon OPTIGA(TM) RSA Root CA
- `OptigaRsaMfrCA042.crt`: Infineon OPTIGA(TM) TPM 2.0 RSA CA 042
- `OptigaEccRootCA.crt`: Infineon OPTIGA(TM) ECC Root CA
- `OptigaEccMfrCA042.crt`: Infineon OPTIGA(TM) TPM 2.0 ECC CA 042

They are used only as test vectors for signature verification. They are not
built into the program, and nothing is trusted by default.

## Interoperability references

hwpassport reproduces the output format of
[PACCOR](https://github.com/nsacyber/paccor) (Apache-2.0) for interoperability.
No PACCOR code is included. "OPTIGA" is a trademark of Infineon Technologies AG.
Other names are trademarks of their respective owners.

## Rust crates

Binaries built from this repository include the following crates (from
`Cargo.lock`, version 0.10.0). All are distributed under permissive licenses,
except `ucs2`, which uses the file-level copyleft MPL-2.0. It is used
unmodified by the UEFI build, and its source code is available at
<https://crates.io/crates/ucs2>.

| License | Crates |
|---|---|
| MIT OR Apache-2.0 | bit_field, bitflags, block-buffer, cfg-if, cpufeatures, crypto-common, digest, hmac, itoa, lazy_static, libc, log, num-integer, num-iter, num-traits, ppv-lite86, rand, rand_chacha, rand_core, rsa, serde, serde_core, serde_json, sha1, sha2, smallvec, typenum, uefi, uefi-macros, uefi-raw, uguid, windows-sys, windows-targets (and its platform crates) |
| Apache-2.0 OR MIT | base16ct, base64ct, const-oid, crypto-bigint, der, ecdsa, elliptic-curve, p256, p384, p521, pkcs1, pkcs8, primeorder, rfc6979, sec1, signature, spki, zeroize |
| MIT/Apache-2.0 | ff, group, num-bigint-dig |
| MIT | generic-array, libm, ptr_meta, spin, zmij |
| BSD-2-Clause OR Apache-2.0 OR MIT | zerocopy |
| Unlicense OR MIT | memchr |
| BSD-3-Clause | subtle — Copyright (c) 2016-2017 Isis Agora Lovecruft, Henry de Valence; Copyright (c) 2016-2024 Isis Agora Lovecruft. All rights reserved. |
| MPL-2.0 | ucs2 |

Build-time-only crates (proc-macro2, quote, syn, serde_derive, ptr_meta_derive,
zerocopy-derive, unicode-ident, autocfg, version_check) are not part of the
binaries.

Regenerate this list after dependency updates, for example with
`cargo metadata --format-version 1` or `cargo about`.
