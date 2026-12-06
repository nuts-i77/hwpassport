#!/usr/bin/env bash
# Sign a UEFI PE binary (e.g. hwpassport.efi) with a MOK key using sbsign,
# then verify the signature with sbverify and print the SHA-256 of the result.
#
# The input file is never modified. The output must not already exist.
#
# Requires: sbsign and sbverify (package "sbsigntools"), sha256sum.

set -euo pipefail

usage() {
    cat <<'EOF'
Usage: sign-efi.sh <input.efi> <MOK.key> <MOK.crt> <output.efi>

  <input.efi>  Unsigned EFI binary to sign (left unchanged).
  <MOK.key>    PEM private key from make-mok-key.sh.
  <MOK.crt>    PEM certificate matching the key (sbsign uses PEM here).
  <output.efi> Path for the signed binary. Must not already exist.

Example:
  sign-efi.sh hwpassport.efi MOK.key MOK.crt hwpassport.signed.efi

Install sbsigntools: Debian/Ubuntu "apt install sbsigntool",
Fedora "dnf install sbsigntools". Not available on Windows natively.
EOF
    exit 2
}

if [ "$#" -ne 4 ]; then
    usage
fi

IN="$1"
KEY="$2"
CRT="$3"
OUT="$4"

for cmd in sbsign sbverify sha256sum; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "error: $cmd not found in PATH (install sbsigntools)" >&2
        exit 1
    fi
done

for f in "$IN" "$KEY" "$CRT"; do
    if [ ! -f "$f" ]; then
        echo "error: file not found: $f" >&2
        exit 1
    fi
done

if [ -e "$OUT" ]; then
    echo "error: output already exists: $OUT (refusing to overwrite)" >&2
    exit 1
fi

# Guard against OUT naming the same file as IN (even via a symlink or relative path).
IN_REAL="$(readlink -f "$IN")"
OUT_DIR="$(dirname "$OUT")"
if [ ! -d "$OUT_DIR" ]; then
    echo "error: output directory does not exist: $OUT_DIR" >&2
    exit 1
fi
OUT_REAL="$(readlink -f "$OUT_DIR")/$(basename "$OUT")"
if [ "$IN_REAL" = "$OUT_REAL" ]; then
    echo "error: output must differ from input" >&2
    exit 1
fi

sbsign --key "$KEY" --cert "$CRT" --output "$OUT" "$IN"

echo "Verifying signature:"
sbverify --cert "$CRT" "$OUT"

echo
echo "Input unchanged: $IN"
echo "Signed output:   $OUT"
echo "SHA-256:"
sha256sum "$OUT"
