#!/usr/bin/env bash
# Create a Machine Owner Key (MOK) pair for signing hwpassport.efi.
#
# Output (in the output directory, default: current directory):
#   MOK.key  PEM RSA-2048 private key (mode 600). KEEP OFFLINE AND SECRET.
#   MOK.crt  X.509 certificate, PEM.
#   MOK.cer  Same certificate, DER (this is the file mokutil --import needs).
#
# Certificate: CN from the first argument, 10 years, extendedKeyUsage=codeSigning.
# Existing MOK.key / MOK.crt / MOK.cer are never overwritten.

set -euo pipefail

usage() {
    cat <<'EOF'
Usage: make-mok-key.sh <CN> [output-dir]

  <CN>          Certificate common name, e.g. "PF Cert Local MOK 2026".
                Must not contain "/" (it is used inside the openssl -subj option).
  [output-dir]  Directory to create MOK.key, MOK.crt, MOK.cer in.
                Default: current directory. Created if it does not exist.

Requires: openssl (1.1.1 or later).

This script refuses to overwrite existing MOK.key, MOK.crt or MOK.cer.
See docs/secure-boot-signing.md for the full procedure.
EOF
    exit 2
}

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
    usage
fi

CN="$1"
OUT="${2:-.}"

if [ -z "$CN" ]; then
    echo "error: CN must not be empty" >&2
    exit 2
fi
case "$CN" in
    *"/"*) echo "error: CN must not contain '/'" >&2; exit 2 ;;
esac

if ! command -v openssl >/dev/null 2>&1; then
    echo "error: openssl not found in PATH" >&2
    exit 1
fi

mkdir -p "$OUT"

for f in MOK.key MOK.crt MOK.cer; do
    if [ -e "$OUT/$f" ]; then
        echo "error: $OUT/$f already exists; refusing to overwrite" >&2
        exit 1
    fi
done

# Git Bash (MSYS) rewrites arguments that look like POSIX paths, which turns
# the "/CN=..." subject into a Windows path. Exclude that prefix only; file
# paths must still be converted for the native Windows openssl.exe.
# No-op on Linux and macOS.
export MSYS2_ARG_CONV_EXCL='/CN='

# Private key must not be readable by others, even briefly.
umask 077

# The files did not exist before this run (checked above), so remove
# whatever this run created if anything fails.
cleanup_on_error() {
    rm -f "$OUT/MOK.key" "$OUT/MOK.crt" "$OUT/MOK.cer"
    echo "error: key generation failed; partial files removed" >&2
}
trap cleanup_on_error ERR

openssl req -x509 -newkey rsa:2048 -sha256 -days 3650 -nodes \
    -keyout "$OUT/MOK.key" \
    -out "$OUT/MOK.crt" \
    -subj "/CN=$CN/" \
    -addext "basicConstraints=critical,CA:FALSE" \
    -addext "keyUsage=critical,digitalSignature" \
    -addext "extendedKeyUsage=codeSigning"

openssl x509 -in "$OUT/MOK.crt" -outform DER -out "$OUT/MOK.cer"
chmod 600 "$OUT/MOK.key"
trap - ERR

echo "Created:"
echo "  $OUT/MOK.key  (PRIVATE - keep offline and secret)"
echo "  $OUT/MOK.crt  (PEM certificate)"
echo "  $OUT/MOK.cer  (DER certificate, for mokutil --import)"
echo
echo "Subject:  $(openssl x509 -in "$OUT/MOK.crt" -noout -subject)"
echo "Validity: $(openssl x509 -in "$OUT/MOK.crt" -noout -startdate -enddate | tr '\n' ' ')"
echo "SHA-256 fingerprint of MOK.cer:"
openssl x509 -in "$OUT/MOK.cer" -inform DER -noout -fingerprint -sha256
