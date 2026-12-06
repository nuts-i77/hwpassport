# Sign a UEFI PE binary (e.g. hwpassport.efi) with a MOK key using osslsigncode,
# then verify it and print the SHA-256 of the result.
# The input file is never modified. The output must not already exist.
#
# osslsigncode is NOT bundled and this script does not download it.
# Get it from the project's releases page (https://github.com/mtrojnar/osslsigncode),
# or install with a package manager (e.g. winget / scoop / MSYS2), then put
# osslsigncode.exe on PATH or pass -OsslSigncode with the full path.
#
# Usage:
#   .\sign-efi.ps1 -In hwpassport.efi -Key MOK.key -Cert MOK.crt -Out hwpassport.signed.efi

param(
    [Parameter(Mandatory = $false)] [string]$In,
    [Parameter(Mandatory = $false)] [string]$Key,
    [Parameter(Mandatory = $false)] [string]$Cert,
    [Parameter(Mandatory = $false)] [string]$Out,
    [Parameter(Mandatory = $false)] [string]$OsslSigncode
)

$ErrorActionPreference = 'Stop'

function Show-Usage {
    @'
Usage: sign-efi.ps1 -In <input.efi> -Key <MOK.key> -Cert <MOK.crt> -Out <output.efi> [-OsslSigncode <path>]

  -In            Unsigned EFI binary to sign (left unchanged).
  -Key           PEM private key from make-mok-key.ps1 / make-mok-key.sh.
  -Cert          PEM certificate matching the key.
  -Out           Output path. Must not already exist.
  -OsslSigncode  Optional full path to osslsigncode.exe if not on PATH.

Get osslsigncode: https://github.com/mtrojnar/osslsigncode (not downloaded by this script).
'@ | Write-Host
}

if ([string]::IsNullOrWhiteSpace($In) -or [string]::IsNullOrWhiteSpace($Key) -or
    [string]::IsNullOrWhiteSpace($Cert) -or [string]::IsNullOrWhiteSpace($Out)) {
    Show-Usage
    exit 2
}

# Locate osslsigncode.
if ($OsslSigncode) {
    $tool = $OsslSigncode
} else {
    $cmd = Get-Command osslsigncode -ErrorAction SilentlyContinue
    if (-not $cmd) {
        Write-Error 'osslsigncode not found. Install it (see the header of this script) or pass -OsslSigncode <path>.'
    }
    $tool = $cmd.Source
}
if (-not (Test-Path -LiteralPath $tool)) {
    Write-Error "osslsigncode not found at: $tool"
}

foreach ($f in @($In, $Key, $Cert)) {
    if (-not (Test-Path -LiteralPath $f -PathType Leaf)) {
        Write-Error "file not found: $f"
    }
}

if (Test-Path -LiteralPath $Out) {
    Write-Error "output already exists: $Out (refusing to overwrite)."
}

$inFull = (Resolve-Path -LiteralPath $In).ProviderPath
$outFull = [System.IO.Path]::GetFullPath((Join-Path (Get-Location) $Out))
if ($inFull -eq $outFull) {
    Write-Error 'output must differ from input.'
}

& $tool sign -certs $Cert -key $Key -h sha256 -in $inFull -out $outFull
if ($LASTEXITCODE -ne 0) { Write-Error "osslsigncode sign failed (exit $LASTEXITCODE)." }

Write-Host 'Verifying signature (osslsigncode verify):'
& $tool verify -in $outFull
if ($LASTEXITCODE -ne 0) {
    Write-Error "osslsigncode verify reported a failure (exit $LASTEXITCODE). Review the output above."
}

Write-Host ''
Write-Host "Input unchanged: $inFull"
Write-Host "Signed output:   $outFull"
$hash = Get-FileHash -LiteralPath $outFull -Algorithm SHA256
Write-Host "SHA-256: $($hash.Hash)"
