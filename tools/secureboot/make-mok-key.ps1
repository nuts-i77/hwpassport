# Create a Machine Owner Key (MOK) pair for signing hwpassport.efi on Windows.
#
# Output (in OutDir, default: current directory):
#   MOK.key  PEM RSA-2048 private key. KEEP OFFLINE AND SECRET.
#   MOK.crt  X.509 certificate, PEM.
#   MOK.cer  Same certificate, DER (the file mokutil --import needs).
#
# Certificate: CN from -CN, 10 years, extendedKeyUsage=codeSigning.
# Existing MOK.key / MOK.crt / MOK.cer are never overwritten.
# Uses openssl from PATH, or Git for Windows' openssl if present.
#
# Usage:
#   .\make-mok-key.ps1 -CN "PF Cert Local MOK 2026" [-OutDir <dir>]

param(
    [Parameter(Mandatory = $false, Position = 0)]
    [string]$CN,

    [Parameter(Mandatory = $false, Position = 1)]
    [string]$OutDir = '.'
)

$ErrorActionPreference = 'Stop'

function Show-Usage {
    @'
Usage: make-mok-key.ps1 -CN <name> [-OutDir <dir>]

  -CN       Certificate common name, e.g. "PF Cert Local MOK 2026".
            Must not contain "/".
  -OutDir   Directory for MOK.key, MOK.crt, MOK.cer. Default: current directory.

Requires openssl (on PATH, or Git for Windows at
"C:\Program Files\Git\usr\bin\openssl.exe").
Refuses to overwrite existing MOK.key / MOK.crt / MOK.cer.
See docs/secure-boot-signing.md for the full procedure.
'@ | Write-Host
}

if ([string]::IsNullOrWhiteSpace($CN)) {
    Show-Usage
    exit 2
}
if ($CN.Contains('/')) {
    Write-Error "CN must not contain '/'."
}

# Locate openssl.
$openssl = $null
$cmd = Get-Command openssl -ErrorAction SilentlyContinue
if ($cmd) {
    $openssl = $cmd.Source
} else {
    $candidates = @(
        'C:\Program Files\Git\usr\bin\openssl.exe',
        'C:\Program Files\Git\mingw64\bin\openssl.exe'
    )
    foreach ($c in $candidates) {
        if (Test-Path -LiteralPath $c) { $openssl = $c; break }
    }
}
if (-not $openssl) {
    Write-Error 'openssl not found. Install Git for Windows or add openssl to PATH.'
}

if (-not (Test-Path -LiteralPath $OutDir)) {
    New-Item -ItemType Directory -Path $OutDir | Out-Null
}
$key = Join-Path $OutDir 'MOK.key'
$crt = Join-Path $OutDir 'MOK.crt'
$cer = Join-Path $OutDir 'MOK.cer'

foreach ($f in @($key, $crt, $cer)) {
    if (Test-Path -LiteralPath $f) {
        Write-Error "$f already exists; refusing to overwrite."
    }
}

& $openssl req -x509 -newkey rsa:2048 -sha256 -days 3650 -nodes `
    -keyout $key `
    -out $crt `
    -subj "/CN=$CN/" `
    -addext "basicConstraints=critical,CA:FALSE" `
    -addext "keyUsage=critical,digitalSignature" `
    -addext "extendedKeyUsage=codeSigning"
if ($LASTEXITCODE -ne 0) { Write-Error "openssl req failed (exit $LASTEXITCODE)." }

& $openssl x509 -in $crt -outform DER -out $cer
if ($LASTEXITCODE -ne 0) { Write-Error "openssl x509 (DER) failed (exit $LASTEXITCODE)." }

# Restrict the private key to the current user (best effort on Windows ACLs).
try {
    $acl = Get-Acl -LiteralPath $key
    $acl.SetAccessRuleProtection($true, $false)
    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
        [System.Security.Principal.WindowsIdentity]::GetCurrent().Name,
        'FullControl', 'Allow')
    $acl.AddAccessRule($rule)
    Set-Acl -LiteralPath $key -AclObject $acl
} catch {
    Write-Warning "Could not restrict ACL on MOK.key: $($_.Exception.Message)"
}

Write-Host 'Created:'
Write-Host "  $key  (PRIVATE - keep offline and secret)"
Write-Host "  $crt  (PEM certificate)"
Write-Host "  $cer  (DER certificate, for mokutil --import)"
Write-Host ''
& $openssl x509 -in $crt -noout -subject -startdate -enddate
& $openssl x509 -in $cer -inform DER -noout -fingerprint -sha256
