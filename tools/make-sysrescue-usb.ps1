<#
.SYNOPSIS
  Create a UEFI-bootable SystemRescue USB stick for hwpassport verification.

.DESCRIPTION
  Erases the given USB disk, creates one GPT/FAT32 partition labelled with the
  ISO's archiso label, copies the ISO contents (names lowercased to match the
  ISO's Rock Ridge names) and adds the extra files (sysrescue.d YAML, hwpassport).
  Must be run as Administrator. Refuses to touch anything that is not the
  expected USB disk.
#>
param(
    [Parameter(Mandatory)] [int]    $DiskNumber,
    [Parameter(Mandatory)] [string] $ExpectedName,
    [Parameter(Mandatory)] [string] $IsoPath,
    [Parameter(Mandatory)] [string] $ExtraDir,
    [string] $Label = 'RESCUE1303'
)
$ErrorActionPreference = 'Stop'

$disk = Get-Disk -Number $DiskNumber
if ($disk.BusType -ne 'USB' -or $disk.FriendlyName -ne $ExpectedName) {
    throw "Disk $DiskNumber is '$($disk.FriendlyName)' ($($disk.BusType)); expected USB '$ExpectedName'. Aborting."
}
if ($disk.Size -gt 64GB) { throw "Disk $DiskNumber is larger than 64 GB; refusing (FAT32 / safety)." }
Write-Host "Target: disk $DiskNumber $($disk.FriendlyName) $([math]::Round($disk.Size/1GB,1)) GB"

# 1. Erase and format
if ((Get-Disk -Number $DiskNumber).PartitionStyle -ne 'RAW') {
    Clear-Disk -Number $DiskNumber -RemoveData -RemoveOEM -Confirm:$false
}
# Clear-Disk on some removable drives leaves an empty partition table instead of RAW
$style = (Get-Disk -Number $DiskNumber).PartitionStyle
if ($style -eq 'RAW') {
    Initialize-Disk -Number $DiskNumber -PartitionStyle GPT
} elseif ($style -ne 'GPT') {
    Set-Disk -Number $DiskNumber -PartitionStyle GPT
}
Get-Partition -DiskNumber $DiskNumber -ErrorAction SilentlyContinue | Remove-Partition -Confirm:$false
$part = New-Partition -DiskNumber $DiskNumber -UseMaximumSize -AssignDriveLetter
$vol  = Format-Volume -Partition $part -FileSystem FAT32 -NewFileSystemLabel $Label -Confirm:$false
$dst  = "$($vol.DriveLetter):\"
Write-Host "Formatted $dst as FAT32 '$Label'"

# 2. Copy ISO contents.
# Do NOT copy from a Windows-mounted ISO: Windows shows only the plain ISO9660
# names (uppercase, '-' turned into '_', e.g. X86_64_EFI instead of x86_64-efi),
# which breaks GRUB module loading. bsdtar (tar.exe, built into Windows 10+)
# reads the real Rock Ridge names.
$tmp = Join-Path $env:TEMP ("sysrescue-extract-" + [guid]::NewGuid())
New-Item -ItemType Directory $tmp | Out-Null
try {
    & "$env:WINDIR\System32\tar.exe" -xf $IsoPath -C $tmp
    if ($LASTEXITCODE -ne 0) { throw "tar failed to extract $IsoPath" }
    Write-Host "Copying ISO contents..."
    Copy-Item (Join-Path $tmp '*') $dst -Recurse -Force
} finally {
    Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}

# 3. Extra files
Copy-Item (Join-Path $ExtraDir '*') $dst -Recurse -Force

# 4. Verify
$need = 'EFI\boot\bootx64.efi', 'sysresccd\x86_64\airootfs.sfs', 'sysresccd\boot\x86_64\vmlinuz', 'boot\grub\grubsrcd.cfg', 'boot\grub\x86_64-efi\efi_gop.mod', 'sysrescue.d\100-defaults.yaml', 'sysrescue.d\300-hwpassport.yaml'
foreach ($n in $need) {
    $ok = Test-Path (Join-Path $dst $n)
    Write-Host ("{0,-40} {1}" -f $n, $(if ($ok) { 'OK' } else { 'MISSING' }))
}
$iso = (Get-FileHash -Algorithm SHA256 -Path (Join-Path $dst 'sysresccd\x86_64\airootfs.sfs')).Hash
Write-Host "airootfs.sfs sha256: $iso"
Write-Host "Done. Safely eject the stick before removing it."
