param([string]$dir, [string]$ours = "ours.json")
# Compare PACCOR collector outputs (Smbios.txt / Pcie.txt / Storage.txt, and
# PLATFORM from platform.json or paccor-allcomponents.json) with an
# hwpassport export-paccor JSON, component by component (order-independent).
function Canon($c) {
    $p = @()
    $p += "CLASS=" + $c.COMPONENTCLASS.COMPONENTCLASSREGISTRY + "/" + $c.COMPONENTCLASS.COMPONENTCLASSVALUE
    foreach ($k in "MANUFACTURER","MODEL","SERIAL","REVISION","FIELDREPLACEABLE") {
        if ($null -ne $c.$k) { $p += "$k=[" + $c.$k + "]" }
    }
    if ($c.ADDRESSES) { foreach ($a in $c.ADDRESSES) { foreach ($n in $a.PSObject.Properties) { $p += "ADDR " + $n.Name + "=" + $n.Value } } }
    $p -join " "
}
$theirs = @()
foreach ($f in "Smbios.txt","Pcie.txt","Storage.txt") {
    $path = Join-Path $dir $f
    if (Test-Path $path) {
        $txt = (Get-Content $path -Raw -Encoding UTF8)
        if ($txt) { $txt = $txt.Trim().TrimStart([char]0xFEFF) }
        if ($txt -and $txt.StartsWith("{")) { $theirs += (ConvertFrom-Json ("[" + $txt + "]")) }
    }
}
$oursObj = Get-Content (Join-Path $dir $ours) -Raw -Encoding UTF8 | ConvertFrom-Json
$regs = $theirs | ForEach-Object { $_.COMPONENTCLASS.COMPONENTCLASSREGISTRY } | Sort-Object -Unique
$oursC = $oursObj.COMPONENTS | Where-Object { $regs -contains $_.COMPONENTCLASS.COMPONENTCLASSREGISTRY }
$t = [System.Collections.ArrayList]@($theirs | ForEach-Object { Canon $_ })
$o = [System.Collections.ArrayList]@($oursC | ForEach-Object { Canon $_ })
$onlyT = @()
foreach ($x in @($t)) { $i = $o.IndexOf($x); if ($i -ge 0) { $o.RemoveAt($i) } else { $onlyT += $x } }
"registries compared: " + ($regs -join ", ")
"PACCOR={0} ours={1} matched={2}" -f $t.Count, @($oursC).Count, ($t.Count - $onlyT.Count)
"--- only PACCOR"; $onlyT
"--- only ours"; $o
$plat = $null
foreach ($f in "platform.json","paccor-allcomponents.json") { $p = Join-Path $dir $f; if (Test-Path $p) { $plat = (Get-Content $p -Raw -Encoding UTF8 | ConvertFrom-Json).PLATFORM; break } }
if ($plat) { "PLATFORM equal: " + (($plat | ConvertTo-Json -Compress) -eq ($oursObj.PLATFORM | ConvertTo-Json -Compress)) }
