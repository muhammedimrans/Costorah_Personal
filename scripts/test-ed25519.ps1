# Tests install.ps1's own Ed25519 check against scripts/ed25519-vectors.txt: RFC 8032's test vectors, a manifest
# signed by OpenSSL, and changed copies that must be refused. Runs in Windows PowerShell 5.1 and PowerShell 7.
#
#   powershell -NoProfile -File scripts/test-ed25519.ps1
$ErrorActionPreference = 'Stop'
$src = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'install.ps1')
$m = [regex]::Match($src, '(?ms)^# >>> ed25519-ps.*?^# <<< ed25519-ps')
if (-not $m.Success) { Write-Host 'FAIL: no ed25519-ps block in install.ps1'; exit 1 }
# the function exactly as install.ps1 has it
. ([scriptblock]::Create($m.Value))
function ConvertFrom-Hex([string]$h) {
    if ($h -eq '-') { return , [byte[]]@() }
    $b = New-Object byte[] ($h.Length / 2)
    for ($i = 0; $i -lt $b.Length; $i++) { $b[$i] = [Convert]::ToByte($h.Substring(2 * $i, 2), 16) }
    , $b
}
$n = 0
$sw = [Diagnostics.Stopwatch]::StartNew()
foreach ($line in Get-Content -LiteralPath (Join-Path $PSScriptRoot 'ed25519-vectors.txt')) {
    $f = $line -split ' '
    if ($f[0] -ne 'good' -and $f[0] -ne 'bad') { continue }
    $ok = Test-Ed25519Signature (ConvertFrom-Hex $f[2]) (ConvertFrom-Hex $f[4]) (ConvertFrom-Hex $f[3])
    $got = if ($ok -eq $true) { 'good' } else { 'bad' }
    if ($got -ne $f[0]) { Write-Host "FAIL: $($f[1]): expected $($f[0]), got $got"; exit 1 }
    $n++
}
if ($n -lt 20) { Write-Host "FAIL: only $n vectors read"; exit 1 }
Write-Host "ok: $n Ed25519 vectors (PowerShell $($PSVersionTable.PSVersion), $([int]$sw.Elapsed.TotalSeconds) s)"
