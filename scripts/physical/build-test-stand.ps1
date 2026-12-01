#requires -Version 5.1
<#
.SYNOPSIS
  Packages the self-contained Physical-PC Test Stand bundle into
  artifacts/snc-physical-test-stand/ and artifacts/snc-physical-test-stand.zip.
  Safe to run on the development host: ONLY copies files, computes SHA-256 manifest,
  and builds the ZIP archive without executing any network/WFP actions.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$buildDir = Join-Path $repoRoot 'artifacts\snc-build'
$xrayDir  = Join-Path $repoRoot 'artifacts\xray-core'
$physDir  = Join-Path $repoRoot 'scripts\physical'
$cfgDir   = Join-Path $repoRoot 'config\examples'
$outDir   = Join-Path $repoRoot 'artifacts\snc-physical-test-stand'
$zipPath  = Join-Path $repoRoot 'artifacts\snc-physical-test-stand.zip'

$utf8Bom   = [Text.UTF8Encoding]::new($true)
$utf8NoBom = [Text.UTF8Encoding]::new($false)

# Ensure test-stand-shell.ps1 carries UTF-8 BOM for Windows PowerShell 5.1 Cyrillic output.
$shellSrc = Join-Path $physDir 'test-stand-shell.ps1'
$shellTxt = [IO.File]::ReadAllText($shellSrc, [Text.Encoding]::UTF8)
[IO.File]::WriteAllText($shellSrc, $shellTxt, $utf8Bom)

# AST-check test-stand-shell.ps1 before packaging.
$tok = $null
$err = $null
$null = [System.Management.Automation.Language.Parser]::ParseFile($shellSrc, [ref]$tok, [ref]$err)
if ($err.Count -gt 0) {
    $err | ForEach-Object { Write-Error $_.ToString() }
    throw 'PowerShell syntax error in test-stand-shell.ps1'
}

if (Test-Path -LiteralPath $outDir) {
    foreach ($cleanItem in @('bin', 'scripts', 'SNC-TestStand.exe', 'MANIFEST_SHA256.txt', 'README_TEST_STAND.txt')) {
        $p = Join-Path $outDir $cleanItem
        if (Test-Path -LiteralPath $p) {
            Remove-Item -LiteralPath $p -Recurse -Force
        }
    }
}
$binOut = Join-Path $outDir 'bin'
$scrOut = Join-Path $outDir 'scripts'
New-Item -ItemType Directory -Force -Path $binOut, $scrOut | Out-Null

$sncBins = @(
    'snc-service.exe',
    'snc-ui.exe',
    'snc-probe.exe',
    'snc-probe-x86.exe',
    'snc-env-guard.dll',
    'snc-env-guard-x64.dll',
    'snc-env-guard-x86.dll',
    'snc-inject-x64.exe',
    'snc-inject-x86.exe'
)
foreach ($f in $sncBins) {
    $src = Join-Path $buildDir $f
    if (-not (Test-Path -LiteralPath $src -PathType Leaf)) {
        throw ("Missing build artifact: " + $src)
    }
    Copy-Item -LiteralPath $src -Destination (Join-Path $binOut $f) -Force
}

foreach ($xf in @('xray.exe', 'wintun.dll')) {
    $src = Join-Path $xrayDir $xf
    if (-not (Test-Path -LiteralPath $src -PathType Leaf)) {
        throw ("Missing xray artifact: " + $src)
    }
    Copy-Item -LiteralPath $src -Destination (Join-Path $binOut $xf) -Force
}

Copy-Item -LiteralPath (Join-Path $physDir 'RUN_TEST_STAND.cmd')    -Destination (Join-Path $scrOut 'RUN_TEST_STAND.cmd') -Force
[IO.File]::WriteAllText((Join-Path $scrOut 'test-stand-shell.ps1'), $shellTxt, $utf8Bom)
Copy-Item -LiteralPath (Join-Path $buildDir 'SNC-TestStand.exe')      -Destination (Join-Path $outDir 'SNC-TestStand.exe') -Force
Copy-Item -LiteralPath (Join-Path $physDir 'install-snc.ps1')        -Destination (Join-Path $scrOut 'install-snc.ps1') -Force
Copy-Item -LiteralPath (Join-Path $physDir 'uninstall-snc.ps1')      -Destination (Join-Path $scrOut 'uninstall-snc.ps1') -Force
Copy-Item -LiteralPath (Join-Path $cfgDir  'sample_policy.json')     -Destination (Join-Path $scrOut 'sample_policy.json') -Force

$readmeTxt = @(
    'Secure Network Controller (D27/D28) - Physical Test Stand GUI',
    '1. Copy this entire folder to a SEPARATE test Windows 11 PC (e.g. C:\SNC-TestStand).',
    '2. Double-click SNC-TestStand.exe (auto-elevates UAC).',
    '3. Copy VPN link -> click "1. Paste VPN key", then run steps [0..10] or "Auto (0-5)".',
    '4. Click "Export report (ZIP)..." to save a secret-free archive and send it back.',
    '   Note: logs never record plaintext VPN URIs, passwords, or raw external IP addresses.'
) -join "`r`n"
[IO.File]::WriteAllText((Join-Path $outDir 'README_TEST_STAND.txt'), $readmeTxt, $utf8NoBom)

$manifestLines = @()
Get-ChildItem -LiteralPath $binOut -File | Sort-Object Name | ForEach-Object {
    $h = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    $manifestLines += ($h + '  ' + $_.Name)
}
[IO.File]::WriteAllText((Join-Path $outDir 'MANIFEST_SHA256.txt'), ($manifestLines -join "`r`n"), $utf8NoBom)

if (Test-Path -LiteralPath $zipPath -PathType Leaf) {
    Remove-Item -LiteralPath $zipPath -Force
}
$packItems = @(
    'bin',
    'scripts',
    'SNC-TestStand.exe',
    'MANIFEST_SHA256.txt',
    'README_TEST_STAND.txt'
) | ForEach-Object { Join-Path $outDir $_ }
Compress-Archive -Path $packItems -DestinationPath $zipPath -Force

Write-Output ("PACKAGED_DIR=" + $outDir)
Write-Output ("PACKAGED_ZIP=" + $zipPath + " SIZE=" + (Get-Item -LiteralPath $zipPath).Length)
Write-Output ("MANIFEST_COUNT=" + $manifestLines.Count)
Write-Output ("STAND_EXE=" + (Test-Path -LiteralPath (Join-Path $outDir 'SNC-TestStand.exe')))
Get-ChildItem -LiteralPath $outDir -Recurse -File | ForEach-Object {
    $_.FullName.Substring($outDir.Length + 1) + " (" + $_.Length + " B)"
}
