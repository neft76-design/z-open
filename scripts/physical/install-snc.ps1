#requires -Version 5.1
#requires -RunAsAdministrator
<#
.SYNOPSIS
  Autonomous installer for Secure Network Controller (D28) on a separate
  test physical Windows 11 PC. Do NOT run on the development host.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$SourceDir,
    [string]$InstallDir = 'C:\Program Files\SNC',
    [string]$PolicyFile = '',
    [string]$VpnUriDpapiFile = '',
    [switch]$VpnUriFromClipboard,
    [switch]$SkipStart
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Add-Type -AssemblyName System.Windows.Forms

$required = @(
    'snc-service.exe',
    'snc-ui.exe',
    'snc-env-guard.dll',
    'snc-env-guard-x64.dll',
    'snc-env-guard-x86.dll',
    'snc-inject-x64.exe',
    'snc-inject-x86.exe',
    'xray.exe',
    'wintun.dll'
)
foreach ($f in $required) {
    $src = Join-Path $SourceDir $f
    if (-not (Test-Path -LiteralPath $src -PathType Leaf)) {
        throw ("Missing required binary in SourceDir: " + $src)
    }
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
foreach ($f in $required) {
    Copy-Item -LiteralPath (Join-Path $SourceDir $f) -Destination (Join-Path $InstallDir $f) -Force -ErrorAction Stop
}

$targetPolicy = Join-Path $InstallDir 'policy.json'
if ($PolicyFile) {
    if (-not (Test-Path -LiteralPath $PolicyFile -PathType Leaf)) {
        throw ("PolicyFile not found: " + $PolicyFile)
    }
    Copy-Item -LiteralPath $PolicyFile -Destination $targetPolicy -Force -ErrorAction Stop
} elseif (-not (Test-Path -LiteralPath $targetPolicy -PathType Leaf)) {
    throw "No policy.json supplied and none exists in InstallDir."
}

$svcExe = Join-Path $InstallDir 'snc-service.exe'
$targetDpapi = Join-Path $InstallDir 'vless.dpapi'

if ($VpnUriFromClipboard) {
    $uri = Get-Clipboard -Raw
    try { [System.Windows.Forms.Clipboard]::Clear() } catch {}
    try { Set-Clipboard -Value $null } catch {}
    if ($null -eq $uri) { $uri = '' }
    $uri = $uri.Trim()
    if ($uri.Length -eq 0) { throw "Clipboard is empty; copy VPN URI before running -VpnUriFromClipboard." }
    $sealOut = ($uri | & $svcExe --mode=seal-vless --out="$targetDpapi" 2>&1 | Out-String).Trim()
    $uri = $null
    if ($LASTEXITCODE -ne 0) { throw ("seal-vless failed: " + $sealOut) }
    Write-Output $sealOut
} elseif ($VpnUriDpapiFile) {
    if (-not (Test-Path -LiteralPath $VpnUriDpapiFile -PathType Leaf)) {
        throw ("VpnUriDpapiFile not found: " + $VpnUriDpapiFile)
    }
    Copy-Item -LiteralPath $VpnUriDpapiFile -Destination $targetDpapi -Force -ErrorAction Stop
} elseif (-not (Test-Path -LiteralPath $targetDpapi -PathType Leaf)) {
    throw "Provide either -VpnUriFromClipboard or -VpnUriDpapiFile."
}

# Grant Read+Execute to LocalService (*S-1-5-19), ALL APPLICATION PACKAGES (*S-1-15-2-1),
# and LPAC (*S-1-15-2-2) on InstallDir while keeping vless.dpapi locked to SYSTEM + Administrators.
$null = & icacls.exe $InstallDir /grant '*S-1-5-19:(OI)(CI)RX' 2>&1
$null = & icacls.exe $InstallDir /grant '*S-1-15-2-1:(OI)(CI)RX' 2>&1
$null = & icacls.exe $InstallDir /grant '*S-1-15-2-2:(OI)(CI)RX' 2>&1

$valOut = (& $svcExe --mode=validate-config --policy="$targetPolicy" --vless-dpapi-file="$targetDpapi" 2>&1 | Out-String).Trim()
if ($LASTEXITCODE -ne 0) { throw ("validate-config failed: " + $valOut) }
Write-Output $valOut

$existingSvc = Get-Service -Name 'SNCNetworkController' -ErrorAction SilentlyContinue
if ($existingSvc) {
    $null = & $svcExe --mode=uninstall 2>&1
}

$instOut = (& $svcExe --mode=install --policy="$targetPolicy" --vless-dpapi-file="$targetDpapi" 2>&1 | Out-String).Trim()
if ($LASTEXITCODE -ne 0) { throw ("install failed: " + $instOut) }
Write-Output $instOut

if (-not $SkipStart) {
    Start-Service -Name 'SNCNetworkController' -ErrorAction Stop
    Start-Sleep -Seconds 3
    $stOut = (& $svcExe --mode=ctl --cmd=status 2>&1 | Out-String).Trim()
    Write-Output $stOut
}
