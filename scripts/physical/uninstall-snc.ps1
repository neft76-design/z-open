#requires -Version 5.1
#requires -RunAsAdministrator
<#
.SYNOPSIS
  Cleanly uninstalls SNCNetworkController service, optionally removing ONLY SNC-owned
  WFP barriers when -RemoveBarrier is explicitly passed (Decision D09).
#>
[CmdletBinding()]
param(
    [string]$InstallDir = 'C:\Program Files\SNC',
    [switch]$RemoveBarrier,
    [switch]$RemoveFiles
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$svcExe = Join-Path $InstallDir 'snc-service.exe'
if (-not (Test-Path -LiteralPath $svcExe -PathType Leaf)) {
    throw ("snc-service.exe not found at " + $svcExe)
}

$argsList = @('--mode=uninstall')
if ($RemoveBarrier) {
    $argsList += '--remove-barrier'
}

$out = (& $svcExe @argsList 2>&1 | Out-String).Trim()
if ($LASTEXITCODE -ne 0) {
    throw ("uninstall failed (exit=$LASTEXITCODE): " + $out)
}
Write-Output $out

$vb = (& $svcExe --mode=verify-barrier 2>&1 | Out-String).Trim()
Write-Output ("VerifyBarrier: " + $vb)

$mps = Get-Service -Name 'MpsSvc' -ErrorAction SilentlyContinue
Write-Output ("MpsSvcStatus: " + $(if ($mps) { [string]$mps.Status } else { 'Missing' }))

if ($RemoveFiles) {
    Start-Sleep -Milliseconds 500
    Remove-Item -LiteralPath $InstallDir -Recurse -Force -ErrorAction SilentlyContinue
    Write-Output ("Removed InstallDir: " + $InstallDir)
}
