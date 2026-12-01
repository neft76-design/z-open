#requires -Version 5.1
<# Read-only inspection after restoring the authorized guest checkpoint. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$logman=Join-Path $env:SystemRoot 'System32\logman.exe'
$output=@(& $logman query -ets 2>$null)
if($LASTEXITCODE -ne 0){throw 'ETW session inventory failed.'}
$matching=@($output | Where-Object {$_ -match '^\s*SNC-ETW-Lab-[a-f0-9]{32}(?:\s|$)'})
$processes=@(Get-Process -Name 'etw-realtime-probe' -ErrorAction SilentlyContinue)
$probe='C:\ProgramData\SNC-Isolation-Lab-ddfa9ff5706241d988fe46c0ac1eb0b6\etw-realtime-probe.exe'
[pscustomobject]@{Phase='ReadOnlyEtwCleanupInventory';LabSessionCount=$matching.Count;ObserverProcessCount=$processes.Count;StagedObserverExists=(Test-Path -LiteralPath $probe -PathType Leaf);ChangesMade=$false}
