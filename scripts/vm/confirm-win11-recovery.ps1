#requires -Version 5.1
<# Confirm the exact checkpoint restore and marker absence via Direct reports. #>
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{32}$')][string]$RunId,
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{32}$')][string]$ReconnectRequestId,
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{32}$')][string]$ReadRequestId,
    [ValidatePattern('^[a-f0-9]{32}$')][string]$SessionRunId='f8d9eec0725e4d54b1e03261cba75cee',
    [switch]$IsolationReport
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$targetId=[Guid]'129430c7-1424-4c24-8407-55a5ca29acac'
$root='C:\android\globalnet\artifacts'
$sessionDir=Join-Path $root ('win11-direct-session-'+$SessionRunId)
$gatePath=if($IsolationReport){Join-Path $root ('vm-win11-isolation-recovery-verified-'+$RunId+'.json')}else{Join-Path $root 'vm-win11-recovery-verified.json'}
if(Test-Path -LiteralPath $gatePath){throw 'The recovery gate report already exists.'}
Import-Module Hyper-V -ErrorAction Stop
$vm=Get-VM -Id $targetId -ErrorAction Stop
if($null -eq $vm -or $vm.Id -ne $targetId -or [string]$vm.State -ne 'Running'){throw 'The authorized VM is not Running.'}
$creation=Get-Content -LiteralPath (Join-Path $root ('vm-win11-checkpoint-'+$RunId+'.json')) -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
$restore=Get-Content -LiteralPath (Join-Path $root ('vm-win11-restore-'+$RunId+'.json')) -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
$reconnect=Get-Content -LiteralPath (Join-Path $sessionDir ('result-'+$ReconnectRequestId+'.json')) -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
$readRequest=Get-Content -LiteralPath (Join-Path $sessionDir ('request-'+$ReadRequestId+'.json')) -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
$read=Get-Content -LiteralPath (Join-Path $sessionDir ('result-'+$ReadRequestId+'.json')) -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
$name='SNC-Win11-Recovery-'+$RunId
$marker='C:\ProgramData\SNC-win11-recovery-'+$RunId+'.marker'
if($creation.Status -ne 'Success' -or $creation.AuthorizedVmId -ne $targetId.ToString() -or $creation.CheckpointName -ne $name -or
   $restore.Status -ne 'Success' -or $restore.AuthorizedVmId -ne $targetId.ToString() -or $restore.CheckpointId -ne $creation.CheckpointId -or $restore.MarkerPath -ne $marker -or
   $reconnect.Status -ne 'Success' -or $reconnect.RequestId -ne $ReconnectRequestId -or $reconnect.AuthorizedVmId -ne $targetId.ToString() -or $reconnect.Action -ne 'Reconnect' -or
   $reconnect.Data.Caption -notmatch 'Windows 11' -or $reconnect.Data.IsAdministrator -ne $true -or
   $readRequest.RequestId -ne $ReadRequestId -or $readRequest.Action -ne 'ReadRecoveryMarker' -or $readRequest.RecoveryRunId -ne $RunId -or
   $read.Status -ne 'Success' -or $read.RequestId -ne $ReadRequestId -or $read.AuthorizedVmId -ne $targetId.ToString() -or $read.Action -ne 'ReadRecoveryMarker' -or $read.Data.MarkerPath -ne $marker -or $read.Data.MarkerExists -ne $false){throw 'Recovery evidence did not satisfy all required checks.'}
$snapshot=@(Get-VMSnapshot -VM $vm -ErrorAction Stop | Where-Object {$_.Id.ToString() -eq $creation.CheckpointId -and $_.VMId -eq $targetId -and $_.Name -eq $name -and -not $_.IsAutomaticCheckpoint})
if($snapshot.Count -ne 1){throw 'The recovered checkpoint could not be uniquely confirmed.'}
$report=[pscustomobject]@{Status='Success';AuthorizedVmId=$targetId.ToString();CheckpointId=$creation.CheckpointId;CheckpointName=$name;RecoveryRunId=$RunId;MarkerWrittenAndRead=$true;RestoreReturned=$true;PowerShellDirectAfterRestore=$true;MarkerAbsentAfterRestore=$true;ReconnectRequestId=$ReconnectRequestId;ReadRequestId=$ReadRequestId;VerifiedUtc=[DateTime]::UtcNow.ToString('o');BackupImportOrBootTested=$false;Error=$null}
$stream=[IO.File]::Open($gatePath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
try{$bytes=[Text.UTF8Encoding]::new($false).GetBytes(($report | ConvertTo-Json -Depth 5));$stream.Write($bytes,0,$bytes.Length)}finally{$stream.Dispose()}
$report | ConvertTo-Json -Depth 5
