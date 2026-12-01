#requires -Version 5.1
<# Restore only the exact verified isolation checkpoint after a lab test. #>
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{32}$')][string]$ReportId,
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{32}$')][string]$RecoveryRunId,
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{32}$')][string]$BackupRunId
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$targetId=[Guid]'129430c7-1424-4c24-8407-55a5ca29acac'
$root='C:\android\globalnet\artifacts'
$report=Join-Path $root ('vm-win11-isolation-final-restore-'+$ReportId+'.json')
$utf8=[Text.UTF8Encoding]::new($false)
$stream=[IO.File]::Open($report,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
try{$bytes=$utf8.GetBytes('{"Status":"Running"}');$stream.Write($bytes,0,$bytes.Length)}finally{$stream.Dispose()}
$attempted=$false
$timer=[Diagnostics.Stopwatch]::StartNew()
try {
    Import-Module Hyper-V -ErrorAction Stop
    $gate=Get-Content -Raw -Encoding UTF8 -LiteralPath (Join-Path $root ('vm-win11-isolation-recovery-verified-'+$RecoveryRunId+'.json')) | ConvertFrom-Json -ErrorAction Stop
    $creation=Get-Content -Raw -Encoding UTF8 -LiteralPath (Join-Path $root ('vm-win11-checkpoint-'+$RecoveryRunId+'.json')) | ConvertFrom-Json -ErrorAction Stop
    $backup=Get-Content -Raw -Encoding UTF8 -LiteralPath (Join-Path $root ('vm-win11-isolation-backup-verified-'+$BackupRunId+'.json')) | ConvertFrom-Json -ErrorAction Stop
    if($gate.Status -ne 'Success' -or $gate.AuthorizedVmId -ne $targetId.ToString() -or $gate.RecoveryRunId -ne $RecoveryRunId -or $gate.MarkerAbsentAfterRestore -ne $true){throw 'Verified isolation recovery gate not found.'}
    if($creation.Status -ne 'Success' -or $creation.AuthorizedVmId -ne $targetId.ToString() -or $creation.CheckpointId -ne $gate.CheckpointId -or $creation.CheckpointName -ne $gate.CheckpointName){throw 'Checkpoint creation evidence does not match the recovery gate.'}
    if($backup.Status -ne 'Success' -or $backup.AuthorizedVmId -ne $targetId.ToString() -or $backup.AllResolvedDiskParentsInsideBackup -ne $true -or -not (Test-Path -LiteralPath $backup.BackupDirectory -PathType Container)){throw 'Verified backup directory not found.'}
    $vm=Get-VM -Id $targetId -ErrorAction Stop
    if($null -eq $vm -or $vm.Id -ne $targetId -or [string]$vm.State -ne 'Running'){throw 'The approved VM is not confirmed Running.'}
    $snapshots=@(Get-VMSnapshot -VM $vm -ErrorAction Stop)
    $current=@($snapshots | ForEach-Object {$_.Id.ToString()} | Sort-Object) -join ','
    $expected=@($creation.SnapshotIdsAfter | Sort-Object) -join ','
    $matching=@($snapshots | Where-Object {$_.Id.ToString() -eq $gate.CheckpointId -and $_.VMId -eq $targetId -and $_.Name -eq $gate.CheckpointName -and -not $_.IsAutomaticCheckpoint})
    if($current -ne $expected -or $matching.Count -ne 1){throw 'Snapshot identity or inventory changed; no restore attempted.'}
    $attempted=$true
    Restore-VMSnapshot -VMSnapshot $matching[0] -Confirm:$false -ErrorAction Stop | Out-Null
    $vm=Get-VM -Id $targetId -ErrorAction Stop
    if($null -eq $vm -or $vm.Id -ne $targetId -or [string]$vm.State -ne 'Running'){throw 'The VM was not confirmed Running after restore.'}
    $result=[pscustomobject]@{Status='Success';AuthorizedVmId=$targetId.ToString();RecoveryRunId=$RecoveryRunId;CheckpointId=$gate.CheckpointId;RestoreInvoked=$true;VmStateAfterRestore=[string]$vm.State;DurationSeconds=[math]::Round($timer.Elapsed.TotalSeconds,1);Error=$null}
}catch{
    $result=[pscustomobject]@{Status='Error';AuthorizedVmId=$targetId.ToString();RecoveryRunId=$RecoveryRunId;RestoreInvoked=$attempted;DurationSeconds=[math]::Round($timer.Elapsed.TotalSeconds,1);Error=$_.Exception.Message}
}
[IO.File]::WriteAllText($report,($result | ConvertTo-Json -Depth 5),$utf8)
