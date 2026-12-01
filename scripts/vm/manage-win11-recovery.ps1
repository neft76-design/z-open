#requires -Version 5.1
<#
.SYNOPSIS
  Create or restore a uniquely identified checkpoint for the confirmed VM.
.DESCRIPTION
  Restore requires an independently written-and-read guest marker from the
  currently open Direct session and an unchanged snapshot inventory. Restoring
  discards every guest change since checkpoint creation. No snapshots are
  deleted and no host network settings are changed.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][ValidateSet('Create','Restore')][string]$Mode,
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{32}$')][string]$RunId,
    [ValidatePattern('^$|^[a-f0-9]{32}$')][string]$MarkerRequestId='',
    [ValidatePattern('^[a-f0-9]{32}$')][string]$SessionRunId='f8d9eec0725e4d54b1e03261cba75cee',
    [ValidatePattern('^$|^[a-f0-9]{32}$')][string]$BackupRunId=''
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$targetId=[Guid]'129430c7-1424-4c24-8407-55a5ca29acac'
$root='C:\android\globalnet\artifacts'
$backupPath=if($BackupRunId){Join-Path $root ('vm-win11-isolation-backup-verified-'+$BackupRunId+'.json')}else{Join-Path $root 'vm-win11-backup-verified.json'}
$createPath=Join-Path $root ('vm-win11-checkpoint-' + $RunId + '.json')
$reportPath=if($Mode -eq 'Create'){$createPath}else{Join-Path $root ('vm-win11-restore-' + $RunId + '.json')}
$sessionDir=Join-Path $root ('win11-direct-session-'+$SessionRunId)
$utf8=[Text.UTF8Encoding]::new($false)
$stream=[IO.File]::Open($reportPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
try{$bytes=$utf8.GetBytes('{"Status":"Running"}');$stream.Write($bytes,0,$bytes.Length)}finally{$stream.Dispose()}
$timer=[Diagnostics.Stopwatch]::StartNew()
$checkpointCreatedId=$null;$restoreInvoked=$false;$restoreReturned=$false
try{
    Import-Module Hyper-V -ErrorAction Stop
    $backup=Get-Content -LiteralPath $backupPath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
    if($backup.Status -ne 'Success' -or $backup.AuthorizedVmId -ne $targetId.ToString() -or $backup.AllResolvedDiskParentsInsideBackup -ne $true -or -not (Test-Path -LiteralPath $backup.BackupDirectory -PathType Container)){throw 'The Windows 11 backup report was not confirmed.'}
    $vm=Get-VM -Id $targetId -ErrorAction Stop
    if($null -eq $vm -or $vm.Id -ne $targetId -or [string]$vm.State -ne 'Running' -or [string]$vm.CheckpointType -ne 'Standard'){throw 'The target VM is not Running with Standard checkpoints.'}
    $snapshots=@(Get-VMSnapshot -VM $vm -ErrorAction Stop)
    $name='SNC-Win11-Recovery-'+$RunId
    if($Mode -eq 'Create'){
        if(@($snapshots | Where-Object {$_.Name -eq $name}).Count -ne 0){throw 'A checkpoint with this run name already exists.'}
        $beforeIds=@($snapshots | ForEach-Object {$_.Id.ToString()} | Sort-Object)
        $snapshot=Checkpoint-VM -VM $vm -SnapshotName $name -Passthru -Confirm:$false -ErrorAction Stop
        if($null -ne $snapshot){$checkpointCreatedId=$snapshot.Id.ToString()}
        if($null -eq $snapshot -or $snapshot.Id -eq [Guid]::Empty -or $snapshot.VMId -ne $targetId -or $snapshot.Name -ne $name -or $snapshot.IsAutomaticCheckpoint){throw 'The new checkpoint identity could not be confirmed.'}
        $ready=$false;$wait=[Diagnostics.Stopwatch]::StartNew()
        while($wait.Elapsed.TotalSeconds -lt 60){
            $current=Get-VM -Id $targetId -ErrorAction Stop
            $after=@(Get-VMSnapshot -VM $current -ErrorAction Stop)
            $matching=@($after | Where-Object {$_.Id -eq $snapshot.Id -and $_.VMId -eq $targetId -and $_.Name -eq $name -and -not $_.IsAutomaticCheckpoint})
            if([string]$current.State -eq 'Running' -and $matching.Count -eq 1 -and [string]$matching[0].State -eq 'Saved'){$ready=$true;break}
            Start-Sleep -Milliseconds 500
        }
        if(-not $ready){throw 'The checkpoint did not reach a uniquely verified Saved state while the VM was Running.'}
        $afterIds=@($after | ForEach-Object {$_.Id.ToString()} | Sort-Object)
        if(@($beforeIds | Where-Object {$_ -notin $afterIds}).Count -ne 0){throw 'A previously existing checkpoint disappeared; do not restore.'}
        $result=[pscustomobject]@{Status='Success';Mode=$Mode;AuthorizedVmId=$targetId.ToString();CheckpointId=$snapshot.Id.ToString();CheckpointName=$name;CheckpointState=[string]$matching[0].State;SnapshotIdsBefore=$beforeIds;SnapshotIdsAfter=$afterIds;DurationSeconds=[math]::Round($timer.Elapsed.TotalSeconds,1);Error=$null}
    }else{
        if([string]::IsNullOrWhiteSpace($MarkerRequestId)){throw 'A verified marker request ID is required.'}
        $creation=Get-Content -LiteralPath $createPath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
        $markerRequest=Get-Content -LiteralPath (Join-Path $sessionDir ('request-'+$MarkerRequestId+'.json')) -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
        $markerResult=Get-Content -LiteralPath (Join-Path $sessionDir ('result-'+$MarkerRequestId+'.json')) -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
        $markerPath='C:\ProgramData\SNC-win11-recovery-'+$RunId+'.marker'
        if($creation.Status -ne 'Success' -or $creation.AuthorizedVmId -ne $targetId.ToString() -or $creation.CheckpointName -ne $name -or
           $markerRequest.RequestId -ne $MarkerRequestId -or $markerRequest.Action -ne 'CreateRecoveryMarker' -or $markerRequest.RecoveryRunId -ne $RunId -or $markerRequest.CheckpointId -ne $creation.CheckpointId -or
           $markerResult.Status -ne 'Success' -or $markerResult.RequestId -ne $MarkerRequestId -or $markerResult.AuthorizedVmId -ne $targetId.ToString() -or $markerResult.Action -ne 'CreateRecoveryMarker' -or
           $markerResult.Data.WrittenAndRead -ne $true -or $markerResult.Data.MarkerPath -ne $markerPath){throw 'The checkpoint or guest marker receipt was not confirmed.'}
        $currentIds=@($snapshots | ForEach-Object {$_.Id.ToString()} | Sort-Object) -join ','
        $expectedIds=@($creation.SnapshotIdsAfter | Sort-Object) -join ','
        $matching=@($snapshots | Where-Object {$_.Id.ToString() -eq $creation.CheckpointId -and $_.VMId -eq $targetId -and $_.Name -eq $name -and -not $_.IsAutomaticCheckpoint})
        if($currentIds -ne $expectedIds -or $matching.Count -ne 1){throw 'Checkpoint inventory or identity changed; no restore was attempted.'}
        $restoreInvoked=$true
        Restore-VMSnapshot -VMSnapshot $matching[0] -Confirm:$false -ErrorAction Stop | Out-Null
        $restoreReturned=$true
        $after=Get-VM -Id $targetId -ErrorAction Stop
        if($null -eq $after -or $after.Id -ne $targetId){throw 'The VM identity could not be confirmed after restore.'}
        $result=[pscustomobject]@{Status='Success';Mode=$Mode;AuthorizedVmId=$targetId.ToString();CheckpointId=$creation.CheckpointId;CheckpointName=$name;MarkerPath=$markerPath;VmStateAfterRestore=[string]$after.State;MarkerAbsentAfterRestore=$false;DurationSeconds=[math]::Round($timer.Elapsed.TotalSeconds,1);Error=$null}
    }
}catch{$result=[pscustomobject]@{Status='Error';Mode=$Mode;AuthorizedVmId=$targetId.ToString();CheckpointPossiblyCreated=$checkpointCreatedId;RestoreInvoked=$restoreInvoked;RestoreReturned=$restoreReturned;DurationSeconds=[math]::Round($timer.Elapsed.TotalSeconds,1);Error=$_.Exception.Message}}
[IO.File]::WriteAllText($reportPath,($result | ConvertTo-Json -Depth 6),$utf8)
