#requires -Version 5.1
<# Execute the guest TUN/ETW correlation test through the GUID-bound Direct broker,
   then restore the already verified checkpoint even on an error or timeout. #>
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{32}$')][string]$RunId,
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{32}$')][string]$SessionRunId,
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{32}$')][string]$RecoveryRunId,
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{32}$')][string]$BackupRunId
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$vmId=[Guid]'129430c7-1424-4c24-8407-55a5ca29acac'
$sessionId=$SessionRunId
$recoveryId=$RecoveryRunId
$backupId=$BackupRunId
$root='C:\android\globalnet\artifacts'
$sender='C:\android\globalnet\scripts\vm\send-win11-direct-request.ps1'
$restoreScript='C:\android\globalnet\scripts\vm\restore-isolation-lab.ps1'
$guestRoot='C:\android\globalnet\scripts\vm\guest'
$reportPath=Join-Path $root ('win11-sg2-dns-restrict-run-'+$RunId+'.json')
$timer=[Diagnostics.Stopwatch]::StartNew()
$report=[ordered]@{Status='Running';Phase='Preflight';AuthorizedVmId=$vmId.ToString();SessionRunId=$sessionId;CheckpointId=$null;BackupConfirmed=$false;CopyRequestId=$null;TestRequestId=$null;GuestResult=$null;RestoreRequired=$false;RestoreReportId=$null;RestoreStatus=$null;ReconnectStatus=$null;PostRestore=$null;DurationSeconds=$null;Error=$null;RestoreError=$null}
$utf8=[Text.UTF8Encoding]::new($false)
$stream=[IO.File]::Open($reportPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
try{$bytes=$utf8.GetBytes(($report | ConvertTo-Json -Depth 12));$stream.Write($bytes,0,$bytes.Length)}finally{$stream.Dispose()}
function Save-Report([string]$Phase){$report.Phase=$Phase;$report.DurationSeconds=[Math]::Round($timer.Elapsed.TotalSeconds,1);[IO.File]::WriteAllText($reportPath,($report | ConvertTo-Json -Depth 12),$utf8)}
function Invoke-Direct([string]$Action,[string]$RequestId,[string]$FileName='',[string]$Sha256='',[int]$Timeout=30){
    $parameters=@{Action=$Action;RequestId=$RequestId;SessionRunId=$sessionId;TimeoutSeconds=$Timeout}
    if($FileName){$parameters.FileName=$FileName}; if($Sha256){$parameters.Sha256=$Sha256}
    $response=(& $sender @parameters) | ConvertFrom-Json -ErrorAction Stop
    if($response.Status -ne 'Success' -or $response.AuthorizedVmId -ne $vmId.ToString()){throw ('Direct request failed: '+$Action+' '+$response.Error)}
    return $response
}
function Get-GuestInventory {
    $name='inspect-isolation-prerequisites.ps1'
    $hash=(Get-FileHash -LiteralPath (Join-Path $guestRoot $name) -Algorithm SHA256 -ErrorAction Stop).Hash
    $response=Invoke-Direct 'GuestScript' ([Guid]::NewGuid().ToString('N')) $name $hash 30
    if(@($response.Data).Count -ne 1){throw 'Guest inventory is missing or ambiguous.'}
    return @($response.Data)[0]
}
try {
    Import-Module Hyper-V -ErrorAction Stop
    $vm=Get-VM -Id $vmId -ErrorAction Stop
    if($null -eq $vm -or $vm.Id -ne $vmId -or [string]$vm.State -ne 'Running'){throw 'Authorized VM is not confirmed Running.'}
    $gate=Get-Content -Raw -Encoding UTF8 -LiteralPath (Join-Path $root ('vm-win11-isolation-recovery-verified-'+$recoveryId+'.json')) | ConvertFrom-Json
    $creation=Get-Content -Raw -Encoding UTF8 -LiteralPath (Join-Path $root ('vm-win11-checkpoint-'+$recoveryId+'.json')) | ConvertFrom-Json
    $backup=Get-Content -Raw -Encoding UTF8 -LiteralPath (Join-Path $root ('vm-win11-isolation-backup-verified-'+$backupId+'.json')) | ConvertFrom-Json
    if($gate.Status -ne 'Success' -or $gate.AuthorizedVmId -ne $vmId.ToString() -or $gate.RecoveryRunId -ne $recoveryId -or -not $gate.MarkerAbsentAfterRestore -or -not $gate.PowerShellDirectAfterRestore){throw 'Verified restoration evidence is unavailable.'}
    if($creation.Status -ne 'Success' -or $creation.AuthorizedVmId -ne $vmId.ToString() -or $creation.CheckpointId -ne $gate.CheckpointId -or $creation.CheckpointName -ne $gate.CheckpointName){throw 'Checkpoint creation evidence does not match.'}
    if($backup.Status -ne 'Success' -or $backup.AuthorizedVmId -ne $vmId.ToString() -or -not $backup.AllResolvedDiskParentsInsideBackup -or -not $backup.SourceVmSavedForExport -or -not $backup.SourceVmResumed -or -not (Test-Path -LiteralPath $backup.BackupDirectory -PathType Container)){throw 'Verified backup is unavailable.'}
    $snapshots=@(Get-VMSnapshot -VM $vm -ErrorAction Stop)
    $current=@($snapshots | ForEach-Object {$_.Id.ToString()} | Sort-Object) -join ','
    $expected=@($creation.SnapshotIdsAfter | Sort-Object) -join ','
    $match=@($snapshots | Where-Object {$_.Id.ToString() -eq $gate.CheckpointId -and $_.VMId -eq $vmId -and $_.Name -eq $gate.CheckpointName -and -not $_.IsAutomaticCheckpoint})
    if($current -ne $expected -or $match.Count -ne 1){throw 'Checkpoint identity or inventory changed; no test or restore attempted.'}
    $report.CheckpointId=$gate.CheckpointId; $report.BackupConfirmed=$true
    $status=Invoke-Direct 'Status' ([Guid]::NewGuid().ToString('N'))
    if($status.Data.Caption -notmatch 'Windows 11' -or -not $status.Data.IsAdministrator){throw 'Guest Windows 11 administrator was not confirmed.'}
    $before=Get-GuestInventory
    $adapters=@($before.Adapters | Where-Object {[Guid]$_.InterfaceGuid -eq [Guid]'B4A6E992-7AA9-46F5-9A1D-3136153713DE' -and $_.Name -eq 'Ethernet 2' -and $_.Status -eq 'Up'})
    $bindings=@($before.Bindings | Where-Object {$_.AdapterName -eq 'Ethernet 2' -and $_.ComponentId -in @('ms_tcpip','ms_tcpip6','nmap_npcap')})
    $oldTun=@($before.Adapters | Where-Object {$_.Name -eq 'SNC-Lab-TUN' -and $_.Status -eq 'Up'})
    $newTun=@($before.Adapters | Where-Object {$_.Name -eq 'SNC-Isolation-TUN'})
    if($adapters.Count -ne 1 -or $bindings.Count -ne 3 -or @($bindings | Where-Object {-not $_.Enabled}).Count -ne 0 -or $before.NpcapServiceStatus -ne 'Running' -or $before.SingBoxServiceStatus -ne 'Running' -or $oldTun.Count -ne 1 -or $newTun.Count -ne 0){throw 'Expected guest adapter, service or initial bindings are unavailable.'}
    $report.RestoreRequired=$true
    Save-Report 'CopyGuestObserver'
    $binary='C:\android\globalnet\artifacts\feasibility-compile\sg2-dns-restrict-probe\compile-only-sg2-dns-restrict.exe'
    $binaryHash=(Get-FileHash -LiteralPath $binary -Algorithm SHA256 -ErrorAction Stop).Hash
    if($binaryHash -ne '22AF977FEEA3A0C763967C8A3E2B86D44470C5388E692F6EDD6533A470FDB01B'){throw 'The TUN observer hash changed.'}
    $copyId=[Guid]::NewGuid().ToString('N');$report.CopyRequestId=$copyId
    $null=Invoke-Direct 'CopySg2DnsRestrictProbe' $copyId '' $binaryHash 45
    $capture='C:\android\globalnet\artifacts\feasibility-compile\sg2-dns-telemetry-observer\compile-only-sg2-dns-telemetry.exe'
    $captureHash=(Get-FileHash -LiteralPath $capture -Algorithm SHA256 -ErrorAction Stop).Hash
    if($captureHash -ne '7FBFBADFF05C32B7C080915ACC7D193F41DEA2EEF14C41B78B610B6BCE522177'){throw 'The SG2 capture observer hash changed.'}
    $null=Invoke-Direct 'CopySg2DnsTelemetryObserver' ([Guid]::NewGuid().ToString('N')) '' $captureHash 45
    $active='C:\android\globalnet\artifacts\feasibility-compile\sg2-active-client\compile-only-sg2-active.exe'
    $activeHash=(Get-FileHash -LiteralPath $active -Algorithm SHA256 -ErrorAction Stop).Hash
    if($activeHash -ne '8D874BA1075652D9142A487ECD6E50910D1C9B00C6EB53BF758C892C8F3D250E'){throw 'The SG2 active client hash changed.'}
    $null=Invoke-Direct 'CopySg2ActiveClient' ([Guid]::NewGuid().ToString('N')) '' $activeHash 45
    Save-Report 'RunGuestExperiment'
    $testId=[Guid]::NewGuid().ToString('N'); $report.TestRequestId=$testId
    $name='exercise-sg2-dns-restrict.ps1'; $hash=(Get-FileHash -LiteralPath (Join-Path $guestRoot $name) -Algorithm SHA256 -ErrorAction Stop).Hash
    $test=Invoke-Direct 'GuestScript' $testId $name $hash 240
    if(@($test.Data).Count -ne 1){throw 'Guest result missing or ambiguous.'}
    $report.GuestResult=@($test.Data)[0]
    if($report.GuestResult.Result -notin @('ROUTING_OBSERVED','ROUTING_INCONCLUSIVE_OR_FAILED','INCONCLUSIVE_BASELINE','ERROR')){throw 'Guest returned an unknown ETW experiment result.'}
    if($report.GuestResult.Result -eq 'ERROR'){throw 'Guest ETW experiment or its cleanup failed.'}
} catch {$report.Error=$_.Exception.Message}
finally {
    if($report.RestoreRequired){
        Save-Report 'RestoreCheckpoint'
        try {
            $restoreId=[Guid]::NewGuid().ToString('N'); $report.RestoreReportId=$restoreId
            & $restoreScript -ReportId $restoreId -RecoveryRunId $recoveryId -BackupRunId $backupId
            $restorePath=Join-Path $root ('vm-win11-isolation-final-restore-'+$restoreId+'.json')
            $restore=Get-Content -Raw -Encoding UTF8 -LiteralPath $restorePath | ConvertFrom-Json -ErrorAction Stop
            $report.RestoreStatus=$restore.Status
            if($restore.Status -ne 'Success' -or $restore.AuthorizedVmId -ne $vmId.ToString() -or -not $restore.RestoreInvoked){throw ('Restore did not succeed: '+$restore.Error)}
            Save-Report 'ReconnectAfterRestore'
            $null=Invoke-Direct 'Reconnect' ([Guid]::NewGuid().ToString('N')) '' '' 45
            $report.ReconnectStatus='Success'
            $after=Get-GuestInventory
            $postBindings=@($after.Bindings | Where-Object {$_.AdapterName -eq 'Ethernet 2' -and $_.ComponentId -in @('ms_tcpip','ms_tcpip6','nmap_npcap')})
            $tunnel=@($after.Adapters | Where-Object {$_.Name -eq 'SNC-Lab-TUN'})
            $report.PostRestore=[ordered]@{Bindings=$postBindings;NpcapService=$after.NpcapServiceStatus;SingBoxService=$after.SingBoxServiceStatus;Tunnel=$tunnel;ChangesMade=$after.ChangesMade}
            if($postBindings.Count -ne 3 -or @($postBindings | Where-Object {-not $_.Enabled}).Count -ne 0 -or $after.NpcapServiceStatus -ne 'Running' -or $after.SingBoxServiceStatus -ne 'Running' -or $tunnel.Count -ne 1 -or $tunnel[0].Status -ne 'Up'){throw 'Guest state after restore was not fully confirmed.'}
        } catch {$report.RestoreError=$_.Exception.Message}
    }
    $report.Status=if($report.Error -or $report.RestoreError){'Error'}else{'Complete'}
    Save-Report 'Finished'
}
