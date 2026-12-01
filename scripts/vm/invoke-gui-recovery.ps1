#requires -Version 5.1
<#
.SYNOPSIS
  Create or restore a GUI-observed checkpoint for the authorized VM.
.DESCRIPTION
  The user has authorized checkpoint recovery testing and proposed VMConnect.
  Create takes a uniquely named Standard checkpoint of the running VM. Restore
  requires the creation report and a separate marker-observation receipt, checks
  the exact VM and checkpoint IDs and an unchanged checkpoint inventory, then
  restores that checkpoint. It does not issue guest commands, change accounts,
  delete checkpoints, install components or modify host network configuration.
  Restore discards every guest change since checkpoint creation. Actual marker
  disappearance must be verified separately in the VMConnect console.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('Create', 'Confirm', 'Restore')]
    [string]$Mode,
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[a-f0-9]{32}$')]
    [string]$RunId
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$targetId = [Guid]'0e19dbae-20a0-442a-8b22-3cc56a191a88'
$root = 'C:\android\globalnet\artifacts'
$backupPath = Join-Path $root 'vm-export-e0cb45b60fe842009a0bbf74de25fb42.json'
$inspectionPath = Join-Path $root 'vm-inspection-eed11092afc041ad86c913433e42cc6b.json'
$createPath = Join-Path $root ('vm-gui-checkpoint-' + $RunId + '.json')
$verifiedPath = Join-Path $root ('vm-gui-verified-' + $RunId + '.json')
$receiptPath = Join-Path $root ('vm-gui-marker-' + $RunId + '.json')
$resultPath = switch ($Mode) {
    'Create' { $createPath }
    'Confirm' { $verifiedPath }
    'Restore' { Join-Path $root ('vm-gui-restore-' + $RunId + '.json') }
}
$utf8 = [Text.UTF8Encoding]::new($false)
$stream = [IO.File]::Open($resultPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
try {
    $bytes = $utf8.GetBytes('{"Status":"Running"}')
    $stream.Write($bytes, 0, $bytes.Length)
} finally { $stream.Dispose() }

$timer = [Diagnostics.Stopwatch]::StartNew()
$createdCheckpointId = $null
$restoreInvoked = $false
$restoreReturned = $false
try {
    Import-Module Hyper-V -ErrorAction Stop
    $backup = Get-Content -LiteralPath $backupPath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
    $inspection = Get-Content -LiteralPath $inspectionPath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
    if ($backup.Status -ne 'Success' -or $backup.Result.AuthorizedVmId -ne $targetId.ToString() -or
        $backup.Result.SourceAndCopyVhdxSha256Match -ne $true -or
        -not (Test-Path -LiteralPath $backup.Result.BackupDirectory -PathType Container) -or
        $inspection.Status -ne 'Success' -or $inspection.AuthorizedVmId -ne $targetId.ToString() -or
        $null -ne $inspection.CompareVmError -or @($inspection.CompareVmIncompatibilities).Count -ne 0) {
        throw 'The exported backup and compatibility reports were not confirmed.'
    }
    $vm = Get-VM -Id $targetId -ErrorAction Stop
    if ($null -eq $vm -or $vm.Id -ne $targetId -or [string]$vm.State -ne 'Running' -or [string]$vm.CheckpointType -ne 'Standard') {
        throw 'The authorized VM is not Running with Standard checkpoints.'
    }
    $snapshots = @(Get-VMSnapshot -VM $vm -ErrorAction Stop)
    $snapshotName = 'SNC-GUI-Recovery-' + $RunId
    $markerName = 'SNC-restore-' + $RunId.Substring(0, 12)
    if ($Mode -eq 'Create') {
        $knownIds = @('337dac88-ed62-4994-bcd6-85b1103f2607', 'f7c473a0-d191-446d-8506-a391e8caddc6')
        $unknown = @($snapshots | Where-Object { $_.Id.ToString() -notin $knownIds -or $_.VMId -ne $targetId })
        $rootSnapshot = @($snapshots | Where-Object { $_.Id.ToString() -eq $knownIds[0] -and $_.VMId -eq $targetId })
        if ($unknown.Count -ne 0 -or $rootSnapshot.Count -ne 1) { throw 'Existing checkpoint inventory is unexpected.' }
        $snapshot = Checkpoint-VM -VM $vm -SnapshotName $snapshotName -Passthru -Confirm:$false -ErrorAction Stop
        if ($null -ne $snapshot -and $null -ne $snapshot.PSObject.Properties['Id']) { $createdCheckpointId = $snapshot.Id.ToString() }
        if ($null -eq $snapshot -or $snapshot.VMId -ne $targetId -or $snapshot.Name -ne $snapshotName -or
            $snapshot.Id -eq [Guid]::Empty -or $snapshot.IsAutomaticCheckpoint) {
            throw 'The created checkpoint could not be uniquely identified.'
        }
        $after = @(Get-VMSnapshot -VM $vm -ErrorAction Stop)
        $matching = @($after | Where-Object { $_.Id -eq $snapshot.Id -and $_.VMId -eq $targetId })
        $currentVm = Get-VM -Id $targetId -ErrorAction Stop
        if ($matching.Count -ne 1 -or $currentVm.Id -ne $targetId -or [string]$currentVm.State -ne 'Running') {
            throw 'Checkpoint creation or Running state could not be verified.'
        }
        $result = [pscustomobject]@{
            Status = 'Success'; Mode = $Mode; AuthorizedVmId = $targetId.ToString()
            CheckpointId = $snapshot.Id.ToString(); CheckpointName = $snapshotName
            CheckpointState = [string]$snapshot.State; MarkerName = $markerName
            SnapshotIds = @($after | ForEach-Object { $_.Id.ToString() } | Sort-Object)
            DurationSeconds = [math]::Round($timer.Elapsed.TotalSeconds, 1)
            Error = $null
        }
    } elseif ($Mode -eq 'Confirm') {
        $attempt = Get-Content -LiteralPath $createPath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
        if ($attempt.Status -ne 'Error' -or $attempt.Mode -ne 'Create' -or
            $attempt.AuthorizedVmId -ne $targetId.ToString() -or [string]::IsNullOrWhiteSpace($attempt.CheckpointPossiblyCreated)) {
            throw 'A unique previously created checkpoint was not reported.'
        }
        $expectedId = [Guid]$attempt.CheckpointPossiblyCreated
        $matching = @($snapshots | Where-Object {
            $_.Id -eq $expectedId -and $_.VMId -eq $targetId -and $_.Name -eq $snapshotName -and -not $_.IsAutomaticCheckpoint
        })
        if ($matching.Count -ne 1 -or [string]$matching[0].State -ne 'Saved') {
            throw 'The created Standard checkpoint was not uniquely confirmed with a saved state.'
        }
        $result = [pscustomobject]@{
            Status = 'Success'; Mode = $Mode; AuthorizedVmId = $targetId.ToString()
            CheckpointId = $expectedId.ToString(); CheckpointName = $snapshotName
            CheckpointState = [string]$matching[0].State; MarkerName = $markerName
            SnapshotIds = @($snapshots | ForEach-Object { $_.Id.ToString() } | Sort-Object)
            DurationSeconds = [math]::Round($timer.Elapsed.TotalSeconds, 1)
            Error = $null
        }
    } else {
        $effectiveCreatePath = if (Test-Path -LiteralPath $verifiedPath -PathType Leaf) { $verifiedPath } else { $createPath }
        $creation = Get-Content -LiteralPath $effectiveCreatePath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
        $receipt = Get-Content -LiteralPath $receiptPath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
        if ($creation.Status -ne 'Success' -or $creation.AuthorizedVmId -ne $targetId.ToString() -or
            $creation.CheckpointName -ne $snapshotName -or $creation.MarkerName -ne $markerName -or
            $receipt.AuthorizedVmId -ne $targetId.ToString() -or $receipt.MarkerName -ne $markerName -or
            $receipt.MarkerObserved -ne $true) {
            throw 'Checkpoint or independently observed GUI marker was not confirmed.'
        }
        $expectedIds = @($creation.SnapshotIds | Sort-Object) -join ','
        $currentIds = @($snapshots | ForEach-Object { $_.Id.ToString() } | Sort-Object) -join ','
        $matching = @($snapshots | Where-Object {
            $_.Id.ToString() -eq $creation.CheckpointId -and $_.VMId -eq $targetId -and $_.Name -eq $snapshotName -and -not $_.IsAutomaticCheckpoint
        })
        if ($expectedIds -ne $currentIds -or $matching.Count -ne 1) { throw 'Checkpoint inventory or checkpoint identity changed.' }
        $restoreInvoked = $true
        Restore-VMSnapshot -VMSnapshot $matching[0] -Confirm:$false -ErrorAction Stop | Out-Null
        $restoreReturned = $true
        $after = Get-VM -Id $targetId -ErrorAction Stop
        if ($null -eq $after -or $after.Id -ne $targetId) { throw 'The VM identity could not be confirmed after restore.' }
        $result = [pscustomobject]@{
            Status = 'Success'; Mode = $Mode; AuthorizedVmId = $targetId.ToString()
            CheckpointId = $creation.CheckpointId; CheckpointName = $snapshotName
            MarkerName = $markerName; VmStateAfterRestore = [string]$after.State
            MarkerAbsenceVerified = $false
            DurationSeconds = [math]::Round($timer.Elapsed.TotalSeconds, 1)
            Error = $null
        }
    }
} catch {
    $result = [pscustomobject]@{
        Status = 'Error'; Mode = $Mode; AuthorizedVmId = $targetId.ToString()
        CheckpointPossiblyCreated = $createdCheckpointId
        RestoreInvoked = $restoreInvoked; RestoreReturned = $restoreReturned
        Error = $_.Exception.Message
    }
}
[IO.File]::WriteAllText($resultPath, ($result | ConvertTo-Json -Depth 6), $utf8)
