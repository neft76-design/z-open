#requires -Version 5.1
<#
.SYNOPSIS
  Safely prune the 8 obsolete intermediate lab checkpoints on the authorized Windows 11 VM.
.DESCRIPTION
  Runs pre-prune inventory via inspect-checkpoint-storage.ps1, verifies the backup
  and the two retained checkpoints (c99610bc... and ae365d7d...), removes the 8
  explicitly listed obsolete checkpoints one by one in leaf-ward order, confirms
  Hyper-V merge completion and VHD chain integrity after each removal, and runs
  a post-prune inventory. Never touches foreign checkpoints or host networking.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[a-f0-9]{32}$')]
    [string]$RunId
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$vmId = [Guid]'129430c7-1424-4c24-8407-55a5ca29acac'
$root = 'C:\android\globalnet\artifacts'
$inspectScript = Join-Path $PSScriptRoot 'inspect-checkpoint-storage.ps1'
$utf8 = [Text.UTF8Encoding]::new($false)

$preRunId = [Guid]::NewGuid().ToString('N')
$postRunId = [Guid]::NewGuid().ToString('N')
$reportPath = Join-Path $root ('win11-checkpoint-prune-v2-' + $RunId + '.json')

$retained = @(
    'c99610bc-804f-4f8c-800f-c6346bb3bda8', # foreign automatic checkpoint - NEVER TOUCH
    'ae365d7d-28c9-4603-adc0-60fcf0b0deff'  # latest verified recovery checkpoint
)

# Leaf-ward order toward ae365d7d-28c9-4603-adc0-60fcf0b0deff's ancestors
$targets = @(
    'c3b6324a-c8c0-4577-92b8-e86ee04f957e',
    'de72c61a-78a5-4630-97ac-a90293e8de06',
    'e1e5c63e-73c4-4188-a057-6562d045d633',
    '1a8941cf-8a83-41f3-b1c9-e7cd6b10b608',
    '36f97547-d028-4b8a-aab3-80b0dcd14124',
    'd65e6d78-44a1-40ad-99d8-3e0a677e9426',
    'c873111b-1778-497a-a29b-ba8ee944bbf4',
    'bbd30cde-b592-4c9e-9b6b-c9ae02e6d38e'
)

$expectedAll = @($retained + $targets | Sort-Object)

$report = [ordered]@{
    Status = 'Running'
    Phase = 'Init'
    AuthorizedVmId = $vmId.ToString()
    PreInventoryRunId = $preRunId
    PostInventoryRunId = $null
    InitialVmState = $null
    InitialCount = $null
    FinalCount = $null
    RetainedCheckpoints = $retained
    FreeBeforeBytes = $null
    FreeAfterBytes = $null
    Completed = @()
    Failed = $null
    DurationSeconds = $null
    Error = $null
}

$timer = [Diagnostics.Stopwatch]::StartNew()
function Save-Report([string]$Phase) {
    $report.Phase = $Phase
    $report.DurationSeconds = [math]::Round($timer.Elapsed.TotalSeconds, 1)
    [IO.File]::WriteAllText($reportPath, ($report | ConvertTo-Json -Depth 9), $utf8)
}

function Get-ActiveJobs {
    @(Get-CimInstance -Namespace 'root/virtualization/v2' -ClassName 'Msvm_ConcreteJob' -ErrorAction Stop | Where-Object { [int]$_.JobState -in @(2, 3, 4, 5, 6) })
}

function Get-Chain([string]$First) {
    $chain = @()
    $seen = @{}
    $current = $First
    while ($current) {
        $resolved = [IO.Path]::GetFullPath($current)
        if ($seen.ContainsKey($resolved) -or $chain.Count -ge 64) {
            throw 'VHD parent chain loops or exceeds max depth.'
        }
        if (-not (Test-Path -LiteralPath $resolved -PathType Leaf)) {
            throw ("Missing VHD in chain: " + $resolved)
        }
        $seen[$resolved] = $true
        $vhd = Get-VHD -Path $resolved -ErrorAction Stop
        $chain += $vhd
        $current = $vhd.ParentPath
    }
    return $chain
}

$stream = [IO.File]::Open($reportPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
try {
    $bytes = $utf8.GetBytes(($report | ConvertTo-Json -Depth 9))
    $stream.Write($bytes, 0, $bytes.Length)
} finally {
    $stream.Dispose()
}

try {
    Import-Module Hyper-V -ErrorAction Stop

    Save-Report 'VerifyBackupAndRecovery'
    $backupPath = Join-Path $root 'vm-win11-isolation-backup-verified-ddfa9ff5706241d988fe46c0ac1eb0b6.json'
    $gatePath = Join-Path $root 'vm-win11-isolation-recovery-verified-f04890e80b7747d48f6a3c27114665c7.json'
    $backup = Get-Content -LiteralPath $backupPath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
    $gate = Get-Content -LiteralPath $gatePath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop

    if ($backup.Status -ne 'Success' -or $backup.AuthorizedVmId -ne $vmId.ToString() -or -not $backup.AllResolvedDiskParentsInsideBackup) {
        throw 'Verified backup evidence is invalid.'
    }
    if ($gate.Status -ne 'Success' -or $gate.AuthorizedVmId -ne $vmId.ToString() -or $gate.CheckpointId -ne 'ae365d7d-28c9-4603-adc0-60fcf0b0deff' -or -not $gate.MarkerAbsentAfterRestore) {
        throw 'Verified recovery checkpoint gate (ae365d7d...) is invalid.'
    }
    $backupRoot = [IO.Path]::GetFullPath($backup.BackupDirectory).TrimEnd('\') + '\'
    if (-not (Test-Path -LiteralPath $backupRoot -PathType Container) -or -not (Test-Path -LiteralPath $backup.ConfigPath -PathType Leaf)) {
        throw 'Backup directory or config file is missing.'
    }
    if ((Get-FileHash -LiteralPath $backup.ConfigPath -Algorithm SHA256 -ErrorAction Stop).Hash -ne $backup.ConfigSha256) {
        throw 'Backup config SHA-256 mismatch.'
    }
    foreach ($file in @($backup.DiskFiles)) {
        $full = [IO.Path]::GetFullPath([string]$file.Path)
        if (-not $full.StartsWith($backupRoot, [StringComparison]::OrdinalIgnoreCase)) {
            throw 'Backup disk path escapes verified backup directory.'
        }
        $item = Get-Item -LiteralPath $full -Force -ErrorAction Stop
        if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -ne [long]$file.Bytes) {
            throw ('Backup disk missing or size changed: ' + $full)
        }
    }

    Save-Report 'PreInventory'
    & $inspectScript -RunId $preRunId
    $preInvPath = Join-Path $root ('win11-checkpoint-storage-' + $preRunId + '.json')
    $preInv = Get-Content -LiteralPath $preInvPath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
    if ($preInv.Status -ne 'Success' -or $preInv.AuthorizedVmId -ne $vmId.ToString()) {
        throw ('Pre-prune inventory failed: ' + $preInv.Error)
    }
    if (@($preInv.ActiveHyperVJobs).Count -ne 0) {
        throw 'Active Hyper-V jobs detected before prune.'
    }
    $report.InitialVmState = $preInv.VmState
    $report.FreeBeforeBytes = $preInv.FreeBytes
    if ($preInv.VmState -notin @('Running', 'Off')) {
        throw ('Unexpected VM state for safe merge: ' + $preInv.VmState)
    }

    $actualIds = @($preInv.Checkpoints | ForEach-Object { $_.Id } | Sort-Object)
    $report.InitialCount = $actualIds.Count
    if (($actualIds -join ',') -ne ($expectedAll -join ',')) {
        throw ('Pre-prune checkpoint inventory mismatch. Expected 10 known checkpoints, found: ' + ($actualIds -join ', '))
    }

    $expectedCount = $actualIds.Count
    foreach ($targetId in $targets) {
        Save-Report ('Removing_' + $targetId)
        $stepTimer = [Diagnostics.Stopwatch]::StartNew()
        if (@(Get-ActiveJobs).Count -ne 0) {
            throw ('Active Hyper-V job detected before removing ' + $targetId)
        }

        $vm = Get-VM -Id $vmId -ErrorAction Stop
        if ($null -eq $vm -or $vm.Id -ne $vmId -or [string]$vm.State -notin @('Running', 'Off')) {
            throw 'VM identity or state invalid.'
        }

        $before = @(Get-VMSnapshot -VM $vm -ErrorAction Stop)
        $beforeIds = @($before | ForEach-Object { $_.Id.ToString() })
        if ($before.Count -ne $expectedCount) {
            throw ('Expected ' + $expectedCount + ' checkpoints, found ' + $before.Count)
        }
        foreach ($rId in $retained) {
            if ($rId -notin $beforeIds) {
                throw ('Retained checkpoint missing before step: ' + $rId)
            }
        }

        $target = @($before | Where-Object { $_.Id.ToString() -eq $targetId -and $_.VMId -eq $vmId -and -not $_.IsAutomaticCheckpoint })
        $children = @($before | Where-Object { $_.ParentSnapshotId -and $_.ParentSnapshotId.ToString() -eq $targetId })
        if ($target.Count -ne 1 -or $children.Count -ne 1) {
            throw ('Target identity or single-child chain check failed for ' + $targetId)
        }

        $targetDisks = @(Get-VMHardDiskDrive -VMSnapshot $target[0] -ErrorAction Stop)
        $childDisks = @(Get-VMHardDiskDrive -VMSnapshot $children[0] -ErrorAction Stop)
        $activeDisks = @(Get-VMHardDiskDrive -VM $vm -ErrorAction Stop)
        if ($targetDisks.Count -ne 1 -or $childDisks.Count -ne 1 -or $activeDisks.Count -ne 1) {
            throw 'Unexpected hard disk count.'
        }

        $targetVhd = Get-VHD -Path $targetDisks[0].Path -ErrorAction Stop
        $childVhd = Get-VHD -Path $childDisks[0].Path -ErrorAction Stop
        if ([string]$targetVhd.VhdType -ne 'Differencing' -or [string]$childVhd.VhdType -ne 'Differencing') {
            throw 'Target or child VHD is not Differencing.'
        }

        $beforeChain = @(Get-Chain $activeDisks[0].Path)
        $freeNow = (Get-PSDrive -Name C).Free
        if ($freeNow -lt ([long]$targetVhd.FileSize + [long]$childVhd.FileSize + 10GB)) {
            throw ('Insufficient free space on C: before removing ' + $targetId)
        }

        $expectedChildId = $children[0].Id.ToString()
        $expectedChildParent = if ($target[0].ParentSnapshotId) { $target[0].ParentSnapshotId.ToString() } else { $null }

        Remove-VMSnapshot -VMSnapshot $target[0] -Confirm:$false -ErrorAction Stop

        $deadline = [Diagnostics.Stopwatch]::StartNew()
        $merged = $false
        $after = @()
        $afterChain = @()
        while ($deadline.Elapsed.TotalSeconds -lt 300) {
            $currentVm = Get-VM -Id $vmId -ErrorAction Stop
            $after = @(Get-VMSnapshot -VM $currentVm -ErrorAction Stop)
            $afterIds = @($after | ForEach-Object { $_.Id.ToString() })
            $missing = @($beforeIds | Where-Object { $_ -notin $afterIds })
            $added = @($afterIds | Where-Object { $_ -notin $beforeIds })
            if ($missing.Count -ne 1 -or $missing[0] -ne $targetId -or $added.Count -ne 0) {
                throw ('Unexpected checkpoint set after removing ' + $targetId)
            }
            foreach ($rId in $retained) {
                if ($rId -notin $afterIds) {
                    throw ('Retained checkpoint vanished after removal: ' + $rId)
                }
            }

            $remainingDisks = @(Get-VMHardDiskDrive -VM $currentVm -ErrorAction Stop)
            if ($remainingDisks.Count -eq 1 -and @(Get-ActiveJobs).Count -eq 0) {
                $afterChain = @(Get-Chain $remainingDisks[0].Path)
                $remainingChild = @($after | Where-Object { $_.Id.ToString() -eq $expectedChildId })
                $newParent = if ($remainingChild.Count -eq 1 -and $remainingChild[0].ParentSnapshotId) { $remainingChild[0].ParentSnapshotId.ToString() } else { $null }
                if ($afterChain.Count -eq ($beforeChain.Count - 1) -and $newParent -eq $expectedChildParent) {
                    $merged = $true
                    break
                }
            }
            Start-Sleep -Seconds 2
        }

        if (-not $merged) {
            $report.Failed = [pscustomobject]@{ CheckpointId = $targetId; Error = 'Timed out waiting for VHD merge confirmation.' }
            throw ('VHD merge not confirmed for ' + $targetId)
        }

        $expectedCount--
        $report.Completed += [pscustomobject]@{
            CheckpointId = $targetId
            AfterCount = $after.Count
            ChainDepthAfter = $afterChain.Count
            FreeAfterBytes = (Get-PSDrive -Name C).Free
            DurationSeconds = [math]::Round($stepTimer.Elapsed.TotalSeconds, 1)
        }
    }

    Save-Report 'PostInventory'
    $report.PostInventoryRunId = $postRunId
    & $inspectScript -RunId $postRunId
    $postInvPath = Join-Path $root ('win11-checkpoint-storage-' + $postRunId + '.json')
    $postInv = Get-Content -LiteralPath $postInvPath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
    if ($postInv.Status -ne 'Success' -or @($postInv.ActiveHyperVJobs).Count -ne 0) {
        throw 'Post-prune inventory failed or Hyper-V jobs still active.'
    }
    $finalIds = @($postInv.Checkpoints | ForEach-Object { $_.Id } | Sort-Object)
    $report.FinalCount = $finalIds.Count
    $report.FreeAfterBytes = $postInv.FreeBytes
    if (($finalIds -join ',') -ne (($retained | Sort-Object) -join ',')) {
        throw ('Final checkpoint set mismatch: ' + ($finalIds -join ', '))
    }

    $report.Status = 'Success'
    Save-Report 'Finished'
} catch {
    $report.Status = 'Error'
    $report.Error = $_.Exception.Message
    Save-Report 'Finished'
}
