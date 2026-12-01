#requires -Version 5.1
<# Remove exactly one previously inventoried, obsolete SNC checkpoint.
   Hyper-V performs the merge. This script never deletes virtual disk files. #>
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{32}$')][string]$RunId,
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9-]{36}$')][string]$CheckpointId,
    [Parameter(Mandatory=$true)][ValidateRange(9,26)][int]$ExpectedCount,
    [switch]$PreflightOnly
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$vmId=[Guid]'129430c7-1424-4c24-8407-55a5ca29acac'
$root='C:\android\globalnet\artifacts'
$path=Join-Path $root ('win11-checkpoint-removal-'+$RunId+'.json')
$stream=[IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
try{$b=[Text.Encoding]::UTF8.GetBytes('{"Status":"Running"}');$stream.Write($b,0,$b.Length)}finally{$stream.Dispose()}
$allowed=@(
    'f0876e92-3a13-4f88-83f4-2a7e7bf85dc2','5e9bd07c-9285-41aa-9de3-742443ec94f2',
    '542f3933-ed89-4de9-8db4-fbecc30eeeda','7d8c6b6a-6c67-423f-9250-db8c940b5fbd',
    'a65c831b-2fd3-4aab-a253-534610cc337a','27d399dd-3fb5-4857-85e0-a4a1fa19d1cb',
    '1958b143-2f74-4dd4-805e-a9b654277cc4','af610775-be2a-456a-8d2f-2e91fe1b23cd',
    'c20c6b5e-0f75-4585-959f-8b16d6c8b9e5','22147e13-371f-477c-8e5d-73627cbd1d26',
    'e702ca69-76ed-4e69-9d92-9f6ff3bfb940','51bfbc33-a60f-47f3-a0f7-d314368381a4',
    '9b8068f5-e3ad-45ad-aa69-bad6dea00b3a','cca98165-1754-4e9b-aa51-37507dda2568',
    '90e14f2f-093a-41b9-be17-cc1987fc564d','e613195d-d1d5-4033-a0b7-341608a76db6',
    'f0c93d10-a784-4a1b-98d9-742ad41dbc6f'
)
$retained=@(
    'c99610bc-804f-4f8c-800f-c6346bb3bda8','bbd30cde-b592-4c9e-9b6b-c9ae02e6d38e',
    'c873111b-1778-497a-a29b-ba8ee944bbf4','d65e6d78-44a1-40ad-99d8-3e0a677e9426',
    '36f97547-d028-4b8a-aab3-80b0dcd14124','1a8941cf-8a83-41f3-b1c9-e7cd6b10b608',
    'e1e5c63e-73c4-4188-a057-6562d045d633','de72c61a-78a5-4630-97ac-a90293e8de06',
    'c3b6324a-c8c0-4577-92b8-e86ee04f957e'
)
$report=[ordered]@{Status='Running';Phase='Preflight';AuthorizedVmId=$vmId.ToString();CheckpointId=$CheckpointId;ExpectedCount=$ExpectedCount;RemovalInvoked=$false;RemovalReturned=$false;MergeConfirmed=$false;BeforeCount=$null;AfterCount=$null;FreeBeforeBytes=$null;FreeAfterBytes=$null;DurationSeconds=$null;Error=$null}
$timer=[Diagnostics.Stopwatch]::StartNew()
function Save-Report([string]$Phase){$report.Phase=$Phase;$report.DurationSeconds=[math]::Round($timer.Elapsed.TotalSeconds,1);[IO.File]::WriteAllText($path,($report | ConvertTo-Json -Depth 7),[Text.UTF8Encoding]::new($false))}
function Get-ActiveJobs {@(Get-CimInstance -Namespace 'root/virtualization/v2' -ClassName 'Msvm_ConcreteJob' -ErrorAction Stop | Where-Object {[int]$_.JobState -in @(2,3,4,5,6)})}
function Get-Chain([string]$First){
    $chain=@();$seen=@{};$current=$First
    while($current){$resolved=[IO.Path]::GetFullPath($current);if($seen.ContainsKey($resolved) -or $chain.Count -ge 64){throw 'Unexpected VHD chain.'};$seen[$resolved]=$true;$vhd=Get-VHD -Path $resolved -ErrorAction Stop;$chain+=$vhd;$current=$vhd.ParentPath}
    return $chain
}
try{
    if($CheckpointId -notin $allowed){throw 'Checkpoint is not on the explicit retired-point list.'}
    Import-Module Hyper-V -ErrorAction Stop
    $inventory=Get-Content -LiteralPath (Join-Path $root 'win11-checkpoint-storage-c1b6ed62d3a44417a121dc644df813e3.json') -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
    $backup=Get-Content -LiteralPath (Join-Path $root 'vm-win11-isolation-backup-verified-ddfa9ff5706241d988fe46c0ac1eb0b6.json') -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
    $gate=Get-Content -LiteralPath (Join-Path $root 'vm-win11-isolation-recovery-verified-ba5b79d396c3402ebe44bf6d4abd848a.json') -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
    if($inventory.Status -ne 'Success' -or $inventory.AuthorizedVmId -ne $vmId.ToString() -or $backup.Status -ne 'Success' -or $backup.AuthorizedVmId -ne $vmId.ToString() -or -not $backup.AllResolvedDiskParentsInsideBackup -or $gate.Status -ne 'Success' -or $gate.CheckpointId -ne 'c3b6324a-c8c0-4577-92b8-e86ee04f957e'){throw 'Inventory, backup, or retained restore evidence is invalid.'}
    $backupRoot=[IO.Path]::GetFullPath($backup.BackupDirectory).TrimEnd('\')+'\'
    if(-not (Test-Path -LiteralPath $backupRoot -PathType Container) -or -not (Test-Path -LiteralPath $backup.ConfigPath -PathType Leaf) -or (Get-FileHash -LiteralPath $backup.ConfigPath -Algorithm SHA256).Hash -ne $backup.ConfigSha256){throw 'The saved VM configuration cannot be confirmed.'}
    foreach($file in @($backup.DiskFiles)){$full=[IO.Path]::GetFullPath([string]$file.Path);if(-not $full.StartsWith($backupRoot,[StringComparison]::OrdinalIgnoreCase)){throw 'A backup disk is outside the verified directory.'};$item=Get-Item -LiteralPath $full -Force -ErrorAction Stop;if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -ne [long]$file.Bytes){throw 'A backup disk is missing or has changed size.'}}
    $vm=Get-VM -Id $vmId -ErrorAction Stop
    if($null -eq $vm -or $vm.Id -ne $vmId -or [string]$vm.State -ne 'Running'){throw 'The selected VM is not running.'}
    if(@(Get-ActiveJobs).Count -ne 0){throw 'A Hyper-V job is already active.'}
    $before=@(Get-VMSnapshot -VM $vm -ErrorAction Stop);$beforeIds=@($before | ForEach-Object {$_.Id.ToString()})
    $report.BeforeCount=$before.Count
    if($before.Count -ne $ExpectedCount -or @($beforeIds | Where-Object {$_ -notin @($inventory.Checkpoints.Id)}).Count -ne 0 -or @($retained | Where-Object {$_ -notin $beforeIds}).Count -ne 0){throw 'Checkpoint inventory or a retained point changed.'}
    $target=@($before | Where-Object {$_.Id.ToString() -eq $CheckpointId -and $_.VMId -eq $vmId -and -not $_.IsAutomaticCheckpoint})
    $children=@($before | Where-Object {$_.ParentSnapshotId -and $_.ParentSnapshotId.ToString() -eq $CheckpointId})
    $saved=@($inventory.Checkpoints | Where-Object {$_.Id -eq $CheckpointId -and $_.OwnedWithReceipt -eq $true})
    if($target.Count -ne 1 -or $children.Count -ne 1 -or $saved.Count -ne 1 -or $target[0].Name -ne $saved[0].Name){throw 'Target identity, ownership, or single-child chain was not confirmed.'}
    $targetDisks=@(Get-VMHardDiskDrive -VMSnapshot $target[0] -ErrorAction Stop)
    $childDisks=@(Get-VMHardDiskDrive -VMSnapshot $children[0] -ErrorAction Stop)
    $activeDisks=@(Get-VMHardDiskDrive -VM $vm -ErrorAction Stop)
    if($targetDisks.Count -ne 1 -or $childDisks.Count -ne 1 -or $activeDisks.Count -ne 1){throw 'Unexpected disk count.'}
    $targetVhd=Get-VHD -Path $targetDisks[0].Path -ErrorAction Stop;$childVhd=Get-VHD -Path $childDisks[0].Path -ErrorAction Stop
    if([string]$targetVhd.VhdType -ne 'Differencing' -or [string]$childVhd.VhdType -ne 'Differencing' -or [IO.Path]::GetFullPath($childVhd.ParentPath) -ine [IO.Path]::GetFullPath($targetVhd.Path)){throw 'The target and child disk relationship changed.'}
    $chain=@(Get-Chain $activeDisks[0].Path)
    if(@($chain | Where-Object {[IO.Path]::GetFullPath($_.Path) -ieq [IO.Path]::GetFullPath($targetVhd.Path)}).Count -ne 1){throw 'The target disk is not uniquely in the active chain.'}
    $beforeDiskPaths=@($chain | ForEach-Object {[IO.Path]::GetFullPath($_.Path)})
    $expectedChildId=$children[0].Id.ToString()
    $expectedChildParent=if($target[0].ParentSnapshotId){$target[0].ParentSnapshotId.ToString()}else{$null}
    $free=(Get-PSDrive -Name C).Free;$report.FreeBeforeBytes=$free
    if($free -lt ([long]$targetVhd.FileSize+[long]$childVhd.FileSize+10GB)){throw 'Insufficient free space for the conservative merge reserve.'}
    if($PreflightOnly){$report.Status='PreflightOK';Save-Report 'Finished';return}
    Save-Report 'RemovingSingleCheckpoint'
    $report.RemovalInvoked=$true;Save-Report 'RemovingSingleCheckpoint'
    Remove-VMSnapshot -VMSnapshot $target[0] -Confirm:$false -ErrorAction Stop
    $report.RemovalReturned=$true;Save-Report 'VerifyMerge'
    $deadline=[Diagnostics.Stopwatch]::StartNew();$done=$false
    while($deadline.Elapsed.TotalSeconds -lt 180){
        $currentVm=Get-VM -Id $vmId -ErrorAction Stop
        $after=@(Get-VMSnapshot -VM $currentVm -ErrorAction Stop);$afterIds=@($after | ForEach-Object {$_.Id.ToString()})
        $missing=@($beforeIds | Where-Object {$_ -notin $afterIds});$added=@($afterIds | Where-Object {$_ -notin $beforeIds})
        if($missing.Count -ne 1 -or $missing[0] -ne $CheckpointId -or $added.Count -ne 0 -or @($retained | Where-Object {$_ -notin $afterIds}).Count -ne 0){throw 'Unexpected checkpoint inventory after removal.'}
        $remainingDisks=@(Get-VMHardDiskDrive -VM $currentVm -ErrorAction Stop)
        if([string]$currentVm.State -eq 'Running' -and $remainingDisks.Count -eq 1 -and @(Get-ActiveJobs).Count -eq 0){
            $currentChain=@(Get-Chain $remainingDisks[0].Path)
            $afterDiskPaths=@($currentChain | ForEach-Object {[IO.Path]::GetFullPath($_.Path)})
            $removedDiskPaths=@($beforeDiskPaths | Where-Object {$_ -notin $afterDiskPaths});$addedDiskPaths=@($afterDiskPaths | Where-Object {$_ -notin $beforeDiskPaths})
            $remainingChild=@($after | Where-Object {$_.Id.ToString() -eq $expectedChildId})
            $newParent=if($remainingChild.Count -eq 1 -and $remainingChild[0].ParentSnapshotId){$remainingChild[0].ParentSnapshotId.ToString()}else{$null}
            $remainingChildDisks=@(if($remainingChild.Count -eq 1){Get-VMHardDiskDrive -VMSnapshot $remainingChild[0] -ErrorAction Stop})
            if($removedDiskPaths.Count -eq 1 -and $removedDiskPaths[0] -ieq [IO.Path]::GetFullPath($childVhd.Path) -and $addedDiskPaths.Count -eq 0 -and $newParent -eq $expectedChildParent -and $remainingChildDisks.Count -eq 1 -and [IO.Path]::GetFullPath($remainingChildDisks[0].Path) -ieq [IO.Path]::GetFullPath($targetVhd.Path) -and -not (Test-Path -LiteralPath $childVhd.Path)){$done=$true;break}
        }
        Start-Sleep -Seconds 2
    }
    $report.AfterCount=$after.Count;$report.FreeAfterBytes=(Get-PSDrive -Name C).Free
    if(-not $done){throw 'Removal returned, but the VHD merge was not fully confirmed.'}
    $report.MergeConfirmed=$true;$report.Status='Success';Save-Report 'Finished'
}catch{$report.Status='Error';$report.Error=$_.Exception.Message;Save-Report 'Finished'}
