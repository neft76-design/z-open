#requires -Version 5.1
<# Independently check one observed Hyper-V merge, without changing the VM. #>
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{32}$')][string]$RunId,
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{32}$')][string]$BeforeInventoryRunId,
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{32}$')][string]$AfterInventoryRunId,
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9-]{36}$')][string]$RemovedId,
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9-]{36}$')][string]$ChildId
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$vmId='129430c7-1424-4c24-8407-55a5ca29acac'
$root='C:\android\globalnet\artifacts'
$path=Join-Path $root ('win11-checkpoint-merge-confirmation-'+$RunId+'.json')
$stream=[IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
try{$bytes=[Text.Encoding]::UTF8.GetBytes('{"Status":"Running"}');$stream.Write($bytes,0,$bytes.Length)}finally{$stream.Dispose()}
try{
    $before=Get-Content -LiteralPath (Join-Path $root ('win11-checkpoint-storage-'+$BeforeInventoryRunId+'.json')) -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
    $after=Get-Content -LiteralPath (Join-Path $root ('win11-checkpoint-storage-'+$AfterInventoryRunId+'.json')) -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
    if($before.Status -ne 'Success' -or $after.Status -ne 'Success' -or $before.AuthorizedVmId -ne $vmId -or $after.AuthorizedVmId -ne $vmId -or $after.VmState -ne 'Running' -or @($after.ActiveHyperVJobs).Count -ne 0){throw 'Inventory identity or VM/job state was not confirmed.'}
    $old=@($before.Checkpoints | Where-Object {$_.Id -eq $RemovedId -and $_.OwnedWithReceipt -eq $true});$oldChild=@($before.Checkpoints | Where-Object {$_.Id -eq $ChildId -and $_.ParentId -eq $RemovedId});$newChild=@($after.Checkpoints | Where-Object {$_.Id -eq $ChildId})
    if($old.Count -ne 1 -or $oldChild.Count -ne 1 -or $newChild.Count -ne 1 -or @($old[0].Disks).Count -ne 1 -or @($oldChild[0].Disks).Count -ne 1 -or @($newChild[0].Disks).Count -ne 1){throw 'The expected single checkpoint and child were not found.'}
    $oldIds=@($before.Checkpoints.Id);$newIds=@($after.Checkpoints.Id);$removed=@($oldIds | Where-Object {$_ -notin $newIds});$added=@($newIds | Where-Object {$_ -notin $oldIds})
    if($removed.Count -ne 1 -or $removed[0] -ne $RemovedId -or $added.Count -ne 0 -or $newChild[0].ParentId -ne $old[0].ParentId){throw 'Unexpected checkpoint changes.'}
    $oldPaths=@($before.ActiveDisks[0].Chain.Path);$newPaths=@($after.ActiveDisks[0].Chain.Path);$removedPaths=@($oldPaths | Where-Object {$_ -notin $newPaths});$addedPaths=@($newPaths | Where-Object {$_ -notin $oldPaths})
    $oldChildPath=[IO.Path]::GetFullPath($oldChild[0].Disks[0].Path)
    if($removedPaths.Count -ne 1 -or [IO.Path]::GetFullPath($removedPaths[0]) -ine $oldChildPath -or $addedPaths.Count -ne 0 -or [IO.Path]::GetFullPath($newChild[0].Disks[0].Path) -ine [IO.Path]::GetFullPath($old[0].Disks[0].Path) -or (Test-Path -LiteralPath $oldChildPath -ErrorAction Stop)){throw 'The expected merged disk transition was not confirmed.'}
    $result=[pscustomobject]@{Status='Success';AuthorizedVmId=$vmId;RemovedCheckpointId=$RemovedId;PreservedChildId=$ChildId;OnlyTargetCheckpointRemoved=$true;ActiveChainReadable=$true;OldChildDiskAbsent=$true;HyperVJobs=0;VmState='Running';CountBefore=$oldIds.Count;CountAfter=$newIds.Count;FreeBeforeBytes=$before.FreeBytes;FreeAfterBytes=$after.FreeBytes;ChangesMade=$false;Error=$null}
}catch{$result=[pscustomobject]@{Status='Error';AuthorizedVmId=$vmId;RemovedCheckpointId=$RemovedId;ChangesMade=$false;Error=$_.Exception.Message}}
[IO.File]::WriteAllText($path,($result | ConvertTo-Json -Depth 6),[Text.UTF8Encoding]::new($false))
