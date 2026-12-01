#requires -Version 5.1
<# Read-only inventory of the confirmed lab VM's checkpoint and VHD chains. #>
[CmdletBinding()]
param([Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{32}$')][string]$RunId)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$vmId=[Guid]'129430c7-1424-4c24-8407-55a5ca29acac'
$root='C:\android\globalnet\artifacts'
$path=Join-Path $root ('win11-checkpoint-storage-'+$RunId+'.json')
$stream=[IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
try{$b=[Text.Encoding]::UTF8.GetBytes('{"Status":"Running"}');$stream.Write($b,0,$b.Length)}finally{$stream.Dispose()}
try{
    Import-Module Hyper-V -ErrorAction Stop
    $vm=Get-VM -Id $vmId -ErrorAction Stop
    if($null -eq $vm -or $vm.Id -ne $vmId){throw 'Unexpected VM identity.'}
    $snapshots=@(Get-VMSnapshot -VM $vm -ErrorAction Stop)
    $items=@(foreach($snapshot in $snapshots){
        $match=[regex]::Match($snapshot.Name,'^SNC-Win11-Recovery-([a-f0-9]{32})$')
        $receipt=$null
        if($match.Success){$receiptPath=Join-Path $root ('vm-win11-checkpoint-'+$match.Groups[1].Value+'.json');if(Test-Path -LiteralPath $receiptPath -PathType Leaf){try{$receipt=Get-Content -LiteralPath $receiptPath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop}catch{}}}
        $owned=($null -ne $receipt -and $receipt.Status -eq 'Success' -and $receipt.AuthorizedVmId -eq $vmId.ToString() -and $receipt.CheckpointId -eq $snapshot.Id.ToString() -and $receipt.CheckpointName -eq $snapshot.Name -and -not $snapshot.IsAutomaticCheckpoint)
        $disks=@(foreach($disk in @(Get-VMHardDiskDrive -VMSnapshot $snapshot -ErrorAction Stop)){
            $vhd=Get-VHD -Path $disk.Path -ErrorAction Stop
            [pscustomobject]@{Path=$vhd.Path;Type=[string]$vhd.VhdType;FileSizeBytes=$vhd.FileSize;VirtualSizeBytes=$vhd.Size;ParentPath=$vhd.ParentPath}
        })
        [pscustomobject]@{Id=$snapshot.Id.ToString();Name=$snapshot.Name;ParentId=if($snapshot.ParentSnapshotId){$snapshot.ParentSnapshotId.ToString()}else{$null};State=[string]$snapshot.State;Automatic=[bool]$snapshot.IsAutomaticCheckpoint;OwnedWithReceipt=$owned;Disks=$disks}
    })
    $activeDisks=@(foreach($disk in @(Get-VMHardDiskDrive -VM $vm -ErrorAction Stop)){
        $chain=@();$seen=@{};$current=$disk.Path
        while($current){
            $resolved=[IO.Path]::GetFullPath($current)
            if($seen.ContainsKey($resolved) -or $chain.Count -ge 64){throw 'VHD parent chain loops or is too deep.'}
            $seen[$resolved]=$true;$vhd=Get-VHD -Path $resolved -ErrorAction Stop
            $chain += [pscustomobject]@{Path=$vhd.Path;Type=[string]$vhd.VhdType;FileSizeBytes=$vhd.FileSize;VirtualSizeBytes=$vhd.Size;ParentPath=$vhd.ParentPath}
            $current=$vhd.ParentPath
        }
        [pscustomobject]@{AttachedPath=$disk.Path;Chain=$chain}
    })
    $jobs=@(Get-CimInstance -Namespace 'root/virtualization/v2' -ClassName 'Msvm_ConcreteJob' -ErrorAction Stop | Where-Object {[int]$_.JobState -in @(2,3,4,5,6)} | Select-Object Name,JobState,PercentComplete)
    $result=[pscustomobject]@{Status='Success';AuthorizedVmId=$vmId.ToString();VmState=[string]$vm.State;Checkpoints=$items;ActiveDisks=$activeDisks;ActiveHyperVJobs=$jobs;FreeBytes=(Get-PSDrive -Name C).Free;ChangesMade=$false;Error=$null}
}catch{$result=[pscustomobject]@{Status='Error';AuthorizedVmId=$vmId.ToString();ChangesMade=$false;Error=$_.Exception.Message}}
[IO.File]::WriteAllText($path,($result | ConvertTo-Json -Depth 9),[Text.UTF8Encoding]::new($false))
