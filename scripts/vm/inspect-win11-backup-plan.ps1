#requires -Version 5.1
<# Read-only disk-chain and live-export preflight for the confirmed lab VM. #>
[CmdletBinding()]
param([Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{32}$')][string]$RunId)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$targetId=[Guid]'129430c7-1424-4c24-8407-55a5ca29acac'
$root='C:\Users\vital'
$destination=Join-Path $root ('SNC-VM-Backup-Win11-' + $RunId)
$report=Join-Path 'C:\android\globalnet\artifacts' ('vm-win11-backup-preflight-' + $RunId + '.json')
$utf8=[Text.UTF8Encoding]::new($false)
$stream=[IO.File]::Open($report,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
try{$bytes=$utf8.GetBytes('{"Status":"Running"}');$stream.Write($bytes,0,$bytes.Length)}finally{$stream.Dispose()}
try {
    Import-Module Hyper-V -ErrorAction Stop
    $vm=Get-VM -Id $targetId -ErrorAction Stop
    if($null -eq $vm -or $vm.Id -ne $targetId -or [string]$vm.State -ne 'Running'){throw 'Target VM is not confirmed Running.'}
    $profile=Get-Item -LiteralPath $root -Force -ErrorAction Stop
    if(-not $profile.PSIsContainer -or ($profile.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Backup parent is not a normal directory.'}
    if(Test-Path -LiteralPath $destination){throw 'The planned backup destination already exists.'}
    $disks=@(Get-VMHardDiskDrive -VM $vm -ErrorAction Stop)
    if($disks.Count -ne 1 -or [string]::IsNullOrWhiteSpace($disks[0].Path)){throw 'Expected exactly one file-backed virtual disk.'}
    $chain=@();$visited=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $next=$disks[0].Path
    while(-not [string]::IsNullOrWhiteSpace($next)){
        if($chain.Count -ge 16 -or -not $visited.Add($next)){throw 'The virtual disk chain is too long or cyclic.'}
        $vhd=Get-VHD -Path $next -ErrorAction Stop
        $file=Get-Item -LiteralPath $next -Force -ErrorAction Stop
        if($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'A virtual disk is not a normal file.'}
        $chain+= [pscustomobject]@{Path=$file.FullName;Type=[string]$vhd.VhdType;FileSizeBytes=$file.Length;VirtualSizeBytes=$vhd.Size;ParentPath=$vhd.ParentPath}
        $next=$vhd.ParentPath
    }
    $vmMemory=Get-VMMemory -VM $vm -ErrorAction Stop
    $free=[IO.DriveInfo]::new([IO.Path]::GetPathRoot($profile.FullName)).AvailableFreeSpace
    $allocated=[Int64](($chain | Measure-Object -Property FileSizeBytes -Sum).Sum)
    $assigned=[Int64]$vm.MemoryAssigned
    # Reserve the currently allocated chain plus one full virtual-disk size,
    # current assigned memory, and 20 GiB headroom. Dynamic Memory's configured
    # 1 TiB maximum does not mean that amount is physically available or assigned.
    $required=$allocated + [Int64]$chain[0].VirtualSizeBytes + $assigned + 20GB
    $snapshots=@(Get-VMSnapshot -VM $vm -ErrorAction Stop | ForEach-Object {[pscustomobject]@{Id=$_.Id.ToString();Name=$_.Name;IsAutomaticCheckpoint=$_.IsAutomaticCheckpoint}})
    $dvd=@(Get-VMDvdDrive -VM $vm -ErrorAction Stop | Where-Object {-not [string]::IsNullOrWhiteSpace($_.Path)} | Select-Object Path)
    $null=Export-VM -VM $vm -Path $destination -CaptureLiveState CaptureSavedState -WhatIf 6>&1
    $result=[pscustomobject]@{Status='Success';AuthorizedVmId=$targetId.ToString();VmState=[string]$vm.State;BackupDirectory=$destination;DiskChain=$chain;AllocatedChainBytes=$allocated;Checkpoints=$snapshots;AttachedDvd=$dvd;StartupMemoryBytes=$vmMemory.Startup;AssignedMemoryBytes=$assigned;MaximumMemoryBytes=$vmMemory.Maximum;VolumeFreeBytes=$free;ReservedBytes=$required;SpaceSufficient=($free -ge $required);ReserveMethod='allocated chain + one full virtual disk + assigned RAM + 20 GiB; not an absolute upper bound';LiveExportWhatIf=$true;ChangesMade=$false;Error=$null}
}catch{$result=[pscustomobject]@{Status='Error';AuthorizedVmId=$targetId.ToString();BackupDirectory=$destination;ChangesMade=$false;Error=$_.Exception.Message}}
[IO.File]::WriteAllText($report,($result | ConvertTo-Json -Depth 7),$utf8)
