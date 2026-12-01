#requires -Version 5.1
<#
.SYNOPSIS
  Export the confirmed running Windows 11 test VM to a new local backup folder.
.DESCRIPTION
  Uses Hyper-V live export with saved memory, verifies copied disk chain and
  configuration, hashes copied files and runs a non-importing Compare-VM.
  It does not stop the guest, alter network settings or delete checkpoints.
  The source disks change during a live export, so copy hashes are integrity
  baselines, not a byte-for-byte comparison with the live source. A successful
  Compare-VM is not an actual import or boot test. C: is a shared failure domain.
#>
[CmdletBinding()]
param([Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{32}$')][string]$RunId)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$targetId=[Guid]'129430c7-1424-4c24-8407-55a5ca29acac'
$artifactRoot='C:\android\globalnet\artifacts'
$preflightPath=Join-Path $artifactRoot ('vm-win11-backup-preflight-' + $RunId + '.json')
$reportPath=Join-Path $artifactRoot ('vm-win11-backup-' + $RunId + '.json')
$verifiedPath=Join-Path $artifactRoot 'vm-win11-backup-verified.json'
$utf8=[Text.UTF8Encoding]::new($false)
if(Test-Path -LiteralPath $verifiedPath){throw 'A verified backup report already exists; do not overwrite it.'}
$stream=[IO.File]::Open($reportPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
try{$bytes=$utf8.GetBytes('{"Status":"Running","Phase":"Preflight"}');$stream.Write($bytes,0,$bytes.Length)}finally{$stream.Dispose()}
$phase='Preflight';$destination=$null;$exportInvoked=$false;$exportReturned=$false
$timer=[Diagnostics.Stopwatch]::StartNew()
function Write-Phase([string]$name){
    $script:phase=$name
    $state=[pscustomobject]@{Status='Running';Phase=$name;AuthorizedVmId=$targetId.ToString();BackupDirectory=$destination;UpdatedUtc=[DateTime]::UtcNow.ToString('o')}
    [IO.File]::WriteAllText($reportPath,($state | ConvertTo-Json -Depth 5),$utf8)
}
try{
    Import-Module Hyper-V -ErrorAction Stop
    $preflight=Get-Content -LiteralPath $preflightPath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
    if($preflight.Status -ne 'Success' -or $preflight.AuthorizedVmId -ne $targetId.ToString() -or $preflight.VmState -ne 'Running' -or $preflight.SpaceSufficient -ne $true){throw 'The live-export preflight was not confirmed.'}
    $destination=[string]$preflight.BackupDirectory
    $expectedDestination=Join-Path 'C:\Users\vital' ('SNC-VM-Backup-Win11-' + $RunId)
    if($destination -ne $expectedDestination -or (Test-Path -LiteralPath $destination)){throw 'The target backup path is not a new expected directory.'}
    $profile=Get-Item -LiteralPath 'C:\Users\vital' -Force -ErrorAction Stop
    if(-not $profile.PSIsContainer -or ($profile.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'The backup parent is not a normal directory.'}
    $vm=Get-VM -Id $targetId -ErrorAction Stop
    if($null -eq $vm -or $vm.Id -ne $targetId -or [string]$vm.State -ne 'Running' -or [string]$vm.CheckpointType -ne 'Standard'){throw 'Target VM identity, state or checkpoint type changed.'}
    $security=Get-VMSecurity -VM $vm -ErrorAction Stop
    if($security.TpmEnabled){throw 'Virtual TPM is enabled; backup key recovery has not been planned.'}
    $dvd=@(Get-VMDvdDrive -VM $vm -ErrorAction Stop | Where-Object {-not [string]::IsNullOrWhiteSpace($_.Path)})
    if($dvd.Count -ne 0){throw 'External DVD media is attached; review backup dependencies.'}
    $disks=@(Get-VMHardDiskDrive -VM $vm -ErrorAction Stop)
    if($disks.Count -ne 1 -or $disks[0].Path -ne $preflight.DiskChain[0].Path){throw 'The attached source disk changed after preflight.'}
    $snapshots=@(Get-VMSnapshot -VM $vm -ErrorAction Stop)
    $oldIds=@($preflight.Checkpoints | ForEach-Object {$_.Id} | Sort-Object) -join ','
    $nowIds=@($snapshots | ForEach-Object {$_.Id.ToString()} | Sort-Object) -join ','
    if($oldIds -ne $nowIds){throw 'The checkpoint inventory changed after preflight.'}
    $allocated=[Int64]0
    foreach($entry in @($preflight.DiskChain)){
        $vhd=Get-VHD -Path $entry.Path -ErrorAction Stop
        if([string]$vhd.ParentPath -ne [string]$entry.ParentPath -or $vhd.Size -ne $entry.VirtualSizeBytes){throw 'The source VHD chain changed after preflight.'}
        $allocated += [Int64](Get-Item -LiteralPath $entry.Path -ErrorAction Stop).Length
    }
    $free=[IO.DriveInfo]::new('C:\').AvailableFreeSpace
    $reserve=$allocated + [Int64]$preflight.DiskChain[0].VirtualSizeBytes + [Int64]$vm.MemoryAssigned + 20GB
    if($free -lt $reserve){throw 'Insufficient free space for the current live-export reserve.'}
    $acl=[Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true,$false)
    $inherit=[Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit
    $principals=@([Security.Principal.WindowsIdentity]::GetCurrent().User,[Security.Principal.SecurityIdentifier]::new('S-1-5-18'),[Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    foreach($sid in $principals){$rule=[Security.AccessControl.FileSystemAccessRule]::new($sid,[Security.AccessControl.FileSystemRights]::FullControl,$inherit,[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow);$acl.AddAccessRule($rule)}
    $directory=[IO.Directory]::CreateDirectory($destination,$acl)
    if(($directory.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $directory.FullName -ne $destination){throw 'The new backup directory is unexpected.'}
    $applied=Get-Acl -LiteralPath $destination -ErrorAction Stop
    $allowed=@($principals | ForEach-Object {$_.Value})
    $unexpected=@($applied.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object {$_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $allowed})
    if(-not $applied.AreAccessRulesProtected -or $unexpected.Count -gt 0){throw 'The backup ACL is not restricted as expected.'}
    Write-Phase 'ExportingLiveVm'
    $exportInvoked=$true
    Export-VM -VM $vm -Path $destination -CaptureLiveState CaptureSavedState -Confirm:$false -ErrorAction Stop
    $exportReturned=$true
    Write-Phase 'InspectingExport'
    $vm=Get-VM -Id $targetId -ErrorAction Stop
    if($null -eq $vm -or $vm.Id -ne $targetId -or [string]$vm.State -ne 'Running'){throw 'The VM was not confirmed Running after export.'}
    $configs=@(Get-ChildItem -LiteralPath $destination -Recurse -File -Filter '*.vmcx' -ErrorAction Stop | Where-Object {$_.BaseName -ieq $targetId.ToString()})
    $diskFiles=@(Get-ChildItem -LiteralPath $destination -Recurse -File -ErrorAction Stop | Where-Object {$_.Extension -in @('.vhdx','.avhdx')})
    if($configs.Count -ne 1 -or $diskFiles.Count -lt 1){throw 'The exported configuration or virtual disks could not be uniquely identified.'}
    $destinationPrefix=[IO.Path]::GetFullPath($destination).TrimEnd('\') + '\'
    $diskMetadata=@()
    foreach($diskFile in $diskFiles){
        $copiedVhd=Get-VHD -Path $diskFile.FullName -ErrorAction Stop
        $parent=[string]$copiedVhd.ParentPath
        if(-not [string]::IsNullOrWhiteSpace($parent) -and -not [IO.Path]::GetFullPath($parent).StartsWith($destinationPrefix,[StringComparison]::OrdinalIgnoreCase)){throw 'An exported disk resolves to a parent outside the backup directory.'}
        $diskMetadata += [pscustomobject]@{Path=$diskFile.FullName;Bytes=$diskFile.Length;Type=[string]$copiedVhd.VhdType;ParentPath=$parent;Sha256=$null}
    }
    $comparison=Compare-VM -Path $configs[0].FullName -Copy -GenerateNewId -VhdDestinationPath $destination -VirtualMachinePath $destination -Confirm:$false -ErrorAction Stop
    $issues=@($comparison.Incompatibilities | ForEach-Object {[pscustomobject]@{MessageId=$_.MessageId;Message=$_.Message}})
    if($issues.Count -gt 0){throw 'Compare-VM reported import incompatibilities.'}
    Write-Phase 'HashingExportedDisks'
    foreach($disk in $diskMetadata){$disk.Sha256=(Get-FileHash -LiteralPath $disk.Path -Algorithm SHA256 -ErrorAction Stop).Hash}
    $configHash=(Get-FileHash -LiteralPath $configs[0].FullName -Algorithm SHA256 -ErrorAction Stop).Hash
    $vm=Get-VM -Id $targetId -ErrorAction Stop
    if($null -eq $vm -or $vm.Id -ne $targetId -or [string]$vm.State -ne 'Running'){throw 'The target VM was not confirmed Running after backup verification.'}
    $result=[pscustomobject]@{
        Status='Success';Phase='Complete';AuthorizedVmId=$targetId.ToString();BackupDirectory=$destination
        ConfigPath=$configs[0].FullName;ConfigSha256=$configHash;DiskFiles=$diskMetadata;ExportCapture='CaptureSavedState'
        CompareVmIncompatibilities=$issues;AllResolvedDiskParentsInsideBackup=$true;SourceAndCopyHashCompared=$false
        IndependentPhysicalStorage=$false;ImportOrBootTested=$false;ExternalDvdAttached=$false;VirtualTpmEnabled=$false
        InitialCheckpointIds=@($preflight.Checkpoints | ForEach-Object {$_.Id});DurationSeconds=[math]::Round($timer.Elapsed.TotalSeconds,1);Error=$null
    }
    $verified=[IO.File]::Open($verifiedPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
    try{$bytes=$utf8.GetBytes(($result | ConvertTo-Json -Depth 7));$verified.Write($bytes,0,$bytes.Length)}finally{$verified.Dispose()}
}catch{
    $result=[pscustomobject]@{Status='Error';Phase=$phase;AuthorizedVmId=$targetId.ToString();BackupDirectory=$destination;ExportInvoked=$exportInvoked;ExportReturned=$exportReturned;DurationSeconds=[math]::Round($timer.Elapsed.TotalSeconds,1);Error=$_.Exception.Message}
}
[IO.File]::WriteAllText($reportPath,($result | ConvertTo-Json -Depth 7),$utf8)
