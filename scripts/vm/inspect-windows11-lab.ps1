#requires -Version 5.1
<# Read-only inventory of the user-confirmed Windows 11 lab VM. #>
[CmdletBinding()]
param([Parameter(Mandatory = $true)][ValidatePattern('^[a-f0-9]{32}$')][string]$RunId)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$targetId=[Guid]'129430c7-1424-4c24-8407-55a5ca29acac'
$resultPath=Join-Path 'C:\android\globalnet\artifacts' ('vm-win11-inventory-' + $RunId + '.json')
$utf8=[Text.UTF8Encoding]::new($false)
$stream=[IO.File]::Open($resultPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
try { $bytes=$utf8.GetBytes('{"Status":"Running"}');$stream.Write($bytes,0,$bytes.Length) } finally { $stream.Dispose() }
try {
    Import-Module Hyper-V -ErrorAction Stop
    $vm=Get-VM -Id $targetId -ErrorAction Stop
    if ($null -eq $vm -or $vm.Id -ne $targetId) { throw 'The selected VM GUID did not match.' }
    $drives=@(Get-VMHardDiskDrive -VM $vm -ErrorAction Stop | ForEach-Object {
        $disk=$_
        $vhd=$null; $vhdError=$null; $free=$null
        try { $vhd=Get-VHD -Path $disk.Path -ErrorAction Stop } catch { $vhdError=$_.Exception.Message }
        try { $free=([IO.DriveInfo]::new([IO.Path]::GetPathRoot($disk.Path))).AvailableFreeSpace } catch { $free=$null }
        [pscustomobject]@{Path=$disk.Path;ControllerType=[string]$disk.ControllerType;ControllerNumber=$disk.ControllerNumber;ControllerLocation=$disk.ControllerLocation;VhdType=if($vhd){[string]$vhd.VhdType}else{$null};FileSizeBytes=if($vhd){$vhd.FileSize}else{$null};VirtualSizeBytes=if($vhd){$vhd.Size}else{$null};ParentPath=if($vhd){$vhd.ParentPath}else{$null};VolumeFreeBytes=$free;VhdError=$vhdError}
    })
    $snapshots=@(Get-VMSnapshot -VM $vm -ErrorAction Stop | ForEach-Object {
        [pscustomobject]@{Name=$_.Name;Id=$_.Id.ToString();ParentSnapshotId=if($_.ParentSnapshotId){$_.ParentSnapshotId.ToString()}else{$null};CreationTime=$_.CreationTime;State=[string]$_.State;IsAutomaticCheckpoint=$_.IsAutomaticCheckpoint}
    })
    $adapters=@(Get-VMNetworkAdapter -VM $vm -ErrorAction Stop | Select-Object Name,SwitchName,Status)
    $integration=@(Get-VMIntegrationService -VM $vm -ErrorAction Stop | Select-Object Name,Id,Enabled,PrimaryStatusDescription)
    $firmware=Get-VMFirmware -VM $vm -ErrorAction Stop
    $security=Get-VMSecurity -VM $vm -ErrorAction Stop
    $memory=Get-VMMemory -VM $vm -ErrorAction Stop
    $result=[pscustomobject]@{
        Status='Success';CapturedUtc=[DateTime]::UtcNow.ToString('o');AuthorizedVmId=$targetId.ToString()
        VM=[pscustomobject]@{Name=$vm.Name;State=[string]$vm.State;Generation=$vm.Generation;ProcessorCount=$vm.ProcessorCount;CheckpointType=[string]$vm.CheckpointType;SnapshotFileLocation=$vm.SnapshotFileLocation;SecureBoot=[string]$firmware.SecureBoot;SecureBootTemplate=$firmware.SecureBootTemplate;TpmEnabled=$security.TpmEnabled;DynamicMemoryEnabled=$memory.DynamicMemoryEnabled;StartupMemoryBytes=$memory.Startup}
        Drives=$drives;Checkpoints=$snapshots;NetworkAdapters=$adapters;IntegrationServices=$integration
        BackupStatus='Not verified for this VM';ChangesMade=$false;Error=$null
    }
} catch { $result=[pscustomobject]@{Status='Error';AuthorizedVmId=$targetId.ToString();ChangesMade=$false;Error=$_.Exception.Message} }
[IO.File]::WriteAllText($resultPath,($result | ConvertTo-Json -Depth 8),$utf8)
