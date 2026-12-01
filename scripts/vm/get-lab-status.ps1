#requires -Version 5.1
<#
.SYNOPSIS
  Read-only inventory of the specifically authorized Hyper-V laboratory VM.
.DESCRIPTION
  Never starts a VM or creates, applies, or removes checkpoints. It does not
  assert the presence, validity, or restorability of an independent backup.
  Run from Windows PowerShell with sufficient Hyper-V access.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$targetId = [Guid]'0e19dbae-20a0-442a-8b22-3cc56a191a88'

Import-Module Hyper-V -ErrorAction Stop
try {
    $vm = Get-VM -Id $targetId -ErrorAction Stop
} catch {
    throw "Cannot read the authorized VM $targetId. No VM action was taken. $($_.Exception.Message)"
}
if ($null -eq $vm -or $vm.Id -ne $targetId) {
    throw 'The returned VM identity does not match the authorized GUID. No VM action was taken.'
}

$disks = @(
    foreach ($disk in @(Get-VMHardDiskDrive -VM $vm -ErrorAction Stop)) {
        $entry = [ordered]@{
            Path = $disk.Path
            ControllerType = [string]$disk.ControllerType
            ControllerNumber = $disk.ControllerNumber
            ControllerLocation = $disk.ControllerLocation
            VhdStatus = 'NotChecked'
            VhdType = $null
            VirtualSizeBytes = $null
            FileSizeBytes = $null
            ParentPath = $null
            VhdError = $null
            VolumeFreeBytes = $null
            VolumeSpaceStatus = 'NotChecked'
        }
        if ([string]::IsNullOrWhiteSpace($disk.Path)) {
            $entry.VhdStatus = 'NoFilePath'
        } else {
            try {
                $vhd = Get-VHD -Path $disk.Path -ErrorAction Stop
                $entry.VhdStatus = 'Read'
                $entry.VhdType = [string]$vhd.VhdType
                $entry.VirtualSizeBytes = $vhd.Size
                $entry.FileSizeBytes = $vhd.FileSize
                $entry.ParentPath = $vhd.ParentPath
            } catch {
                $entry.VhdStatus = 'Unavailable'
                $entry.VhdError = $_.Exception.Message
            }
            try {
                $root = [System.IO.Path]::GetPathRoot($disk.Path)
                if ([string]::IsNullOrWhiteSpace($root)) { throw 'Disk path has no filesystem root.' }
                $volume = [System.IO.DriveInfo]::new($root)
                $entry.VolumeFreeBytes = $volume.AvailableFreeSpace
                $entry.VolumeSpaceStatus = 'Read'
            } catch {
                $entry.VolumeSpaceStatus = "Unavailable: $($_.Exception.Message)"
            }
        }
        [pscustomobject]$entry
    }
)

$checkpoints = @(
    Get-VMSnapshot -VM $vm -ErrorAction Stop |
        Select-Object Name, Id, CreationTime
)
$adapterStatus = 'Read'
try {
    $adapters = @(
        Get-VMNetworkAdapter -VM $vm -ErrorAction Stop |
            Select-Object Name, SwitchName, Status
    )
    if ($adapters.Count -eq 0) { $adapterStatus = 'NoRowsReturned' }
} catch {
    $adapters = @()
    $adapterStatus = "Unavailable: $($_.Exception.Message)"
}
$integrationStatus = 'Read'
try {
    $integration = @(
        Get-VMIntegrationService -VM $vm -ErrorAction Stop |
            Select-Object Name, Id, Enabled, PrimaryStatusDescription
    )
    if ($integration.Count -eq 0) { $integrationStatus = 'NoRowsReturned' }
} catch {
    $integration = @()
    $integrationStatus = "Unavailable: $($_.Exception.Message)"
}

$report = [ordered]@{
    CapturedUtc = [DateTime]::UtcNow.ToString('o')
    AuthorizedVmId = $targetId.ToString()
    Vm = [pscustomobject]@{
        Name = $vm.Name
        Id = $vm.Id.ToString()
        State = [string]$vm.State
        Generation = $vm.Generation
        CheckpointType = [string]$vm.CheckpointType
        Path = $vm.Path
        SnapshotFileLocation = $vm.SnapshotFileLocation
    }
    Disks = $disks
    Checkpoints = $checkpoints
    NetworkAdaptersStatus = $adapterStatus
    NetworkAdapters = $adapters
    IntegrationServicesStatus = $integrationStatus
    IntegrationServices = $integration
    BackupStatus = 'Unknown: checkpoint and disk inventory do not verify an independent backup.'
    ChangesMade = $false
}
[pscustomobject]$report | ConvertTo-Json -Depth 6
