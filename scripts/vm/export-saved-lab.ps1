#requires -Version 5.1
<#
.SYNOPSIS
  Export the approved Windows 11 VM after saving its running state.
.DESCRIPTION
  The exact VM is saved temporarily so its source disks do not grow during the
  copy. It is resumed even if export fails. The export is copied to a new ACL-
  restricted directory and verified without importing or booting the copy.
  Only invoke after explicit user approval for this VM and destination.
#>
[CmdletBinding()]
param([Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{32}$')][string]$RunId)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$targetId = [Guid]'129430c7-1424-4c24-8407-55a5ca29acac'
$artifactRoot = 'C:\android\globalnet\artifacts'
$preflightPath = Join-Path $artifactRoot ('vm-win11-backup-preflight-' + $RunId + '.json')
$reportPath = Join-Path $artifactRoot ('vm-win11-saved-export-' + $RunId + '.json')
$verifiedPath = Join-Path $artifactRoot ('vm-win11-isolation-backup-verified-' + $RunId + '.json')
$destination = Join-Path 'C:\Users\vital' ('SNC-VM-Backup-Win11-' + $RunId)
$utf8 = [Text.UTF8Encoding]::new($false)
$stream = [IO.File]::Open($reportPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
try { $data = $utf8.GetBytes('{"Status":"Running","Phase":"Preflight"}'); $stream.Write($data,0,$data.Length) } finally { $stream.Dispose() }
$timer = [Diagnostics.Stopwatch]::StartNew()
$phase = 'Preflight'
$saveAttempted = $false
$savedConfirmed = $false
$exportReturned = $false
$vmResumed = $false
$failure = $null
$resumeFailure = $null
$sourceBytes = [Int64]0
$required = [Int64]0
$diskMetadata = @()
$configPath = $null
$configHash = $null
$memoryStateBytes = $null

function Set-Phase([string]$Name) {
    $script:phase = $Name
    $state = [pscustomobject]@{Status='Running';Phase=$Name;AuthorizedVmId=$targetId.ToString();BackupDirectory=$destination;UpdatedUtc=[DateTime]::UtcNow.ToString('o')}
    [IO.File]::WriteAllText($reportPath, ($state | ConvertTo-Json -Depth 4), $utf8)
}
function Get-Target {
    $vm = Get-VM -Id $targetId -ErrorAction Stop
    if ($null -eq $vm -or $vm.Id -ne $targetId) { throw 'The approved VM GUID was not confirmed.' }
    return $vm
}

try {
    Import-Module Hyper-V -ErrorAction Stop
    $preflight = Get-Content -LiteralPath $preflightPath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
    if ($preflight.Status -ne 'Success' -or $preflight.AuthorizedVmId -ne $targetId.ToString() -or $preflight.VmState -ne 'Running' -or $preflight.BackupDirectory -ne $destination) { throw 'The preflight did not identify the expected VM and destination.' }
    if (Test-Path -LiteralPath $destination) { throw 'The backup destination already exists.' }
    if (Test-Path -LiteralPath $verifiedPath) { throw 'The verified report already exists.' }
    $parent = Get-Item -LiteralPath 'C:\Users\vital' -Force -ErrorAction Stop
    if (-not $parent.PSIsContainer -or ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'The backup parent is not a normal directory.' }
    $vm = Get-Target
    if ([string]$vm.State -ne 'Running' -or [string]$vm.CheckpointType -ne 'Standard') { throw 'The target is not Running with Standard checkpoints.' }
    if ((Get-VMSecurity -VM $vm -ErrorAction Stop).TpmEnabled) { throw 'Virtual TPM is enabled; key backup has not been established.' }
    if (@(Get-VMDvdDrive -VM $vm -ErrorAction Stop | Where-Object { -not [string]::IsNullOrWhiteSpace($_.Path) }).Count -ne 0) { throw 'External DVD media is attached.' }
    $disks = @(Get-VMHardDiskDrive -VM $vm -ErrorAction Stop)
    if ($disks.Count -ne 1 -or $disks[0].Path -ne $preflight.DiskChain[0].Path) { throw 'The source disk changed since preflight.' }
    $snapshots = @(Get-VMSnapshot -VM $vm -ErrorAction Stop)
    $oldIds = @($preflight.Checkpoints | ForEach-Object {$_.Id} | Sort-Object) -join ','
    $nowIds = @($snapshots | ForEach-Object {$_.Id.ToString()} | Sort-Object) -join ','
    if ($oldIds -ne $nowIds) { throw 'The checkpoint inventory changed since preflight.' }
    foreach ($entry in @($preflight.DiskChain)) {
        $vhd = Get-VHD -Path $entry.Path -ErrorAction Stop
        $file = Get-Item -LiteralPath $entry.Path -Force -ErrorAction Stop
        if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or [string]$vhd.ParentPath -ne [string]$entry.ParentPath -or $vhd.Size -ne $entry.VirtualSizeBytes) { throw 'The source disk chain changed or includes an unexpected file.' }
        $sourceBytes += [Int64]$file.Length
    }
    $assignedMemory = [Int64]$vm.MemoryAssigned
    # Source VM is saved for the entire export: there is no guest disk growth.
    # Reserve 150% of the allocated chain, two copies of assigned RAM, and
    # 30 GiB host headroom. This is an estimate, not an absolute size bound.
    $required = [Int64][Math]::Ceiling($sourceBytes * 1.5) + 2*$assignedMemory + 30GB
    $free = [IO.DriveInfo]::new('C:\').AvailableFreeSpace
    if ($free -lt $required) { throw 'Insufficient space for the saved-state export reserve.' }

    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true,$false)
    $inherit = [Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit
    $principals = @([Security.Principal.WindowsIdentity]::GetCurrent().User,[Security.Principal.SecurityIdentifier]::new('S-1-5-18'),[Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    foreach ($sid in $principals) {
        $rule = [Security.AccessControl.FileSystemAccessRule]::new($sid,[Security.AccessControl.FileSystemRights]::FullControl,$inherit,[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow)
        $acl.AddAccessRule($rule)
    }
    $directory = [IO.Directory]::CreateDirectory($destination,$acl)
    if (($directory.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $directory.FullName -ne $destination) { throw 'Unexpected new destination.' }
    $applied = Get-Acl -LiteralPath $destination -ErrorAction Stop
    $allowed = @($principals | ForEach-Object {$_.Value})
    $unexpected = @($applied.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object { $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $allowed })
    if (-not $applied.AreAccessRulesProtected -or $unexpected.Count -gt 0) { throw 'The backup directory ACL is not sufficiently restricted.' }

    Set-Phase 'SavingVm'
    $saveAttempted = $true
    Save-VM -VM $vm -Confirm:$false -ErrorAction Stop
    $vm = Get-Target
    if ([string]$vm.State -ne 'Saved') { throw 'The VM did not reach Saved state; export not attempted.' }
    $savedConfirmed = $true
    Set-Phase 'ExportingSavedVm'
    Export-VM -VM $vm -Path $destination -Confirm:$false -ErrorAction Stop
    $exportReturned = $true
} catch {
    $failure = $_.Exception.Message
} finally {
    if ($saveAttempted) {
        try {
            Set-Phase 'ResumingVm'
            $vm = Get-Target
            if ([string]$vm.State -eq 'Saved') { Start-VM -VM $vm -Confirm:$false -ErrorAction Stop | Out-Null }
            $vm = Get-Target
            if ([string]$vm.State -ne 'Running') { throw ('Unexpected VM state after resume: ' + [string]$vm.State) }
            $vmResumed = $true
        } catch { $resumeFailure = $_.Exception.Message }
    }
}

if (-not $failure -and -not $resumeFailure -and $savedConfirmed -and $exportReturned -and $vmResumed) {
    try {
        Set-Phase 'InspectingExport'
        $configs = @(Get-ChildItem -LiteralPath $destination -Recurse -File -Filter '*.vmcx' -ErrorAction Stop | Where-Object { $_.BaseName -ieq $targetId.ToString() })
        $memory = @(Get-ChildItem -LiteralPath $destination -Recurse -File -ErrorAction Stop | Where-Object { $_.Extension -ieq '.vmrs' -and $_.BaseName -ieq $targetId.ToString() })
        $diskFiles = @(Get-ChildItem -LiteralPath $destination -Recurse -File -ErrorAction Stop | Where-Object { $_.Extension -in @('.vhdx','.avhdx') })
        if ($configs.Count -ne 1 -or $memory.Count -ne 1 -or $memory[0].Length -le 0 -or $diskFiles.Count -lt 1) { throw 'Exported configuration, saved memory, or disks could not be confirmed.' }
        $configPath = $configs[0].FullName
        $memoryStateBytes = $memory[0].Length
        $prefix = [IO.Path]::GetFullPath($destination).TrimEnd('\') + '\'
        foreach ($diskFile in $diskFiles) {
            $copied = Get-VHD -Path $diskFile.FullName -ErrorAction Stop
            $parentPath = [string]$copied.ParentPath
            if (-not [string]::IsNullOrWhiteSpace($parentPath) -and -not [IO.Path]::GetFullPath($parentPath).StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase)) { throw 'An exported disk parent resolves outside the backup.' }
            $diskMetadata += [pscustomobject]@{Path=$diskFile.FullName;Bytes=$diskFile.Length;Type=[string]$copied.VhdType;ParentPath=$parentPath;Sha256=$null}
        }
        $comparison = Compare-VM -Path $configPath -Copy -GenerateNewId -VhdDestinationPath $destination -VirtualMachinePath $destination -Confirm:$false -ErrorAction Stop
        $issues = @($comparison.Incompatibilities | ForEach-Object {[pscustomobject]@{MessageId=$_.MessageId;Message=$_.Message}})
        if ($issues.Count -gt 0) { throw 'Compare-VM reported import incompatibilities.' }
        Set-Phase 'HashingExportedDisks'
        foreach ($disk in $diskMetadata) { $disk.Sha256 = (Get-FileHash -LiteralPath $disk.Path -Algorithm SHA256 -ErrorAction Stop).Hash }
        $configHash = (Get-FileHash -LiteralPath $configPath -Algorithm SHA256 -ErrorAction Stop).Hash
        if ([string](Get-Target).State -ne 'Running') { throw 'The target VM is no longer Running.' }
    } catch { $failure = $_.Exception.Message }
}

$success = (-not $failure -and -not $resumeFailure -and $savedConfirmed -and $exportReturned -and $vmResumed -and $null -ne $configHash)
$result = [pscustomobject]@{
    Status = if ($success) {'Success'} else {'Error'}
    Phase = if ($success) {'Complete'} else {$phase}
    AuthorizedVmId = $targetId.ToString()
    BackupDirectory = $destination
    ConfigPath = $configPath
    ConfigSha256 = $configHash
    DiskFiles = $diskMetadata
    SavedMemoryFileBytes = $memoryStateBytes
    SourceAllocatedBytes = $sourceBytes
    ReservedBytes = $required
    SourceVmSavedForExport = $savedConfirmed
    ExportReturned = $exportReturned
    SourceVmResumed = $vmResumed
    AllResolvedDiskParentsInsideBackup = $success
    SourceAndCopyHashCompared = $false
    IndependentPhysicalStorage = $false
    ImportOrBootTested = $false
    DurationSeconds = [math]::Round($timer.Elapsed.TotalSeconds,1)
    Error = $failure
    ResumeError = $resumeFailure
}
if ($success) {
    $verified = [IO.File]::Open($verifiedPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
    try { $data=$utf8.GetBytes(($result | ConvertTo-Json -Depth 7)); $verified.Write($data,0,$data.Length) } finally { $verified.Dispose() }
}
[IO.File]::WriteAllText($reportPath,($result | ConvertTo-Json -Depth 7),$utf8)
