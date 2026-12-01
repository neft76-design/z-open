#requires -Version 5.1
<#
.SYNOPSIS
  Export the authorized, stopped Hyper-V VM to a new protected directory.
.DESCRIPTION
  This script does not start or reconfigure the VM and never removes files.
  It exports to the local C: user profile, verifies that a matching VM config
  and disk were created, and compares SHA-256 hashes of the source and copy.
  This is not an import/boot restoration test and is not an off-disk backup.
  Run only after the user has approved creating the large local backup.
  Use -WhatIf for read-only preflight. Run from elevated Windows PowerShell.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$targetId = [Guid]'0e19dbae-20a0-442a-8b22-3cc56a191a88'
$profileRoot = 'C:\Users\vital'
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script from an elevated Windows PowerShell session. No backup was created.'
}
Import-Module Hyper-V -ErrorAction Stop

$vm = Get-VM -Id $targetId -ErrorAction Stop
if ($null -eq $vm -or $vm.Id -ne $targetId -or [string]$vm.State -ne 'Off') {
    throw 'The authorized VM identity or Off state could not be confirmed. No backup was created.'
}
$vmSecurity = Get-VMSecurity -VM $vm -ErrorAction Stop
$externalMedia = @(Get-VMDvdDrive -VM $vm -ErrorAction Stop | Where-Object {
    -not [string]::IsNullOrWhiteSpace($_.Path)
})
if (@(Get-VMSnapshot -VM $vm -ErrorAction Stop).Count -ne 0) {
    throw 'The VM has checkpoints. Stop and review its disk chain before exporting; nothing was changed.'
}
$disks = @(Get-VMHardDiskDrive -VM $vm -ErrorAction Stop)
if ($disks.Count -ne 1 -or [string]::IsNullOrWhiteSpace($disks[0].Path)) {
    throw 'Expected exactly one file-backed virtual disk. Nothing was changed.'
}
$sourcePath = $disks[0].Path
$vhd = Get-VHD -Path $sourcePath -ErrorAction Stop
if (-not [string]::IsNullOrWhiteSpace($vhd.ParentPath)) {
    throw 'The virtual disk has a parent. Review the disk chain before exporting; nothing was changed.'
}
$sourceFile = Get-Item -LiteralPath $sourcePath -Force -ErrorAction Stop
$profileItem = Get-Item -LiteralPath $profileRoot -Force -ErrorAction Stop
if (-not $profileItem.PSIsContainer -or ($profileItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'The backup parent is not a normal directory. Nothing was changed.'
}
$volumeRoot = [IO.Path]::GetPathRoot($profileItem.FullName)
if ($volumeRoot -ne 'C:\') { throw 'The backup parent is not on the expected C: volume.' }
$freeBytes = [IO.DriveInfo]::new($volumeRoot).AvailableFreeSpace
$requiredBytes = (2 * [Int64]$vhd.Size) + 20GB
if ($freeBytes -lt $requiredBytes) {
    throw "Insufficient free space for the conservative reserve: $freeBytes available, $requiredBytes required. Nothing was changed."
}

$destination = Join-Path $profileItem.FullName ('SNC-VM-Backup-' + [Guid]::NewGuid().ToString('N'))
if (Test-Path -LiteralPath $destination) { throw 'The proposed destination already exists. Nothing was changed.' }
$operation = "Export the stopped VM and verify its disk hash; source allocated bytes: $($vhd.FileSize); reserve required: $requiredBytes"
if (-not $PSCmdlet.ShouldProcess($destination, $operation)) { return }

$started = [DateTime]::UtcNow
$timer = [Diagnostics.Stopwatch]::StartNew()
$created = $false
try {
    # Protect this new directory from inherited access by unrelated users.
    $security = [Security.AccessControl.DirectorySecurity]::new()
    $security.SetAccessRuleProtection($true, $false)
    $inherit = [Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit
    $principals = @(
        [Security.Principal.WindowsIdentity]::GetCurrent().User,
        [Security.Principal.SecurityIdentifier]::new('S-1-5-18'),
        [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
    )
    foreach ($sid in $principals) {
        $rule = [Security.AccessControl.FileSystemAccessRule]::new(
            $sid,
            [Security.AccessControl.FileSystemRights]::FullControl,
            $inherit,
            [Security.AccessControl.PropagationFlags]::None,
            [Security.AccessControl.AccessControlType]::Allow
        )
        $security.AddAccessRule($rule)
    }
    $directory = [IO.Directory]::CreateDirectory($destination, $security)
    $created = $true
    if (($directory.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $directory.FullName -ne $destination) {
        throw 'The newly created destination is not the expected normal directory.'
    }
    $appliedAcl = Get-Acl -LiteralPath $destination -ErrorAction Stop
    $allowedSids = @($principals | ForEach-Object { $_.Value })
    $unexpectedAllow = @($appliedAcl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object {
        $_.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow -and
        $_.IdentityReference.Value -notin $allowedSids
    })
    if (-not $appliedAcl.AreAccessRulesProtected -or $unexpectedAllow.Count -ne 0) {
        throw 'The destination ACL is not restricted as expected; export was not started.'
    }

    Write-Host 'Exporting the stopped VM. Do not start it until export and verification complete.'
    # The enclosing ShouldProcess is the single confirmation point.
    Export-VM -VM $vm -Path $destination -Confirm:$false -ErrorAction Stop
    $vmAfterExport = Get-VM -Id $targetId -ErrorAction Stop
    if ($vmAfterExport.Id -ne $targetId -or [string]$vmAfterExport.State -ne 'Off') {
        throw 'The VM was no longer confirmed Off after export; the backup has not been verified.'
    }

    $configs = @(Get-ChildItem -LiteralPath $destination -Recurse -File -Filter '*.vmcx' -ErrorAction Stop |
        Where-Object { $_.BaseName -ieq $targetId.ToString() })
    $copies = @(Get-ChildItem -LiteralPath $destination -Recurse -File -Filter '*.vhdx' -ErrorAction Stop)
    if ($configs.Count -ne 1 -or $copies.Count -ne 1) {
        throw "Expected one matching VM config and one VHDX; found $($configs.Count) and $($copies.Count)."
    }
    $copyVhd = Get-VHD -Path $copies[0].FullName -ErrorAction Stop
    if ($copyVhd.Size -ne $vhd.Size -or -not [string]::IsNullOrWhiteSpace($copyVhd.ParentPath)) {
        throw 'The exported VHDX metadata differs or has a parent; manual review is required.'
    }

    Write-Host 'Comparing source and exported disk hashes; this reads both files completely.'
    $sourceHash = (Get-FileHash -LiteralPath $sourcePath -Algorithm SHA256 -ErrorAction Stop).Hash
    $copyHash = (Get-FileHash -LiteralPath $copies[0].FullName -Algorithm SHA256 -ErrorAction Stop).Hash
    $sourceAfter = Get-Item -LiteralPath $sourcePath -Force -ErrorAction Stop
    $vmFinal = Get-VM -Id $targetId -ErrorAction Stop
    if ($vmFinal.Id -ne $targetId -or [string]$vmFinal.State -ne 'Off' -or
        $sourceAfter.Length -ne $sourceFile.Length -or $sourceAfter.LastWriteTimeUtc -ne $sourceFile.LastWriteTimeUtc) {
        throw 'The VM or source disk changed during verification; the backup has not been verified.'
    }
    if ($sourceHash -ne $copyHash) {
        throw 'The exported VHDX is not byte-identical to the source; manual review is required.'
    }
    $timer.Stop()
    [pscustomobject]@{
        AuthorizedVmId = $targetId.ToString()
        BackupDirectory = $destination
        StartedUtc = $started.ToString('o')
        CompletedUtc = [DateTime]::UtcNow.ToString('o')
        DurationSeconds = [math]::Round($timer.Elapsed.TotalSeconds, 1)
        SourceVmState = 'Off'
        MatchingVmConfigFound = $true
        SourceAndCopyVhdxSha256Match = $true
        ExportedVhdxBytes = $copies[0].Length
        VirtualTpmEnabled = $vmSecurity.TpmEnabled
        ExternalDvdMediaAttached = ($externalMedia.Count -gt 0)
        KeyProtectorAndExternalMediaRecoveryTested = $false
        VmImportOrBootTested = $false
        IndependentPhysicalStorage = $false
    } | ConvertTo-Json -Depth 4
} catch {
    if ($created) {
        throw "Export or verification failed. The new directory was not deleted: $destination. $($_.Exception.Message)"
    }
    throw
}
