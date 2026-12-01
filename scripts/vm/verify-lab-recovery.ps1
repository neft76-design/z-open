#requires -Version 5.1
<#
.SYNOPSIS
  Test PowerShell Direct and restore a new checkpoint on the authorized VM.
.DESCRIPTION
  Requires the successful, separately approved export and comparison reports.
  Guest credentials are requested interactively and kept only in memory.
  The checkpoint is taken while the VM is off. A unique marker is then written
  inside the guest, the VM is shut down normally, and that exact checkpoint is
  restored. After boot, PowerShell Direct checks that the marker is absent.
  All VM changes after the checkpoint are discarded by restore. The script does
  not install software, change networking, remove checkpoints or touch other VMs.
  On failure it leaves the current state and checkpoint for inspection.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[a-f0-9]{32}$')]
    [string]$RunId
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$targetId = [Guid]'0e19dbae-20a0-442a-8b22-3cc56a191a88'
$backupReport = 'C:\android\globalnet\artifacts\vm-export-e0cb45b60fe842009a0bbf74de25fb42.json'
$inspectionReport = 'C:\android\globalnet\artifacts\vm-inspection-eed11092afc041ad86c913433e42cc6b.json'
$reportPath = Join-Path 'C:\android\globalnet\artifacts' ('vm-recovery-' + $RunId + '.json')
$utf8 = [Text.UTF8Encoding]::new($false)
$stream = [IO.File]::Open($reportPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
try {
    $bytes = $utf8.GetBytes('{"Status":"Running","Phase":"Initializing"}')
    $stream.Write($bytes, 0, $bytes.Length)
} finally { $stream.Dispose() }

$state = [ordered]@{
    Status = 'Running'
    Phase = 'Preflight'
    AuthorizedVmId = $targetId.ToString()
    UpdatedUtc = [DateTime]::UtcNow.ToString('o')
    CheckpointId = $null
    CheckpointName = $null
    PowerShellDirectConnected = $false
    Guest = $null
    MarkerWrittenAndRead = $false
    CheckpointRestored = $false
    PowerShellDirectAfterRestore = $false
    MarkerAbsentAfterRestore = $false
    VmImportOrBootFromBackupTested = $false
    Error = $null
}
function Write-LabStatus {
    param([Parameter(Mandatory = $true)][string]$Phase)
    $state.Phase = $Phase
    $state.UpdatedUtc = [DateTime]::UtcNow.ToString('o')
    [IO.File]::WriteAllText($reportPath, ($state | ConvertTo-Json -Depth 6), $utf8)
    Write-Host $Phase
}
function Get-AuthorizedVm {
    $candidate = Get-VM -Id $targetId -ErrorAction Stop
    if ($null -eq $candidate -or $candidate.Id -ne $targetId) { throw 'The VM GUID did not match.' }
    return $candidate
}
function Open-GuestSession {
    param([Parameter(Mandatory = $true)][System.Management.Automation.PSCredential]$GuestCredential)
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $ready = $false
    while ($timer.Elapsed.TotalSeconds -lt 180) {
        $candidate = Get-AuthorizedVm
        if ([string]$candidate.State -ne 'Running') { throw 'The authorized VM is no longer running.' }
        $heartbeat = @(Get-VMIntegrationService -VM $candidate -ErrorAction Stop | Where-Object {
            [string]$_.Id -match '84EAAE65-2F2E-45F5-9BB5-0E857DC8EB47$'
        })
        if ($heartbeat.Count -eq 1 -and $heartbeat[0].Enabled -and [string]$heartbeat[0].PrimaryOperationalStatus -eq 'Ok') {
            $ready = $true
            break
        }
        Start-Sleep -Seconds 5
    }
    if (-not $ready) { throw 'The guest heartbeat did not become ready; no credential attempt was made.' }
    # Never repeatedly submit a potentially invalid password: accounts can lock.
    try {
        $connected = New-PSSession -VMId $targetId -Credential $GuestCredential -ErrorAction Stop
    } catch {
        throw "The single PowerShell Direct attempt failed: $($_.Exception.Message)"
    }
    if ($null -eq $connected -or $connected.State -ne 'Opened') {
        if ($null -ne $connected) { Remove-PSSession -Session $connected -ErrorAction SilentlyContinue }
        throw 'PowerShell Direct did not create an open session.'
    }
    return $connected
}

$session = $null
$guestCredential = $null
$timer = [Diagnostics.Stopwatch]::StartNew()
try {
    Write-LabStatus -Phase 'Preflight'
    Import-Module Hyper-V -ErrorAction Stop
    $backup = Get-Content -LiteralPath $backupReport -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
    if ($backup.Status -ne 'Success' -or $backup.Result.AuthorizedVmId -ne $targetId.ToString() -or
        $backup.Result.SourceAndCopyVhdxSha256Match -ne $true -or $backup.Result.MatchingVmConfigFound -ne $true -or
        -not (Test-Path -LiteralPath $backup.Result.BackupDirectory -PathType Container)) {
        throw 'A successful copy and VHDX hash verification were not confirmed.'
    }
    $inspection = Get-Content -LiteralPath $inspectionReport -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
    if ($inspection.Status -ne 'Success' -or $inspection.AuthorizedVmId -ne $targetId.ToString() -or
        $null -ne $inspection.CompareVmError -or @($inspection.CompareVmIncompatibilities).Count -ne 0 -or
        @($inspection.BootOrder).Count -eq 0 -or $inspection.BootOrder[0].Description -ne 'Windows Boot Manager') {
        throw 'Export compatibility or the expected boot order was not confirmed.'
    }
    if (@($inspection.DvdDrives | Where-Object { $_.Path -and $_.LocalPathExists -ne $true }).Count -ne 0) {
        throw 'An attached DVD path was not confirmed locally accessible.'
    }
    $vm = Get-AuthorizedVm
    if ([string]$vm.State -ne 'Off' -or [string]$vm.CheckpointType -ne 'Standard' -or
        @(Get-VMSnapshot -VM $vm -ErrorAction Stop).Count -ne 0) {
        throw 'The authorized VM is not Off with Standard checkpoints and no existing checkpoint.'
    }

    Write-LabStatus -Phase 'WaitingForGuestCredential'
    $guestCredential = Get-Credential -Message 'Enter an administrator account for the TEST GUEST VM. Do not enter credentials in chat.'
    if ($null -eq $guestCredential) { throw 'Guest credentials were not supplied. No VM change was made.' }
    $vm = Get-AuthorizedVm
    if ([string]$vm.State -ne 'Off' -or @(Get-VMSnapshot -VM $vm -ErrorAction Stop).Count -ne 0) {
        throw 'VM state or checkpoints changed during credential entry; no checkpoint was created.'
    }

    $checkpointName = 'SNC-Recovery-' + $RunId
    Write-LabStatus -Phase 'CreatingOfflineCheckpoint'
    $snapshot = Checkpoint-VM -VM $vm -SnapshotName $checkpointName -Passthru -Confirm:$false -ErrorAction Stop
    if ($null -eq $snapshot -or $snapshot.VMId -ne $targetId -or $snapshot.Name -ne $checkpointName -or
        $snapshot.Id -eq [Guid]::Empty) {
        throw 'The new checkpoint could not be uniquely identified; no VM start was attempted.'
    }
    $state.CheckpointId = $snapshot.Id.ToString()
    $state.CheckpointName = $checkpointName
    $vm = Get-AuthorizedVm
    if ([string]$vm.State -ne 'Off') { throw 'VM did not remain Off after checkpoint creation.' }
    Write-LabStatus -Phase 'StartingVm'
    Start-VM -VM $vm -Confirm:$false -ErrorAction Stop | Out-Null
    Write-LabStatus -Phase 'ConnectingPowerShellDirect'
    $session = Open-GuestSession -GuestCredential $guestCredential
    $state.PowerShellDirectConnected = $true
    Write-LabStatus -Phase 'CreatingGuestMarker'
    $markerName = 'SNC-recovery-' + $RunId + '.marker'
    $markerValue = 'SNC recovery test ' + $RunId
    $guestResult = Invoke-Command -Session $session -ErrorAction Stop -ArgumentList $markerName, $markerValue -ScriptBlock {
        param($Name, $Value)
        $ErrorActionPreference = 'Stop'
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        if ($os.Caption -notmatch 'Windows 11') { throw 'The guest did not identify itself as Windows 11.' }
        $principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
        if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            throw 'The guest session is not running with administrator privileges.'
        }
        $parent = [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
        if ([string]::IsNullOrWhiteSpace($parent) -or -not (Test-Path -LiteralPath $parent -PathType Container)) {
            throw 'The guest ProgramData directory is not accessible.'
        }
        $marker = Join-Path $parent $Name
        $file = [IO.File]::Open($marker, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try {
            $data = [Text.Encoding]::UTF8.GetBytes($Value)
            $file.Write($data, 0, $data.Length)
        } finally { $file.Dispose() }
        if ([IO.File]::ReadAllText($marker) -ne $Value) { throw 'The guest marker could not be verified.' }
        [pscustomobject]@{ Caption = $os.Caption; Version = $os.Version; BuildNumber = $os.BuildNumber; OSArchitecture = $os.OSArchitecture; MarkerPath = $marker }
    }
    $state.Guest = $guestResult | Select-Object Caption, Version, BuildNumber, OSArchitecture, MarkerPath
    $state.MarkerWrittenAndRead = $true
    Remove-PSSession -Session $session -ErrorAction Stop
    $session = $null
    $vm = Get-AuthorizedVm
    $shutdown = @(Get-VMIntegrationService -VM $vm -ErrorAction Stop | Where-Object { [string]$_.Id -match '9F8233AC-BE49-4C79-8EE3-E7E1985B2077$' })
    if ([string]$vm.State -ne 'Running' -or $shutdown.Count -ne 1 -or -not $shutdown[0].Enabled) {
        throw 'Normal shutdown is not confirmed available; no restore was attempted.'
    }
    Write-LabStatus -Phase 'StoppingGuestNormally'
    $job = Stop-VM -VM $vm -AsJob -Confirm:$false -ErrorAction Stop
    if ($null -eq (Wait-Job -Job $job -Timeout 180)) { throw 'Normal shutdown timed out; no restore was attempted.' }
    Receive-Job -Job $job -ErrorAction Stop | Out-Null
    $vm = Get-AuthorizedVm
    if ([string]$vm.State -ne 'Off') { throw 'The guest was not confirmed Off; no restore was attempted.' }
    $snapshots = @(Get-VMSnapshot -VM $vm -ErrorAction Stop)
    $matching = @($snapshots | Where-Object { $_.Id.ToString() -eq $state.CheckpointId -and $_.VMId -eq $targetId -and $_.Name -eq $checkpointName })
    if ($snapshots.Count -ne 1 -or $matching.Count -ne 1) { throw 'Checkpoint inventory changed; no restore was attempted.' }
    Write-LabStatus -Phase 'RestoringExactCheckpoint'
    Restore-VMSnapshot -VMSnapshot $matching[0] -Confirm:$false -ErrorAction Stop | Out-Null
    $state.CheckpointRestored = $true
    $vm = Get-AuthorizedVm
    if ([string]$vm.State -ne 'Off') { throw 'The restored VM was not confirmed Off.' }
    Write-LabStatus -Phase 'StartingRestoredVm'
    Start-VM -VM $vm -Confirm:$false -ErrorAction Stop | Out-Null
    Write-LabStatus -Phase 'CheckingRestoredGuest'
    $session = Open-GuestSession -GuestCredential $guestCredential
    $state.PowerShellDirectAfterRestore = $true
    $post = Invoke-Command -Session $session -ErrorAction Stop -ArgumentList $markerName -ScriptBlock {
        param($Name)
        $parent = [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
        if ([string]::IsNullOrWhiteSpace($parent) -or -not (Test-Path -LiteralPath $parent -PathType Container -ErrorAction Stop)) {
            throw 'The restored guest ProgramData directory is not accessible.'
        }
        [pscustomobject]@{ MarkerExists = (Test-Path -LiteralPath (Join-Path $parent $Name) -PathType Leaf -ErrorAction Stop) }
    }
    if ($post.MarkerExists -ne $false) { throw 'The marker still exists after checkpoint restore.' }
    $state.MarkerAbsentAfterRestore = $true
    $state.Status = 'Success'
    $state['DurationSeconds'] = [math]::Round($timer.Elapsed.TotalSeconds, 1)
    Write-LabStatus -Phase 'Complete'
} catch {
    $state.Status = 'Error'
    $state.Error = $_.Exception.Message
    $state['DurationSeconds'] = [math]::Round($timer.Elapsed.TotalSeconds, 1)
    Write-LabStatus -Phase 'StoppedOnError'
} finally {
    if ($null -ne $session) { Remove-PSSession -Session $session -ErrorAction SilentlyContinue }
    $guestCredential = $null
}
