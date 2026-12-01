#requires -Version 5.1
<#
  Safe simulation of verify-lab-recovery.ps1. No Hyper-V or guest operation is
  called: every potentially mutating cmdlet and Invoke-Command is replaced by a
  local stub. The report is created under artifacts and deleted by exact path.
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$global:SNCRecoveryMock = @{}

function Import-Module { [CmdletBinding()] param([Parameter(Position = 0)][string]$Name) }
function Get-VM {
    [CmdletBinding()] param([Guid]$Id)
    if ($Id -ne $global:SNCRecoveryMock.Target) { throw 'Wrong mocked VM target.' }
    $actualId = if ($global:SNCRecoveryMock.Case -eq 'WrongVm') { [Guid]::NewGuid() } else { $Id }
    [pscustomobject]@{ Id = $actualId; State = $global:SNCRecoveryMock.VmState; CheckpointType = 'Standard' }
}
function Get-VMSnapshot {
    [CmdletBinding()] param($VM)
    if ($null -ne $global:SNCRecoveryMock.Snapshot) { $global:SNCRecoveryMock.Snapshot }
    if ($global:SNCRecoveryMock.Case -eq 'ExtraCheckpoint' -and $global:SNCRecoveryMock.StopCount -gt 0) {
        [pscustomobject]@{ VMId = $VM.Id; Name = 'unexpected'; Id = [Guid]::NewGuid() }
    }
}
function Get-Credential {
    [CmdletBinding()] param([string]$Message)
    if ($global:SNCRecoveryMock.Case -eq 'CredentialCanceled') { return }
    [System.Management.Automation.PSCredential]::new('mock', (ConvertTo-SecureString -String 'fake' -AsPlainText -Force))
}
function Checkpoint-VM {
    [CmdletBinding(SupportsShouldProcess)] param($VM, [string]$SnapshotName, [switch]$Passthru)
    $global:SNCRecoveryMock.CheckpointCount++
    $global:SNCRecoveryMock.Snapshot = [pscustomobject]@{ VMId = $VM.Id; Name = $SnapshotName; Id = [Guid]::NewGuid() }
    $global:SNCRecoveryMock.Snapshot
}
function Start-VM {
    [CmdletBinding(SupportsShouldProcess)] param($VM)
    if ($VM.Id -ne $global:SNCRecoveryMock.Target -or $global:SNCRecoveryMock.VmState -ne 'Off') { throw 'Invalid mocked start.' }
    $global:SNCRecoveryMock.VmState = 'Running'
    $global:SNCRecoveryMock.StartCount++
}
function New-PSSession {
    [CmdletBinding()] param([Guid]$VMId, [System.Management.Automation.PSCredential]$Credential)
    if ($VMId -ne $global:SNCRecoveryMock.Target) { throw 'Wrong mocked Direct target.' }
    $global:SNCRecoveryMock.ConnectionAttempts++
    if ($global:SNCRecoveryMock.Case -eq 'DirectUnavailable') { throw 'Mock Direct unavailable.' }
    [pscustomobject]@{ State = 'Opened' }
}
function Invoke-Command {
    [CmdletBinding()] param($Session, [object[]]$ArgumentList, [scriptblock]$ScriptBlock)
    if ($null -eq $Session -or $Session.State -ne 'Opened') { throw 'Local fallback blocked by mock.' }
    $global:SNCRecoveryMock.GuestCalls++
    if ($global:SNCRecoveryMock.RestoreCount -eq 0) {
        [pscustomobject]@{ Caption = 'Microsoft Windows 11 Pro'; Version = '10.0'; BuildNumber = 'mock'; OSArchitecture = '64-bit'; MarkerPath = 'mock-guest-marker' }
    } else {
        [pscustomobject]@{ MarkerExists = ($global:SNCRecoveryMock.Case -eq 'MarkerStillExists') }
    }
}
function Remove-PSSession { [CmdletBinding()] param($Session) }
function Get-VMIntegrationService {
    [CmdletBinding()] param($VM)
    [pscustomobject]@{ Id = 'Microsoft:mock\84EAAE65-2F2E-45F5-9BB5-0E857DC8EB47'; Enabled = $true; PrimaryOperationalStatus = 'Ok' }
    [pscustomobject]@{ Id = 'Microsoft:mock\9F8233AC-BE49-4C79-8EE3-E7E1985B2077'; Enabled = $true }
}
function Stop-VM {
    [CmdletBinding(SupportsShouldProcess)] param($VM, [switch]$AsJob)
    if ($global:SNCRecoveryMock.Case -eq 'ShutdownFails') { throw 'Mock shutdown failed.' }
    if ($VM.Id -ne $global:SNCRecoveryMock.Target -or $global:SNCRecoveryMock.VmState -ne 'Running') { throw 'Invalid mocked stop.' }
    $global:SNCRecoveryMock.VmState = 'Off'
    $global:SNCRecoveryMock.StopCount++
    [pscustomobject]@{ State = 'Completed' }
}
function Wait-Job { [CmdletBinding()] param($Job, [int]$Timeout) $Job }
function Receive-Job { [CmdletBinding()] param($Job) }
function Restore-VMSnapshot {
    [CmdletBinding(SupportsShouldProcess)] param($VMSnapshot)
    if ($global:SNCRecoveryMock.VmState -ne 'Off' -or $VMSnapshot.Id -ne $global:SNCRecoveryMock.Snapshot.Id) { throw 'Invalid mocked restore.' }
    $global:SNCRecoveryMock.RestoreCount++
}
function Start-Sleep { [CmdletBinding()] param([int]$Seconds) throw 'Mock Direct retry stopped without waiting.' }

$target = [Guid]'0e19dbae-20a0-442a-8b22-3cc56a191a88'
$root = [IO.Path]::GetFullPath('C:\android\globalnet\artifacts')
$cases = @('Success', 'ExistingCheckpoint', 'VmRunning', 'WrongVm', 'CredentialCanceled', 'DirectUnavailable', 'ShutdownFails', 'ExtraCheckpoint', 'MarkerStillExists')
$results = foreach ($case in $cases) {
    $global:SNCRecoveryMock = @{
        Target = $target; Case = $case; VmState = 'Off'; Snapshot = $null
        CheckpointCount = 0; StartCount = 0; StopCount = 0; RestoreCount = 0; GuestCalls = 0; ConnectionAttempts = 0
    }
    if ($case -eq 'VmRunning') { $global:SNCRecoveryMock.VmState = 'Running' }
    if ($case -eq 'ExistingCheckpoint') { $global:SNCRecoveryMock.Snapshot = [pscustomobject]@{ VMId = $target; Name = 'existing'; Id = [Guid]::NewGuid() } }
    $id = [Guid]::NewGuid().ToString('N')
    $report = [IO.Path]::GetFullPath((Join-Path $root ('vm-recovery-' + $id + '.json')))
    if (-not $report.StartsWith($root + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase) -or (Test-Path -LiteralPath $report)) {
        throw 'Unsafe mock report path.'
    }
    try {
        & 'C:\android\globalnet\scripts\vm\verify-lab-recovery.ps1' -RunId $id | Out-Null
        $actual = Get-Content -LiteralPath $report -Raw -Encoding UTF8 | ConvertFrom-Json
        $pass = switch ($case) {
            'Success' { $actual.Status -eq 'Success' -and $actual.MarkerAbsentAfterRestore -and $global:SNCRecoveryMock.StartCount -eq 2 -and $global:SNCRecoveryMock.StopCount -eq 1 -and $global:SNCRecoveryMock.RestoreCount -eq 1 }
            { $_ -in 'ExistingCheckpoint', 'VmRunning', 'WrongVm', 'CredentialCanceled' } { $actual.Status -eq 'Error' -and $global:SNCRecoveryMock.CheckpointCount -eq 0 -and $global:SNCRecoveryMock.StartCount -eq 0 -and $global:SNCRecoveryMock.RestoreCount -eq 0 }
            'DirectUnavailable' { $actual.Status -eq 'Error' -and $global:SNCRecoveryMock.ConnectionAttempts -eq 1 -and $global:SNCRecoveryMock.GuestCalls -eq 0 -and $global:SNCRecoveryMock.RestoreCount -eq 0 }
            { $_ -in 'ShutdownFails', 'ExtraCheckpoint' } { $actual.Status -eq 'Error' -and $global:SNCRecoveryMock.RestoreCount -eq 0 }
            'MarkerStillExists' { $actual.Status -eq 'Error' -and $global:SNCRecoveryMock.RestoreCount -eq 1 -and -not $actual.MarkerAbsentAfterRestore }
        }
        [pscustomobject]@{ Case = $case; Passed = [bool]$pass; Status = $actual.Status; Error = $actual.Error; Starts = $global:SNCRecoveryMock.StartCount; Restores = $global:SNCRecoveryMock.RestoreCount }
    } finally {
        if ([IO.File]::Exists($report)) { [IO.File]::Delete($report) }
    }
}
$results | ConvertTo-Json -Depth 4
if (@($results | Where-Object { -not $_.Passed }).Count -ne 0) { exit 1 }
