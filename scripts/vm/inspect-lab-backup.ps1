#requires -Version 5.1
<#
.SYNOPSIS
  Read the authorized VM's boot devices and compare its export for import.
.DESCRIPTION
  Comparison only: this script does not import, start, alter, or delete a VM.
  It writes a status report in the project artifacts directory.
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
$exportRoot = 'C:\Users\vital\SNC-VM-Backup-e0e6540a482440a7931c6eeb327727bb'
$reportPath = Join-Path 'C:\android\globalnet\artifacts' ('vm-inspection-' + $RunId + '.json')
$utf8 = [Text.UTF8Encoding]::new($false)
$stream = [IO.File]::Open($reportPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
try {
    $bytes = $utf8.GetBytes('{"Status":"Running"}')
    $stream.Write($bytes, 0, $bytes.Length)
} finally { $stream.Dispose() }

try {
    Import-Module Hyper-V -ErrorAction Stop
    $vm = Get-VM -Id $targetId -ErrorAction Stop
    if ($null -eq $vm -or $vm.Id -ne $targetId -or [string]$vm.State -ne 'Off') {
        throw 'The authorized VM was not found in the expected Off state.'
    }
    $firmware = Get-VMFirmware -VM $vm -ErrorAction Stop
    $bootOrder = @($firmware.BootOrder | ForEach-Object {
        $device = $_.Device
        $path = if ($null -ne $device -and $null -ne $device.PSObject.Properties['Path']) { [string]$device.Path } else { $null }
        [pscustomobject]@{ BootType = [string]$_.BootType; Description = $_.Description; Path = $path }
    })
    $dvdDrives = @(Get-VMDvdDrive -VM $vm -ErrorAction Stop | ForEach-Object {
        $path = [string]$_.Path
        $localExists = if ($path -match '^[a-zA-Z]:\\') { Test-Path -LiteralPath $path } else { $null }
        [pscustomobject]@{ MediaType = [string]$_.DvdMediaType; Path = $path; LocalPathExists = $localExists }
    })
    $configs = @(Get-ChildItem -LiteralPath $exportRoot -Recurse -File -Filter '*.vmcx' -ErrorAction Stop |
        Where-Object { $_.BaseName -ieq $targetId.ToString() })
    if ($configs.Count -ne 1) { throw 'The expected exported VM configuration was not found exactly once.' }
    # Compare only; -Copy describes the hypothetical import mode. No VM is registered.
    # Explicit destinations avoid the existing source disk at the default location.
    $comparisonError = $null
    $incompatibilities = @()
    try {
        $comparison = Compare-VM -Path $configs[0].FullName -Copy -GenerateNewId -VhdDestinationPath $exportRoot -VirtualMachinePath $exportRoot -Confirm:$false -ErrorAction Stop
        $incompatibilities = @($comparison.Incompatibilities | ForEach-Object {
            [pscustomobject]@{ MessageId = $_.MessageId; Message = $_.Message }
        })
    } catch {
        $comparisonError = $_.Exception.Message
    }
    $status = [pscustomobject]@{
        Status = 'Success'
        AuthorizedVmId = $targetId.ToString()
        VmState = [string]$vm.State
        BootOrder = $bootOrder
        DvdDrives = $dvdDrives
        CompareVmIncompatibilities = $incompatibilities
        CompareVmError = $comparisonError
        ImportOrBootTested = $false
        Error = $null
    }
} catch {
    $status = [pscustomobject]@{ Status = 'Error'; Error = $_.Exception.Message }
}
[IO.File]::WriteAllText($reportPath, ($status | ConvertTo-Json -Depth 6), $utf8)
