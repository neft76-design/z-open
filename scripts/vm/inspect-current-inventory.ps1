#requires -Version 5.1
<# Read-only Hyper-V inventory after user reconfigured the laboratory. #>
[CmdletBinding()]
param([Parameter(Mandatory = $true)][ValidatePattern('^[a-f0-9]{32}$')][string]$RunId)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$targetId = [Guid]'0e19dbae-20a0-442a-8b22-3cc56a191a88'
$resultPath = Join-Path 'C:\android\globalnet\artifacts' ('vm-current-inventory-' + $RunId + '.json')
$utf8 = [Text.UTF8Encoding]::new($false)
$stream = [IO.File]::Open($resultPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
try { $bytes=$utf8.GetBytes('{"Status":"Running"}'); $stream.Write($bytes,0,$bytes.Length) } finally { $stream.Dispose() }
try {
    Import-Module Hyper-V -ErrorAction Stop
    $vms = @(Get-VM -ErrorAction Stop | ForEach-Object {
        [pscustomobject]@{Name=$_.Name;Id=$_.Id.ToString();State=[string]$_.State;Generation=$_.Generation;CheckpointType=[string]$_.CheckpointType}
    })
    $targetVms = @($vms | Where-Object { $_.Id -eq $targetId.ToString() })
    $detail = $null
    if ($targetVms.Count -eq 1) {
        $detail = (& (Join-Path $PSScriptRoot 'get-lab-status.ps1')) | ConvertFrom-Json -ErrorAction Stop
    }
    $result = [pscustomobject]@{Status='Success';CapturedUtc=[DateTime]::UtcNow.ToString('o');PreviouslyAuthorizedVmId=$targetId.ToString();PreviouslyAuthorizedVmFound=($targetVms.Count -eq 1);VMs=$vms;PreviouslyAuthorizedVmDetail=$detail;ChangesMade=$false;Error=$null}
} catch {
    $result = [pscustomobject]@{Status='Error';CapturedUtc=[DateTime]::UtcNow.ToString('o');PreviouslyAuthorizedVmId=$targetId.ToString();ChangesMade=$false;Error=$_.Exception.Message}
}
[IO.File]::WriteAllText($resultPath,($result | ConvertTo-Json -Depth 8),$utf8)
