#requires -Version 5.1
<#
.SYNOPSIS
  Request guest credentials locally and run one PowerShell Direct probe.
.DESCRIPTION
  Read-only in the VM. Reports only the connection result and OS metadata;
  credentials remain in memory and are never written. The underlying probe
  requires the authorized GUID to be Running and never falls back locally.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[a-f0-9]{32}$')]
    [string]$RunId
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$report = Join-Path 'C:\android\globalnet\artifacts' ('vm-direct-' + $RunId + '.json')
$utf8 = [Text.UTF8Encoding]::new($false)
$stream = [IO.File]::Open($report, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
try {
    $bytes = $utf8.GetBytes('{"Status":"WaitingForGuestCredential"}')
    $stream.Write($bytes, 0, $bytes.Length)
} finally { $stream.Dispose() }

$credential = $null
try {
    $credential = Get-Credential -Message 'Enter credentials of an account IN THE TEST VM. The password is not saved.'
    if ($null -eq $credential) { throw 'Guest credentials were not supplied.' }
    [IO.File]::WriteAllText($report, '{"Status":"Connecting"}', $utf8)
    $raw = & 'C:\android\globalnet\scripts\vm\test-ps-direct.ps1' -Credential $credential
    $result = ($raw | Out-String) | ConvertFrom-Json -ErrorAction Stop
    if ($result.AuthorizedVmId -ne '0e19dbae-20a0-442a-8b22-3cc56a191a88' -or $result.PowerShellDirect -ne 'Connected') {
        throw 'The direct probe result could not be verified.'
    }
    $status = [pscustomobject]@{ Status = 'Success'; Result = $result; Error = $null }
} catch {
    $status = [pscustomobject]@{ Status = 'Error'; Result = $null; Error = $_.Exception.Message }
} finally {
    $credential = $null
}
[IO.File]::WriteAllText($report, ($status | ConvertTo-Json -Depth 6), $utf8)
