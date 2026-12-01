#requires -Version 5.1
<#
.SYNOPSIS
  Attempt exactly one read-only PowerShell Direct login to the authorized VM
  using the user-reported passwordless local account. Never change accounts,
  retry, use the host as a fallback, or write credential material to output.
#>
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$resultPath = 'C:\android\globalnet\artifacts\vm-direct-empty-user-69aa991981fb4e0cbfe9d58f31f587e4.json'
$utf8 = [Text.UTF8Encoding]::new($false)
$stream = [IO.File]::Open($resultPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
try {
    $bytes = $utf8.GetBytes('{"Status":"Running"}')
    $stream.Write($bytes, 0, $bytes.Length)
} finally { $stream.Dispose() }
$timer = [Diagnostics.Stopwatch]::StartNew()
$emptyPassword = $null
$credential = $null
try {
    $emptyPassword = [Security.SecureString]::new()
    $credential = [System.Management.Automation.PSCredential]::new('.\user', $emptyPassword)
    $probePath = Join-Path $PSScriptRoot 'test-ps-direct.ps1'
    $probeOutput = & $probePath -Credential $credential
    $probe = $probeOutput | ConvertFrom-Json -ErrorAction Stop
    if ($probe.AuthorizedVmId -ne '0e19dbae-20a0-442a-8b22-3cc56a191a88' -or $probe.PowerShellDirect -ne 'Connected') {
        throw 'The result did not confirm the expected VM and PowerShell Direct.'
    }
    $result = [pscustomobject]@{
        Status = 'Success'; AuthorizedVmId = $probe.AuthorizedVmId; Attempts = 1
        PowerShellDirect = 'Connected'; Guest = $probe.Guest; ChangesMade = $false
        DurationSeconds = [math]::Round($timer.Elapsed.TotalSeconds, 1); Error = $null
    }
} catch {
    $result = [pscustomobject]@{
        Status = 'Error'; AuthorizedVmId = '0e19dbae-20a0-442a-8b22-3cc56a191a88'; AttemptsAtMost = 1
        PowerShellDirect = 'NotConnected'; Guest = $null; ChangesMade = $false
        DurationSeconds = [math]::Round($timer.Elapsed.TotalSeconds, 1); Error = $_.Exception.Message
    }
} finally {
    $credential = $null
    if ($null -ne $emptyPassword) { $emptyPassword.Dispose() }
}
[IO.File]::WriteAllText($resultPath, ($result | ConvertTo-Json -Depth 5), $utf8)
