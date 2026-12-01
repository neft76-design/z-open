#requires -Version 5.1
<#
.SYNOPSIS
  Run the separately approved local export in an elevated background process.
.DESCRIPTION
  The random report ID must be supplied by the caller. Reports contain status,
  errors and the export result, never credentials. This wrapper does not ask for
  consent: use it only after the user has explicitly approved the local export.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[a-f0-9]{32}$')]
    [string]$RunId
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$reportDirectory = 'C:\android\globalnet\artifacts'
$report = Join-Path $reportDirectory ('vm-export-' + $RunId + '.json')
$utf8 = [Text.UTF8Encoding]::new($false)
$initial = '{"Status":"Running"}'
$stream = [IO.File]::Open($report, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
try {
    $bytes = $utf8.GetBytes($initial)
    $stream.Write($bytes, 0, $bytes.Length)
} finally {
    $stream.Dispose()
}

try {
    $rawResult = & 'C:\android\globalnet\scripts\vm\export-lab-backup.ps1' -Confirm:$false
    $result = ($rawResult | Out-String) | ConvertFrom-Json -ErrorAction Stop
    if ($null -eq $result -or $result.AuthorizedVmId -ne '0e19dbae-20a0-442a-8b22-3cc56a191a88' -or
        $result.SourceAndCopyVhdxSha256Match -ne $true) {
        throw 'The export result did not pass the wrapper checks.'
    }
    $status = [pscustomobject]@{ Status = 'Success'; Result = $result; Error = $null }
} catch {
    $status = [pscustomobject]@{ Status = 'Error'; Result = $null; Error = $_.Exception.Message }
}
[IO.File]::WriteAllText($report, ($status | ConvertTo-Json -Depth 6), $utf8)
