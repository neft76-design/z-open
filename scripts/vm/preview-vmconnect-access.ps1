#requires -Version 5.1
<# Read-only preview: do not grant or revoke any access. #>
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$targetId = [Guid]'0e19dbae-20a0-442a-8b22-3cc56a191a88'
$resultPath = 'C:\android\globalnet\artifacts\vm-connect-whatif-830a6780e5634f86b5961704ac27ff70.json'
$utf8 = [Text.UTF8Encoding]::new($false)
$stream = [IO.File]::Open($resultPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
try { $bytes=$utf8.GetBytes('{"Status":"Running"}'); $stream.Write($bytes,0,$bytes.Length) } finally { $stream.Dispose() }
try {
    Import-Module Hyper-V -ErrorAction Stop
    $vm = Get-VM -Id $targetId -ErrorAction Stop
    if ($null -eq $vm -or $vm.Id -ne $targetId) { throw 'Target VM identity mismatch.' }
    $account = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    $access = @(Get-VMConnectAccess -VMId $targetId -UserName $account -ErrorAction Stop)
    if ($access.Count -ne 0) { throw 'An existing direct grant was found; do not alter it.' }
    $preview = (Grant-VMConnectAccess -VMId $targetId -UserName $account -WhatIf 6>&1 | Out-String).Trim()
    $result = [pscustomobject]@{Status='Success';AuthorizedVmId=$targetId.ToString();HostAccount=$account;ExistingDirectGrants=$access.Count;Preview=$preview;Granted=$false;ChangesMade=$false;Error=$null}
} catch {
    $result = [pscustomobject]@{Status='Error';AuthorizedVmId=$targetId.ToString();Granted=$false;ChangesMade=$false;Error=$_.Exception.Message}
}
[IO.File]::WriteAllText($resultPath,($result | ConvertTo-Json -Depth 4),$utf8)
