#requires -Version 5.1
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$targetId = [Guid]'0e19dbae-20a0-442a-8b22-3cc56a191a88'
$resultPath = 'C:\android\globalnet\artifacts\vm-connect-access-4e62d04f5eac49a79f3eba4501fd7c81.json'
$utf8 = [Text.UTF8Encoding]::new($false)
$stream = [IO.File]::Open($resultPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
try { $bytes = $utf8.GetBytes('{"Status":"Running"}'); $stream.Write($bytes,0,$bytes.Length) } finally { $stream.Dispose() }
try {
    Import-Module Hyper-V -ErrorAction Stop
    $vm = Get-VM -Id $targetId -ErrorAction Stop
    if ($null -eq $vm -or $vm.Id -ne $targetId) { throw 'Target VM identity mismatch.' }
    $account = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    $access = @(Get-VMConnectAccess -VMId $targetId -UserName $account -ErrorAction Stop)
    $result = [pscustomobject]@{Status='Success';AuthorizedVmId=$targetId.ToString();AccessEntriesForCurrentAccount=$access.Count;Access=$access;ChangesMade=$false;Error=$null}
} catch {
    $result = [pscustomobject]@{Status='Error';AuthorizedVmId=$targetId.ToString();ChangesMade=$false;Error=$_.Exception.Message}
}
[IO.File]::WriteAllText($resultPath,($result | ConvertTo-Json -Depth 5),$utf8)
