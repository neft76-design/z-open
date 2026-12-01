#requires -Version 5.1
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$path='C:\android\globalnet\artifacts\vm-win11-confirm-2f77e49a3ee641c8830ee0ee67b3e08a.json'
$utf8=[Text.UTF8Encoding]::new($false)
$stream=[IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
try{$bytes=$utf8.GetBytes('{"Status":"Running"}');$stream.Write($bytes,0,$bytes.Length)}finally{$stream.Dispose()}
try{
    $raw=& (Join-Path $PSScriptRoot 'confirm-win11-recovery.ps1') -RunId '2f77e49a3ee641c8830ee0ee67b3e08a' -ReconnectRequestId 'dc54a766a8844bcda59a30bb52571f37' -ReadRequestId 'f42a40ae684b43b5be41433ba3baad02'
    $result=[pscustomobject]@{Status='Success';Gate=($raw | ConvertFrom-Json -ErrorAction Stop);Error=$null}
}catch{$result=[pscustomobject]@{Status='Error';Gate=$null;Error=$_.Exception.Message}}
[IO.File]::WriteAllText($path,($result | ConvertTo-Json -Depth 6),$utf8)
