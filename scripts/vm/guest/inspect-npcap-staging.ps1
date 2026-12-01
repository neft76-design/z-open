#requires -Version 5.1
<# Inspect only the isolated guest staging directory. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root='C:\ProgramData\SNC-Isolation-Lab-ddfa9ff5706241d988fe46c0ac1eb0b6'
$exists=Test-Path -LiteralPath $root -PathType Container
$files=@()
if ($exists) {
    $directory=Get-Item -LiteralPath $root -Force -ErrorAction Stop
    if ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Staging directory is a reparse point.' }
    $files=@(Get-ChildItem -LiteralPath $root -File -Force -ErrorAction Stop | Select-Object Name,Length)
}
[pscustomobject]@{Phase='NpcapStagingInventory';DirectoryExists=$exists;Files=$files;ChangesMade=$false}
