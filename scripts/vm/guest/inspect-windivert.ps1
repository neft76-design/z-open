#requires -Version 5.1
<# Read-only inventory; does not start, install, or open any driver. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$entries=@(Get-CimInstance -ClassName Win32_SystemDriver -Filter "Name LIKE 'WinDivert%'" -ErrorAction Stop | ForEach-Object {
    [pscustomobject]@{Name=[string]$_.Name;State=[string]$_.State;StartMode=[string]$_.StartMode;PathName=[string]$_.PathName}
})
[pscustomobject]@{Phase='ReadOnlyWinDivertInventory';Drivers=$entries;ChangesMade=$false}
