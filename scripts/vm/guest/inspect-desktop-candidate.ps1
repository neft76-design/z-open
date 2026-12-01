#requires -Version 5.1
<# Read-only inspection before evaluating the official desktop client. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root='C:\ProgramData\SNC-Lab-7d9acfe97bf34e608a60948a556df0bd'
$paths=@('HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*','HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*')
$found=@(foreach($path in $paths){Get-ItemProperty -Path $path -ErrorAction SilentlyContinue | Where-Object {$null -ne $_.PSObject.Properties['DisplayName'] -and [string]$_.DisplayName -match '(?i)sing.?box'} | ForEach-Object {[pscustomobject]@{DisplayName=[string]$_.DisplayName;DisplayVersion=if($_.PSObject.Properties['DisplayVersion']){[string]$_.DisplayVersion}else{''};InstallLocation=if($_.PSObject.Properties['InstallLocation']){[string]$_.InstallLocation}else{''}}}})
$services=@(Get-Service -ErrorAction Stop | Where-Object {$_.Name -match '(?i)sing.?box' -or $_.DisplayName -match '(?i)sing.?box'} | ForEach-Object {[pscustomobject]@{Name=[string]$_.Name;Status=[string]$_.Status}})
$system=Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
$principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
$candidatePaths=@((Join-Path $env:ProgramFiles 'sing-box'),(Join-Path $env:ProgramData 'sing-box-daemon'),(Join-Path $env:APPDATA 'sing-box'))
$existingPaths=@($candidatePaths | Where-Object {Test-Path -LiteralPath $_})
$psi=[Diagnostics.ProcessStartInfo]::new();$psi.FileName=Join-Path $env:SystemRoot 'System32\quser.exe';$psi.UseShellExecute=$false;$psi.CreateNoWindow=$true;$psi.RedirectStandardOutput=$true;$psi.RedirectStandardError=$true
$query=[Diagnostics.Process]::Start($psi);$sessionText=$query.StandardOutput.ReadToEnd();$sessionError=$query.StandardError.ReadToEnd();$query.WaitForExit();$sessions=@($sessionText -split "`r?`n" | Where-Object {-not [string]::IsNullOrWhiteSpace($_)})
[pscustomobject]@{Phase='DesktopCandidateInventory';ExistingInstallations=$found;ExistingServices=$services;ExistingCandidatePaths=$existingPaths;GuestInteractiveUserPresent=(-not [string]::IsNullOrWhiteSpace([string]$system.UserName));GuestSessionAdministrator=$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator);LabDirectoryExists=(Test-Path -LiteralPath $root -PathType Container);SessionInventory=$sessions}
