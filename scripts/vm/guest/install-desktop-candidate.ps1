#requires -Version 5.1
<# Install the exact official Desktop release only in this verified guest VM. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root='C:\ProgramData\SNC-Lab-7d9acfe97bf34e608a60948a556df0bd';$installer=Join-Path $root 'SFW-1.14.4-x64.exe'
$expected='9720433083bb00cacbc439cad79b89d337814fe8af31a8ff6f8dc5b807782446'
if(-not (Test-Path -LiteralPath $installer -PathType Leaf)){throw 'The verified Desktop installer is missing.'}
if((Get-FileHash -LiteralPath $installer -Algorithm SHA256).Hash.ToLowerInvariant() -ne $expected){throw 'The Desktop installer digest does not match the official release.'}
$preexisting=@(Get-Service -ErrorAction Stop | Where-Object {$_.Name -match '(?i)sing.?box' -or $_.DisplayName -match '(?i)sing.?box'})
if($preexisting.Count -gt 0){throw 'A pre-existing sing-box service was found; refusing installation.'}
foreach($path in @((Join-Path $env:ProgramFiles 'sing-box'),(Join-Path $env:ProgramData 'sing-box-daemon'),(Join-Path $env:APPDATA 'sing-box'))){if(Test-Path -LiteralPath $path){throw 'A pre-existing Desktop installation or data directory was found.'}}
$timer=[Diagnostics.Stopwatch]::StartNew();$process=Start-Process -FilePath $installer -ArgumentList '/S' -WindowStyle Hidden -PassThru -ErrorAction Stop
$ended=$process.WaitForExit(100000);$exitCode=$null;if($ended){$process.Refresh();$exitCode=$process.ExitCode}
$paths=@('HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*','HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*')
$found=@(foreach($path in $paths){Get-ItemProperty -Path $path -ErrorAction SilentlyContinue | Where-Object {$null -ne $_.PSObject.Properties['DisplayName'] -and [string]$_.DisplayName -match '(?i)sing.?box'} | ForEach-Object {[pscustomobject]@{DisplayName=[string]$_.DisplayName;DisplayVersion=if($_.PSObject.Properties['DisplayVersion']){[string]$_.DisplayVersion}else{''};InstallLocation=if($_.PSObject.Properties['InstallLocation']){[string]$_.InstallLocation}else{''}}}})
$services=@(Get-Service -ErrorAction Stop | Where-Object {$_.Name -match '(?i)sing.?box' -or $_.DisplayName -match '(?i)sing.?box'} | ForEach-Object {[pscustomobject]@{Name=[string]$_.Name;Status=[string]$_.Status}})
$installDir=Join-Path $env:ProgramFiles 'sing-box';$executables=@();if(Test-Path -LiteralPath $installDir -PathType Container){$executables=@(Get-ChildItem -LiteralPath $installDir -File -Filter '*.exe' | Select-Object -ExpandProperty Name)}
[pscustomobject]@{Phase='DesktopCandidateInstall';InstallerFinished=$ended;InstallerExitCode=$exitCode;InstallerProcessId=$process.Id;Installations=$found;Services=$services;InstallDirectoryExists=(Test-Path -LiteralPath $installDir -PathType Container);TopLevelExecutables=$executables;Seconds=[Math]::Round($timer.Elapsed.TotalSeconds,2)}
