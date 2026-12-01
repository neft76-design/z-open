#requires -Version 5.1
<# Read-only session inventory for the installed GUI. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$tools=@('quser.exe','qwinsta.exe');$reports=@()
foreach($name in $tools){$psi=[Diagnostics.ProcessStartInfo]::new();$psi.FileName=Join-Path $env:SystemRoot ('System32\'+$name);$psi.UseShellExecute=$false;$psi.CreateNoWindow=$true;$psi.RedirectStandardOutput=$true;$psi.RedirectStandardError=$true;$p=[Diagnostics.Process]::Start($psi);$out=$p.StandardOutput.ReadToEnd();$err=$p.StandardError.ReadToEnd();$p.WaitForExit();$reports += [pscustomobject]@{Tool=$name;ExitCode=$p.ExitCode;Lines=@($out -split "`r?`n" | Where-Object {-not [string]::IsNullOrWhiteSpace($_)})}}
[pscustomobject]@{Phase='GuestSessions';Reports=$reports;CurrentIdentity=[Security.Principal.WindowsIdentity]::GetCurrent().Name}
