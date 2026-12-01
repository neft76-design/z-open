#requires -Version 5.1
<# Reconnect the existing same-user guest session to an unoccupied guest console. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$identity=[Security.Principal.WindowsIdentity]::GetCurrent().Name
if($identity -ne 'WINDEV2407EVAL\User'){throw 'The guest account does not match the confirmed user.'}
function Run-Command([string]$Name,[string]$Arguments){$psi=[Diagnostics.ProcessStartInfo]::new();$psi.FileName=Join-Path $env:SystemRoot ('System32\'+$Name);$psi.Arguments=$Arguments;$psi.UseShellExecute=$false;$psi.CreateNoWindow=$true;$psi.RedirectStandardOutput=$true;$psi.RedirectStandardError=$true;$p=[Diagnostics.Process]::Start($psi);$out=$p.StandardOutput.ReadToEnd();$err=$p.StandardError.ReadToEnd();$p.WaitForExit();return [pscustomobject]@{ExitCode=$p.ExitCode;Out=$out;Error=$err}}
$users=Run-Command 'quser.exe' '';if($users.ExitCode -ne 0 -or $users.Out -notmatch '(?im)^\s*user\s+1\s+Disc\s'){throw 'The expected disconnected user session is not unique.'}
$sessions=Run-Command 'qwinsta.exe' '';if($sessions.ExitCode -ne 0 -or $sessions.Out -notmatch '(?im)^\s*console\s+\d+\s+Conn\s'){throw 'An unoccupied guest console was not confirmed.'}
$result=Run-Command 'tscon.exe' '1 /dest:console';Start-Sleep -Seconds 2
$after=Run-Command 'quser.exe' ''
[pscustomobject]@{Phase='ReconnectGuestSession';ExitCode=$result.ExitCode;ConsoleReconnectReported=($result.ExitCode -eq 0);AfterSessionLines=@($after.Out -split "`r?`n" | Where-Object {-not [string]::IsNullOrWhiteSpace($_)});Message=if($result.ExitCode -ne 0){$result.Error.Trim()}else{$null}}
