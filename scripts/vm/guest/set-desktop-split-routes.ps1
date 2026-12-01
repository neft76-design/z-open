#requires -Version 5.1
<# Add the tested IPv4 split routes to this one owned, stopped lab profile. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root='C:\ProgramData\SNC-Lab-7d9acfe97bf34e608a60948a556df0bd';$id='26d3ee3b-d339-4922-935e-8a3d78ef0cb4';$manifest=Join-Path $root 'desktop-lab-26d3ee3bd3394922935e8a3d78ef0cb4.json';$profile=Join-Path 'C:\ProgramData\sing-box\profiles' ($id+'.json');$engine=Join-Path $root 'sing-box.exe';$gui=Join-Path $env:ProgramFiles 'sing-box\sing-box.exe'
$data=Get-Content -LiteralPath $manifest -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
if($data.ProfileId -ne $id -or $data.ProfilePath -ne $profile){throw 'The owned Desktop profile did not match.'}
if($null -ne (Get-NetAdapter -Name 'SNC-Lab-TUN' -IncludeHidden -ErrorAction SilentlyContinue)){throw 'The lab TUN is active.'}
if(@(Get-CimInstance Win32_Process -ErrorAction Stop | Where-Object {$_.ExecutablePath -and $_.ExecutablePath -ieq $gui -and $_.SessionId -ne 0}).Count -gt 0){throw 'Desktop GUI must be closed during the profile update.'}
$config=Get-Content -LiteralPath $profile -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
if(@($config.inbounds).Count -ne 1 -or $config.inbounds[0].type -ne 'tun' -or $config.inbounds[0].interface_name -ne 'SNC-Lab-TUN' -or -not $config.inbounds[0].auto_route -or -not $config.inbounds[0].strict_route){throw 'The owned profile structure changed unexpectedly.'}
if($config.inbounds[0].PSObject.Properties['route_address']){$config.inbounds[0].route_address=@('0.0.0.0/1','128.0.0.0/1')}else{$config.inbounds[0] | Add-Member -NotePropertyName 'route_address' -NotePropertyValue @('0.0.0.0/1','128.0.0.0/1')}
$nonce=[Guid]::NewGuid().ToString('N');$temporary=Join-Path (Split-Path -Parent $profile) ('snc-'+$nonce+'.tmp');$backup=Join-Path (Split-Path -Parent $profile) ('snc-'+$nonce+'.bak');$created=$false;$replaced=$false;$cleanup=$null
try{
    $bytes=[Text.UTF8Encoding]::new($false).GetBytes(($config | ConvertTo-Json -Depth 12));$file=[IO.File]::Open($temporary,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None);$created=$true;try{$file.Write($bytes,0,$bytes.Length)}finally{$file.Dispose()}
    $identity=[Security.Principal.WindowsIdentity]::GetCurrent();$allowed=@($identity.User.Value,'S-1-5-18','S-1-5-32-544');$acl=Get-Acl -LiteralPath $temporary -ErrorAction Stop;$unexpected=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object {$_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $allowed});if($unexpected.Count){throw 'Updated file ACL is not restricted.'}
    $psi=[Diagnostics.ProcessStartInfo]::new();$psi.FileName=$engine;$psi.Arguments='check -c "'+$temporary+'"';$psi.UseShellExecute=$false;$psi.CreateNoWindow=$true;$psi.RedirectStandardOutput=$true;$psi.RedirectStandardError=$true;$check=[Diagnostics.Process]::Start($psi);$null=$check.StandardOutput.ReadToEnd();$null=$check.StandardError.ReadToEnd();$check.WaitForExit();if($check.ExitCode -ne 0){throw 'Updated profile failed sing-box check.'}
    [IO.File]::Replace($temporary,$profile,$backup);$replaced=$true
}finally{
    if($created -and (Test-Path -LiteralPath $temporary)){try{Remove-Item -LiteralPath $temporary -Force -ErrorAction Stop}catch{$cleanup='Temporary file removal failed.'}}
    if($replaced -and (Test-Path -LiteralPath $backup)){try{Remove-Item -LiteralPath $backup -Force -ErrorAction Stop}catch{$cleanup='Backup file removal failed.'}}
    $config=$null;$bytes=$null
}
[pscustomobject]@{Phase='DesktopSplitRoutes';ProfileUpdated=$replaced;CheckExitCode=0;Ipv4Routes=@('0.0.0.0/1','128.0.0.0/1');CleanupError=$cleanup;ProfileStillStopped=$true}
