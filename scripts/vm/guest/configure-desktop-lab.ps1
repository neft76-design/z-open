#requires -Version 5.1
<# Prepare one restricted lab profile for the freshly installed official Desktop client. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root='C:\ProgramData\SNC-Lab-7d9acfe97bf34e608a60948a556df0bd';$appData='C:\ProgramData\sing-box';$dbPath=Join-Path $appData 'settings.db';$profileDir=Join-Path $appData 'profiles';$gui=Join-Path $env:ProgramFiles 'sing-box\sing-box.exe';$engine=Join-Path $root 'sing-box.exe';$source=Join-Path $root 'hysteria-outbound.json';$clients=Join-Path $root 'test-clients'
$vpn=Join-Path $clients 'snc-vpn-test.exe';$direct=Join-Path $clients 'snc-direct-test.exe';$block=Join-Path $clients 'snc-block-test.exe'
$id=[Guid]::NewGuid().ToString();$short=$id.Replace('-','');$profilePath=Join-Path $profileDir ($id+'.json');$staging=Join-Path $root ('desktop-config-'+$short+'.json');$manifest=Join-Path $root ('desktop-lab-'+$short+'.json')
$rules=@([pscustomobject]@{Name=('SNC-Lab-GUI-'+$short+'-vpn');Program=$vpn},[pscustomobject]@{Name=('SNC-Lab-GUI-'+$short+'-block');Program=$block})
$createdRules=@();$directoryCreated=$false;$profileCreated=$false;$manifestCreated=$false;$committed=$false;$db=[IntPtr]::Zero;$outbound=$null;$config=$null;$bytes=$null;$failed=$null;$cleanup=$null;$stage='Prerequisites';$physical=$null;$stopped=0;$timer=[Diagnostics.Stopwatch]::StartNew()
if(-not ('SncSqliteWriter' -as [type])){Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class SncSqliteWriter {
    [DllImport("winsqlite3.dll", CallingConvention=CallingConvention.Cdecl)] public static extern int sqlite3_open_v2(byte[] path, out IntPtr db, int flags, IntPtr vfs);
    [DllImport("winsqlite3.dll", CallingConvention=CallingConvention.Cdecl)] public static extern int sqlite3_prepare_v2(IntPtr db, byte[] sql, int bytes, out IntPtr statement, IntPtr tail);
    [DllImport("winsqlite3.dll", CallingConvention=CallingConvention.Cdecl)] public static extern int sqlite3_step(IntPtr statement);
    [DllImport("winsqlite3.dll", CallingConvention=CallingConvention.Cdecl)] public static extern int sqlite3_column_int(IntPtr statement, int column);
    [DllImport("winsqlite3.dll", CallingConvention=CallingConvention.Cdecl)] public static extern int sqlite3_finalize(IntPtr statement);
    [DllImport("winsqlite3.dll", CallingConvention=CallingConvention.Cdecl)] public static extern int sqlite3_exec(IntPtr db, byte[] sql, IntPtr callback, IntPtr arg, out IntPtr error);
    [DllImport("winsqlite3.dll", CallingConvention=CallingConvention.Cdecl)] public static extern void sqlite3_free(IntPtr pointer);
    [DllImport("winsqlite3.dll", CallingConvention=CallingConvention.Cdecl)] public static extern int sqlite3_busy_timeout(IntPtr db, int milliseconds);
    [DllImport("winsqlite3.dll", CallingConvention=CallingConvention.Cdecl)] public static extern int sqlite3_close(IntPtr db);
    public static byte[] Utf8(string s) { return Encoding.UTF8.GetBytes(s+"\0"); }
    public static int Count(IntPtr db, string sql) { IntPtr stmt; int code=sqlite3_prepare_v2(db,Utf8(sql),-1,out stmt,IntPtr.Zero); if(code!=0)throw new Exception("SQLite prepare code " + code); try { code=sqlite3_step(stmt); if(code!=100)throw new Exception("SQLite step code " + code); return sqlite3_column_int(stmt,0); } finally { sqlite3_finalize(stmt); } }
    public static void Exec(IntPtr db,string sql) { IntPtr error; int code=sqlite3_exec(db,Utf8(sql),IntPtr.Zero,IntPtr.Zero,out error); if(error!=IntPtr.Zero)sqlite3_free(error); if(code!=0)throw new Exception("SQLite execute code " + code); }
}
'@}
try{
    foreach($p in @($gui,$engine,$source,$vpn,$direct,$block,$dbPath)){if(-not (Test-Path -LiteralPath $p -PathType Leaf)){throw 'Missing prerequisite.'}}
    if(Test-Path -LiteralPath $profileDir){throw 'A Desktop profiles directory already exists.'}
    if($null -ne (Get-NetAdapter -Name 'SNC-Lab-TUN' -IncludeHidden -ErrorAction SilentlyContinue)){throw 'A test TUN is already present.'}
    $identity=[Security.Principal.WindowsIdentity]::GetCurrent();$allowed=@($identity.User.Value,'S-1-5-18','S-1-5-32-544')
    $acl=Get-Acl -LiteralPath $appData -ErrorAction Stop;$unexpected=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object {$_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $allowed})
    if(-not $acl.AreAccessRulesProtected -or $unexpected.Count -gt 0){throw 'Desktop user-data ACL is not restricted.'}
    $selection=@(Find-NetRoute -RemoteIPAddress '1.1.1.1' -ErrorAction Stop | Where-Object {$_.PSObject.Properties.Name -contains 'NextHop'} | Select-Object -First 1);if($selection.Count -ne 1){throw 'Physical route unavailable.'}
    $physical=Get-NetAdapter -InterfaceIndex ([int]$selection[0].InterfaceIndex) -ErrorAction Stop;if($physical.Name -ne 'Ethernet 2' -or [string]$physical.Status -ne 'Up'){throw 'The tested guest interface was not selected.'}
    $outbound=Get-Content -LiteralPath $source -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
    if($outbound.type -ne 'hysteria2' -or $outbound.tag -ne 'vpn' -or -not $outbound.tls.enabled -or $outbound.tls.insecure){throw 'Unsupported profile.'}
    $ips=@([Net.Dns]::GetHostAddresses([string]$outbound.server) | Where-Object {$_.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork} | Select-Object -First 1);if($ips.Count -ne 1){throw 'Bootstrap resolution failed.'};$outbound.server=$ips[0].ToString()
    $tls=[ordered]@{enabled=$true;server_name='cloudflare-dns.com';insecure=$false}
    $config=[ordered]@{log=[ordered]@{disabled=$true};dns=[ordered]@{servers=@([ordered]@{type='https';tag='dns-vpn';server='1.1.1.1';server_port=443;tls=$tls;detour='vpn'},[ordered]@{type='https';tag='dns-direct';server='1.1.1.1';server_port=443;tls=$tls});rules=@([ordered]@{process_path=@($vpn);action='route';server='dns-vpn'},[ordered]@{process_path=@($direct);action='route';server='dns-direct'},[ordered]@{action='reject'});disable_cache=$true};inbounds=@([ordered]@{type='tun';tag='tun-in';interface_name='SNC-Lab-TUN';address=@('172.19.0.1/30');mtu=1500;auto_route=$true;strict_route=$true;dns_mode='disabled';stack='mixed'});outbounds=@($outbound,[ordered]@{type='direct';tag='direct'});route=[ordered]@{auto_detect_interface=$true;default_domain_resolver='dns-vpn';rules=@([ordered]@{process_path=@($block);action='reject'},[ordered]@{port=53;action='hijack-dns'},[ordered]@{process_path=@($vpn);action='route';outbound='vpn'},[ordered]@{process_path=@($direct);action='route';outbound='direct'},[ordered]@{action='reject'})}}
    $stage='ValidateConfig';$bytes=[Text.UTF8Encoding]::new($false).GetBytes(($config | ConvertTo-Json -Depth 12));$file=[IO.File]::Open($staging,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None);try{$file.Write($bytes,0,$bytes.Length)}finally{$file.Dispose()}
    $psi=[Diagnostics.ProcessStartInfo]::new();$psi.FileName=$engine;$psi.Arguments='check -c "'+$staging+'"';$psi.UseShellExecute=$false;$psi.CreateNoWindow=$true;$psi.RedirectStandardOutput=$true;$psi.RedirectStandardError=$true;$checker=[Diagnostics.Process]::Start($psi);$null=$checker.StandardOutput.ReadToEnd();$null=$checker.StandardError.ReadToEnd();$checker.WaitForExit();if($checker.ExitCode -ne 0){throw 'Lab configuration was rejected.'}
    $stage='CloseFreshGui'
    $guiProcesses=@(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop | Where-Object {$_.ExecutablePath -and $_.ExecutablePath -ieq $gui -and $_.SessionId -ne 0})
    foreach($p in $guiProcesses){$current=Get-Process -Id $p.ProcessId -ErrorAction SilentlyContinue;if($current -and $current.Path -ieq $gui){Stop-Process -Id $p.ProcessId -ErrorAction SilentlyContinue;$stopped++}}
    Start-Sleep -Seconds 2
    if(@(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop | Where-Object {$_.ExecutablePath -and $_.ExecutablePath -ieq $gui -and $_.SessionId -ne 0}).Count -gt 0){throw 'Desktop GUI did not close.'}
    $stage='VerifyEmptyStore'
    $code=[SncSqliteWriter]::sqlite3_open_v2([SncSqliteWriter]::Utf8($dbPath),[ref]$db,2,[IntPtr]::Zero);if($code -ne 0){throw 'Could not open Desktop database.'};$null=[SncSqliteWriter]::sqlite3_busy_timeout($db,5000)
    $count=[SncSqliteWriter]::Count($db,'SELECT COUNT(*) FROM profiles');$columns=[SncSqliteWriter]::Count($db,"SELECT COUNT(*) FROM pragma_table_info('profiles') WHERE name IN ('id','name','type','remote_url','auto_update','auto_update_interval_minutes','last_updated','item_order')");$selected=[SncSqliteWriter]::Count($db,"SELECT COUNT(*) FROM preferences WHERE name='selected_profile_id'")
    if($count -ne 0 -or $columns -ne 8 -or $selected -ne 0){throw 'The Desktop store is not the expected empty 1.14.4 schema.'}
    $stage='CreateLabFirewallRules'
    foreach($r in $rules){
        if($null -ne (Get-NetFirewallRule -PolicyStore PersistentStore -Name $r.Name -ErrorAction SilentlyContinue)){throw 'Unexpected existing lab rule.'};$createdRules += $r
        $null=New-NetFirewallRule -PolicyStore PersistentStore -Name $r.Name -DisplayName $r.Name -Direction Outbound -Action Block -Program $r.Program -InterfaceAlias $physical.Name -Profile Any -Enabled True -ErrorAction Stop
        $installed=Get-NetFirewallRule -PolicyStore ActiveStore -Name $r.Name -ErrorAction Stop;$app=$installed | Get-NetFirewallApplicationFilter -ErrorAction Stop;$interface=$installed | Get-NetFirewallInterfaceFilter -ErrorAction Stop
        if([string]$installed.Action -ne 'Block' -or [string]$app.Program -ne $r.Program -or [string]$interface.InterfaceAlias -ne $physical.Name){throw 'Lab rule scope could not be verified.'}
    }
    $stage='CreateRestrictedProfile'
    $directory=[IO.Directory]::CreateDirectory($profileDir,$acl);$directoryCreated=$true
    if(($directory.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $directory.FullName -ne $profileDir){throw 'Unexpected profile directory.'}
    $file=[IO.File]::Open($profilePath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None);$profileCreated=$true;try{$file.Write($bytes,0,$bytes.Length)}finally{$file.Dispose()}
    $profileAcl=Get-Acl -LiteralPath $profilePath -ErrorAction Stop;$unexpected=@($profileAcl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object {$_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $allowed});if($unexpected.Count -gt 0){throw 'Profile file ACL is not restricted.'}
    $entry=[ordered]@{ProfileId=$id;ProfileName='SNC LAB ONLY - NOT SECURE';ProfilePath=$profilePath;RuleNames=@($rules | ForEach-Object {$_.Name});GuestPhysicalInterface=$physical.Name;GuiVersion='1.14.4';Started=$false;DnsMode='explicit port 53 hijack';BootSecurityValidated=$false}
    $file=[IO.File]::Open($manifest,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None);$manifestCreated=$true;try{$m=[Text.UTF8Encoding]::new($false).GetBytes(($entry | ConvertTo-Json -Depth 6));$file.Write($m,0,$m.Length)}finally{$file.Dispose()}
    $stage='RegisterProfileInFreshDesktopStore'
    $preference='"'+$id+'"'
    $sql="BEGIN IMMEDIATE; INSERT INTO profiles (id,name,type,remote_url,auto_update,auto_update_interval_minutes,last_updated,item_order) VALUES ('$id','SNC LAB ONLY - NOT SECURE','local',NULL,0,60,NULL,0); INSERT INTO preferences (name,data) VALUES ('selected_profile_id',CAST('$preference' AS BLOB)); COMMIT;"
    try{[SncSqliteWriter]::Exec($db,$sql);$committed=$true}catch{try{[SncSqliteWriter]::Exec($db,'ROLLBACK;')}catch{};throw}
    $stage='Completed'
}catch{$failed=$stage}finally{
    if($db -ne [IntPtr]::Zero){$null=[SncSqliteWriter]::sqlite3_close($db)}
    if(Test-Path -LiteralPath $staging){try{Remove-Item -LiteralPath $staging -Force -ErrorAction Stop}catch{$cleanup='Staging config removal failed.'}}
    if(-not $committed){
        if($profileCreated){try{Remove-Item -LiteralPath $profilePath -Force -ErrorAction Stop}catch{$cleanup='Profile rollback failed.'}}
        if($manifestCreated){try{Remove-Item -LiteralPath $manifest -Force -ErrorAction Stop}catch{$cleanup='Manifest rollback failed.'}}
        if($directoryCreated){try{if(@(Get-ChildItem -LiteralPath $profileDir -Force).Count -eq 0){Remove-Item -LiteralPath $profileDir -Force -ErrorAction Stop}}catch{$cleanup='Empty profile directory rollback failed.'}}
        foreach($r in $createdRules){try{$owned=Get-NetFirewallRule -PolicyStore PersistentStore -Name $r.Name -ErrorAction SilentlyContinue;if($owned){$app=$owned | Get-NetFirewallApplicationFilter -ErrorAction Stop;if([string]$app.Program -ne $r.Program){throw 'Rule identity mismatch.'};$owned | Remove-NetFirewallRule -ErrorAction Stop}}catch{$cleanup='Lab firewall rollback failed.'}}
    }
    $outbound=$null;$config=$null;$bytes=$null
}
[pscustomobject]@{Status=if($committed -and -not $cleanup){'Completed'}else{'Error'};Phase='DesktopLabProfile';FailedStage=$failed;ProfileId=if($committed){$id}else{$null};ProfileName=if($committed){'SNC LAB ONLY - NOT SECURE'}else{$null};ProfileRegistered=$committed;PersistentLabRules=if($committed){@($rules | ForEach-Object {$_.Name})}else{@()};GuestPhysicalInterface=if($physical){$physical.Name}else{$null};GuiProcessesStopped=$stopped;ManifestPath=if($committed){$manifest}else{$null};ProfileStarted=$false;CleanupError=$cleanup;Seconds=[Math]::Round($timer.Elapsed.TotalSeconds,2)}
