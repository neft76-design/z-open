#requires -Version 5.1
<# Test a guest-only firewall barrier while the lab TUN route is deliberately lost. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root='C:\ProgramData\SNC-Lab-7d9acfe97bf34e608a60948a556df0bd';$exe=Join-Path $root 'sing-box.exe';$profile=Join-Path $root 'hysteria-outbound.json';$probePath=Join-Path $root 'probe-network.ps1';$clients=Join-Path $root 'test-clients';$alias='SNC-Lab-TUN'
$vpn=Join-Path $clients 'snc-vpn-test.exe';$direct=Join-Path $clients 'snc-direct-test.exe';$block=Join-Path $clients 'snc-block-test.exe';$prefix='SNC-Lab-RouteLoss-'+[Guid]::NewGuid().ToString('N')
$rules=@([pscustomobject]@{Name=($prefix+'-vpn');Program=$vpn},[pscustomobject]@{Name=($prefix+'-block');Program=$block})
$engine=$null;$physical=$null;$configPath=$null;$createdRules=@();$tests=@();$failed=$null;$failureLine=$null;$failureType=$null;$failureMessage=$null;$cleanup=$null;$tunIndex=$null;$tunDisabled=$false;$routeAfterDisable=$null;$timer=[Diagnostics.Stopwatch]::StartNew();$stage='Prerequisites'
try{
    foreach($p in @($exe,$profile,$probePath,$vpn,$direct,$block)){if(-not (Test-Path -LiteralPath $p -PathType Leaf)){throw 'Missing prerequisite.'}}
    if($null -ne (Get-NetAdapter -Name $alias -IncludeHidden -ErrorAction SilentlyContinue)){throw 'Test adapter already present.'}
    $route=@(Find-NetRoute -RemoteIPAddress '1.1.1.1' -ErrorAction Stop | Where-Object {$_.PSObject.Properties.Name -contains 'NextHop'} | Select-Object -First 1);if($route.Count -ne 1){throw 'Physical route unavailable.'}
    $physical=Get-NetAdapter -InterfaceIndex ([int]$route[0].InterfaceIndex) -ErrorAction Stop;if([string]$physical.Status -ne 'Up'){throw 'Physical adapter not ready.'}
    $outbound=Get-Content -LiteralPath $profile -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop;if($outbound.type -ne 'hysteria2' -or $outbound.tag -ne 'vpn' -or -not $outbound.tls.enabled -or $outbound.tls.insecure){throw 'Unsupported profile.'}
    $ips=@([Net.Dns]::GetHostAddresses([string]$outbound.server) | Where-Object {$_.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork} | Select-Object -First 1);if($ips.Count -ne 1){throw 'Bootstrap failed.'};$outbound.server=$ips[0].ToString()
    $probe=[IO.File]::ReadAllText($probePath);$encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($probe))
    function Invoke-Probe([string]$Phase,[string]$Route){
        $path=Join-Path $clients ('snc-'+$Route+'-test.exe');$sw=[Diagnostics.Stopwatch]::StartNew();$lines=@(& $path -NoLogo -NoProfile -NonInteractive -EncodedCommand $encoded 2>&1);$data=$null
        if($LASTEXITCODE -eq 0){try{$data=($lines | Out-String) | ConvertFrom-Json -ErrorAction Stop}catch{$data=$null}}
        [pscustomobject]@{Phase=$Phase;Route=$Route;Parsed=($null -ne $data);HttpStatus=if($data){$data.Tcp.HttpStatus}else{$null};ValidDnsResponse=if($data){[bool]$data.Udp.ValidDnsResponse}else{$false};Seconds=[Math]::Round($sw.Elapsed.TotalSeconds,2)}
    }
    $stage='InstallLabRules'
    foreach($r in $rules){
        if($null -ne (Get-NetFirewallRule -PolicyStore PersistentStore -Name $r.Name -ErrorAction SilentlyContinue)){throw 'Unexpected existing firewall rule.'}
        $createdRules += $r
        $null=New-NetFirewallRule -PolicyStore PersistentStore -Name $r.Name -DisplayName $r.Name -Direction Outbound -Action Block -Program $r.Program -InterfaceAlias $physical.Name -Profile Any -Enabled True -ErrorAction Stop
        $installed=Get-NetFirewallRule -PolicyStore ActiveStore -Name $r.Name -ErrorAction Stop;$app=$installed | Get-NetFirewallApplicationFilter -ErrorAction Stop;$iface=$installed | Get-NetFirewallInterfaceFilter -ErrorAction Stop
        if([string]$installed.Action -ne 'Block' -or [string]$app.Program -ne $r.Program -or [string]$iface.InterfaceAlias -ne $physical.Name){throw 'Firewall rule verification failed.'}
    }
    $stage='StartTun'
    $config=[ordered]@{log=[ordered]@{disabled=$true};inbounds=@([ordered]@{type='tun';tag='tun-in';interface_name=$alias;address=@('172.19.0.1/30');mtu=1500;auto_route=$true;strict_route=$true;dns_mode='disabled';stack='mixed'});outbounds=@($outbound,[ordered]@{type='direct';tag='direct'});route=[ordered]@{auto_detect_interface=$true;rules=@([ordered]@{process_path=@($vpn);action='route';outbound='vpn'},[ordered]@{process_path=@($direct);action='route';outbound='direct'},[ordered]@{process_path=@($block);action='reject'},[ordered]@{action='reject'})}}
    $configPath=Join-Path $root ('route-loss-'+[Guid]::NewGuid().ToString('N')+'.json');$bytes=[Text.UTF8Encoding]::new($false).GetBytes(($config | ConvertTo-Json -Depth 12));$stream=[IO.File]::Open($configPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read);try{$stream.Write($bytes,0,$bytes.Length)}finally{$stream.Dispose()}
    $psi=[Diagnostics.ProcessStartInfo]::new();$psi.FileName=$exe;$psi.Arguments='check -c "'+$configPath+'"';$psi.UseShellExecute=$false;$psi.CreateNoWindow=$true;$psi.RedirectStandardOutput=$true;$psi.RedirectStandardError=$true
    $checker=[Diagnostics.Process]::Start($psi);$null=$checker.StandardOutput.ReadToEnd();$null=$checker.StandardError.ReadToEnd();$checker.WaitForExit();if($checker.ExitCode -ne 0){throw 'Test config was rejected.'}
    $engine=Start-Process -FilePath $exe -ArgumentList @('run','-c',$configPath) -WindowStyle Hidden -PassThru -ErrorAction Stop
    $wait=[Diagnostics.Stopwatch]::StartNew();$ready=$false
    while($wait.Elapsed.TotalSeconds -lt 30){$engine.Refresh();if($engine.HasExited){throw 'Engine exited during startup.'};$tun=Get-NetAdapter -Name $alias -IncludeHidden -ErrorAction SilentlyContinue;if($tun -and [string]$tun.Status -eq 'Up'){$r=@(Find-NetRoute -RemoteIPAddress '1.1.1.1' -ErrorAction SilentlyContinue | Where-Object {$_.PSObject.Properties.Name -contains 'NextHop'} | Select-Object -First 1);if($r.Count -eq 1 -and [int]$r[0].InterfaceIndex -eq [int]$tun.ifIndex){$ready=$true;break}};Start-Sleep -Milliseconds 400}
    if(-not $ready -or [string]$tun.InterfaceDescription -notmatch 'sing-tun'){throw 'Owned TUN not ready.'};$tunIndex=[int]$tun.ifIndex;Start-Sleep -Seconds 2
    $stage='NormalTun'
    foreach($r in @('vpn','direct','block')){$tests+=Invoke-Probe 'TunEnabled' $r}
    $stage='DisableOwnedTun'
    $same=Get-NetAdapter -Name $alias -IncludeHidden -ErrorAction Stop;if([int]$same.ifIndex -ne $tunIndex -or [string]$same.InterfaceDescription -notmatch 'sing-tun'){throw 'TUN identity changed.'}
    Disable-NetAdapter -InputObject $same -Confirm:$false -ErrorAction Stop;$tunDisabled=$true;Start-Sleep -Seconds 3
    $r=@(Find-NetRoute -RemoteIPAddress '1.1.1.1' -ErrorAction Stop | Where-Object {$_.PSObject.Properties.Name -contains 'NextHop'} | Select-Object -First 1);if($r.Count -ne 1){throw 'No route after TUN disable.'};$routeAfterDisable=[int]$r[0].InterfaceIndex
    if($routeAfterDisable -ne [int]$physical.ifIndex){throw 'Physical fallback route did not appear.'}
    $stage='AfterTunRouteLoss'
    foreach($r in @('vpn','direct','block')){$tests+=Invoke-Probe 'TunDisabled' $r}
    $stage='Completed'
}catch{$failed=$stage;$failureLine=$_.InvocationInfo.ScriptLineNumber;$failureType=$_.Exception.GetType().Name;$failureMessage=$_.Exception.Message}finally{
    if($tunDisabled -and $null -ne $tunIndex){try{$owned=Get-NetAdapter -Name $alias -IncludeHidden -ErrorAction SilentlyContinue;if($owned -and [int]$owned.ifIndex -eq $tunIndex -and [string]$owned.InterfaceDescription -match 'sing-tun'){Enable-NetAdapter -InputObject $owned -Confirm:$false -ErrorAction Stop;Start-Sleep -Seconds 1}}catch{$cleanup='Owned TUN could not be re-enabled.'}}
    if($null -ne $engine){try{$engine.Refresh();if(-not $engine.HasExited){Stop-Process -Id $engine.Id -ErrorAction Stop;$null=$engine.WaitForExit(10000)}}catch{$cleanup='Engine stop failed.'}}
    foreach($r in $createdRules){try{$item=Get-NetFirewallRule -PolicyStore PersistentStore -Name $r.Name -ErrorAction SilentlyContinue;if($item){$app=$item | Get-NetFirewallApplicationFilter -ErrorAction Stop;if([string]$app.Program -ne $r.Program){throw 'Rule identity mismatch.'};$item | Remove-NetFirewallRule -ErrorAction Stop}}catch{$cleanup='Owned firewall rule removal failed.'}}
    if($null -ne $configPath -and (Test-Path -LiteralPath $configPath)){try{Remove-Item -LiteralPath $configPath -Force -ErrorAction Stop}catch{$cleanup='Temporary config removal failed.'}}
    Start-Sleep -Seconds 2;$remaining=Get-NetAdapter -Name $alias -IncludeHidden -ErrorAction SilentlyContinue
    $rulesLeft=@(foreach($r in $createdRules){if($null -ne (Get-NetFirewallRule -PolicyStore PersistentStore -Name $r.Name -ErrorAction SilentlyContinue)){[string]$r.Name};if($null -ne (Get-NetFirewallRule -PolicyStore ActiveStore -Name $r.Name -ErrorAction SilentlyContinue)){[string]$r.Name}})
    $outbound=$null;$config=$null;$bytes=$null
}
if($createdRules.Count -eq 2 -and $rulesLeft.Count -eq 0 -and $null -eq $remaining){try{$tests+=Invoke-Probe 'AfterCleanup' 'block'}catch{}}
[pscustomobject]@{Status=if($failed -or $cleanup -or $rulesLeft.Count){'Error'}else{'Completed'};Phase='RouteLossBarrier';FailedStage=$failed;FailedLine=$failureLine;FailureType=$failureType;FailureMessage=$failureMessage;GuestPhysicalInterface=if($physical){$physical.Name}else{$null};PhysicalInterfaceIndex=if($physical){[int]$physical.ifIndex}else{$null};TunIndex=$tunIndex;RouteAfterDisable=$routeAfterDisable;Tests=$tests;RulesRemoved=($createdRules.Count -eq 2 -and $rulesLeft.Count -eq 0);TestTunAbsent=($null -eq $remaining);CleanupError=$cleanup;IndependentPacketCapture=$false;Seconds=[Math]::Round($timer.Elapsed.TotalSeconds,2)}
