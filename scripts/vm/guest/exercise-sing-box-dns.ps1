#requires -Version 5.1
<# Exercise built-in per-process DNS over HTTPS detoured to VPN or DIRECT. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root='C:\ProgramData\SNC-Lab-7d9acfe97bf34e608a60948a556df0bd';$exe=Join-Path $root 'sing-box.exe';$profile=Join-Path $root 'hysteria-outbound.json';$probePath=Join-Path $root 'probe-network.ps1';$clients=Join-Path $root 'test-clients';$alias='SNC-Lab-TUN'
$vpn=Join-Path $clients 'snc-vpn-test.exe';$direct=Join-Path $clients 'snc-direct-test.exe';$block=Join-Path $clients 'snc-block-test.exe'
$stage='Prerequisites';$failure=$null;$failureLine=$null;$failureType=$null;$failureMessage=$null;$engineExitCode=$null;$check=$null;$safeCheckError=$null;$startupError=$null;$cleanup=$null;$engine=$null;$template=$null;$outbound=$null;$configPath=$null;$dummyPath=$null;$outTask=$null;$errTask=$null;$rounds=@();$timer=[Diagnostics.Stopwatch]::StartNew()
try{
    foreach($p in @($exe,$profile,$probePath,$vpn,$direct,$block)){if(-not (Test-Path -LiteralPath $p -PathType Leaf)){throw 'Missing prerequisite.'}}
    if($null -ne (Get-NetAdapter -Name $alias -IncludeHidden -ErrorAction SilentlyContinue)){throw 'Test adapter already present.'}
    $template=Get-Content -LiteralPath $profile -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
    if($template.type -ne 'hysteria2' -or $template.tag -ne 'vpn' -or -not $template.tls.enabled -or $template.tls.insecure){throw 'Unsupported profile.'}
    $ips=@([Net.Dns]::GetHostAddresses([string]$template.server) | Where-Object {$_.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork} | Select-Object -First 1);if($ips.Count -ne 1){throw 'Bootstrap resolution failed.'};$resolved=$ips[0].ToString()
    $probe=[IO.File]::ReadAllText($probePath);$encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($probe))
    foreach($phase in @('WorkingVpn','VpnEndpointUnavailable')){
        $stage=$phase;$sw=[Diagnostics.Stopwatch]::StartNew();$tests=@();$raw='';$signals=$null;$adapterGone=$false
        $outbound=($template | ConvertTo-Json -Depth 8 | ConvertFrom-Json);$outbound.server=if($phase -eq 'WorkingVpn'){$resolved}else{'198.51.100.1'}
        $dnsTls=[ordered]@{enabled=$true;server_name='cloudflare-dns.com';insecure=$false}
        $config=[ordered]@{
            log=[ordered]@{level='debug'}
            dns=[ordered]@{servers=@(
                [ordered]@{type='https';tag='dns-vpn';server='1.1.1.1';server_port=443;tls=$dnsTls;detour='vpn'},
                [ordered]@{type='https';tag='dns-direct';server='1.1.1.1';server_port=443;tls=$dnsTls}
            );rules=@(
                [ordered]@{process_path=@($vpn);action='route';server='dns-vpn'},
                [ordered]@{process_path=@($direct);action='route';server='dns-direct'},
                [ordered]@{action='reject'}
            );disable_cache=$true}
            inbounds=@([ordered]@{type='tun';tag='tun-in';interface_name=$alias;address=@('172.19.0.1/30');mtu=1500;auto_route=$true;strict_route=$true;dns_mode='disabled';stack='mixed'})
            outbounds=@($outbound,[ordered]@{type='direct';tag='direct'})
            route=[ordered]@{auto_detect_interface=$true;default_domain_resolver='dns-vpn';rules=@(
                [ordered]@{process_path=@($block);action='reject'},
                [ordered]@{port=53;action='hijack-dns'},
                [ordered]@{process_path=@($vpn);action='route';outbound='vpn'},
                [ordered]@{process_path=@($direct);action='route';outbound='direct'},
                [ordered]@{action='reject'}
            )}
        }
        $stage=$phase+':ConfigWrite'
        $configPath=Join-Path $root ('dns-test-'+[Guid]::NewGuid().ToString('N')+'.json');$bytes=[Text.UTF8Encoding]::new($false).GetBytes(($config | ConvertTo-Json -Depth 12));$stream=[IO.File]::Open($configPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
        try{$stream.Write($bytes,0,$bytes.Length)}finally{$stream.Dispose()}
        $stage=$phase+':ConfigCheck'
        $checkPsi=[Diagnostics.ProcessStartInfo]::new();$checkPsi.FileName=$exe;$checkPsi.Arguments='check -c "'+$configPath+'"';$checkPsi.UseShellExecute=$false;$checkPsi.CreateNoWindow=$true;$checkPsi.RedirectStandardOutput=$true;$checkPsi.RedirectStandardError=$true
        $checker=[Diagnostics.Process]::Start($checkPsi);$null=$checker.StandardOutput.ReadToEnd();$null=$checker.StandardError.ReadToEnd();$checker.WaitForExit();$check=$checker.ExitCode
        if($check -ne 0){
            $config.outbounds[0]=[ordered]@{type='hysteria2';tag='vpn';server='127.0.0.1';server_port=443;password='dummy';obfs=[ordered]@{type='salamander';password='dummy'};tls=[ordered]@{enabled=$true;server_name='example.com';insecure=$false}}
            $dummyPath=Join-Path $root ('dns-check-dummy-'+[Guid]::NewGuid().ToString('N')+'.json')
            [IO.File]::WriteAllText($dummyPath,($config | ConvertTo-Json -Depth 12),[Text.UTF8Encoding]::new($false))
            $checkPsi.Arguments='check -c "'+$dummyPath+'"';$dummy=[Diagnostics.Process]::Start($checkPsi);$safeOut=$dummy.StandardOutput.ReadToEnd();$safeErr=$dummy.StandardError.ReadToEnd();$dummy.WaitForExit()
            $safeCheckError=(($safeOut+"`n"+$safeErr).Trim());if($safeCheckError.Length -gt 800){$safeCheckError=$safeCheckError.Substring(0,800)}
            Remove-Item -LiteralPath $dummyPath -Force -ErrorAction Stop;$dummyPath=$null;throw 'sing-box rejected the test configuration.'
        }
        $stage=$phase+':Start'
        $psi=[Diagnostics.ProcessStartInfo]::new();$psi.FileName=$exe;$psi.Arguments='run -c "'+$configPath+'"';$psi.UseShellExecute=$false;$psi.CreateNoWindow=$true;$psi.RedirectStandardOutput=$true;$psi.RedirectStandardError=$true
        $engine=[Diagnostics.Process]::new();$engine.StartInfo=$psi;if(-not $engine.Start()){throw 'Engine start failed.'};$outTask=$engine.StandardOutput.ReadToEndAsync();$errTask=$engine.StandardError.ReadToEndAsync()
        $wait=[Diagnostics.Stopwatch]::StartNew();$ready=$false
        while($wait.Elapsed.TotalSeconds -lt 30){$engine.Refresh();if($engine.HasExited){throw 'Engine exited during startup.'};$a=Get-NetAdapter -Name $alias -IncludeHidden -ErrorAction SilentlyContinue;if($a -and [string]$a.Status -eq 'Up'){$r=@(Find-NetRoute -RemoteIPAddress '1.1.1.1' -ErrorAction SilentlyContinue | Where-Object {$_.PSObject.Properties.Name -contains 'NextHop'} | Select-Object -First 1);if($r.Count -eq 1 -and [int]$r[0].InterfaceIndex -eq [int]$a.ifIndex){$ready=$true;break}};Start-Sleep -Milliseconds 400}
        if(-not $ready){throw 'TUN routes did not become ready.'};Start-Sleep -Seconds 2
        $stage=$phase+':Probes'
        function Get-ProbeRouteState {
            $engine.Refresh();$adapterNow=Get-NetAdapter -Name $alias -IncludeHidden -ErrorAction SilentlyContinue
            $selected=@(Find-NetRoute -RemoteIPAddress '1.1.1.1' -ErrorAction SilentlyContinue | Where-Object {$_.PSObject.Properties.Name -contains 'NextHop'} | Select-Object -First 1)
            [pscustomobject]@{EngineAlive=(-not $engine.HasExited);AdapterPresent=($null -ne $adapterNow);AdapterUp=($null -ne $adapterNow -and [string]$adapterNow.Status -eq 'Up');TargetRoutesViaTun=($null -ne $adapterNow -and $selected.Count -eq 1 -and [int]$selected[0].InterfaceIndex -eq [int]$adapterNow.ifIndex);SelectedInterface=if($selected.Count){[int]$selected[0].InterfaceIndex}else{$null}}
        }
        foreach($route in @('direct','vpn','block')){
            if($phase -eq 'VpnEndpointUnavailable' -and $route -eq 'block'){continue}
            $engine.Refresh();if($engine.HasExited){throw 'Engine exited during the test.'}
            $before=Get-ProbeRouteState
            $client=Join-Path $clients ('snc-'+$route+'-test.exe');$w=[Diagnostics.Stopwatch]::StartNew();$lines=@(& $client -NoLogo -NoProfile -NonInteractive -EncodedCommand $encoded 2>&1);$value=$null
            if($LASTEXITCODE -eq 0){try{$value=($lines | Out-String) | ConvertFrom-Json -ErrorAction Stop}catch{$value=$null}}
            $after=Get-ProbeRouteState
            $tests += [pscustomobject]@{Route=$route;Parsed=($null -ne $value);TcpConnected=if($value){[bool]$value.Tcp.Connected}else{$false};HttpStatus=if($value){$value.Tcp.HttpStatus}else{$null};DnsResponse=if($value){[bool]$value.Udp.Received}else{$false};ValidDnsResponse=if($value){[bool]$value.Udp.ValidDnsResponse}else{$false};Before=$before;After=$after;Seconds=[Math]::Round($w.Elapsed.TotalSeconds,2)}
        }
        $engine.Refresh();$aliveBeforeStop=(-not $engine.HasExited);if($aliveBeforeStop){Stop-Process -Id $engine.Id -ErrorAction Stop;$null=$engine.WaitForExit(10000)}
        if(-not $errTask.IsCompleted){$null=$errTask.Wait(3000)};if(-not $outTask.IsCompleted){$null=$outTask.Wait(3000)}
        if($errTask.IsCompleted){$raw += $errTask.Result};if($outTask.IsCompleted){$raw += $outTask.Result}
        $dnsLines=@($raw -split "`r?`n" | Where-Object {$_ -match '(?i)dns'})
        $signals=[pscustomobject]@{
            DnsVpnTagMentions=([regex]::Matches($raw,'(?i)dns-vpn')).Count;DnsDirectTagMentions=([regex]::Matches($raw,'(?i)dns-direct')).Count
            VpnPathDnsRuleLines=@($dnsLines | Where-Object {$_ -match '(?i)snc-vpn-test' -and $_ -match '(?i)dns-vpn'}).Count
            DirectPathDnsRuleLines=@($dnsLines | Where-Object {$_ -match '(?i)snc-direct-test' -and $_ -match '(?i)dns-direct'}).Count
            VpnDoHOutboundLines=@($dnsLines | Where-Object {$_ -match '(?i)hysteria2\[vpn\]' -and $_ -match '1\.1\.1\.1:443'}).Count
            DnsErrors=@($dnsLines | Where-Object {$_ -match '(?i)\b(error|fatal)\b'}).Count
        }
        $raw=$null;$dnsLines=$null;$engine=$null;Remove-Item -LiteralPath $configPath -Force -ErrorAction Stop;$configPath=$null;Start-Sleep -Seconds 2
        $adapterGone=($null -eq (Get-NetAdapter -Name $alias -IncludeHidden -ErrorAction SilentlyContinue));if(-not $adapterGone){throw 'TUN remained after stopping engine.'}
        $rounds += [pscustomobject]@{Phase=$phase;Tests=$tests;EngineAliveBeforeStop=$aliveBeforeStop;Signals=$signals;AdapterGone=$adapterGone;Seconds=[Math]::Round($sw.Elapsed.TotalSeconds,2)}
    }
    $stage='Completed'
}catch{$failure=$stage;$failureLine=$_.InvocationInfo.ScriptLineNumber;$failureType=$_.Exception.GetType().Name;$failureMessage=$_.Exception.Message}finally{
    if($null -ne $engine){try{$engine.Refresh();if(-not $engine.HasExited){Stop-Process -Id $engine.Id -ErrorAction Stop;$null=$engine.WaitForExit(10000)};$engine.Refresh();if($engine.HasExited){$engineExitCode=$engine.ExitCode}}catch{$cleanup='Engine stop failed.'}}
    if($failureMessage -and $null -ne $outbound){foreach($sensitive in @($template.password,$template.obfs.password,$template.server,$template.tls.server_name,$outbound.server)){if(-not [string]::IsNullOrWhiteSpace([string]$sensitive)){$failureMessage=$failureMessage.Replace([string]$sensitive,'[redacted]')}}}
    if($failure -and $null -ne $errTask -and -not $errTask.IsCompleted){$null=$errTask.Wait(3000)}
    if($failure -and $null -ne $outTask -and -not $outTask.IsCompleted){$null=$outTask.Wait(3000)}
    if($failure -and $null -ne $errTask -and $errTask.IsCompleted){
        $redacted=[string]$errTask.Result;if($null -ne $outTask -and $outTask.IsCompleted){$redacted += "`n"+[string]$outTask.Result}
        foreach($sensitive in @($template.password,$template.obfs.password,$template.server,$template.tls.server_name,$outbound.server)){
            if(-not [string]::IsNullOrWhiteSpace([string]$sensitive)){$redacted=$redacted.Replace([string]$sensitive,'[redacted]')}
        }
        $fatal=@($redacted -split "`r?`n" | Where-Object {-not [string]::IsNullOrWhiteSpace($_)} | Select-Object -Last 1)
        if($fatal.Count){$startupError=[regex]::Replace([string]$fatal[0],"`e\[[0-9;]*m",'');if($startupError.Length -gt 600){$startupError=$startupError.Substring(0,600)}}
        $redacted=$null;$fatal=$null
    }
    if($null -ne $dummyPath -and (Test-Path -LiteralPath $dummyPath)){try{Remove-Item -LiteralPath $dummyPath -Force -ErrorAction Stop}catch{$cleanup='Dummy config removal failed.'}}
    if($null -ne $configPath -and (Test-Path -LiteralPath $configPath)){try{Remove-Item -LiteralPath $configPath -Force -ErrorAction Stop}catch{$cleanup='Temporary config removal failed.'}}
    Start-Sleep -Seconds 2;$remaining=Get-NetAdapter -Name $alias -IncludeHidden -ErrorAction SilentlyContinue
    $template=$null;$outbound=$null;$config=$null;$bytes=$null;$raw=$null
}
[pscustomobject]@{Status=if($failure -or $cleanup){'Error'}else{'Completed'};Phase='BuiltInDns';FailedStage=$failure;FailedLine=$failureLine;FailureType=$failureType;RedactedFailureMessage=$failureMessage;EngineExitCode=$engineExitCode;ConfigCheckExitCode=$check;DummyConfigCheckError=$safeCheckError;RedactedStartupError=$startupError;Rounds=$rounds;AfterStopAdapterPresent=($null -ne $remaining);CleanupError=$cleanup;RawLogsSaved=$false;TunDnsMode='disabled; explicit port 53 route action';Seconds=[Math]::Round($timer.Elapsed.TotalSeconds,2)}
