#requires -Version 5.1
<# Trace the observed startup bypass using only the prepared harmless test clients. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root='C:\ProgramData\SNC-Lab-7d9acfe97bf34e608a60948a556df0bd';$exe=Join-Path $root 'sing-box.exe';$profile=Join-Path $root 'hysteria-outbound.json';$probePath=Join-Path $root 'probe-network.ps1';$clients=Join-Path $root 'test-clients';$alias='SNC-Lab-TUN'
$vpn=Join-Path $clients 'snc-vpn-test.exe';$direct=Join-Path $clients 'snc-direct-test.exe';$block=Join-Path $clients 'snc-block-test.exe'
$engine=$null;$client=$null;$configPath=$null;$template=$null;$outbound=$null;$physicalIndex=$null;$rounds=@();$failure=$null;$cleanup=$null;$stage='Prerequisites';$timer=[Diagnostics.Stopwatch]::StartNew()
try{
    foreach($p in @($exe,$profile,$probePath,$vpn,$direct,$block)){if(-not (Test-Path -LiteralPath $p -PathType Leaf)){throw 'Missing prerequisite.'}}
    if($null -ne (Get-NetAdapter -Name $alias -IncludeHidden -ErrorAction SilentlyContinue)){throw 'Test adapter already present.'}
    $template=Get-Content -LiteralPath $profile -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
    if($template.type -ne 'hysteria2' -or $template.tag -ne 'vpn' -or -not $template.tls.enabled -or $template.tls.insecure){throw 'Unsupported profile.'}
    $ips=@([Net.Dns]::GetHostAddresses([string]$template.server) | Where-Object {$_.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork} | Select-Object -First 1);if($ips.Count -ne 1){throw 'Bootstrap failed.'};$template.server=$ips[0].ToString()
    $probe=[IO.File]::ReadAllText($probePath);$encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($probe))
    $physicalRoute=@(Find-NetRoute -RemoteIPAddress '1.1.1.1' -ErrorAction Stop | Where-Object {$_.PSObject.Properties.Name -contains 'NextHop'} | Select-Object -First 1)
    if($physicalRoute.Count -ne 1){throw 'Physical route unavailable.'};$physicalIndex=[int]$physicalRoute[0].InterfaceIndex
    for($n=1;$n -le 4;$n++){
        $stage='Round'+$n;$clock=[Diagnostics.Stopwatch]::StartNew();$tests=@();$raw='';$outbound=($template | ConvertTo-Json -Depth 8 | ConvertFrom-Json)
        $config=[ordered]@{log=[ordered]@{level='debug'};inbounds=@([ordered]@{type='tun';tag='tun-in';interface_name=$alias;address=@('172.19.0.1/30');mtu=1500;auto_route=$true;strict_route=$true;dns_mode='disabled';stack='mixed'});outbounds=@($outbound,[ordered]@{type='direct';tag='direct'});route=[ordered]@{auto_detect_interface=$true;rules=@([ordered]@{process_path=@($vpn);action='route';outbound='vpn'},[ordered]@{process_path=@($direct);action='route';outbound='direct'},[ordered]@{process_path=@($block);action='reject'},[ordered]@{action='reject'})}}
        $configPath=Join-Path $root ('trace-startup-'+[Guid]::NewGuid().ToString('N')+'.json');$bytes=[Text.UTF8Encoding]::new($false).GetBytes(($config | ConvertTo-Json -Depth 12));$stream=[IO.File]::Open($configPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
        try{$stream.Write($bytes,0,$bytes.Length)}finally{$stream.Dispose()}
        $psi=[Diagnostics.ProcessStartInfo]::new();$psi.FileName=$exe;$psi.Arguments='run -c "'+$configPath+'"';$psi.UseShellExecute=$false;$psi.CreateNoWindow=$true;$psi.RedirectStandardOutput=$true;$psi.RedirectStandardError=$true
        $engine=[Diagnostics.Process]::new();$engine.StartInfo=$psi;if(-not $engine.Start()){throw 'Engine start failed.'};$outTask=$engine.StandardOutput.ReadToEndAsync();$errTask=$engine.StandardError.ReadToEndAsync()
        $ready=$false
        while($clock.Elapsed.TotalSeconds -lt 30){$engine.Refresh();if($engine.HasExited){throw 'Engine exited during startup.'};$a=Get-NetAdapter -Name $alias -IncludeHidden -ErrorAction SilentlyContinue;if($a -and [string]$a.Status -eq 'Up'){$r=@(Find-NetRoute -RemoteIPAddress '1.1.1.1' -ErrorAction SilentlyContinue | Where-Object {$_.PSObject.Properties.Name -contains 'NextHop'} | Select-Object -First 1);if($r.Count -eq 1 -and [int]$r[0].InterfaceIndex -eq [int]$a.ifIndex){$ready=$true;break}};Start-Sleep -Milliseconds 300}
        if(-not $ready){throw 'TUN routes not ready.'};$tunIndex=[int]$a.ifIndex;$readyAt=[Math]::Round($clock.Elapsed.TotalSeconds,3);Start-Sleep -Seconds 2
        foreach($route in @('direct','block')){
            $testExe=Join-Path $clients ('snc-'+$route+'-test.exe');$testStart=$clock.Elapsed.TotalSeconds;$sampleCount=0;$nonTun=0;$dead=0;$changes=@();$last='';$lossDetails=$null
            $cpsi=[Diagnostics.ProcessStartInfo]::new();$cpsi.FileName=$testExe;$cpsi.Arguments='-NoLogo -NoProfile -NonInteractive -EncodedCommand '+$encoded;$cpsi.UseShellExecute=$false;$cpsi.CreateNoWindow=$true;$cpsi.RedirectStandardOutput=$true;$cpsi.RedirectStandardError=$true
            $client=[Diagnostics.Process]::new();$client.StartInfo=$cpsi;if(-not $client.Start()){throw 'Client start failed.'};$clientOut=$client.StandardOutput.ReadToEndAsync();$clientErr=$client.StandardError.ReadToEndAsync()
            do{
                $engine.Refresh();$a=Get-NetAdapter -Name $alias -IncludeHidden -ErrorAction SilentlyContinue
                $r=@(Find-NetRoute -RemoteIPAddress '1.1.1.1' -ErrorAction SilentlyContinue | Where-Object {$_.PSObject.Properties.Name -contains 'NextHop'} | Select-Object -First 1)
                $alive=(-not $engine.HasExited);$via=($null -ne $a -and $r.Count -eq 1 -and [int]$r[0].InterfaceIndex -eq [int]$a.ifIndex);$sampleCount++;if(-not $alive){$dead++};if(-not $via){$nonTun++}
                $key=([string]$alive)+'/'+([string]$via);if($key -ne $last){$changes += [pscustomobject]@{AtSeconds=[Math]::Round($clock.Elapsed.TotalSeconds,3);EngineAlive=$alive;TunPresent=($null -ne $a);TunStatus=if($a){[string]$a.Status}else{$null};RouteViaTun=$via;SelectedInterface=if($r.Count){[int]$r[0].InterfaceIndex}else{$null}};$last=$key}
                if(-not $via -and $null -eq $lossDetails){
                    $routes=@(Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object {$_.InterfaceIndex -in @($physicalIndex,$tunIndex)} | ForEach-Object {('{0} if={1} metric={2} state={3}' -f $_.DestinationPrefix,$_.InterfaceIndex,$_.RouteMetric,$_.State)})
                    $interfaces=@(Get-NetIPInterface -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object {$_.InterfaceIndex -in @($physicalIndex,$tunIndex)} | ForEach-Object {('if={0} metric={1} state={2}' -f $_.InterfaceIndex,$_.InterfaceMetric,$_.ConnectionState)})
                    $lossDetails=[pscustomobject]@{TunPresent=($null -ne $a);TunStatus=if($a){[string]$a.Status}else{$null};Routes=($routes -join '; ');Interfaces=($interfaces -join '; ')}
                }
                if($clock.Elapsed.TotalSeconds-$testStart -gt 25){$client.Kill();$null=$client.WaitForExit(5000);throw 'Client timeout.'}
                Start-Sleep -Milliseconds 200;$client.Refresh()
            }while(-not $client.HasExited)
            $null=$clientOut.Wait(3000);$value=$null;if($clientOut.IsCompleted){try{$value=$clientOut.Result | ConvertFrom-Json -ErrorAction Stop}catch{$value=$null}}
            $tests += [pscustomobject]@{Route=$route;Parsed=($null -ne $value);TcpConnected=if($value){[bool]$value.Tcp.Connected}else{$false};HttpStatus=if($value){$value.Tcp.HttpStatus}else{$null};DnsResponse=if($value){[bool]$value.Udp.ValidDnsResponse}else{$false};SampleCount=$sampleCount;SamplesOutsideTun=$nonTun;SamplesEngineDead=$dead;Changes=$changes;LossDetails=$lossDetails;Seconds=[Math]::Round($clock.Elapsed.TotalSeconds-$testStart,2)}
            $client=$null
        }
        $engine.Refresh();if(-not $engine.HasExited){Stop-Process -Id $engine.Id -ErrorAction Stop;$null=$engine.WaitForExit(10000)}
        if(-not $errTask.IsCompleted){$null=$errTask.Wait(3000)};if(-not $outTask.IsCompleted){$null=$outTask.Wait(3000)};if($errTask.IsCompleted){$raw += $errTask.Result};if($outTask.IsCompleted){$raw += $outTask.Result}
        $signal=[pscustomobject]@{DirectPathMentions=([regex]::Matches($raw,'(?i)snc-direct-test\.exe')).Count;BlockPathMentions=([regex]::Matches($raw,'(?i)snc-block-test\.exe')).Count;LogBytes=[Text.Encoding]::UTF8.GetByteCount($raw)}
        foreach($sensitive in @($template.password,$template.obfs.password,$template.server,$template.tls.server_name)) {if(-not [string]::IsNullOrWhiteSpace([string]$sensitive)){$raw=$raw.Replace([string]$sensitive,'[redacted]')}}
        $relevant=@($raw -split "`r?`n" | Where-Object {$_ -match '(?i)(interface|network|route|tun|warn|fatal|error)' -and $_ -notmatch '(?i)snc-(direct|block|vpn)-test'} | Select-Object -Last 12 | ForEach-Object {[regex]::Replace([string]$_,"`e\[[0-9;]*m",'')})
        $raw=$null
        $engine=$null;Remove-Item -LiteralPath $configPath -Force -ErrorAction Stop;$configPath=$null;Start-Sleep -Seconds 2
        $gone=($null -eq (Get-NetAdapter -Name $alias -IncludeHidden -ErrorAction SilentlyContinue));if(-not $gone){throw 'TUN did not disappear.'}
        $rounds += [pscustomobject]@{Round=$n;ReadyAtSeconds=$readyAt;Tests=$tests;LogSignals=$signal;RelevantRedactedLog=$relevant;AdapterGone=$gone;Seconds=[Math]::Round($clock.Elapsed.TotalSeconds,2)}
        $blockResult=@($tests | Where-Object {$_.Route -eq 'block'})[0];$directResult=@($tests | Where-Object {$_.Route -eq 'direct'})[0];if($blockResult.HttpStatus -ne $null -or $blockResult.DnsResponse -or $blockResult.SamplesOutsideTun -gt 0 -or $directResult.SamplesOutsideTun -gt 0){break}
    }
    $stage='Completed'
}catch{$failure=$stage}finally{
    if($null -ne $client){try{$client.Refresh();if(-not $client.HasExited){$client.Kill();$null=$client.WaitForExit(5000)}}catch{$cleanup='Client stop failed.'}}
    if($null -ne $engine){try{$engine.Refresh();if(-not $engine.HasExited){Stop-Process -Id $engine.Id -ErrorAction Stop;$null=$engine.WaitForExit(10000)}}catch{$cleanup='Engine stop failed.'}}
    if($null -ne $configPath -and (Test-Path -LiteralPath $configPath)){try{Remove-Item -LiteralPath $configPath -Force -ErrorAction Stop}catch{$cleanup='Temporary config removal failed.'}}
    Start-Sleep -Seconds 2;$adapter=Get-NetAdapter -Name $alias -IncludeHidden -ErrorAction SilentlyContinue;$template=$null;$outbound=$null;$config=$null;$bytes=$null;$raw=$null
}
[pscustomobject]@{Status=if($failure -or $cleanup){'Error'}else{'Completed'};Phase='TraceTunRouteLoss';FailedStage=$failure;PhysicalInterfaceIndex=$physicalIndex;Rounds=$rounds;AfterStopAdapterPresent=($null -ne $adapter);CleanupError=$cleanup;RawLogsSaved=$false;Seconds=[Math]::Round($timer.Elapsed.TotalSeconds,2)}
