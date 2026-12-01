#requires -Version 5.1
<# Reproduce the startup condition with non-sensitive test traffic only. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root='C:\ProgramData\SNC-Lab-7d9acfe97bf34e608a60948a556df0bd';$exe=Join-Path $root 'sing-box.exe';$profile=Join-Path $root 'hysteria-outbound.json';$probePath=Join-Path $root 'probe-external-observer-v2.ps1';$clients=Join-Path $root 'test-clients';$alias='SNC-Lab-TUN'
$vpn=Join-Path $clients 'snc-vpn-test.exe';$direct=Join-Path $clients 'snc-direct-test.exe';$block=Join-Path $clients 'snc-block-test.exe'
$configPath=Join-Path $root ('readiness-'+[Guid]::NewGuid().ToString('N')+'.json');$created=$false;$engine=$null;$client=$null;$failed=$null;$cleanup=$null;$rounds=@();$stage='Prerequisites';$timer=[Diagnostics.Stopwatch]::StartNew()
try{
    foreach($p in @($exe,$profile,$probePath,$vpn,$direct,$block)){if(-not (Test-Path -LiteralPath $p -PathType Leaf)){throw 'Missing prerequisite.'}}
    if($null -ne (Get-NetAdapter -Name $alias -IncludeHidden -ErrorAction SilentlyContinue)){throw 'Test adapter already present.'}
    $outbound=Get-Content -LiteralPath $profile -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
    if($outbound.type -ne 'hysteria2' -or $outbound.tag -ne 'vpn' -or -not $outbound.tls.enabled -or $outbound.tls.insecure){throw 'Unsupported profile.'}
    $ips=@([Net.Dns]::GetHostAddresses([string]$outbound.server) | Where-Object {$_.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork} | Select-Object -First 1);if($ips.Count -ne 1){throw 'DNS bootstrap failed.'};$outbound.server=$ips[0].ToString()
    $config=[ordered]@{log=[ordered]@{disabled=$true};inbounds=@([ordered]@{type='tun';tag='tun-in';interface_name=$alias;address=@('172.19.0.1/30');mtu=1500;auto_route=$true;strict_route=$true;dns_mode='disabled';stack='mixed'});outbounds=@($outbound,[ordered]@{type='direct';tag='direct'});route=[ordered]@{auto_detect_interface=$true;rules=@([ordered]@{process_path=@($vpn);action='route';outbound='vpn'},[ordered]@{process_path=@($direct);action='route';outbound='direct'},[ordered]@{process_path=@($block);action='reject'},[ordered]@{action='reject'})}}
    $bytes=[Text.UTF8Encoding]::new($false).GetBytes(($config | ConvertTo-Json -Depth 12));$file=[IO.File]::Open($configPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read);$created=$true
    try{$file.Write($bytes,0,$bytes.Length)}finally{$file.Dispose()}
    try{$discard=@(& $exe check -c $configPath 2>&1);$check=$LASTEXITCODE}catch{$check=-1};if($check -ne 0){throw 'Config rejected.'}
    $probe=[IO.File]::ReadAllText($probePath);$encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($probe))
    $tcp=[regex]::Match($probe,"BeginConnect\(\[Net\.IPAddress\]::Parse\('([^']+)'\)");$udp=[regex]::Match($probe,"Connect\(\[Net\.IPAddress\]::Parse\('([^']+)'\),19302")
    if(-not $tcp.Success -or -not $udp.Success){throw 'Observer addresses unavailable.'};$destinations=@($tcp.Groups[1].Value,$udp.Groups[1].Value)
    foreach($number in 1..2){
        $stage='Round'+$number;$sw=[Diagnostics.Stopwatch]::StartNew();$samples=@();$ready=$false
        $engine=Start-Process -FilePath $exe -ArgumentList @('run','-c',$configPath) -WindowStyle Hidden -PassThru -ErrorAction Stop
        while($sw.Elapsed.TotalSeconds -lt 30){$engine.Refresh();if($engine.HasExited){throw 'Engine exited before adapter.'};$adapter=Get-NetAdapter -Name $alias -IncludeHidden -ErrorAction SilentlyContinue;if($null -ne $adapter -and [string]$adapter.Status -eq 'Up'){$ready=$true;break};Start-Sleep -Milliseconds 100}
        if(-not $ready){throw 'TUN adapter not ready.'};$adapterUpAt=[Math]::Round($sw.Elapsed.TotalSeconds,3);$tunIndex=[int]$adapter.ifIndex
        $psi=[Diagnostics.ProcessStartInfo]::new();$psi.FileName=$block;$psi.Arguments='-NoLogo -NoProfile -NonInteractive -EncodedCommand '+$encoded;$psi.UseShellExecute=$false;$psi.CreateNoWindow=$true;$psi.RedirectStandardOutput=$true;$psi.RedirectStandardError=$true
        $client=[Diagnostics.Process]::new();$client.StartInfo=$psi;if(-not $client.Start()){throw 'Client did not start.'};$outputTask=$client.StandardOutput.ReadToEndAsync();$errorTask=$client.StandardError.ReadToEndAsync();$clientStartAt=[Math]::Round($sw.Elapsed.TotalSeconds,3)
        while(-not $client.HasExited -and $sw.Elapsed.TotalSeconds -lt 30){
            $engine.Refresh();$observed=@(foreach($destination in $destinations){try{$r=@(Find-NetRoute -RemoteIPAddress $destination -ErrorAction Stop | Where-Object {$_.PSObject.Properties.Name -contains 'NextHop'} | Select-Object -First 1);($r.Count -eq 1 -and [int]$r[0].InterfaceIndex -eq $tunIndex)}catch{$false}})
            $samples += [pscustomobject]@{AtSeconds=[Math]::Round($sw.Elapsed.TotalSeconds,3);EngineAlive=(-not $engine.HasExited);TcpRouteIsTun=[bool]$observed[0];UdpRouteIsTun=[bool]$observed[1]}
            Start-Sleep -Milliseconds 250;$client.Refresh()
        }
        $client.Refresh();if(-not $client.HasExited){$client.Kill();$null=$client.WaitForExit(5000);throw 'Client timeout.'}
        $value=$null;try{$value=$outputTask.Result | ConvertFrom-Json -ErrorAction Stop}catch{$value=$null}
        $engine.Refresh();$rounds += [pscustomobject]@{Round=$number;AdapterUpAtSeconds=$adapterUpAt;ClientStartAtSeconds=$clientStartAt;EngineAliveAfterProbe=(-not $engine.HasExited);ProbeParsed=($null -ne $value);TcpSuccess=if($value){[bool]$value.Tcp.Success}else{$false};UdpSuccess=if($value){[bool]$value.Udp.Success}else{$false};RouteSamples=$samples}
        if(-not $engine.HasExited){Stop-Process -Id $engine.Id -ErrorAction Stop;$null=$engine.WaitForExit(10000)};$engine=$null;$client=$null;Start-Sleep -Seconds 2
        if($null -ne (Get-NetAdapter -Name $alias -IncludeHidden -ErrorAction SilentlyContinue)){throw 'TUN persisted after engine stop.'}
    }
    $stage='Completed'
}catch{$failed=$stage}finally{
    if($null -ne $client){try{$client.Refresh();if(-not $client.HasExited){$client.Kill();$null=$client.WaitForExit(5000)}}catch{$cleanup='Test client stop failed.'}}
    if($null -ne $engine){try{$engine.Refresh();if(-not $engine.HasExited){Stop-Process -Id $engine.Id -ErrorAction Stop;$null=$engine.WaitForExit(10000)}}catch{$cleanup='Engine stop failed.'}}
    if($created){try{Remove-Item -LiteralPath $configPath -Force -ErrorAction Stop}catch{$cleanup='Temporary config removal failed.'}}
    Start-Sleep -Seconds 2;$adapter=Get-NetAdapter -Name $alias -IncludeHidden -ErrorAction SilentlyContinue
    $outbound=$null;$config=$null;$bytes=$null
}
[pscustomobject]@{Status=if($failed -or $cleanup){'Error'}else{'Completed'};Phase='StartupReadiness';FailedStage=$failed;Rounds=$rounds;AfterStopAdapterPresent=($null -ne $adapter);CleanupError=$cleanup;Seconds=[Math]::Round($timer.Elapsed.TotalSeconds,2)}
