#requires -Version 5.1
<# Repeat the Hysteria test with runtime route and engine checks; logs remain in memory. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root='C:\ProgramData\SNC-Lab-7d9acfe97bf34e608a60948a556df0bd'
$exe=Join-Path $root 'sing-box.exe'
$profilePath=Join-Path $root 'hysteria-outbound.json'
$probePath=Join-Path $root 'probe-external-observer-v2.ps1'
$clientDir=Join-Path $root 'test-clients'
$alias='SNC-Lab-TUN'
$configPath=Join-Path $root ('hysteria-diag-'+[Guid]::NewGuid().ToString('N')+'.json')
$process=$null;$stdoutTask=$null;$stderrTask=$null;$created=$false;$errorStage=$null;$cleanupError=$null
$engineExit=$null;$adapterAtEnd=$null;$routeEvents=@();$results=@();$logSignals=$null;$stage='Prerequisites'
$timer=[Diagnostics.Stopwatch]::StartNew()
try {
    foreach($path in @($exe,$profilePath,$probePath)){if(-not (Test-Path -LiteralPath $path -PathType Leaf)){throw 'Missing prerequisite.'}}
    if($null -ne (Get-NetAdapter -Name $alias -IncludeHidden -ErrorAction SilentlyContinue)){throw 'Test adapter name is already in use.'}
    $stage='ProfileAndBootstrap'
    $outbound=Get-Content -LiteralPath $profilePath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
    if($outbound.type -ne 'hysteria2' -or $outbound.tag -ne 'vpn' -or -not $outbound.tls.enabled -or $outbound.tls.insecure){throw 'Unsupported profile.'}
    $ip=@([Net.Dns]::GetHostAddresses([string]$outbound.server) | Where-Object {$_.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork} | Select-Object -First 1)
    if($ip.Count -ne 1){throw 'Bootstrap failed.'};$outbound.server=$ip[0].ToString()
    $vpn=Join-Path $clientDir 'snc-vpn-test.exe';$direct=Join-Path $clientDir 'snc-direct-test.exe';$block=Join-Path $clientDir 'snc-block-test.exe'
    $config=[ordered]@{
        log=[ordered]@{level='debug'}
        inbounds=@([ordered]@{type='tun';tag='tun-in';interface_name=$alias;address=@('172.19.0.1/30');mtu=1500;auto_route=$true;strict_route=$true;dns_mode='disabled';stack='mixed'})
        outbounds=@($outbound,[ordered]@{type='direct';tag='direct'})
        route=[ordered]@{auto_detect_interface=$true;rules=@(
            [ordered]@{process_path=@($vpn);action='route';outbound='vpn'},
            [ordered]@{process_path=@($direct);action='route';outbound='direct'},
            [ordered]@{process_path=@($block);action='reject'},
            [ordered]@{action='reject'}
        )}
    }
    $stage='ConfigWriteAndCheck'
    $bytes=[Text.UTF8Encoding]::new($false).GetBytes(($config | ConvertTo-Json -Depth 12))
    $file=[IO.File]::Open($configPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read);$created=$true
    try{$file.Write($bytes,0,$bytes.Length)}finally{$file.Dispose()}
    try{$discard=@(& $exe check -c $configPath 2>&1);$check=$LASTEXITCODE}catch{$check=-1}
    if($check -ne 0){throw 'Config rejected.'}
    $stage='StartTun'
    $psi=[Diagnostics.ProcessStartInfo]::new();$psi.FileName=$exe;$psi.Arguments='run -c "'+$configPath+'"';$psi.UseShellExecute=$false;$psi.CreateNoWindow=$true;$psi.RedirectStandardOutput=$true;$psi.RedirectStandardError=$true
    $process=[Diagnostics.Process]::new();$process.StartInfo=$psi
    if(-not $process.Start()){throw 'Engine failed to start.'}
    $stdoutTask=$process.StandardOutput.ReadToEndAsync();$stderrTask=$process.StandardError.ReadToEndAsync()
    $deadline=[Diagnostics.Stopwatch]::StartNew();$adapter=$null
    while($deadline.Elapsed.TotalSeconds -lt 30){
        $process.Refresh();if($process.HasExited){throw 'Engine exited before TUN ready.'}
        $adapter=Get-NetAdapter -Name $alias -IncludeHidden -ErrorAction SilentlyContinue
        if($null -ne $adapter -and [string]$adapter.Status -eq 'Up'){break}
        Start-Sleep -Milliseconds 500
    }
    if($null -eq $adapter -or [string]$adapter.Status -ne 'Up'){throw 'TUN did not become ready.'}
    $tunIndex=[int]$adapter.ifIndex
    $stage='RouteReadiness'
    $probe=[IO.File]::ReadAllText($probePath)
    $encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($probe))
    $tcpMatch=[regex]::Match($probe,"BeginConnect\(\[Net\.IPAddress\]::Parse\('([^']+)'\)")
    $udpMatch=[regex]::Match($probe,"Connect\(\[Net\.IPAddress\]::Parse\('([^']+)'\),19302")
    if(-not $tcpMatch.Success -or -not $udpMatch.Success){throw 'Observer IPs were not found in the probe.'}
    $destinations=@([pscustomobject]@{Name='TCP';Address=$tcpMatch.Groups[1].Value},[pscustomobject]@{Name='UDP';Address=$udpMatch.Groups[1].Value})
    function Get-State([string]$Label){
        $process.Refresh();$present=Get-NetAdapter -Name $alias -IncludeHidden -ErrorAction SilentlyContinue
        $routes=@(foreach($destination in $destinations){
            try{$found=@(Find-NetRoute -RemoteIPAddress $destination.Address -ErrorAction Stop | Where-Object {$_.PSObject.Properties.Name -contains 'NextHop'} | Select-Object -First 1);[pscustomobject]@{Observer=$destination.Name;SelectedInterface=if($found.Count){[int]$found[0].InterfaceIndex}else{$null};SelectsTun=($found.Count -gt 0 -and [int]$found[0].InterfaceIndex -eq $tunIndex)}}catch{[pscustomobject]@{Observer=$destination.Name;SelectedInterface=$null;SelectsTun=$false}}
        })
        [pscustomobject]@{Label=$Label;EngineAlive=(-not $process.HasExited);TunPresent=($null -ne $present);TunStatus=if($present){[string]$present.Status}else{$null};Routes=$routes}
    }
    Start-Sleep -Seconds 3
    $routeEvents+=Get-State 'AfterStartup'
    $stage='Probes'
    foreach($route in @('block','direct','vpn')){
        $before=Get-State ('Before-'+$route);$routeEvents+=$before
        if(-not $before.EngineAlive){break}
        $client=Join-Path $clientDir ('snc-'+$route+'-test.exe')
        $sw=[Diagnostics.Stopwatch]::StartNew();$lines=@(& $client -NoLogo -NoProfile -NonInteractive -EncodedCommand $encoded 2>&1)
        $value=$null;if($LASTEXITCODE -eq 0){try{$value=($lines | Out-String) | ConvertFrom-Json -ErrorAction Stop}catch{$value=$null}}
        $after=Get-State ('After-'+$route);$routeEvents+=$after
        $results += [pscustomobject]@{Route=$route;ProbeParsed=($null -ne $value);TcpSuccess=if($value){[bool]$value.Tcp.Success}else{$false};TcpIpHash=if($value){$value.Tcp.IpHash}else{$null};UdpSuccess=if($value){[bool]$value.Udp.Success}else{$false};UdpIpHash=if($value){$value.Udp.IpHash}else{$null};Seconds=[Math]::Round($sw.Elapsed.TotalSeconds,2)}
    }
    $stage='Completed'
}catch{$errorStage=$stage}finally{
    if($null -ne $process){
        try{$process.Refresh();if(-not $process.HasExited){Stop-Process -Id $process.Id -ErrorAction Stop;$null=$process.WaitForExit(10000)};$process.Refresh();if($process.HasExited){$engineExit=$process.ExitCode}}catch{$cleanupError='Engine stop failed.'}
    }
    $raw='';if($null -ne $stderrTask -and $stderrTask.IsCompleted){$raw += $stderrTask.Result};if($null -ne $stdoutTask -and $stdoutTask.IsCompleted){$raw += $stdoutTask.Result}
    $logSignals=[pscustomobject]@{
        ByteCount=[Text.Encoding]::UTF8.GetByteCount($raw);ErrorLines=([regex]::Matches($raw,'(?im)^.*\b(error|fatal|panic)\b.*$')).Count
        VpnProcessMentions=([regex]::Matches($raw,'(?i)snc-vpn-test\.exe')).Count;DirectProcessMentions=([regex]::Matches($raw,'(?i)snc-direct-test\.exe')).Count;BlockProcessMentions=([regex]::Matches($raw,'(?i)snc-block-test\.exe')).Count
        HasAuthError=($raw -match '(?i)auth(entication|orization).*(fail|error|invalid|denied)');HasTlsError=($raw -match '(?i)(certificate|tls|x509).*(fail|error|invalid|unknown)');HasTimeout=($raw -match '(?i)(deadline exceeded|timed? ?out|timeout)');HasPermissionError=($raw -match '(?i)(access denied|permission denied|access is denied)')
    }
    $raw=$null;Start-Sleep -Seconds 2
    $adapterAtEnd=Get-NetAdapter -Name $alias -IncludeHidden -ErrorAction SilentlyContinue
    if($created){try{Remove-Item -LiteralPath $configPath -Force -ErrorAction Stop}catch{$cleanupError='Could not remove temporary config.'}}
    $config=$null;$outbound=$null;$bytes=$null
}
[pscustomobject]@{Status=if($errorStage -or $cleanupError){'Error'}else{'Completed'};Phase='HysteriaRoutingDiagnostic';FailedStage=$errorStage;Results=$results;RouteEvents=$routeEvents;LogSignals=$logSignals;EngineExitCode=$engineExit;AfterStopAdapterPresent=($null -ne $adapterAtEnd);CleanupError=$cleanupError;RawLogsSaved=$false;Seconds=[Math]::Round($timer.Elapsed.TotalSeconds,2)}
