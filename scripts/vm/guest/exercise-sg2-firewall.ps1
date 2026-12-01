#requires -Version 5.1
<# Early SG2 candidate: per-program guest Firewall block bound to the selected physical interface. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root='C:\ProgramData\SNC-Lab-7d9acfe97bf34e608a60948a556df0bd'
$exe=Join-Path $root 'sing-box.exe';$profilePath=Join-Path $root 'hysteria-outbound.json';$probePath=Join-Path $root 'probe-external-observer-v2.ps1';$clientDir=Join-Path $root 'test-clients'
$alias='SNC-Lab-TUN';$ruleName='SNC-SG2-'+[Guid]::NewGuid().ToString('N');$configPath=Join-Path $root ('sg2-'+[Guid]::NewGuid().ToString('N')+'.json')
$vpn=Join-Path $clientDir 'snc-vpn-test.exe';$direct=Join-Path $clientDir 'snc-direct-test.exe';$block=Join-Path $clientDir 'snc-block-test.exe'
$stage='Prerequisites';$failed=$null;$cleanupError=$null;$process=$null;$ruleMayExist=$false;$configCreated=$false;$ruleRemoved=$false;$adapterAfter=$null;$firewallInfo=$null;$tests=@();$tunReady=$false
$timer=[Diagnostics.Stopwatch]::StartNew()
try{
    foreach($path in @($exe,$profilePath,$probePath,$vpn,$direct,$block)){if(-not (Test-Path -LiteralPath $path -PathType Leaf)){throw 'Missing prerequisite.'}}
    if($null -ne (Get-NetAdapter -Name $alias -IncludeHidden -ErrorAction SilentlyContinue)){throw 'Test adapter already present.'}
    if($null -ne (Get-NetFirewallRule -Name $ruleName -PolicyStore PersistentStore -ErrorAction SilentlyContinue)){throw 'Unexpected pre-existing rule.'}
    $probe=[IO.File]::ReadAllText($probePath);$encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($probe))
    $tcpMatch=[regex]::Match($probe,"BeginConnect\(\[Net\.IPAddress\]::Parse\('([^']+)'\)")
    $udpMatch=[regex]::Match($probe,"Connect\(\[Net\.IPAddress\]::Parse\('([^']+)'\),19302")
    if(-not $tcpMatch.Success -or -not $udpMatch.Success){throw 'Observer addresses unavailable.'}
    $destinations=@($tcpMatch.Groups[1].Value,$udpMatch.Groups[1].Value)
    $selected=@(foreach($dest in $destinations){@(Find-NetRoute -RemoteIPAddress $dest -ErrorAction Stop | Where-Object {$_.PSObject.Properties.Name -contains 'NextHop'} | Select-Object -First 1)})
    if($selected.Count -ne 2 -or [int]$selected[0].InterfaceIndex -ne [int]$selected[1].InterfaceIndex){throw 'Observers do not use the same physical interface.'}
    $physical=Get-NetAdapter -InterfaceIndex ([int]$selected[0].InterfaceIndex) -ErrorAction Stop
    if([string]$physical.Status -ne 'Up' -or $physical.Name -eq $alias){throw 'Physical interface was not verified.'}
    $profiles=@(Get-NetFirewallProfile | ForEach-Object {[pscustomobject]@{Name=[string]$_.Name;Enabled=([string]$_.Enabled -eq 'True')}})
    $networkProfiles=@(Get-NetConnectionProfile -InterfaceIndex $physical.ifIndex -ErrorAction SilentlyContinue | ForEach-Object {[pscustomobject]@{Name=[string]$_.Name;NetworkCategory=[string]$_.NetworkCategory}})
    function Invoke-Test([string]$Phase,[string]$Route){
        $client=Join-Path $clientDir ('snc-'+$Route+'-test.exe');$sw=[Diagnostics.Stopwatch]::StartNew()
        $lines=@(& $client -NoLogo -NoProfile -NonInteractive -EncodedCommand $encoded 2>&1);$value=$null
        if($LASTEXITCODE -eq 0){try{$value=($lines | Out-String) | ConvertFrom-Json -ErrorAction Stop}catch{$value=$null}}
        [pscustomobject]@{Phase=$Phase;Route=$Route;ProbeParsed=($null -ne $value);TcpSuccess=if($value){[bool]$value.Tcp.Success}else{$false};TcpIpHash=if($value){$value.Tcp.IpHash}else{$null};UdpSuccess=if($value){[bool]$value.Udp.Success}else{$false};UdpIpHash=if($value){$value.Udp.IpHash}else{$null};Seconds=[Math]::Round($sw.Elapsed.TotalSeconds,2)}
    }
    $stage='Baseline'
    $tests+=Invoke-Test 'BeforeFirewall' 'vpn';$tests+=Invoke-Test 'BeforeFirewall' 'direct'
    $stage='CreateFirewallRule'
    $ruleMayExist=$true
    $null=New-NetFirewallRule -PolicyStore PersistentStore -Name $ruleName -DisplayName $ruleName -Direction Outbound -Action Block -Program $vpn -InterfaceAlias $physical.Name -Profile Any -Enabled True -ErrorAction Stop
    $rule=Get-NetFirewallRule -PolicyStore PersistentStore -Name $ruleName -ErrorAction Stop
    $app=$rule | Get-NetFirewallApplicationFilter -ErrorAction Stop;$interface=$rule | Get-NetFirewallInterfaceFilter -ErrorAction Stop
    if([string]$rule.Action -ne 'Block' -or [string]$rule.Direction -ne 'Outbound' -or [string]$app.Program -ne $vpn -or [string]$interface.InterfaceAlias -ne $physical.Name){throw 'Created firewall rule did not match its intended scope.'}
    $active=Get-NetFirewallRule -PolicyStore ActiveStore -Name $ruleName -ErrorAction SilentlyContinue
    $firewallInfo=[pscustomobject]@{RuleName=$ruleName;Action=[string]$rule.Action;Direction=[string]$rule.Direction;ProgramMatched=([string]$app.Program -eq $vpn);InterfaceMatched=([string]$interface.InterfaceAlias -eq $physical.Name);PhysicalInterface=$physical.Name;PhysicalIfIndex=[int]$physical.ifIndex;PresentInActiveStore=($null -ne $active);Profiles=$profiles;NetworkProfiles=$networkProfiles}
    $stage='FirewallWithoutTun'
    $tests+=Invoke-Test 'FirewallNoTun' 'vpn';$tests+=Invoke-Test 'FirewallNoTun' 'direct'
    $stage='ProfileAndBootstrap'
    $outbound=Get-Content -LiteralPath $profilePath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
    if($outbound.type -ne 'hysteria2' -or $outbound.tag -ne 'vpn' -or -not $outbound.tls.enabled -or $outbound.tls.insecure){throw 'Unsupported profile.'}
    $ips=@([Net.Dns]::GetHostAddresses([string]$outbound.server) | Where-Object {$_.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork} | Select-Object -First 1)
    if($ips.Count -ne 1){throw 'Bootstrap failed.'};$outbound.server=$ips[0].ToString()
    $config=[ordered]@{log=[ordered]@{disabled=$true};inbounds=@([ordered]@{type='tun';tag='tun-in';interface_name=$alias;address=@('172.19.0.1/30');mtu=1500;auto_route=$true;strict_route=$true;dns_mode='disabled';stack='mixed'});outbounds=@($outbound,[ordered]@{type='direct';tag='direct'});route=[ordered]@{auto_detect_interface=$true;rules=@([ordered]@{process_path=@($vpn);action='route';outbound='vpn'},[ordered]@{process_path=@($direct);action='route';outbound='direct'},[ordered]@{process_path=@($block);action='reject'},[ordered]@{action='reject'})}}
    $stage='StartTun'
    $bytes=[Text.UTF8Encoding]::new($false).GetBytes(($config | ConvertTo-Json -Depth 12));$stream=[IO.File]::Open($configPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read);$configCreated=$true
    try{$stream.Write($bytes,0,$bytes.Length)}finally{$stream.Dispose()}
    try{$discard=@(& $exe check -c $configPath 2>&1);$check=$LASTEXITCODE}catch{$check=-1};if($check -ne 0){throw 'Config rejected.'}
    $process=Start-Process -FilePath $exe -ArgumentList @('run','-c',$configPath) -WindowStyle Hidden -PassThru -ErrorAction Stop
    $wait=[Diagnostics.Stopwatch]::StartNew();$tun=$null
    while($wait.Elapsed.TotalSeconds -lt 30){
        $process.Refresh();if($process.HasExited){throw 'Engine exited before route readiness.'}
        $tun=Get-NetAdapter -Name $alias -IncludeHidden -ErrorAction SilentlyContinue
        if($null -ne $tun -and [string]$tun.Status -eq 'Up'){
            $readyCount=0;foreach($dest in $destinations){$r=@(Find-NetRoute -RemoteIPAddress $dest -ErrorAction SilentlyContinue | Where-Object {$_.PSObject.Properties.Name -contains 'NextHop'} | Select-Object -First 1);if($r.Count -eq 1 -and [int]$r[0].InterfaceIndex -eq [int]$tun.ifIndex){$readyCount++}}
            if($readyCount -eq 2){$tunReady=$true;break}
        }
        Start-Sleep -Milliseconds 500
    }
    if(-not $tunReady){throw 'TUN routes did not become ready.'}
    Start-Sleep -Seconds 2
    $stage='FirewallWithTun'
    $tests+=Invoke-Test 'FirewallTun' 'vpn';$tests+=Invoke-Test 'FirewallTun' 'direct'
    $process.Refresh();if($process.HasExited){throw 'Engine exited during active tests.'}
    $stage='SimulateEngineStop'
    Stop-Process -Id $process.Id -ErrorAction Stop;$null=$process.WaitForExit(10000);Start-Sleep -Seconds 2
    $tests+=Invoke-Test 'FirewallAfterStop' 'vpn';$tests+=Invoke-Test 'FirewallAfterStop' 'direct'
    $stage='Completed'
}catch{$failed=$stage}finally{
    if($null -ne $process){try{$process.Refresh();if(-not $process.HasExited){Stop-Process -Id $process.Id -ErrorAction Stop;$null=$process.WaitForExit(10000)}}catch{$cleanupError='Engine stop failed.'}}
    if($ruleMayExist){
        try{
            $owned=Get-NetFirewallRule -PolicyStore PersistentStore -Name $ruleName -ErrorAction SilentlyContinue
            if($null -ne $owned){$ownedApp=$owned | Get-NetFirewallApplicationFilter -ErrorAction Stop;if([string]$ownedApp.Program -ne $vpn){throw 'Rule identity mismatch.'};$owned | Remove-NetFirewallRule -ErrorAction Stop}
            $left=Get-NetFirewallRule -PolicyStore PersistentStore -Name $ruleName -ErrorAction SilentlyContinue
            $activeLeft=Get-NetFirewallRule -PolicyStore ActiveStore -Name $ruleName -ErrorAction SilentlyContinue
            $ruleRemoved=($null -eq $left -and $null -eq $activeLeft)
            if(-not $ruleRemoved){throw 'Rule remains.'}
        }catch{$cleanupError='Could not verify removal of the test firewall rule.'}
    }
    if($configCreated){try{Remove-Item -LiteralPath $configPath -Force -ErrorAction Stop}catch{$cleanupError='Could not remove temporary config.'}}
    Start-Sleep -Seconds 2;$adapterAfter=Get-NetAdapter -Name $alias -IncludeHidden -ErrorAction SilentlyContinue
    $outbound=$null;$config=$null;$bytes=$null
}
if($ruleRemoved -and $null -eq $adapterAfter){try{$tests+=Invoke-Test 'AfterFirewallRemoval' 'vpn'}catch{}}
[pscustomobject]@{Status=if($failed -or $cleanupError){'Error'}else{'Completed'};Phase='SG2FirewallCandidate';FailedStage=$failed;Firewall=$firewallInfo;TunRoutesReady=$tunReady;Tests=$tests;RuleRemovalVerified=$ruleRemoved;AfterStopAdapterPresent=($null -ne $adapterAfter);CleanupError=$cleanupError;Seconds=[Math]::Round($timer.Elapsed.TotalSeconds,2);IndependentPacketCapture=$false;BootCoverageTested=$false}
