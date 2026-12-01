#requires -Version 5.1
<# Guest-only: real sing-box TUN and verifier with an in-memory-only outbound. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$labRoot='C:\ProgramData\SNC-Lab-7d9acfe97bf34e608a60948a556df0bd\test-clients'
$binary='C:\ProgramData\SNC-Isolation-Lab-ddfa9ff5706241d988fe46c0ac1eb0b6\sg2-live-probe.exe'
$binaryHash='E751A320C287FEAF8E6860A53D437BD6B5B7632EE851FC0C98301AB84EE95A09'
$clientHash='3247BCFD60F6DD25F34CB74B5889AB10EF1B3EC72B4D4B3D95B5B25B534560B8'
$providerName='Microsoft-Windows-Kernel-Network'
$logman=Join-Path $env:SystemRoot 'System32\logman.exe'
$item=Get-Item -LiteralPath $binary -Force -ErrorAction Stop
if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or (Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash -ne $binaryHash){throw 'The guest SG2 test binary was not verified.'}
foreach($label in @('vpn','direct','block')){
    $path=Join-Path $labRoot ('snc-'+$label+'-test.exe');$item=Get-Item -LiteralPath $path -Force -ErrorAction Stop
    if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $clientHash -or (Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop).Status -ne 'Valid'){throw 'A signed test client was not verified.'}
}
$provider=Get-WinEvent -ListProvider $providerName -ErrorAction Stop
if($provider.Id -ne [Guid]'7dd42a49-5329-4832-8dfd-43d979153a88'){throw 'The expected guest ETW provider is unavailable.'}
if([string](Get-Service -Name 'sing-box-daemon' -ErrorAction Stop).Status -ne 'Running'){throw 'The original sing-box service is not running.'}
if($null -ne (Get-NetAdapter -Name 'SNC-SG2-TUN' -IncludeHidden -ErrorAction SilentlyContinue)){throw 'The SG2 test TUN name is already in use.'}

function Invoke-TraceUtility([string]$Arguments,[int]$TimeoutMs=10000){
    $info=[Diagnostics.ProcessStartInfo]::new();$info.FileName=$logman;$info.Arguments=$Arguments;$info.UseShellExecute=$false;$info.CreateNoWindow=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
    $process=[Diagnostics.Process]::Start($info)
    if(-not $process.WaitForExit($TimeoutMs)){try{$process.Kill();[void]$process.WaitForExit(3000)}catch{};return [pscustomobject]@{Finished=$false;Code=$null;Stdout=''}}
    $stdout=$process.StandardOutput.ReadToEnd();$null=$process.StandardError.ReadToEnd()
    [pscustomobject]@{Finished=$true;Code=$process.ExitCode;Stdout=$stdout}
}
function Test-SessionListed([string]$Name){
    $result=Invoke-TraceUtility 'query -ets'
    if(-not $result.Finished -or $result.Code -ne 0){throw 'ETW session inventory failed.'}
    return [regex]::IsMatch($result.Stdout,'(?im)^\s*'+[regex]::Escape($Name)+'(?:\s|$)')
}
function Start-TestEngine([string]$Session){
    if($Session -notmatch '^SNC-ETW-Lab-[a-f0-9]{32}$'){throw 'Invalid ETW session.'}
    $info=[Diagnostics.ProcessStartInfo]::new();$info.FileName=$binary;$info.Arguments='-session '+$Session;$info.UseShellExecute=$false;$info.CreateNoWindow=$true;$info.RedirectStandardInput=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
    $process=[Diagnostics.Process]::Start($info)
    try{
        $line=$process.StandardOutput.ReadLineAsync()
        if(-not $line.Wait(25000) -or [string]::IsNullOrWhiteSpace($line.Result)){throw 'The test engine did not become ready.'}
        $message=$line.Result | ConvertFrom-Json -ErrorAction Stop
        if($message.phase -ne 'ready' -or $message.fake_outbound -ne $true){throw 'Invalid test engine readiness.'}
        return $process
    }catch{try{if(-not $process.HasExited){$process.Kill();[void]$process.WaitForExit(3000)}}catch{};throw}
}
function Inspect-TestTun {
    $tun=@(Get-NetAdapter -Name 'SNC-SG2-TUN' -IncludeHidden -ErrorAction Stop)
    if($tun.Count -ne 1 -or [string]$tun[0].Status -ne 'Up' -or $tun[0].HardwareInterface -or $tun[0].InterfaceDescription -notmatch 'sing-tun'){throw 'The SG2 test TUN is not ready.'}
    $ip=@(Get-NetIPAddress -InterfaceIndex $tun[0].ifIndex -AddressFamily IPv4 -ErrorAction Stop | Where-Object {$_.IPAddress -eq '172.30.0.1'})
    $route=@(Find-NetRoute -RemoteIPAddress '1.1.1.1' -ErrorAction Stop | Where-Object {$_.PSObject.Properties.Name -contains 'NextHop'} | Select-Object -First 1)
    if($ip.Count -ne 1 -or $route.Count -ne 1 -or [int]$route[0].InterfaceIndex -ne [int]$tun[0].ifIndex){throw 'The test address is not routed over the SG2 TUN.'}
    return [Guid]$tun[0].InterfaceGuid
}
function Start-TestClients {
    $body=@'
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$result=[ordered]@{TcpConnected=$false;TcpEcho=$false;UdpSent=$false;UdpEcho=$false}
$tcp=$null;$udp=$null
try{
    $tcp=[Net.Sockets.TcpClient]::new([Net.Sockets.AddressFamily]::InterNetwork)
    $tcp.Client.Bind([Net.IPEndPoint]::new([Net.IPAddress]::Parse('172.30.0.1'),0))
    $pending=$tcp.BeginConnect([Net.IPAddress]::Parse('1.1.1.1'),443,$null,$null)
    if(-not $pending.AsyncWaitHandle.WaitOne(8000)){throw 'Test connect timeout.'}
    $tcp.EndConnect($pending);$result.TcpConnected=$true
    $stream=$tcp.GetStream();$stream.ReadTimeout=8000;$payload=[byte[]](83,78,67,84,67,80)
    $stream.Write($payload,0,$payload.Length);$answer=[byte[]]::new($payload.Length);$n=$stream.Read($answer,0,$answer.Length)
    $result.TcpEcho=($n -eq $payload.Length -and [Convert]::ToBase64String($answer) -eq [Convert]::ToBase64String($payload))
}catch{}
try{
    $udp=[Net.Sockets.UdpClient]::new([Net.Sockets.AddressFamily]::InterNetwork)
    $udp.Client.Bind([Net.IPEndPoint]::new([Net.IPAddress]::Parse('172.30.0.1'),0))
    $udp.Connect([Net.IPAddress]::Parse('1.1.1.1'),53);$payload=[byte[]](83,78,67,85,68,80)
    $null=$udp.Send($payload,$payload.Length);$result.UdpSent=$true;$pending=$udp.ReceiveAsync()
    if($pending.Wait(8000)){$result.UdpEcho=([Convert]::ToBase64String($pending.Result.Buffer) -eq [Convert]::ToBase64String($payload))}
}catch{}
[pscustomobject]$result | ConvertTo-Json -Compress
try{$null=[Console]::ReadLine()}catch{}finally{if($tcp){$tcp.Dispose()};if($udp){$udp.Dispose()}}
'@
    $encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($body));$children=@()
    try{
        foreach($label in @('vpn','direct','block')){
            $info=[Diagnostics.ProcessStartInfo]::new();$info.FileName=Join-Path $labRoot ('snc-'+$label+'-test.exe');$info.Arguments='-NoLogo -NoProfile -NonInteractive -EncodedCommand '+$encoded
            $info.UseShellExecute=$false;$info.CreateNoWindow=$true;$info.RedirectStandardInput=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
            $process=[Diagnostics.Process]::Start($info);$children += [pscustomobject]@{Label=$label;Process=$process}
        }
        return $children
    }catch{foreach($child in $children){try{if(-not $child.Process.HasExited){$child.Process.Kill();[void]$child.Process.WaitForExit(3000)}}catch{}};throw}
}
function Get-TestClientResults($Children){
    $results=@{};$timer=[Diagnostics.Stopwatch]::StartNew();$reads=@(foreach($child in $Children){[pscustomobject]@{Child=$child;Task=$child.Process.StandardOutput.ReadLineAsync()}})
    while($timer.Elapsed.TotalSeconds -lt 22 -and @($reads | Where-Object {-not $_.Task.IsCompleted}).Count -gt 0){Start-Sleep -Milliseconds 100}
    foreach($entry in $reads){if($entry.Task.IsCompleted -and -not $entry.Child.Process.HasExited){try{$value=$entry.Task.Result | ConvertFrom-Json -ErrorAction Stop;if($value.TcpEcho -is [bool] -and $value.UdpEcho -is [bool]){$results[$entry.Child.Label]=$value}}catch{}}}
    return $results
}
function Stop-TestClients($Children){
    $errors=@();foreach($child in $Children){try{if(-not $child.Process.HasExited){$child.Process.StandardInput.WriteLine('STOP');$child.Process.StandardInput.Close();if(-not $child.Process.WaitForExit(3000)){$child.Process.Kill();[void]$child.Process.WaitForExit(3000)}}}catch{$errors+='test client'}};return $errors
}
function Get-EngineStats($Engine){
    if($null -eq $Engine -or $Engine.HasExited){throw 'The test engine exited before statistics.'}
    $Engine.StandardInput.WriteLine('STATS');$Engine.StandardInput.Flush();$line=$Engine.StandardOutput.ReadLineAsync()
    if(-not $line.Wait(10000) -or [string]::IsNullOrWhiteSpace($line.Result)){throw 'Test engine statistics timed out.'}
    $value=$line.Result | ConvertFrom-Json -ErrorAction Stop
    if($value.phase -ne 'stats' -or $value.observer_healthy -isnot [bool]){throw 'Invalid test engine statistics.'}
    return $value
}
function Stop-TestEngine($Engine){
    if($null -eq $Engine -or $Engine.HasExited){throw 'The test engine exited before stopping.'}
    $read=$Engine.StandardOutput.ReadLineAsync();$errors=$Engine.StandardError.ReadToEndAsync();$Engine.StandardInput.WriteLine('STOP');$Engine.StandardInput.Close()
    if(-not $Engine.WaitForExit(12000) -or $Engine.ExitCode -ne 0 -or -not $read.Wait(2000)){throw 'The test engine did not stop cleanly.'}
    $finished=$read.Result | ConvertFrom-Json -ErrorAction Stop
    if($finished.phase -ne 'finished'){throw 'Invalid test engine completion.'}
    return $true
}
function Get-Counter($Stats,[string]$Name){if($null -eq $Stats -or $null -eq $Stats.counts -or $null -eq $Stats.counts.PSObject.Properties[$Name]){return 0};return [int]$Stats.counts.$Name}

$id=[Guid]::NewGuid().ToString('N');$base=[IO.Path]::GetFullPath([Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)).TrimEnd('\')
$root=Join-Path $base ('SNC-ETW-Lab-'+$id);$session='SNC-ETW-Lab-'+$id
if([IO.Directory]::GetParent($root).FullName.TrimEnd('\') -ne $base -or (Test-Path -LiteralPath $root)){throw 'Unexpected experiment directory.'}
$identity=[Security.Principal.WindowsIdentity]::GetCurrent();$security=[Security.AccessControl.DirectorySecurity]::new();$security.SetAccessRuleProtection($true,$false)
$inherit=[Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit
foreach($sid in @($identity.User,[Security.Principal.SecurityIdentifier]::new('S-1-5-18'),[Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))){$rule=[Security.AccessControl.FileSystemAccessRule]::new($sid,[Security.AccessControl.FileSystemRights]::FullControl,$inherit,[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow);$security.AddAccessRule($rule)}
$created=[IO.Directory]::CreateDirectory($root,$security)
if(($created.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $created.FullName -ne $root){throw 'The experiment directory was not verified.'}
$stage='Preflight';$failure=$null;$detail=$null;$cleanup=@();$traceAttempted=$false;$traceStopped=$false;$serviceStopAttempted=$false;$serviceRestored=$false;$engine=$null;$children=@();$clients=@{};$stats=$null;$tunBefore=$false;$tunAfter=$false;$engineStopped=$false;$traceRemoved=$false
try{
    $acl=Get-Acl -LiteralPath $root -ErrorAction Stop;$allowed=@($identity.User.Value,'S-1-5-18','S-1-5-32-544')
    $unexpected=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object {$_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $allowed})
    if(-not $acl.AreAccessRulesProtected -or $unexpected.Count -ne 0 -or (Test-SessionListed $session)){throw 'ETW directory or session identity invalid.'}
    $stage='StartTrace';$traceAttempted=$true;$trace=Join-Path $root 'network.etl'
    $start=Invoke-TraceUtility ('start -ets '+$session+' -p '+$providerName+' 0x10 0xff -o '+$trace+' -max 16 -rt -ft 00:00:01')
    if(-not $start.Finished -or $start.Code -ne 0){throw 'The test trace did not start.'}
    $stage='StopOriginalService';$serviceStopAttempted=$true;Stop-Service -Name 'sing-box-daemon' -ErrorAction Stop
    $timer=[Diagnostics.Stopwatch]::StartNew();while($timer.Elapsed.TotalSeconds -lt 12 -and $null -ne (Get-NetAdapter -Name 'SNC-Lab-TUN' -IncludeHidden -ErrorAction SilentlyContinue)){Start-Sleep -Milliseconds 200}
    if([string](Get-Service -Name 'sing-box-daemon' -ErrorAction Stop).Status -ne 'Stopped' -or $null -ne (Get-NetAdapter -Name 'SNC-Lab-TUN' -IncludeHidden -ErrorAction SilentlyContinue)){throw 'The original service or TUN did not stop.'}
    $stage='StartEngine';$engine=Start-TestEngine $session
    $stage='InspectTun';$tunId=Inspect-TestTun;$tunBefore=$true
    $stage='ClientProbes';$children=@(Start-TestClients);$clients=Get-TestClientResults $children
    $tunAfter=((Inspect-TestTun) -eq $tunId)
    $stage='EngineStatistics';$stats=Get-EngineStats $engine
    $stage='StopTrace';$stop=Invoke-TraceUtility ('stop -ets '+$session)
    if(-not $stop.Finished -or $stop.Code -ne 0 -or (Test-SessionListed $session)){throw 'The test trace did not stop.'};$traceStopped=$true
    $stage='StopEngine';$engineStopped=Stop-TestEngine $engine
}catch{$failure='Experiment stopped at '+$stage;$detail=$_.Exception.Message}
finally{
    $cleanup+=@(Stop-TestClients $children)
    if($traceAttempted -and -not $traceStopped){try{if(Test-SessionListed $session){$stop=Invoke-TraceUtility ('stop -ets '+$session);if(-not $stop.Finished -or $stop.Code -ne 0){throw 'Stop failed.'}};$traceStopped=-not (Test-SessionListed $session)}catch{$cleanup+='ETW session'}}
    if($engine){try{if(-not $engine.HasExited){$engine.Kill();[void]$engine.WaitForExit(3000)}}catch{$cleanup+='test engine'}}
    if($serviceStopAttempted){try{if([string](Get-Service -Name 'sing-box-daemon' -ErrorAction Stop).Status -ne 'Running'){Start-Service -Name 'sing-box-daemon' -ErrorAction Stop};$serviceRestored=([string](Get-Service -Name 'sing-box-daemon' -ErrorAction Stop).Status -eq 'Running')}catch{$cleanup+='original service'}}
    try{
        $directory=Get-Item -LiteralPath $root -Force -ErrorAction Stop
        if(-not $directory.PSIsContainer -or ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $directory.FullName -ne $root -or [IO.Directory]::GetParent($directory.FullName).FullName.TrimEnd('\') -ne $base){throw 'The cleanup directory identity changed.'}
        $contents=@(Get-ChildItem -LiteralPath $root -Force -ErrorAction Stop)
        if(@($contents | Where-Object {$_.PSIsContainer -or ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $_.Name -notmatch '^network(?:_[0-9]{6})?\.etl$'}).Count -ne 0){throw 'Unexpected staging content.'}
        foreach($item in $contents){Remove-Item -LiteralPath $item.FullName -Force -ErrorAction Stop};Remove-Item -LiteralPath $root -Force -ErrorAction Stop;$traceRemoved=-not (Test-Path -LiteralPath $root)
    }catch{$cleanup+='trace cleanup'}
}
$vpn=$clients['vpn'];$direct=$clients['direct'];$block=$clients['block']
$allClients=($null -ne $vpn -and $null -ne $direct -and $null -ne $block)
$directTcp=($null -ne $direct -and [bool]$direct.TcpEcho);$directUdp=($null -ne $direct -and [bool]$direct.UdpEcho)
$vpnTcp=($null -ne $vpn -and [bool]$vpn.TcpEcho);$vpnUdp=($null -ne $vpn -and [bool]$vpn.UdpEcho)
$blockTcp=($null -ne $block -and [bool]$block.TcpEcho);$blockUdp=($null -ne $block -and [bool]$block.UdpEcho)
$observed=($null -eq $failure -and $cleanup.Count -eq 0 -and $tunBefore -and $tunAfter -and $engineStopped -and $traceStopped -and $traceRemoved -and $serviceRestored -and $allClients -and $directTcp -and $directUdp -and -not $vpnTcp -and -not $vpnUdp -and -not $blockTcp -and -not $blockUdp -and $stats.observer_healthy -and (Get-Counter $stats 'tcp_direct_allowed') -gt 0 -and (Get-Counter $stats 'udp_direct_allowed') -gt 0 -and (Get-Counter $stats 'tcp_vpn_denied') -gt 0 -and (Get-Counter $stats 'udp_vpn_denied') -gt 0)
[pscustomobject]@{Phase='Sg2LiveOutboundExperiment';Result=if($observed){'MATCHES_OBSERVED'}elseif($failure -or $cleanup.Count){'ERROR'}else{'INCONCLUSIVE'};RealTun=$true;DirectOutboundIsInMemory=$true;VpnIntentionallyRoutedToGuard=$true;TcpDirectEcho=$directTcp;UdpDirectEcho=$directUdp;TcpVpnEcho=$vpnTcp;UdpVpnEcho=$vpnUdp;TcpBlockEcho=$blockTcp;UdpBlockEcho=$blockUdp;AllClientsReported=$allClients;TunRouteBefore=$tunBefore;TunRouteAfter=$tunAfter;GuardStats=if($stats){$stats.counts}else{$null};ObserverHealthy=if($stats){$stats.observer_healthy}else{$false};TraceStopped=$traceStopped;TraceFilesRemoved=$traceRemoved;EngineStopped=$engineStopped;OriginalServiceRestored=$serviceRestored;CleanupFailures=$cleanup;Error=$failure;ErrorDetail=$detail}
