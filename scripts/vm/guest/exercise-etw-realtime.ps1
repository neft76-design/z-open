#requires -Version 5.1
<# Guest-only ETW real-time timing experiment. Never run on the host. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$labRoot='C:\ProgramData\SNC-Lab-7d9acfe97bf34e608a60948a556df0bd\test-clients'
$expectedClientHash='3247BCFD60F6DD25F34CB74B5889AB10EF1B3EC72B4D4B3D95B5B25B534560B8'
$providerName='Microsoft-Windows-Kernel-Network'
$providerGuid=[Guid]'7dd42a49-5329-4832-8dfd-43d979153a88'
$logman=Join-Path $env:SystemRoot 'System32\logman.exe'
$observerPath='C:\ProgramData\SNC-Isolation-Lab-ddfa9ff5706241d988fe46c0ac1eb0b6\etw-realtime-probe.exe'
$observerHash='2C86D1A3A927C7F49817798F0E9ACA3EAEAA1E4833AC9277489C467711A707E2'
$observerItem=Get-Item -LiteralPath $observerPath -Force -ErrorAction Stop
if($observerItem.PSIsContainer -or ($observerItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -or (Get-FileHash -LiteralPath $observerPath -Algorithm SHA256).Hash -ne $observerHash){throw 'The isolated ETW observer is missing or changed.'}
foreach($label in @('vpn','direct','block')){
    $path=Join-Path $labRoot ('snc-'+$label+'-test.exe')
    $item=Get-Item -LiteralPath $path -Force -ErrorAction Stop
    if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $expectedClientHash -or (Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop).Status -ne 'Valid'){throw 'A signed test client is missing or changed.'}
}
if(-not (Test-Path -LiteralPath $logman -PathType Leaf)){throw 'Windows logman is unavailable.'}
$provider=Get-WinEvent -ListProvider $providerName -ErrorAction Stop
if($provider.Id -ne $providerGuid -or @($provider.Events | Where-Object {$_.Id -eq 12}).Count -ne 1 -or @($provider.Events | Where-Object {$_.Id -eq 42}).Count -ne 1){throw 'The expected guest ETW provider is unavailable.'}

function Invoke-TraceUtility([string]$Arguments,[int]$TimeoutMs=10000){
    $info=[Diagnostics.ProcessStartInfo]::new();$info.FileName=$logman;$info.Arguments=$Arguments;$info.UseShellExecute=$false;$info.CreateNoWindow=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
    $process=[Diagnostics.Process]::Start($info)
    if(-not $process.WaitForExit($TimeoutMs)){
        try{$process.Kill();[void]$process.WaitForExit(3000)}catch{}
        return [pscustomobject]@{Finished=$false;Code=$null;Stdout=''}
    }
    $stdout=$process.StandardOutput.ReadToEnd();$null=$process.StandardError.ReadToEnd()
    [pscustomobject]@{Finished=$true;Code=$process.ExitCode;Stdout=$stdout}
}
function Test-SessionListed([string]$Name){
    $result=Invoke-TraceUtility 'query -ets'
    if(-not $result.Finished -or $result.Code -ne 0){throw 'ETW session inventory failed.'}
    return [regex]::IsMatch($result.Stdout,'(?im)^\s*'+[regex]::Escape($Name)+'(?:\s|$)')
}
function Test-TracePort($Value,[int]$Expected){
    try{$number=[int64]$Value;if($number -lt 0 -or $number -gt 65535){return $false};$v=[int]$number;$reversed=(($v -band 255) -shl 8) -bor ($v -shr 8);return ($v -eq $Expected -or $reversed -eq $Expected)}catch{return $false}
}
function Test-TraceLoopback($Value){
    if($Value -is [byte[]] -and $Value.Length -eq 4){return (([Net.IPAddress]::new([byte[]]$Value)).Equals([Net.IPAddress]::Loopback) -or ($Value[0] -eq 1 -and $Value[1] -eq 0 -and $Value[2] -eq 0 -and $Value[3] -eq 127))}
    if($Value -is [byte] -or $Value -is [uint16] -or $Value -is [int] -or $Value -is [uint32] -or $Value -is [long]){try{$number=[uint32]$Value;return ($number -eq 2130706433 -or $number -eq 16777343)}catch{return $false}}
    $address=[Net.IPAddress]::None
    if([Net.IPAddress]::TryParse([string]$Value,[ref]$address)){return $address.Equals([Net.IPAddress]::Loopback)}
    try{$number=[uint32]$Value;return ($number -eq 2130706433 -or $number -eq 16777343)}catch{return $false}
}
function Find-TestEvent($Events,[int]$Id,[int]$ProcessId,[int]$SourcePort,[int]$DestinationPort){
    foreach($event in $Events){
        if([int]$event.Id -ne $Id){continue}
        $properties=@($event.Properties)
        if($properties.Count -lt 6){continue}
        try{$pidValue=[uint32]$properties[0].Value}catch{continue}
        if($pidValue -ne [uint32]$ProcessId -or -not (Test-TraceLoopback $properties[2].Value) -or -not (Test-TraceLoopback $properties[3].Value) -or -not (Test-TracePort $properties[4].Value $DestinationPort) -or -not (Test-TracePort $properties[5].Value $SourcePort)){continue}
        return $event
    }
    return $null
}
function Start-LoopbackListeners {
    $tcp=$null;$udp=$null
    try{
        $tcp=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0);$tcp.Start(4)
        $udp=[Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([Net.IPAddress]::Loopback,0))
        $tcpPort=[int]$tcp.LocalEndpoint.Port;$udpPort=[int]$udp.Client.LocalEndPoint.Port
        if($tcpPort -le 0 -or $udpPort -le 0){throw 'Loopback listeners did not bind.'}
        [pscustomobject]@{Tcp=$tcp;Udp=$udp;TcpPort=$tcpPort;UdpPort=$udpPort}
    }catch{if($tcp){$tcp.Stop()};if($udp){$udp.Dispose()};throw}
}
function Start-TestClients([int]$TcpPort,[int]$UdpPort){
    $childBody=@'
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$result=[ordered]@{TcpOk=$false;TcpSourcePort=0;TcpBeforeUtc=$null;TcpAfterUtc=$null;UdpOk=$false;UdpSourcePort=0;UdpBeforeUtc=$null;UdpAfterUtc=$null}
$tcp=$null;$udp=$null
try{
    $tcp=[Net.Sockets.TcpClient]::new([Net.Sockets.AddressFamily]::InterNetwork)
    $result.TcpBeforeUtc=[DateTime]::UtcNow.ToString('o')
    $pending=$tcp.BeginConnect([Net.IPAddress]::Loopback,__TCP_PORT__,$null,$null)
    if(-not $pending.AsyncWaitHandle.WaitOne(5000)){throw 'Loopback TCP timed out.'}
    $tcp.EndConnect($pending);$result.TcpAfterUtc=[DateTime]::UtcNow.ToString('o')
    $result.TcpSourcePort=[int]$tcp.Client.LocalEndPoint.Port;$result.TcpOk=$true
    $udp=[Net.Sockets.UdpClient]::new([Net.Sockets.AddressFamily]::InterNetwork)
    $udp.Connect([Net.IPAddress]::Loopback,__UDP_PORT__)
    $payload=[byte[]](83,78,67)
    $result.UdpBeforeUtc=[DateTime]::UtcNow.ToString('o')
    $null=$udp.Send($payload,$payload.Length)
    $result.UdpAfterUtc=[DateTime]::UtcNow.ToString('o')
    $result.UdpSourcePort=[int]$udp.Client.LocalEndPoint.Port;$result.UdpOk=$true
}catch{}finally{if($tcp){$tcp.Dispose()};if($udp){$udp.Dispose()}}
[pscustomobject]$result | ConvertTo-Json -Compress
'@
    $childBody=$childBody.Replace('__TCP_PORT__',[string]$TcpPort).Replace('__UDP_PORT__',[string]$UdpPort)
    $encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($childBody));$started=@()
    try{
        foreach($label in @('vpn','direct','block')){
            $info=[Diagnostics.ProcessStartInfo]::new();$info.FileName=Join-Path $labRoot ('snc-'+$label+'-test.exe');$info.Arguments='-NoLogo -NoProfile -NonInteractive -EncodedCommand '+$encoded
            $info.UseShellExecute=$false;$info.CreateNoWindow=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
            $process=[Diagnostics.Process]::Start($info)
            $started += [pscustomobject]@{Label=$label;Process=$process;ProcessId=$process.Id}
        }
        return $started
    }catch{foreach($child in $started){try{if(-not $child.Process.HasExited){$child.Process.Kill();[void]$child.Process.WaitForExit(3000)}}catch{}};throw}
}
function Get-TestClientResults($Children){
    $results=@{};$wait=[Diagnostics.Stopwatch]::StartNew()
    while($wait.Elapsed.TotalSeconds -lt 20 -and @($Children | Where-Object {-not $_.Process.HasExited}).Count -gt 0){Start-Sleep -Milliseconds 100}
    foreach($child in $Children){
        if(-not $child.Process.HasExited){$child.Process.Kill();[void]$child.Process.WaitForExit(3000);continue}
        $stdout=$child.Process.StandardOutput.ReadToEnd();$null=$child.Process.StandardError.ReadToEnd()
        if($child.Process.ExitCode -ne 0){continue}
        try{$value=$stdout | ConvertFrom-Json -ErrorAction Stop;if($value.TcpOk -is [bool] -and $value.UdpOk -is [bool]){$results[$child.Label]=[pscustomobject]@{Pid=$child.ProcessId;Data=$value}}}catch{}
    }
    return $results
}
function Stop-TestClients($Children){
    $failures=@()
    foreach($child in $Children){try{if(-not $child.Process.HasExited){$child.Process.Kill();[void]$child.Process.WaitForExit(3000)}}catch{$failures+=('client '+$child.Label)}}
    return $failures
}
function Stop-LoopbackListeners($Listeners){
    $failures=@()
    if($Listeners){try{$Listeners.Tcp.Stop()}catch{$failures+='tcp listener'};try{$Listeners.Udp.Dispose()}catch{$failures+='udp listener'}}
    return $failures
}
function Get-TestTraceEvents([string]$Path){
    return @(Get-WinEvent -FilterHashtable @{Path=$Path;Id=@(12,42)} -Oldest -MaxEvents 30000 -ErrorAction Stop | Where-Object {$_.ProviderId -eq $providerGuid})
}
function Start-RealtimeObserver([string]$Session,[int]$TcpPort,[int]$UdpPort){
    if($Session -notmatch '^SNC-ETW-Lab-[a-f0-9]{32}$' -or $TcpPort -le 0 -or $UdpPort -le 0){throw 'Invalid observer parameters.'}
    $info=[Diagnostics.ProcessStartInfo]::new();$info.FileName=$observerPath
    $info.Arguments='-session '+$Session+' -tcp-port '+$TcpPort+' -udp-port '+$UdpPort
    $info.UseShellExecute=$false;$info.CreateNoWindow=$true;$info.RedirectStandardInput=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
    $process=[Diagnostics.Process]::Start($info)
    try{
        $line=$process.StandardOutput.ReadLineAsync()
        if(-not $line.Wait(10000) -or [string]::IsNullOrWhiteSpace($line.Result)){throw 'Realtime observer did not become ready.'}
        $ready=$line.Result | ConvertFrom-Json -ErrorAction Stop
        if($ready.phase -ne 'ready'){throw 'Realtime observer readiness response was invalid.'}
        return $process
    }catch{try{if(-not $process.HasExited){$process.Kill();[void]$process.WaitForExit(3000)}}catch{};throw}
}
function Stop-RealtimeObserver($Process){
    if($null -eq $Process -or $Process.HasExited){throw 'Realtime observer exited early.'}
    $readOutput=$Process.StandardOutput.ReadToEndAsync();$readErrors=$Process.StandardError.ReadToEndAsync()
    $Process.StandardInput.WriteLine('STOP');$Process.StandardInput.Close()
    if(-not $Process.WaitForExit(10000)){try{$Process.Kill();[void]$Process.WaitForExit(3000)}catch{};throw 'Realtime observer did not stop.'}
    if(-not $readOutput.Wait(3000) -or -not $readErrors.Wait(3000)){throw 'Realtime observer output did not finish.'}
    $stdout=$readOutput.Result;$null=$readErrors.Result
    if($Process.ExitCode -ne 0){throw 'Realtime observer failed.'}
    $value=$stdout | ConvertFrom-Json -ErrorAction Stop
    if($value.phase -ne 'finished' -or $value.stop_ok -isnot [bool] -or -not $value.stop_ok){throw 'Realtime observer result was invalid.'}
    return $value
}
function Query-RealtimeObserver($Process){
    if($null -eq $Process -or $Process.HasExited){throw 'Realtime observer exited before query.'}
    $Process.StandardInput.WriteLine('QUERY');$Process.StandardInput.Flush()
    $line=$Process.StandardOutput.ReadLineAsync()
    if(-not $line.Wait(10000) -or [string]::IsNullOrWhiteSpace($line.Result)){throw 'Realtime observer query timed out.'}
    $value=$line.Result | ConvertFrom-Json -ErrorAction Stop
    if($value.phase -ne 'query' -or $value.session_query_ok -isnot [bool]){throw 'Realtime observer query response was invalid.'}
    return $value
}
function Convert-RealtimeEvents($Records){
    foreach($record in @($Records)){
        if($null -eq $record){continue}
        if($record.id -notin @(12,42) -or [uint64]$record.pid -gt [uint32]::MaxValue -or [uint64]$record.src -gt [uint32]::MaxValue -or [uint64]$record.dst -gt [uint32]::MaxValue -or [uint64]$record.src_port -gt 65535 -or [uint64]$record.dst_port -gt 65535){throw 'Realtime event is invalid.'}
        $props=@([pscustomobject]@{Value=[uint32]$record.pid},[pscustomobject]@{Value=0},[pscustomobject]@{Value=[uint32]$record.dst},[pscustomobject]@{Value=[uint32]$record.src},[pscustomobject]@{Value=[uint16]$record.dst_port},[pscustomobject]@{Value=[uint16]$record.src_port})
        [pscustomobject]@{Id=[int]$record.id;Properties=$props;ObservedUnixNs=[long]$record.seen_unix_ns;EtwClockDeltaMs=[Math]::Round(([double]([long]$record.seen_unix_ns-[long]$record.event_unix_ns))/1000000.0,2)}
    }
}
function Get-ObservedAfterReturnMs($Event,$Utc){
    if($null -eq $Event -or [string]::IsNullOrWhiteSpace([string]$Utc)){return $null}
    try{$milliseconds=[DateTimeOffset]::Parse([string]$Utc).ToUnixTimeMilliseconds();return [Math]::Round(([double]([long]$Event.ObservedUnixNs-($milliseconds*1000000)))/1000000.0,2)}catch{return $null}
}

$id=[Guid]::NewGuid().ToString('N')
$base=[IO.Path]::GetFullPath([Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)).TrimEnd('\')
$root=Join-Path $base ('SNC-ETW-Lab-'+$id)
$session='SNC-ETW-Lab-'+$id
if([IO.Directory]::GetParent($root).FullName.TrimEnd('\') -ne $base -or (Test-Path -LiteralPath $root)){throw 'Unexpected experiment directory.'}
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$security=[Security.AccessControl.DirectorySecurity]::new();$security.SetAccessRuleProtection($true,$false)
$inherit=[Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit
foreach($sid in @($identity.User,[Security.Principal.SecurityIdentifier]::new('S-1-5-18'),[Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))){$rule=[Security.AccessControl.FileSystemAccessRule]::new($sid,[Security.AccessControl.FileSystemRights]::FullControl,$inherit,[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow);$security.AddAccessRule($rule)}
$created=[IO.Directory]::CreateDirectory($root,$security)
if(($created.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $created.FullName -ne $root){throw 'Experiment directory was not verified.'}
$sessionStartAttempted=$false;$sessionStopped=$false;$sessionStarted=$false;$traceFilesRemoved=$false;$listeners=$null;$children=@();$observer=$null;$realtime=$null;$realtimeQuery=$null;$realtimeObservations=@();$clientResults=@{};$observations=@();$stage='Preflight';$failure=$null;$failureDetail=$null;$cleanupFailures=@();$stopFinished=$null;$stopCode=$null;$sessionListedAfterStop=$null
try{
    $dirAcl=Get-Acl -LiteralPath $root -ErrorAction Stop
    $allowed=@($identity.User.Value,'S-1-5-18','S-1-5-32-544')
    $unexpected=@($dirAcl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object {$_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $allowed})
    if(-not $dirAcl.AreAccessRulesProtected -or $unexpected.Count -ne 0){throw 'ETW staging ACL is not restricted.'}
    if(Test-SessionListed $session){throw 'The unique ETW session name is already in use.'}
    $stage='StartTrace'
    $trace=Join-Path $root 'network.etl'
    $sessionStartAttempted=$true
    $start=Invoke-TraceUtility ('start -ets '+$session+' -p '+$providerName+' 0x10 0xff -o '+$trace+' -max 16 -rt -ft 00:00:01')
    if(-not $start.Finished -or $start.Code -ne 0){throw 'ETW tracing did not start.'}
    $sessionStarted=$true
    $stage='StartLoopback'
    $listeners=Start-LoopbackListeners
    $tcpPort=[int]$listeners.TcpPort;$udpPort=[int]$listeners.UdpPort
    $stage='StartRealtimeObserver'
    $observer=Start-RealtimeObserver $session $tcpPort $udpPort
    $stage='RunLoopbackClients'
    $children=@(Start-TestClients $tcpPort $udpPort)
    $clientResults=Get-TestClientResults $children
    $stage='ReadRealtimeObserver'
    Start-Sleep -Seconds 3
    $realtimeQuery=Query-RealtimeObserver $observer
    $realtimeEvents=@(Convert-RealtimeEvents $realtimeQuery.records)
    foreach($label in @('vpn','direct','block')){
        $client=$clientResults[$label];$liveTcp=$null;$liveUdp=$null
        if($null -ne $client -and $client.Data.TcpOk -and [int]$client.Data.TcpSourcePort -gt 0){$liveTcp=Find-TestEvent $realtimeEvents 12 $client.Pid ([int]$client.Data.TcpSourcePort) $tcpPort}
        if($null -ne $client -and $client.Data.UdpOk -and [int]$client.Data.UdpSourcePort -gt 0){$liveUdp=Find-TestEvent $realtimeEvents 42 $client.Pid ([int]$client.Data.UdpSourcePort) $udpPort}
        $realtimeObservations += [pscustomobject]@{Label=$label;TcpMatched=($null -ne $liveTcp);UdpMatched=($null -ne $liveUdp);TcpObservedAfterReturnMs=if($liveTcp){Get-ObservedAfterReturnMs $liveTcp $client.Data.TcpAfterUtc}else{$null};UdpObservedAfterReturnMs=if($liveUdp){Get-ObservedAfterReturnMs $liveUdp $client.Data.UdpAfterUtc}else{$null};TcpEtwClockDeltaMs=if($liveTcp){$liveTcp.EtwClockDeltaMs}else{$null};UdpEtwClockDeltaMs=if($liveUdp){$liveUdp.EtwClockDeltaMs}else{$null}}
    }
    $stage='StopTrace'
    $stop=Invoke-TraceUtility ('stop -ets '+$session)
    $stopFinished=[bool]$stop.Finished;$stopCode=$stop.Code
    if($stop.Finished -and $stop.Code -eq 0){$sessionListedAfterStop=Test-SessionListed $session}
    if(-not $stop.Finished -or $stop.Code -ne 0 -or $sessionListedAfterStop){throw 'The ETW session did not stop.'}
    $sessionStopped=$true
    $stage='StopRealtimeObserver'
    $realtime=Stop-RealtimeObserver $observer
    $realtimeEvents=@(Convert-RealtimeEvents $realtime.records)
    $stage='ReadTrace'
    $traces=@(Get-ChildItem -LiteralPath $root -File -Force -ErrorAction Stop | Where-Object {$_.Name -match '^network(?:_[0-9]{6})?\.etl$' -and -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint)})
    if($traces.Count -ne 1){throw 'The unique ETW trace file was not found.'}
    $events=@(Get-TestTraceEvents $traces[0].FullName)
    foreach($label in @('vpn','direct','block')){
        $client=$clientResults[$label];$tcpEvent=$null;$udpEvent=$null;$liveTcp=$null;$liveUdp=$null
        if($null -ne $client -and $client.Data.TcpOk -and [int]$client.Data.TcpSourcePort -gt 0){$tcpEvent=Find-TestEvent $events 12 $client.Pid ([int]$client.Data.TcpSourcePort) $tcpPort}
        if($null -ne $client -and $client.Data.UdpOk -and [int]$client.Data.UdpSourcePort -gt 0){$udpEvent=Find-TestEvent $events 42 $client.Pid ([int]$client.Data.UdpSourcePort) $udpPort}
        if($null -ne $client -and $client.Data.TcpOk -and [int]$client.Data.TcpSourcePort -gt 0){$liveTcp=Find-TestEvent $realtimeEvents 12 $client.Pid ([int]$client.Data.TcpSourcePort) $tcpPort}
        if($null -ne $client -and $client.Data.UdpOk -and [int]$client.Data.UdpSourcePort -gt 0){$liveUdp=Find-TestEvent $realtimeEvents 42 $client.Pid ([int]$client.Data.UdpSourcePort) $udpPort}
        $observations += [pscustomobject]@{Label=$label;ClientCompleted=($null -ne $client -and $client.Data.TcpOk -and $client.Data.UdpOk);OfflineTcpMatched=($null -ne $tcpEvent);OfflineUdpMatched=($null -ne $udpEvent);RealtimeTcpMatched=($null -ne $liveTcp);RealtimeUdpMatched=($null -ne $liveUdp);TcpObservedAfterReturnMs=if($liveTcp){Get-ObservedAfterReturnMs $liveTcp $client.Data.TcpAfterUtc}else{$null};UdpObservedAfterReturnMs=if($liveUdp){Get-ObservedAfterReturnMs $liveUdp $client.Data.UdpAfterUtc}else{$null};TcpEtwClockDeltaMs=if($liveTcp){$liveTcp.EtwClockDeltaMs}else{$null};UdpEtwClockDeltaMs=if($liveUdp){$liveUdp.EtwClockDeltaMs}else{$null}}
    }
}catch{$failure='Experiment stopped at '+$stage;$failureDetail=$_.Exception.Message}
finally{
    $cleanupFailures+=@(Stop-TestClients $children)
    $cleanupFailures+=@(Stop-LoopbackListeners $listeners)
    if($observer){try{if(-not $observer.HasExited){$observer.Kill();[void]$observer.WaitForExit(3000)}}catch{$cleanupFailures+='realtime observer'}}
    if($sessionStartAttempted -and -not $sessionStopped){
        try{if(Test-SessionListed $session){$stop=Invoke-TraceUtility ('stop -ets '+$session);if(-not $stop.Finished -or $stop.Code -ne 0){throw 'Stop failed.'}};$sessionStopped=-not (Test-SessionListed $session)}catch{$cleanupFailures+='ETW session'}
    }
    try{
        $directory=Get-Item -LiteralPath $root -Force -ErrorAction Stop
        if(-not $directory.PSIsContainer -or ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $directory.FullName -ne $root -or [IO.Directory]::GetParent($directory.FullName).FullName.TrimEnd('\') -ne $base){throw 'Cleanup directory identity changed.'}
        $contents=@(Get-ChildItem -LiteralPath $root -Force -ErrorAction Stop)
        if(@($contents | Where-Object {$_.PSIsContainer -or ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $_.Name -notmatch '^network(?:_[0-9]{6})?\.etl$'}).Count -ne 0){throw 'Unexpected staging content.'}
        foreach($item in $contents){Remove-Item -LiteralPath $item.FullName -Force -ErrorAction Stop}
        Remove-Item -LiteralPath $root -Force -ErrorAction Stop
        $traceFilesRemoved=-not (Test-Path -LiteralPath $root)
    }catch{$cleanupFailures+='trace cleanup'}
}
$observed=($null -eq $failure -and $sessionStarted -and $sessionStopped -and $traceFilesRemoved -and $observations.Count -eq 3 -and @($observations | Where-Object {-not $_.ClientCompleted -or -not $_.OfflineTcpMatched -or -not $_.OfflineUdpMatched -or -not $_.RealtimeTcpMatched -or -not $_.RealtimeUdpMatched}).Count -eq 0)
$statistics=if($realtime){$realtime}else{$realtimeQuery}
[pscustomobject]@{Phase='EtwRealtimeExperiment';Result=if($observed){'MATCHES_OBSERVED'}elseif($failure -or $cleanupFailures.Count){'ERROR'}else{'INCONCLUSIVE'};Provider=$providerName;SessionStarted=$sessionStarted;SessionStopped=$sessionStopped;StopFinished=$stopFinished;StopCode=$stopCode;SessionListedAfterStop=$sessionListedAfterStop;TraceFilesRemoved=$traceFilesRemoved;TraceMayHaveContainedOtherGuestNetworkMetadata=$true;SessionLossQueryOK=if($statistics){[bool]$statistics.session_query_ok}else{$false};SessionEventsLost=if($statistics){[uint32]$statistics.session_events_lost}else{$null};RealtimeBuffersLost=if($statistics){[uint32]$statistics.realtime_buffers_lost}else{$null};ConsumerLost=if($statistics){[uint64]$statistics.consumer_lost}else{$null};ConsumerErrors=if($statistics){[uint64]$statistics.consumer_errors}else{$null};ParseErrors=if($statistics){[uint64]$statistics.parse_errors}else{$null};Truncated=if($statistics){[bool]$statistics.truncated}else{$null};RealtimeMatchesBeforeStop=$realtimeObservations;Matches=$observations;Error=$failure;ErrorDetail=$failureDetail;CleanupFailures=$cleanupFailures;GuestNetworkConfigurationChanged=$false;ExternalNetworkTested=$false}
