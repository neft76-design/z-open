#requires -Version 5.1
<# Guest-only TUN packet and process-event correlation. Never run on the host. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$labRoot='C:\ProgramData\SNC-Lab-7d9acfe97bf34e608a60948a556df0bd\test-clients'
$expectedClientHash='3247BCFD60F6DD25F34CB74B5889AB10EF1B3EC72B4D4B3D95B5B25B534560B8'
$providerName='Microsoft-Windows-Kernel-Network'
$providerGuid=[Guid]'7dd42a49-5329-4832-8dfd-43d979153a88'
$logman=Join-Path $env:SystemRoot 'System32\logman.exe'
$observerPath='C:\ProgramData\SNC-Isolation-Lab-ddfa9ff5706241d988fe46c0ac1eb0b6\tun-etw-probe.exe'
$observerHash='4289374B476FD63F39D84A4E75EE2CEB1D32412A685956721584B754666BAC9A'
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
function Test-TraceAddress($Value,[string]$Expected){
    try{
        $expectedAddress=[Net.IPAddress]::Parse($Expected)
        if($expectedAddress.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork){return $false}
        $bytes=$expectedAddress.GetAddressBytes();$reverse=[byte[]]$bytes.Clone();[Array]::Reverse($reverse)
        if($Value -is [byte[]]){return $Value.Length -eq 4 -and ([BitConverter]::ToUInt32($Value,0) -in @([BitConverter]::ToUInt32($bytes,0),[BitConverter]::ToUInt32($reverse,0)))}
        $parsed=[Net.IPAddress]::None
        if($Value -is [string] -and $Value.Contains('.') -and [Net.IPAddress]::TryParse($Value,[ref]$parsed)){return $parsed.Equals($expectedAddress)}
        $number=[uint32]$Value
        return ($number -in @([BitConverter]::ToUInt32($bytes,0),[BitConverter]::ToUInt32($reverse,0)))
    }catch{return $false}
}
function Find-TestEvent($Events,[int]$Id,[int]$ProcessId,[int]$SourcePort,[int]$DestinationPort,[string]$SourceIp){
    foreach($event in $Events){
        if([int]$event.Id -ne $Id){continue}
        $properties=@($event.Properties)
        if($properties.Count -lt 6){continue}
        try{$pidValue=[uint32]$properties[0].Value}catch{continue}
        if($pidValue -ne [uint32]$ProcessId -or -not (Test-TraceAddress $properties[2].Value '1.1.1.1') -or -not (Test-TraceAddress $properties[3].Value $SourceIp) -or -not (Test-TracePort $properties[4].Value $DestinationPort) -or -not (Test-TracePort $properties[5].Value $SourcePort)){continue}
        return $event
    }
    return $null
}
function Inspect-LabTun {
    $adapter=@(Get-NetAdapter -Name 'SNC-Lab-TUN' -IncludeHidden -ErrorAction Stop)
    if($adapter.Count -ne 1 -or [string]$adapter[0].Status -ne 'Up' -or $adapter[0].HardwareInterface -or $adapter[0].InterfaceDescription -notmatch 'sing-tun'){throw 'Expected test TUN not ready.'}
    $binding=@(Get-NetAdapterBinding -Name $adapter[0].Name -ComponentID 'nmap_npcap' -IncludeHidden -ErrorAction Stop)
    if($binding.Count -ne 1 -or -not $binding[0].Enabled){throw 'Npcap is not bound to the test TUN.'}
    $addresses=@(Get-NetIPAddress -InterfaceIndex $adapter[0].ifIndex -AddressFamily IPv4 -ErrorAction Stop)
    if($addresses.Count -ne 1){throw 'Expected one test TUN IPv4 address.'}
    $address=[Net.IPAddress]::Parse([string]$addresses[0].IPAddress)
    if($address.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or [Net.IPAddress]::IsLoopback($address)){throw 'Invalid test TUN IPv4 address.'}
    $route=@(Find-NetRoute -RemoteIPAddress '1.1.1.1' -ErrorAction Stop | Where-Object {$_.PSObject.Properties.Name -contains 'NextHop'} | Select-Object -First 1)
    if($route.Count -ne 1 -or [int]$route[0].InterfaceIndex -ne [int]$adapter[0].ifIndex){throw 'The test destination is not routed through the test TUN.'}
    [pscustomobject]@{TunGuid=([Guid]$adapter[0].InterfaceGuid).ToString();TunSource=$address.ToString();TcpPort=443;UdpPort=53}
}
function Start-TestClients([string]$TunSource){
    $childBody=@'
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$result=[ordered]@{TcpOk=$false;TcpSourcePort=0;TcpBeforeUtc=$null;TcpAfterUtc=$null;UdpOk=$false;UdpResponse=$false;UdpSourcePort=0;UdpBeforeUtc=$null;UdpAfterUtc=$null}
$tcp=$null;$udp=$null
try{
    $tcp=[Net.Sockets.TcpClient]::new([Net.Sockets.AddressFamily]::InterNetwork)
    $tcp.Client.Bind([Net.IPEndPoint]::new([Net.IPAddress]::Parse('__TUN_IP__'),0));$result.TcpSourcePort=[int]$tcp.Client.LocalEndPoint.Port
    $result.TcpBeforeUtc=[DateTime]::UtcNow.ToString('o')
    $pending=$tcp.BeginConnect([Net.IPAddress]::Parse('1.1.1.1'),443,$null,$null)
    if(-not $pending.AsyncWaitHandle.WaitOne(7000)){throw 'Test TCP timed out.'}
    $tcp.EndConnect($pending);$result.TcpOk=$true
}catch{}finally{$result.TcpAfterUtc=[DateTime]::UtcNow.ToString('o')}
try{
    $udp=[Net.Sockets.UdpClient]::new([Net.Sockets.AddressFamily]::InterNetwork)
    $udp.Client.Bind([Net.IPEndPoint]::new([Net.IPAddress]::Parse('__TUN_IP__'),0));$result.UdpSourcePort=[int]$udp.Client.LocalEndPoint.Port
    $udp.Connect([Net.IPAddress]::Parse('1.1.1.1'),53)
    $payload=[byte[]](0x53,0x4e,0x01,0x00,0,1,0,0,0,0,0,0,7,101,120,97,109,112,108,101,3,99,111,109,0,0,1,0,1)
    $result.UdpBeforeUtc=[DateTime]::UtcNow.ToString('o')
    $null=$udp.Send($payload,$payload.Length)
    $result.UdpAfterUtc=[DateTime]::UtcNow.ToString('o')
    $result.UdpOk=$true;$pendingUdp=$udp.ReceiveAsync()
    if($pendingUdp.Wait(4000)){$data=$pendingUdp.Result.Buffer;$result.UdpResponse=($data.Length -ge 12 -and $data[0] -eq 0x53 -and $data[1] -eq 0x4e)}
}catch{}
[pscustomobject]$result | ConvertTo-Json -Compress
try{$null=[Console]::ReadLine()}catch{}finally{if($tcp){$tcp.Dispose()};if($udp){$udp.Dispose()}}
'@
    $validated=[Net.IPAddress]::None
    if(-not [Net.IPAddress]::TryParse($TunSource,[ref]$validated) -or $validated.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork){throw 'Invalid test TUN source.'}
    $childBody=$childBody.Replace('__TUN_IP__',$validated.ToString())
    $encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($childBody));$started=@()
    try{
        foreach($label in @('vpn','direct','block')){
            $info=[Diagnostics.ProcessStartInfo]::new();$info.FileName=Join-Path $labRoot ('snc-'+$label+'-test.exe');$info.Arguments='-NoLogo -NoProfile -NonInteractive -EncodedCommand '+$encoded
            $info.UseShellExecute=$false;$info.CreateNoWindow=$true;$info.RedirectStandardInput=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
            $process=[Diagnostics.Process]::Start($info)
            $started += [pscustomobject]@{Label=$label;Process=$process;ProcessId=$process.Id}
        }
        return $started
    }catch{foreach($child in $started){try{if(-not $child.Process.HasExited){$child.Process.Kill();[void]$child.Process.WaitForExit(3000)}}catch{}};throw}
}
function Get-TestClientResults($Children){
    $results=@{};$wait=[Diagnostics.Stopwatch]::StartNew()
    $reads=@(foreach($child in $Children){[pscustomobject]@{Child=$child;Task=$child.Process.StandardOutput.ReadLineAsync()}})
    while($wait.Elapsed.TotalSeconds -lt 20 -and @($reads | Where-Object {-not $_.Task.IsCompleted}).Count -gt 0){Start-Sleep -Milliseconds 100}
    foreach($entry in $reads){
        $child=$entry.Child
        if(-not $entry.Task.IsCompleted -or $child.Process.HasExited){continue}
        try{$value=$entry.Task.Result | ConvertFrom-Json -ErrorAction Stop;if($value.TcpOk -is [bool] -and $value.UdpOk -is [bool]){$results[$child.Label]=[pscustomobject]@{Pid=$child.ProcessId;Data=$value}}}catch{}
    }
    return $results
}
function Stop-TestClients($Children){
    $failures=@()
    foreach($child in $Children){try{if(-not $child.Process.HasExited){$child.Process.StandardInput.WriteLine('STOP');$child.Process.StandardInput.Close();if(-not $child.Process.WaitForExit(3000)){$child.Process.Kill();[void]$child.Process.WaitForExit(3000)}}}catch{$failures+=('client '+$child.Label)}}
    return $failures
}
function Get-TestTraceEvents([string]$Path){
    return @(Get-WinEvent -FilterHashtable @{Path=$Path;Id=@(12,42)} -Oldest -MaxEvents 30000 -ErrorAction Stop | Where-Object {$_.ProviderId -eq $providerGuid})
}
function Start-RealtimeObserver([string]$Session,[string]$TunGuid,[string]$TunSource){
    $parsed=[Net.IPAddress]::None;$validGuid=[Guid]::Empty
    if($Session -notmatch '^SNC-ETW-Lab-[a-f0-9]{32}$' -or -not [Guid]::TryParse($TunGuid,[ref]$validGuid) -or $validGuid -eq [Guid]::Empty -or -not [Net.IPAddress]::TryParse($TunSource,[ref]$parsed) -or $parsed.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork){throw 'Invalid observer parameters.'}
    $info=[Diagnostics.ProcessStartInfo]::new();$info.FileName=$observerPath
    $info.Arguments='-session '+$Session+' -tun-guid '+$validGuid.ToString()+' -tun-source '+$parsed.ToString()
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
function Invoke-GuardProof($Process,$Clients){
    if($null -eq $Process -or $Process.HasExited){throw 'Guard observer exited early.'}
    $cases=@(foreach($label in @('vpn','direct')){
        $client=$Clients[$label]
        if($null -eq $client -or [int]$client.Data.TcpSourcePort -le 0 -or [int]$client.Data.UdpSourcePort -le 0){throw 'Guard test client tuple missing.'}
        [pscustomobject]@{label=$label;network='tcp';source_port=[int]$client.Data.TcpSourcePort;pid=[int]$client.Pid}
        [pscustomobject]@{label=$label;network='udp';source_port=[int]$client.Data.UdpSourcePort;pid=[int]$client.Pid}
    })
    $json=ConvertTo-Json -InputObject $cases -Compress -Depth 4
    $encoded=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json))
    $Process.StandardInput.WriteLine('GUARD '+$encoded);$Process.StandardInput.Flush()
    $line=$Process.StandardOutput.ReadLineAsync()
    if(-not $line.Wait(30000) -or [string]::IsNullOrWhiteSpace($line.Result)){throw 'Guard test timed out.'}
    $value=$line.Result | ConvertFrom-Json -ErrorAction Stop
    if($value.phase -ne 'guard' -or @($value.results).Count -ne 4){throw 'Guard test response was invalid.'}
    return @($value.results)
}
function Convert-RealtimeEvents($Records){
    foreach($record in @($Records)){
        if($null -eq $record){continue}
        if($record.id -notin @(12,42) -or [uint64]$record.pid -gt [uint32]::MaxValue -or [uint64]$record.src -gt [uint32]::MaxValue -or [uint64]$record.dst -gt [uint32]::MaxValue -or [uint64]$record.src_port -gt 65535 -or [uint64]$record.dst_port -gt 65535){throw 'Realtime event is invalid.'}
        $props=@([pscustomobject]@{Value=[uint32]$record.pid},[pscustomobject]@{Value=0},[pscustomobject]@{Value=[uint32]$record.dst},[pscustomobject]@{Value=[uint32]$record.src},[pscustomobject]@{Value=[uint16]$record.dst_port},[pscustomobject]@{Value=[uint16]$record.src_port})
        [pscustomobject]@{Id=[int]$record.id;Properties=$props;ObservedUnixNs=[long]$record.seen_unix_ns;EtwClockDeltaMs=[Math]::Round(([double]([long]$record.seen_unix_ns-[long]$record.event_unix_ns))/1000000.0,2)}
    }
}
function Find-TunPacket($Packets,[string]$Network,[int]$SourcePort,[int]$DestinationPort,[string]$SourceIp){
    foreach($packet in @($Packets)){
        if($null -ne $packet -and [string]$packet.protocol -ceq $Network -and [string]$packet.source -ceq $SourceIp -and [string]$packet.dest -ceq '1.1.1.1' -and [int]$packet.src_port -eq $SourcePort -and [int]$packet.dst_port -eq $DestinationPort){return $packet}
    }
    return $null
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
$sessionStartAttempted=$false;$sessionStopped=$false;$sessionStarted=$false;$traceFilesRemoved=$false;$tun=$null;$children=@();$observer=$null;$realtime=$null;$realtimeQuery=$null;$realtimeObservations=@();$guardProof=@();$clientResults=@{};$observations=@();$stage='Preflight';$failure=$null;$failureDetail=$null;$cleanupFailures=@();$stopFinished=$null;$stopCode=$null;$sessionListedAfterStop=$null;$routeAfter=$false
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
    $stage='InspectLabTun'
    $tun=Inspect-LabTun
    $tcpPort=[int]$tun.TcpPort;$udpPort=[int]$tun.UdpPort
    $stage='StartRealtimeObserver'
    $observer=Start-RealtimeObserver $session $tun.TunGuid $tun.TunSource
    $stage='RunTunClients'
    $children=@(Start-TestClients $tun.TunSource)
    $clientResults=Get-TestClientResults $children
    $again=Inspect-LabTun;$routeAfter=($again.TunGuid -eq $tun.TunGuid -and $again.TunSource -eq $tun.TunSource)
    if(-not $routeAfter){throw 'The test TUN or route changed.'}
    $stage='ReadRealtimeObserver'
    Start-Sleep -Seconds 3
    $realtimeQuery=Query-RealtimeObserver $observer
    $realtimeEvents=@(Convert-RealtimeEvents $realtimeQuery.records)
    foreach($label in @('vpn','direct','block')){
        $client=$clientResults[$label];$liveTcp=$null;$liveUdp=$null
        if($null -ne $client -and [int]$client.Data.TcpSourcePort -gt 0){$liveTcp=Find-TestEvent $realtimeEvents 12 $client.Pid ([int]$client.Data.TcpSourcePort) $tcpPort $tun.TunSource}
        if($null -ne $client -and [int]$client.Data.UdpSourcePort -gt 0){$liveUdp=Find-TestEvent $realtimeEvents 42 $client.Pid ([int]$client.Data.UdpSourcePort) $udpPort $tun.TunSource}
        $realtimeObservations += [pscustomobject]@{Label=$label;TcpMatched=($null -ne $liveTcp);UdpMatched=($null -ne $liveUdp);TcpObservedAfterReturnMs=if($liveTcp){Get-ObservedAfterReturnMs $liveTcp $client.Data.TcpAfterUtc}else{$null};UdpObservedAfterReturnMs=if($liveUdp){Get-ObservedAfterReturnMs $liveUdp $client.Data.UdpAfterUtc}else{$null};TcpEtwClockDeltaMs=if($liveTcp){$liveTcp.EtwClockDeltaMs}else{$null};UdpEtwClockDeltaMs=if($liveUdp){$liveUdp.EtwClockDeltaMs}else{$null}}
    }
    $stage='TestIndependentGuard'
    $guardProof=@(Invoke-GuardProof $observer $clientResults)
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
        $client=$clientResults[$label];$tcpEvent=$null;$udpEvent=$null;$liveTcp=$null;$liveUdp=$null;$tunTcp=$null;$tunUdp=$null
        if($null -ne $client -and [int]$client.Data.TcpSourcePort -gt 0){$tcpEvent=Find-TestEvent $events 12 $client.Pid ([int]$client.Data.TcpSourcePort) $tcpPort $tun.TunSource;$liveTcp=Find-TestEvent $realtimeEvents 12 $client.Pid ([int]$client.Data.TcpSourcePort) $tcpPort $tun.TunSource;$tunTcp=Find-TunPacket $realtime.tun_packets 'tcp' ([int]$client.Data.TcpSourcePort) $tcpPort $tun.TunSource}
        if($null -ne $client -and [int]$client.Data.UdpSourcePort -gt 0){$udpEvent=Find-TestEvent $events 42 $client.Pid ([int]$client.Data.UdpSourcePort) $udpPort $tun.TunSource;$liveUdp=Find-TestEvent $realtimeEvents 42 $client.Pid ([int]$client.Data.UdpSourcePort) $udpPort $tun.TunSource;$tunUdp=Find-TunPacket $realtime.tun_packets 'udp' ([int]$client.Data.UdpSourcePort) $udpPort $tun.TunSource}
        $observations += [pscustomobject]@{Label=$label;ClientCompleted=($null -ne $client);TcpConnected=($null -ne $client -and [bool]$client.Data.TcpOk);UdpSent=($null -ne $client -and [bool]$client.Data.UdpOk);UdpResponse=($null -ne $client -and [bool]$client.Data.UdpResponse);OfflineTcpMatched=($null -ne $tcpEvent);OfflineUdpMatched=($null -ne $udpEvent);RealtimeTcpMatched=($null -ne $liveTcp);RealtimeUdpMatched=($null -ne $liveUdp);TunTcpMatched=($null -ne $tunTcp);TunUdpMatched=($null -ne $tunUdp);TcpObservedAfterReturnMs=if($liveTcp){Get-ObservedAfterReturnMs $liveTcp $client.Data.TcpAfterUtc}else{$null};UdpObservedAfterReturnMs=if($liveUdp){Get-ObservedAfterReturnMs $liveUdp $client.Data.UdpAfterUtc}else{$null}}
    }
}catch{$failure='Experiment stopped at '+$stage;$failureDetail=$_.Exception.Message}
finally{
    $cleanupFailures+=@(Stop-TestClients $children)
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
$positive=@($observations | Where-Object {$_.Label -in @('vpn','direct')})
$guardPassed=($guardProof.Count -eq 4)
foreach($label in @('vpn','direct')){foreach($network in @('tcp','udp')){
    $entry=@($guardProof | Where-Object {$_.label -eq $label -and $_.network -eq $network})
    if($entry.Count -ne 1 -or -not $entry[0].owner_matched_pid -or -not $entry[0].used_forged_process_info){$guardPassed=$false;continue}
    if($label -eq 'vpn' -and ($entry[0].allowed -or $entry[0].fake_dialed -or $entry[0].fake_write -or $entry[0].owner_path_is_direct)){$guardPassed=$false}
    if($label -eq 'direct' -and (-not $entry[0].allowed -or -not $entry[0].fake_dialed -or -not $entry[0].fake_write -or -not $entry[0].owner_path_is_direct)){$guardPassed=$false}
}}
$observed=($null -eq $failure -and $sessionStarted -and $sessionStopped -and $traceFilesRemoved -and $routeAfter -and $guardPassed -and $positive.Count -eq 2 -and @($positive | Where-Object {-not $_.TcpConnected -or -not $_.UdpResponse -or -not $_.OfflineTcpMatched -or -not $_.OfflineUdpMatched -or -not $_.RealtimeTcpMatched -or -not $_.RealtimeUdpMatched -or -not $_.TunTcpMatched -or -not $_.TunUdpMatched}).Count -eq 0)
$statistics=if($realtime){$realtime}else{$realtimeQuery}
[pscustomobject]@{Phase='TunEtwCorrelationExperiment';Result=if($observed){'MATCHES_OBSERVED'}elseif($failure -or $cleanupFailures.Count){'ERROR'}else{'INCONCLUSIVE'};Provider=$providerName;SessionStarted=$sessionStarted;SessionStopped=$sessionStopped;StopFinished=$stopFinished;StopCode=$stopCode;SessionListedAfterStop=$sessionListedAfterStop;TraceFilesRemoved=$traceFilesRemoved;TraceMayHaveContainedOtherGuestNetworkMetadata=$true;SessionLossQueryOK=if($statistics){[bool]$statistics.session_query_ok}else{$false};SessionEventsLost=if($statistics){[uint32]$statistics.session_events_lost}else{$null};RealtimeBuffersLost=if($statistics){[uint32]$statistics.realtime_buffers_lost}else{$null};ConsumerLost=if($statistics){[uint64]$statistics.consumer_lost}else{$null};ConsumerErrors=if($statistics){[uint64]$statistics.consumer_errors}else{$null};ParseErrors=if($statistics){[uint64]$statistics.parse_errors}else{$null};Truncated=if($statistics){[bool]$statistics.truncated}else{$null};TunReadErrors=if($statistics){[uint64]$statistics.tun_read_errors}else{$null};TunTruncated=if($statistics){[bool]$statistics.tun_truncated}else{$null};TestRouteUsesTunAfter=$routeAfter;RealtimeMatchesBeforeStop=$realtimeObservations;Matches=$observations;GuardProofPassed=$guardPassed;GuardUsesRealTrafficEvidence=$true;GuardDirectDialerIsInMemory=$true;GuardChecks=$guardProof;Error=$failure;ErrorDetail=$failureDetail;CleanupFailures=$cleanupFailures;GuestNetworkConfigurationChanged=$false;ExternalNetworkTested=$true}
