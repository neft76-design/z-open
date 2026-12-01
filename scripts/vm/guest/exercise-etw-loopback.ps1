#requires -Version 5.1
<# Future separately approved guest-only experiment. Never run on the host. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$labRoot='C:\ProgramData\SNC-Lab-7d9acfe97bf34e608a60948a556df0bd\test-clients'
$expectedClientHash='3247BCFD60F6DD25F34CB74B5889AB10EF1B3EC72B4D4B3D95B5B25B534560B8'
$providerName='Microsoft-Windows-Kernel-Network'
$providerGuid=[Guid]'7dd42a49-5329-4832-8dfd-43d979153a88'
$logman=Join-Path $env:SystemRoot 'System32\logman.exe'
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
$sessionStartAttempted=$false;$sessionStopped=$false;$sessionStarted=$false;$traceFilesRemoved=$false;$listeners=$null;$children=@();$clientResults=@{};$observations=@();$stage='Preflight';$failure=$null;$cleanupFailures=@()
try{
    $dirAcl=Get-Acl -LiteralPath $root -ErrorAction Stop
    $allowed=@($identity.User.Value,'S-1-5-18','S-1-5-32-544')
    $unexpected=@($dirAcl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object {$_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $allowed})
    if(-not $dirAcl.AreAccessRulesProtected -or $unexpected.Count -ne 0){throw 'ETW staging ACL is not restricted.'}
    if(Test-SessionListed $session){throw 'The unique ETW session name is already in use.'}
    $stage='StartTrace'
    $trace=Join-Path $root 'network.etl'
    $sessionStartAttempted=$true
    $start=Invoke-TraceUtility ('start -ets '+$session+' -p '+$providerName+' 0x10 0xff -o '+$trace+' -max 16')
    if(-not $start.Finished -or $start.Code -ne 0){throw 'ETW tracing did not start.'}
    $sessionStarted=$true
    $stage='StartLoopback'
    $listeners=Start-LoopbackListeners
    $tcpPort=[int]$listeners.TcpPort;$udpPort=[int]$listeners.UdpPort
    $stage='RunLoopbackClients'
    $children=@(Start-TestClients $tcpPort $udpPort)
    $clientResults=Get-TestClientResults $children
    $stage='StopTrace'
    $stop=Invoke-TraceUtility ('stop -ets '+$session)
    if(-not $stop.Finished -or $stop.Code -ne 0 -or (Test-SessionListed $session)){throw 'The ETW session did not stop.'}
    $sessionStopped=$true
    $stage='ReadTrace'
    $traces=@(Get-ChildItem -LiteralPath $root -File -Force -ErrorAction Stop | Where-Object {$_.Name -match '^network(?:_[0-9]{6})?\.etl$' -and -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint)})
    if($traces.Count -ne 1){throw 'The unique ETW trace file was not found.'}
    $events=@(Get-TestTraceEvents $traces[0].FullName)
    foreach($label in @('vpn','direct','block')){
        $client=$clientResults[$label];$tcpEvent=$null;$udpEvent=$null
        if($null -ne $client -and $client.Data.TcpOk -and [int]$client.Data.TcpSourcePort -gt 0){$tcpEvent=Find-TestEvent $events 12 $client.Pid ([int]$client.Data.TcpSourcePort) $tcpPort}
        if($null -ne $client -and $client.Data.UdpOk -and [int]$client.Data.UdpSourcePort -gt 0){$udpEvent=Find-TestEvent $events 42 $client.Pid ([int]$client.Data.UdpSourcePort) $udpPort}
        $observations += [pscustomobject]@{Label=$label;ClientCompleted=($null -ne $client -and $client.Data.TcpOk -and $client.Data.UdpOk);TcpTupleMatched=($null -ne $tcpEvent);UdpTupleMatched=($null -ne $udpEvent);TcpEventMinusConnectReturnMs=if($tcpEvent -and $tcpEvent.TimeCreated -and $client.Data.TcpAfterUtc){[Math]::Round(($tcpEvent.TimeCreated.ToUniversalTime()-[DateTime]::Parse($client.Data.TcpAfterUtc).ToUniversalTime()).TotalMilliseconds,1)}else{$null};UdpEventMinusSendReturnMs=if($udpEvent -and $udpEvent.TimeCreated -and $client.Data.UdpAfterUtc){[Math]::Round(($udpEvent.TimeCreated.ToUniversalTime()-[DateTime]::Parse($client.Data.UdpAfterUtc).ToUniversalTime()).TotalMilliseconds,1)}else{$null}}
    }
}catch{$failure='Experiment stopped at '+$stage}
finally{
    $cleanupFailures+=@(Stop-TestClients $children)
    $cleanupFailures+=@(Stop-LoopbackListeners $listeners)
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
$observed=($null -eq $failure -and $sessionStarted -and $sessionStopped -and $traceFilesRemoved -and $observations.Count -eq 3 -and @($observations | Where-Object {-not $_.ClientCompleted -or -not $_.TcpTupleMatched -or -not $_.UdpTupleMatched}).Count -eq 0)
[pscustomobject]@{Phase='EtwLoopbackExperiment';Result=if($observed){'MATCHES_OBSERVED'}elseif($failure -or $cleanupFailures.Count){'ERROR'}else{'INCONCLUSIVE'};Provider=$providerName;SessionStarted=$sessionStarted;SessionStopped=$sessionStopped;TraceFilesRemoved=$traceFilesRemoved;TraceMayHaveContainedOtherGuestNetworkMetadata=$true;EventLossMeasured=$false;Matches=$observations;Error=$failure;CleanupFailures=$cleanupFailures;GuestNetworkConfigurationChanged=$false;ExternalNetworkTested=$false}
