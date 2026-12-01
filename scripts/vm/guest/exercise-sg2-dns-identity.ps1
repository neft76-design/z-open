#requires -Version 5.1
<# Future separately authorised routing experiment; never run directly on host. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$targetGuid=[Guid]'B4A6E992-7AA9-46F5-9A1D-3136153713DE'
$directory='C:\ProgramData\SNC-Isolation-Lab-ddfa9ff5706241d988fe46c0ac1eb0b6'
$probe=Join-Path $directory 'sg2-dns-identity-probe.exe'
$capture=Join-Path $directory 'sg2-dns-telemetry-observer.exe'
$activeClient=Join-Path $directory 'sg2-active-client.exe'
$arpProbe=Join-Path $directory 'arp-probe.exe'
$profilePath='C:\ProgramData\SNC-Lab-7d9acfe97bf34e608a60948a556df0bd\hysteria-outbound.json'
$desktopProfilePath='C:\ProgramData\sing-box\profiles\26d3ee3b-d339-4922-935e-8a3d78ef0cb4.json'
$expectedProbeHash='89F8EC54549617C81AC9D09B8F8E983F830DCBE2395C3157E506CF5630C1C99A'
$expectedArpHash='4945C6E83F0C71AADD9141CAE4B66B5E0F80A177160B4A3C26626C8D9E61781E'
$driver='C:\Windows\System32\drivers\npcap.sys'
if (-not (Test-Path -LiteralPath $probe -PathType Leaf) -or (Get-FileHash -LiteralPath $probe -Algorithm SHA256).Hash -ne $expectedProbeHash) { throw 'The approved uplink probe is missing or changed.' }
if (-not (Test-Path -LiteralPath $arpProbe -PathType Leaf) -or (Get-FileHash -LiteralPath $arpProbe -Algorithm SHA256).Hash -ne $expectedArpHash) { throw 'The approved ARP probe is missing or changed.' }
$captureItem=Get-Item -LiteralPath $capture -Force -ErrorAction Stop
if($captureItem.PSIsContainer -or ($captureItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -or (Get-FileHash -LiteralPath $capture -Algorithm SHA256).Hash -ne '7FBFBADFF05C32B7C080915ACC7D193F41DEA2EEF14C41B78B610B6BCE522177'){throw 'The guest capture observer is missing or changed.'}
$activeItem=Get-Item -LiteralPath $activeClient -Force -ErrorAction Stop
if($activeItem.PSIsContainer -or ($activeItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -or (Get-FileHash -LiteralPath $activeClient -Algorithm SHA256).Hash -ne '8D874BA1075652D9142A487ECD6E50910D1C9B00C6EB53BF758C892C8F3D250E'){throw 'The guest active client is missing or changed.'}
$profileItem=Get-Item -LiteralPath $profilePath -Force -ErrorAction Stop
if($profileItem.PSIsContainer -or ($profileItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $profileItem.Length -le 0 -or $profileItem.Length -gt 65536){throw 'The guest VPN profile file is invalid.'}
$acl=Get-Acl -LiteralPath $profilePath -ErrorAction Stop
$identity=[Security.Principal.WindowsIdentity]::GetCurrent();$allowed=@($identity.User.Value,'S-1-5-18','S-1-5-32-544')
$unexpected=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object {$_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $allowed})
if($unexpected.Count -gt 0){throw 'The VPN profile ACL is not restricted.'}
$desktopItem=Get-Item -LiteralPath $desktopProfilePath -Force -ErrorAction Stop
if($desktopItem.PSIsContainer -or ($desktopItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $desktopItem.Length -le 0 -or $desktopItem.Length -gt 1048576){throw 'The Desktop reference profile file is invalid.'}
$desktopAcl=Get-Acl -LiteralPath $desktopProfilePath -ErrorAction Stop
$unexpectedDesktop=@($desktopAcl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object {$_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $allowed})
if($unexpectedDesktop.Count -gt 0){throw 'The Desktop reference profile ACL is not restricted.'}
if ((Get-AuthenticodeSignature -LiteralPath $driver -ErrorAction Stop).Status -ne 'Valid' -or (Get-FileHash -LiteralPath $driver -Algorithm SHA256).Hash -ne 'FC31A31243FF0DC2427EBE6B429ADE2AED33A336CD767D6F403D2ED96738A07B') { throw 'Npcap driver signature or hash changed.' }
if ([string](Get-Service -Name 'npcap' -ErrorAction Stop).Status -ne 'Running') { throw 'Npcap is not running.' }
$testRoot='C:\ProgramData\SNC-Lab-7d9acfe97bf34e608a60948a556df0bd\test-clients'
$observer='C:\ProgramData\SNC-Lab-7d9acfe97bf34e608a60948a556df0bd\probe-external-observer-v2.ps1'
if(-not (Test-Path -LiteralPath $observer -PathType Leaf) -or (Get-FileHash -LiteralPath $observer -Algorithm SHA256).Hash -ne 'A683A10190B7D8465F5B2A2C55835CDC577ADDF16D1B4F24D1C8FDD423D0A34E'){throw 'The existing test observer is missing or changed.'}
foreach($label in @('vpn','direct','block')){
    $client=Join-Path $testRoot ('snc-'+$label+'-test.exe')
    if(-not (Test-Path -LiteralPath $client -PathType Leaf) -or (Get-AuthenticodeSignature -LiteralPath $client -ErrorAction Stop).Status -ne 'Valid' -or (Get-FileHash -LiteralPath $client -Algorithm SHA256).Hash -ne '3247BCFD60F6DD25F34CB74B5889AB10EF1B3EC72B4D4B3D95B5B25B534560B8'){throw 'A signed guest test application is unavailable or changed.'}
}
if([string](Get-Service -Name 'sing-box-daemon' -ErrorAction Stop).Status -ne 'Running'){throw 'The original guest sing-box service is not running.'}
if($null -ne (Get-NetAdapter -Name 'SNC-Isolation-TUN' -IncludeHidden -ErrorAction SilentlyContinue)){throw 'The test TUN name is already in use.'}
$allAdapters=@(Get-NetAdapter -IncludeHidden -ErrorAction Stop)
$adapters=@($allAdapters | Where-Object {[Guid]$_.InterfaceGuid -eq $targetGuid})
if ($adapters.Count -ne 1 -or $adapters[0].Name -ne 'Ethernet 2' -or -not $adapters[0].HardwareInterface -or [string]$adapters[0].Status -ne 'Up' -or $adapters[0].InterfaceDescription -notmatch 'Hyper-V') { throw 'The exact guest Ethernet adapter was not confirmed.' }
$oldTun=@($allAdapters | Where-Object {$_.Name -eq 'SNC-Lab-TUN' -and -not $_.HardwareInterface -and [string]$_.Status -eq 'Up' -and $_.InterfaceDescription -match 'sing-tun'})
if($oldTun.Count -ne 1){throw 'The original guest TUN could not be confirmed.'}
$oldTunGuid=[Guid]$oldTun[0].InterfaceGuid
$unexpectedActive=@($allAdapters | Where-Object {[string]$_.Status -eq 'Up' -and [Guid]$_.InterfaceGuid -ne $targetGuid -and [Guid]$_.InterfaceGuid -ne $oldTunGuid})
if($unexpectedActive.Count -ne 0){throw 'An unexpected active guest adapter prevents the isolation experiment.'}
$adapter=$adapters[0]
$bindings=@(Get-NetAdapterBinding -Name $adapter.Name -IncludeHidden -ErrorAction Stop)
$initial=@($bindings | Where-Object {$_.ComponentID -in @('ms_tcpip','ms_tcpip6')})
$npf=@($bindings | Where-Object {$_.ComponentID -eq 'nmap_npcap'})
if ($initial.Count -ne 2 -or @($initial | Where-Object {-not $_.Enabled}).Count -ne 0 -or $npf.Count -ne 1 -or -not $npf[0].Enabled) { throw 'Expected IPv4, IPv6 and Npcap bindings were not confirmed.' }
$routes=@(Get-NetRoute -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction Stop | Where-Object {$_.NextHop -and $_.NextHop -ne '0.0.0.0'} | Sort-Object RouteMetric)
if ($routes.Count -ne 1) { throw 'The guest adapter must have exactly one IPv4 default gateway.' }
$gateway=[Net.IPAddress]::Parse([string]$routes[0].NextHop)
if ($gateway.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or [Net.IPAddress]::IsLoopback($gateway)) { throw 'The guest gateway is not a suitable IPv4 peer.' }

function Invoke-CheckedProcess([string]$Executable,[string]$Arguments,[int]$TimeoutMs,[string]$SecretPath='') {
    $psi=[Diagnostics.ProcessStartInfo]::new()
    $psi.FileName=$Executable; $psi.Arguments=$Arguments; $psi.UseShellExecute=$false; $psi.CreateNoWindow=$true
    $psi.RedirectStandardOutput=$true; $psi.RedirectStandardError=$true
    $psi.RedirectStandardInput=([bool]$SecretPath)
    $process=[Diagnostics.Process]::Start($psi)
    if($SecretPath){
        $secret=$null
        try{
            $source=[IO.File]::ReadAllText($SecretPath,[Text.Encoding]::UTF8) | ConvertFrom-Json -ErrorAction Stop
            $desktop=[IO.File]::ReadAllText($desktopProfilePath,[Text.Encoding]::UTF8) | ConvertFrom-Json -ErrorAction Stop
            $reference=@($desktop.outbounds | Where-Object {$_.type -eq 'hysteria2' -and $_.tag -eq 'vpn'})
            if($reference.Count -ne 1){throw 'Reference outbound unavailable.'}
            $reference=$reference[0]
            if([string]$source.password -cne [string]$reference.password -or [int]$source.server_port -ne [int]$reference.server_port -or [string]$source.tls.server_name -cne [string]$reference.tls.server_name -or [string]$source.obfs.type -cne [string]$reference.obfs.type -or [string]$source.obfs.password -cne [string]$reference.obfs.password){throw 'VPN profiles differ.'}
            $address=[Net.IPAddress]::None
            if(-not [Net.IPAddress]::TryParse([string]$reference.server,[ref]$address) -or $address.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork){throw 'Reference address invalid.'}
            $source | Add-Member -MemberType NoteProperty -Name 'lab_reference_ipv4' -Value $address.ToString() -Force
            $secret=$source | ConvertTo-Json -Depth 10 -Compress
            $process.StandardInput.Write($secret);$process.StandardInput.Close()
        }
        catch{if(-not $process.HasExited){$process.Kill()};throw 'Guest profile could not be provided to the probe.'}
        finally{$secret=$null;$source=$null;$desktop=$null;$reference=$null;$address=$null}
    }
    if (-not $process.WaitForExit($TimeoutMs)) {
        $process.Kill(); [void]$process.WaitForExit(3000)
        return [pscustomobject]@{Finished=$false;ExitCode=$null;Stdout='';Stderr='Process watchdog timeout.'}
    }
    [pscustomobject]@{Finished=$true;ExitCode=$process.ExitCode;Stdout=$process.StandardOutput.ReadToEnd();Stderr=$process.StandardError.ReadToEnd()}
}

# This file is incorporated into the guest-only, GUID-gated experiment.
function Invoke-Sg2Trace([string]$Arguments,[int]$TimeoutMs=10000){
    $info=[Diagnostics.ProcessStartInfo]::new();$info.FileName=Join-Path $env:SystemRoot 'System32\logman.exe';$info.Arguments=$Arguments;$info.UseShellExecute=$false;$info.CreateNoWindow=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
    $p=[Diagnostics.Process]::Start($info);$out=$p.StandardOutput.ReadToEndAsync();$err=$p.StandardError.ReadToEndAsync()
    if(-not $p.WaitForExit($TimeoutMs)){try{$p.Kill();[void]$p.WaitForExit(3000)}catch{};return [pscustomobject]@{Finished=$false;Code=$null;Stdout=''}}
    if(-not $out.Wait(3000) -or -not $err.Wait(3000)){return [pscustomobject]@{Finished=$false;Code=$null;Stdout=''}}
    return [pscustomobject]@{Finished=$true;Code=$p.ExitCode;Stdout=$out.Result}
}
function Test-Sg2TraceListed([string]$Name){
    if($Name -notmatch '^SNC-ETW-Lab-[a-f0-9]{32}$'){throw 'Invalid ETW session name.'}
    $r=Invoke-Sg2Trace ('query '+$Name+' -ets')
    if(-not $r.Finished){throw 'ETW session query timed out.'}
    if($r.Code -eq 0){return $true}
    if($r.Code -eq -2144337918){return $false} # PLA_E_DCS_NOT_FOUND, 0x80300002.
    throw ('ETW session query failed; code='+$r.Code)
}
function Start-Sg2Capture {
    $info=[Diagnostics.ProcessStartInfo]::new();$info.FileName=$capture;$info.Arguments='-adapter-guid '+$targetGuid.ToString();$info.UseShellExecute=$false;$info.CreateNoWindow=$true;$info.RedirectStandardInput=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
    $p=[Diagnostics.Process]::Start($info)
    try{$line=$p.StandardOutput.ReadLineAsync();if(-not $line.Wait(10000) -or [string]::IsNullOrWhiteSpace($line.Result)){throw 'Capture not ready.'};$r=$line.Result | ConvertFrom-Json -ErrorAction Stop;if($r.phase -ne 'ready' -or $r.capture_only -ne $true){throw 'Invalid capture readiness.'};return $p}catch{try{if(-not $p.HasExited){$p.Kill();[void]$p.WaitForExit(3000)}}catch{};throw}
}
function Start-Sg2Engine([string]$Session,[bool]$Misroute){
    if($Session -notmatch '^SNC-ETW-Lab-[a-f0-9]{32}$'){throw 'Invalid ETW session.'}
    $info=[Diagnostics.ProcessStartInfo]::new();$info.FileName=$probe;$info.Arguments='-adapter-guid '+$targetGuid.ToString()+' -mac '+$adapter.MacAddress+' -session '+$Session+$(if($Misroute){' -misroute'}else{''})
    $info.UseShellExecute=$false;$info.CreateNoWindow=$true;$info.RedirectStandardInput=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true;$p=[Diagnostics.Process]::Start($info)
    $source=$null;$desktop=$null;$reference=$null;$secret=$null;$ip=$null
    try{
        $source=[IO.File]::ReadAllText($profilePath,[Text.Encoding]::UTF8) | ConvertFrom-Json -ErrorAction Stop
        $desktop=[IO.File]::ReadAllText($desktopProfilePath,[Text.Encoding]::UTF8) | ConvertFrom-Json -ErrorAction Stop
        $reference=@($desktop.outbounds | Where-Object {$_.type -eq 'hysteria2' -and $_.tag -eq 'vpn'});if($reference.Count -ne 1){throw 'Reference missing.'};$reference=$reference[0]
        if([string]$source.password -cne [string]$reference.password -or [int]$source.server_port -ne [int]$reference.server_port -or [string]$source.tls.server_name -cne [string]$reference.tls.server_name -or [string]$source.obfs.type -cne [string]$reference.obfs.type -or [string]$source.obfs.password -cne [string]$reference.obfs.password){throw 'Profiles differ.'}
        $ip=[Net.IPAddress]::None;if(-not [Net.IPAddress]::TryParse([string]$reference.server,[ref]$ip) -or $ip.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or $ip.ToString() -in @('1.1.1.1','1.0.0.1','8.8.8.8')){throw 'Reference endpoint invalid.'}
        $source | Add-Member -MemberType NoteProperty -Name 'lab_reference_ipv4' -Value $ip.ToString() -Force;$secret=$source | ConvertTo-Json -Depth 10 -Compress
        $p.StandardInput.WriteLine($secret);$p.StandardInput.Flush();$secret=$null;$source=$null;$desktop=$null;$reference=$null;$ip=$null
        $line=$p.StandardOutput.ReadLineAsync();if(-not $line.Wait(45000) -or [string]::IsNullOrWhiteSpace($line.Result)){throw 'Engine not ready.'}
        $r=$line.Result | ConvertFrom-Json -ErrorAction Stop;if($r.phase -ne 'ready' -or $r.misroute -ne $Misroute){throw 'Invalid engine readiness.'};return $p
    }catch{try{if(-not $p.HasExited){$p.Kill();[void]$p.WaitForExit(3000)}}catch{};throw 'Guest engine or restricted profile could not be started.'}
    finally{$secret=$null;$source=$null;$desktop=$null;$reference=$null;$ip=$null}
}
function Invoke-Sg2Command($Process,[string]$Command,[string]$Expected){
    if($null -eq $Process -or $Process.HasExited){throw 'A test process exited early.'};$line=$Process.StandardOutput.ReadLineAsync();$Process.StandardInput.WriteLine($Command);$Process.StandardInput.Flush()
    if(-not $line.Wait(10000) -or [string]::IsNullOrWhiteSpace($line.Result)){throw 'Test process response timed out.'};$r=$line.Result | ConvertFrom-Json -ErrorAction Stop;if($r.phase -ne $Expected){throw 'Invalid test process response.'};return $r
}
function Stop-Sg2Process($Process){
    $r=Invoke-Sg2Command $Process 'STOP' 'finished';$Process.StandardInput.Close();if(-not $Process.WaitForExit(12000) -or $Process.ExitCode -ne 0){throw 'Test process did not stop cleanly.'};return $true
}
function Inspect-Sg2TcpPath($Engine){
    try{
        $listeners=@(Get-NetTCPConnection -OwningProcess $Engine.Id -State Listen -ErrorAction SilentlyContinue | Where-Object {$_.LocalAddress -eq '172.30.0.1'})
        $rules=@(Get-NetFirewallRule -PolicyStore ActiveStore -DisplayName ('sing-tun ('+$probe+')') -ErrorAction SilentlyContinue | Where-Object {[string]$_.Enabled -eq 'True' -and [string]$_.Direction -eq 'Inbound' -and [string]$_.Action -eq 'Allow'})
        $profiles=@(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop | ForEach-Object {[pscustomobject]@{Name=[string]$_.Name;Enabled=[string]$_.Enabled;DefaultInboundAction=[string]$_.DefaultInboundAction;AllowInboundRules=[string]$_.AllowInboundRules}})
        return [pscustomobject]@{TunListenerCount=$listeners.Count;InboundAllowRuleCount=$rules.Count;Profiles=$profiles;Error=$null}
    }catch{return [pscustomobject]@{TunListenerCount=$null;InboundAllowRuleCount=$null;Profiles=@();Error=$_.Exception.GetType().Name}}
}
function Start-Sg2Clients([string[]]$Labels=@('vpn','direct','block'),[string]$FixedTarget='') {
    if($Labels.Count -eq 0 -or @($Labels | Where-Object {$_ -notin @('vpn','direct','block')}).Count -ne 0 -or ($FixedTarget -and $FixedTarget -ne '1.1.1.1')){throw 'Unexpected test client selection.'}
    $body=@'
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$result=[ordered]@{HttpResponse=$false;HttpSourceIsTun=$false;HttpErrorStage=$null;TcpConnected=$false;TcpSourceIsTun=$false;HttpsResponse=$false;TcpErrorStage=$null;TcpErrorType=$null;TcpInnerType=$null;TcpErrorDetail=$null;TcpSocketError=$null;Tls13Available=$false;Tls13Response=$false;Tls13SourceIsTun=$false;Tls13ErrorStage=$null;Tls13ErrorType=$null;UdpSent=$false;DnsResponse=$false;UdpErrorStage=$null};$http=$null;$tcp=$null;$ssl=$null;$tcp13=$null;$ssl13=$null;$udp=$null;$stage='HttpCreate'
try{
    $http=[Net.Sockets.TcpClient]::new([Net.Sockets.AddressFamily]::InterNetwork);$stage='HttpConnect';$pending=$http.BeginConnect([Net.IPAddress]::Parse('__TARGET__'),80,$null,$null);if(-not $pending.AsyncWaitHandle.WaitOne(8000)){throw 'HTTP connect timeout.'};$http.EndConnect($pending);$result.HttpSourceIsTun=($http.Client.LocalEndPoint.Address.ToString() -eq '172.30.0.1')
    $stage='HttpExchange';$stream=$http.GetStream();$stream.ReadTimeout=8000;$stream.WriteTimeout=8000;$request=[Text.Encoding]::ASCII.GetBytes("GET / HTTP/1.1`r`nHost: cloudflare-dns.com`r`nConnection: close`r`n`r`n");$stream.Write($request,0,$request.Length);$response=[byte[]]::new(128);$n=$stream.Read($response,0,$response.Length);$result.HttpResponse=($n -ge 12 -and [Text.Encoding]::ASCII.GetString($response,0,$n).StartsWith('HTTP/1.'))
}catch{$result.HttpErrorStage=$stage}
$stage='TcpCreate'
try{
    $tcp=[Net.Sockets.TcpClient]::new([Net.Sockets.AddressFamily]::InterNetwork)
    $stage='TcpConnect';$pending=$tcp.BeginConnect([Net.IPAddress]::Parse('__TARGET__'),443,$null,$null);if(-not $pending.AsyncWaitHandle.WaitOne(8000)){throw 'TCP timeout.'};$tcp.EndConnect($pending);$result.TcpConnected=$true;$result.TcpSourceIsTun=($tcp.Client.LocalEndPoint.Address.ToString() -eq '172.30.0.1')
    $stage='Tls';$net=$tcp.GetStream();$net.ReadTimeout=8000;$net.WriteTimeout=8000;$ssl=[Net.Security.SslStream]::new($net,$false);$ssl.AuthenticateAsClient('cloudflare-dns.com',$null,[Security.Authentication.SslProtocols]::Tls12,$false)
    $stage='HttpsWrite';$request=[Text.Encoding]::ASCII.GetBytes("GET / HTTP/1.1`r`nHost: cloudflare-dns.com`r`nConnection: close`r`n`r`n");$ssl.Write($request,0,$request.Length)
    $stage='HttpsRead';$response=[byte[]]::new(128);$n=$ssl.Read($response,0,$response.Length);$result.HttpsResponse=($n -ge 12 -and [Text.Encoding]::ASCII.GetString($response,0,$n).StartsWith('HTTP/1.'))
}catch{$result.TcpErrorStage=$stage;$result.TcpErrorType=$_.Exception.GetType().Name;$base=$_.Exception.GetBaseException();$result.TcpInnerType=$base.GetType().Name;$result.TcpErrorDetail=$base.Message;$exception=$_.Exception;for($depth=0;$depth -lt 5 -and $null -ne $exception;$depth++){if($exception -is [Net.Sockets.SocketException]){$result.TcpSocketError=[string]$exception.SocketErrorCode;break};$exception=$exception.InnerException}}
$stage='Tls13Capability'
try{
    if([Enum]::GetNames([Security.Authentication.SslProtocols]) -notcontains 'Tls13'){throw 'TLS 1.3 is unavailable in this runtime.'};$result.Tls13Available=$true
    $stage='Tls13Connect';$tcp13=[Net.Sockets.TcpClient]::new([Net.Sockets.AddressFamily]::InterNetwork);$pending=$tcp13.BeginConnect([Net.IPAddress]::Parse('__TARGET__'),443,$null,$null);if(-not $pending.AsyncWaitHandle.WaitOne(8000)){throw 'TLS 1.3 connect timeout.'};$tcp13.EndConnect($pending);$result.Tls13SourceIsTun=($tcp13.Client.LocalEndPoint.Address.ToString() -eq '172.30.0.1')
    $stage='Tls13';$net13=$tcp13.GetStream();$net13.ReadTimeout=8000;$net13.WriteTimeout=8000;$ssl13=[Net.Security.SslStream]::new($net13,$false);$ssl13.AuthenticateAsClient('cloudflare-dns.com',$null,[Security.Authentication.SslProtocols]::Tls13,$false)
    $stage='Tls13Http';$request=[Text.Encoding]::ASCII.GetBytes("GET / HTTP/1.1`r`nHost: cloudflare-dns.com`r`nConnection: close`r`n`r`n");$ssl13.Write($request,0,$request.Length);$response=[byte[]]::new(128);$n=$ssl13.Read($response,0,$response.Length);$result.Tls13Response=($n -ge 12 -and [Text.Encoding]::ASCII.GetString($response,0,$n).StartsWith('HTTP/1.'))
}catch{$result.Tls13ErrorStage=$stage;$result.Tls13ErrorType=$_.Exception.GetBaseException().GetType().Name}
$stage='UdpCreate'
try{
    $udp=[Net.Sockets.UdpClient]::new([Net.Sockets.AddressFamily]::InterNetwork);$udp.Client.Bind([Net.IPEndPoint]::new([Net.IPAddress]::Parse('172.30.0.1'),0));$udp.Connect([Net.IPAddress]::Parse('__TARGET__'),53)
    $payload=[byte[]](0x53,0x4e,0x01,0x00,0,1,0,0,0,0,0,0,7,101,120,97,109,112,108,101,3,99,111,109,0,0,1,0,1)
    $stage='UdpSend';$null=$udp.Send($payload,$payload.Length);$result.UdpSent=$true;$stage='UdpReceive';$pending=$udp.ReceiveAsync();if($pending.Wait(8000)){$data=$pending.Result.Buffer;$result.DnsResponse=($data.Length -ge 12 -and $data[0] -eq 0x53 -and $data[1] -eq 0x4e -and ($data[2] -band 0x80) -ne 0 -and ($data[3] -band 0x0f) -eq 0 -and (([int]$data[6] * 256 + [int]$data[7]) -gt 0))}
}catch{$result.UdpErrorStage=$stage}
[pscustomobject]$result | ConvertTo-Json -Compress
try{$null=[Console]::ReadLine()}catch{}finally{if($ssl13){$ssl13.Dispose()};if($tcp13){$tcp13.Dispose()};if($ssl){$ssl.Dispose()};if($tcp){$tcp.Dispose()};if($http){$http.Dispose()};if($udp){$udp.Dispose()}}
'@
    $children=@();try{foreach($label in $Labels){
        $target=if($FixedTarget){$FixedTarget}else{switch($label){'vpn'{'1.0.0.1'} 'direct'{'1.1.1.1'} 'block'{'8.8.8.8'}}};$encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($body.Replace('__TARGET__',$target)))
        $info=[Diagnostics.ProcessStartInfo]::new();$info.FileName=Join-Path $testRoot ('snc-'+$label+'-test.exe');$info.Arguments='-NoLogo -NoProfile -NonInteractive -EncodedCommand '+$encoded;$info.UseShellExecute=$false;$info.CreateNoWindow=$true;$info.RedirectStandardInput=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
        $p=[Diagnostics.Process]::Start($info);$children += [pscustomobject]@{Label=$label;Process=$p}
    };return $children}catch{foreach($child in $children){try{if(-not $child.Process.HasExited){$child.Process.Kill();[void]$child.Process.WaitForExit(3000)}}catch{}};throw}
}
function Get-Sg2Clients($Children){
    $r=@{};$timer=[Diagnostics.Stopwatch]::StartNew();$reads=@(foreach($child in $Children){[pscustomobject]@{Child=$child;Task=$child.Process.StandardOutput.ReadLineAsync()}})
    while($timer.Elapsed.TotalSeconds -lt 40 -and @($reads | Where-Object {-not $_.Task.IsCompleted}).Count -gt 0){Start-Sleep -Milliseconds 100}
    foreach($entry in $reads){if($entry.Task.IsCompleted -and -not $entry.Child.Process.HasExited){try{$value=$entry.Task.Result | ConvertFrom-Json -ErrorAction Stop;if($value.HttpsResponse -is [bool] -and $value.DnsResponse -is [bool]){$r[$entry.Child.Label]=$value}}catch{}}};return $r
}
function Stop-Sg2Clients($Children){$failures=@();foreach($child in $Children){try{if(-not $child.Process.HasExited){$child.Process.StandardInput.WriteLine('STOP');$child.Process.StandardInput.Close();if(-not $child.Process.WaitForExit(3000)){$child.Process.Kill();[void]$child.Process.WaitForExit(3000)}}}catch{$failures+='client'}};return $failures}
function Start-Sg2SynchronizedUdp {
    $body=@'
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$udp=$null
try{
    $udp=[Net.Sockets.UdpClient]::new([Net.Sockets.AddressFamily]::InterNetwork)
    $udp.Client.Bind([Net.IPEndPoint]::new([Net.IPAddress]::Parse('172.30.0.1'),0))
    $udp.Connect([Net.IPAddress]::Parse('1.1.1.1'),53)
    [pscustomobject]@{Ready=$true;SourceIsTun=($udp.Client.LocalEndPoint.Address.ToString() -eq '172.30.0.1')} | ConvertTo-Json -Compress
    if([Console]::ReadLine() -ne 'GO'){throw 'Test signal missing.'}
    $payload=[byte[]](__ID__,1,0,0,1,0,0,0,0,0,0,7,101,120,97,109,112,108,101,3,99,111,109,0,0,1,0,1)
    $result=[ordered]@{UdpSent=$false;DnsResponse=$false;SentTicks=[long]0;ErrorType=$null}
    try{
        $result.SentTicks=[Diagnostics.Stopwatch]::GetTimestamp()
        $result.UdpSent=($udp.Send($payload,$payload.Length) -eq $payload.Length)
        $pending=$udp.ReceiveAsync()
        if($pending.Wait(8000)){$data=$pending.Result.Buffer;$result.DnsResponse=($data.Length -ge 12 -and $data[0] -eq $payload[0] -and $data[1] -eq $payload[1] -and ($data[2] -band 0x80) -ne 0)}
    }catch{$result.ErrorType=$_.Exception.GetBaseException().GetType().Name}
    [pscustomobject]$result | ConvertTo-Json -Compress
    $null=[Console]::ReadLine()
}finally{if($udp){$udp.Dispose()}}
'@
    $children=@()
    try{
        foreach($label in @('vpn','direct')){
            $id=if($label -eq 'vpn'){'0x56,0x50'}else{'0x44,0x52'}
            $encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($body.Replace('__ID__',$id)))
            $info=[Diagnostics.ProcessStartInfo]::new();$info.FileName=Join-Path $testRoot ('snc-'+$label+'-test.exe');$info.Arguments='-NoLogo -NoProfile -NonInteractive -EncodedCommand '+$encoded;$info.UseShellExecute=$false;$info.CreateNoWindow=$true;$info.RedirectStandardInput=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
            $process=[Diagnostics.Process]::Start($info);$children += [pscustomobject]@{Label=$label;Process=$process;Ready=$null}
        }
        $reads=@(foreach($child in $children){[pscustomobject]@{Child=$child;Task=$child.Process.StandardOutput.ReadLineAsync()}})
        $timer=[Diagnostics.Stopwatch]::StartNew()
        while($timer.Elapsed.TotalSeconds -lt 15 -and @($reads | Where-Object {-not $_.Task.IsCompleted}).Count -gt 0){Start-Sleep -Milliseconds 25}
        foreach($entry in $reads){if(-not $entry.Task.IsCompleted -or $entry.Child.Process.HasExited){throw 'Synchronized UDP client did not become ready.'};$entry.Child.Ready=$entry.Task.Result | ConvertFrom-Json -ErrorAction Stop;if(-not $entry.Child.Ready.Ready -or -not $entry.Child.Ready.SourceIsTun){throw 'Synchronized UDP source is not the test TUN.'}}
        return $children
    }catch{foreach($child in $children){try{if(-not $child.Process.HasExited){$child.Process.Kill();[void]$child.Process.WaitForExit(3000)}}catch{}};throw}
}
function Invoke-Sg2SynchronizedUdp($Children){
    $reads=@(foreach($child in $Children){[pscustomobject]@{Child=$child;Task=$child.Process.StandardOutput.ReadLineAsync()}})
    foreach($child in $Children){if($child.Process.HasExited){throw 'Synchronized UDP client exited early.'};$child.Process.StandardInput.WriteLine('GO');$child.Process.StandardInput.Flush()}
    $timer=[Diagnostics.Stopwatch]::StartNew();while($timer.Elapsed.TotalSeconds -lt 15 -and @($reads | Where-Object {-not $_.Task.IsCompleted}).Count -gt 0){Start-Sleep -Milliseconds 25}
    $result=@{};foreach($entry in $reads){if(-not $entry.Task.IsCompleted -or $entry.Child.Process.HasExited){throw 'Synchronized UDP client did not return results.'};$result[$entry.Child.Label]=$entry.Task.Result | ConvertFrom-Json -ErrorAction Stop}
    return $result
}
function Start-Sg2ActiveClient {
    $info=[Diagnostics.ProcessStartInfo]::new();$info.FileName=$activeClient;$info.UseShellExecute=$false;$info.CreateNoWindow=$true;$info.RedirectStandardInput=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
    $p=[Diagnostics.Process]::Start($info)
    try{$line=$p.StandardOutput.ReadLineAsync();if(-not $line.Wait(25000) -or [string]::IsNullOrWhiteSpace($line.Result)){throw 'Active positive control timed out.'};$before=$line.Result | ConvertFrom-Json -ErrorAction Stop;return [pscustomobject]@{Process=$p;Before=$before}}catch{try{if(-not $p.HasExited){$p.Kill();[void]$p.WaitForExit(3000)}}catch{};throw}
}
function Inspect-Sg2ActiveSocket($Active){
    try{
        if($null -eq $Active -or $Active.Process.HasExited){throw 'Active client is not running.'}
        $pidValue=$Active.Process.Id
        $tcp=@(Get-NetTCPConnection -OwningProcess $pidValue -State Established -ErrorAction Stop | Where-Object {$_.LocalAddress -eq '172.30.0.1' -and $_.RemoteAddress -eq '1.1.1.1' -and $_.RemotePort -eq 443})
        $udp=@(Get-NetUDPEndpoint -OwningProcess $pidValue -ErrorAction Stop | Where-Object {$_.LocalAddress -eq '172.30.0.1'})
        return [pscustomobject]@{TcpEstablished=($tcp.Count -eq 1);UdpBound=($udp.Count -ge 1);Error=$null}
    }catch{return [pscustomobject]@{TcpEstablished=$false;UdpBound=$false;Error=$_.Exception.GetType().Name}}
}
function Invoke-Sg2ActiveClient($Active){
    if($null -eq $Active -or $Active.Process.HasExited){throw 'Active client exited early.'};$line=$Active.Process.StandardOutput.ReadLineAsync();$Active.Process.StandardInput.WriteLine('GO');$Active.Process.StandardInput.Flush()
    if(-not $line.Wait(18000) -or [string]::IsNullOrWhiteSpace($line.Result)){throw 'Active client response timed out.'};return ($line.Result | ConvertFrom-Json -ErrorAction Stop)
}
function Stop-Sg2ActiveClient($Active){
    if($null -eq $Active){return @()};try{if(-not $Active.Process.HasExited){$Active.Process.StandardInput.WriteLine('STOP');$Active.Process.StandardInput.Close();if(-not $Active.Process.WaitForExit(3000)){$Active.Process.Kill();[void]$Active.Process.WaitForExit(3000)}};return @()}catch{return @('active client')}
}
function Get-Sg2Count($Value,[string]$Name){if($null -eq $Value -or $null -eq $Value.counts -or $null -eq $Value.counts.PSObject.Properties[$Name]){return 0};return [int]$Value.counts.$Name}
function Invoke-RoutingProbe([bool]$Misroute,[bool]$ObserverLoss=$false,[bool]$SameTarget=$false,[bool]$SynchronizedUdp=$false){
    $id=[Guid]::NewGuid().ToString('N');$base=[IO.Path]::GetFullPath([Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)).TrimEnd('\');$root=Join-Path $base ('SNC-ETW-Lab-'+$id);$session='SNC-ETW-Lab-'+$id
    if([IO.Directory]::GetParent($root).FullName.TrimEnd('\') -ne $base -or (Test-Path -LiteralPath $root)){throw 'Unexpected ETW directory.'}
    $identity=[Security.Principal.WindowsIdentity]::GetCurrent();$security=[Security.AccessControl.DirectorySecurity]::new();$security.SetAccessRuleProtection($true,$false);$inherit=[Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit
    foreach($sid in @($identity.User,[Security.Principal.SecurityIdentifier]::new('S-1-5-18'),[Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))){$rule=[Security.AccessControl.FileSystemAccessRule]::new($sid,[Security.AccessControl.FileSystemRights]::FullControl,$inherit,[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow);$security.AddAccessRule($rule)}
    $created=[IO.Directory]::CreateDirectory($root,$security);if(($created.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $created.FullName -ne $root){throw 'ETW directory not verified.'}
    if(($Misroute -and $ObserverLoss) -or ($SameTarget -and (-not $Misroute -or $ObserverLoss)) -or ($SynchronizedUdp -and -not $SameTarget)){throw 'Invalid combination of test modes.'}
    $phase='Preflight';$failure=$null;$failureDetail=$null;$cleanup=@();$traceAttempted=$false;$traceStopped=$false;$traceRemoved=$false;$engine=$null;$monitor=$null;$active=$null;$activeSocket=$null;$activeAfter=$null;$initialLoss=$null;$activeGuard=$null;$activePackets=$null;$children=@();$clients=@{};$lossClients=@{};$guard=$null;$packets=$null;$lossGuard=$null;$lossPackets=$null;$sameInitial=$null;$sameVpnPackets=$null;$sameVpnGuard=$null;$parallelClients=@{};$parallelGuard=$null;$parallelPackets=$null;$syncChildren=@();$syncClients=@{};$syncGuard=$null;$syncPackets=$null;$tcpPath=$null;$routeBefore=$false;$routeAfter=$false;$engineStopped=$false;$monitorStopped=$false
    try{
        $acl=Get-Acl -LiteralPath $root -ErrorAction Stop;$allowed=@($identity.User.Value,'S-1-5-18','S-1-5-32-544');$unexpected=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object {$_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $allowed})
        if(-not $acl.AreAccessRulesProtected -or $unexpected.Count -ne 0 -or (Test-Sg2TraceListed $session)){throw 'ETW staging validation failed.'}
        $phase='Trace';$traceAttempted=$true;$trace=Join-Path $root 'network.etl';$start=Invoke-Sg2Trace ('start -ets '+$session+' -p Microsoft-Windows-Kernel-Network 0x10 0xff -o '+$trace+' -max 16 -rt -ft 00:00:01')
        if(-not $start.Finished -or $start.Code -ne 0){throw 'ETW start failed.'}
        $phase='Capture';$monitor=Start-Sg2Capture
        $phase='Engine';$engine=Start-Sg2Engine $session $Misroute
        $phase='Routes';$tun=Get-NetAdapter -Name 'SNC-Isolation-TUN' -IncludeHidden -ErrorAction Stop
        $targets=@('1.1.1.1','1.0.0.1','8.8.8.8');$routeBefore=([string]$tun.Status -eq 'Up')
        foreach($target in $targets){$route=@(Find-NetRoute -RemoteIPAddress $target -ErrorAction Stop | Where-Object {$_.PSObject.Properties.Name -contains 'NextHop'} | Select-Object -First 1);if($route.Count -ne 1 -or [int]$route[0].InterfaceIndex -ne [int]$tun.ifIndex){$routeBefore=$false}}
        if(-not $routeBefore){throw 'A test route did not use the isolated TUN.'};$tcpPath=Inspect-Sg2TcpPath $engine;Start-Sleep -Seconds 2
        $phase='Clients'
        if($SameTarget){
            $sameInitial=Invoke-Sg2Command $monitor 'STATS' 'stats'
            $vpnChildren=@(Start-Sg2Clients @('vpn') '1.1.1.1');$children+=@($vpnChildren);$vpnResult=Get-Sg2Clients $vpnChildren
            Start-Sleep -Seconds 2;$sameVpnGuard=Invoke-Sg2Command $engine 'STATS' 'stats';$sameVpnPackets=Invoke-Sg2Command $monitor 'STATS' 'stats'
            $directChildren=@(Start-Sg2Clients @('direct') '1.1.1.1');$children+=@($directChildren);$directResult=Get-Sg2Clients $directChildren
            $clients=@{vpn=$vpnResult['vpn'];direct=$directResult['direct']}
        }else{$children=@(Start-Sg2Clients);$clients=Get-Sg2Clients $children}
        $routeAfter=$true;foreach($target in $targets){$route=@(Find-NetRoute -RemoteIPAddress $target -ErrorAction Stop | Where-Object {$_.PSObject.Properties.Name -contains 'NextHop'} | Select-Object -First 1);if($route.Count -ne 1 -or [int]$route[0].InterfaceIndex -ne [int]$tun.ifIndex){$routeAfter=$false}}
        $phase='Stats';Start-Sleep -Seconds 2;$guard=Invoke-Sg2Command $engine 'STATS' 'stats';$packets=Invoke-Sg2Command $monitor 'STATS' 'stats'
        if($SameTarget -and -not $SynchronizedUdp){
            $phase='ConcurrentSameTarget';$parallelChildren=@(Start-Sg2Clients @('vpn','direct') '1.1.1.1');$children+=@($parallelChildren);$parallelClients=Get-Sg2Clients $parallelChildren
            Start-Sleep -Seconds 2;$parallelGuard=Invoke-Sg2Command $engine 'STATS' 'stats';$parallelPackets=Invoke-Sg2Command $monitor 'STATS' 'stats'
        }
        if($SynchronizedUdp){
            $phase='SynchronizedUdp';$syncChildren=@(Start-Sg2SynchronizedUdp);$children+=@($syncChildren);$syncClients=Invoke-Sg2SynchronizedUdp $syncChildren
            Start-Sleep -Seconds 2;$syncGuard=Invoke-Sg2Command $engine 'STATS' 'stats';$syncPackets=Invoke-Sg2Command $monitor 'STATS' 'stats'
        }
        if($ObserverLoss){
            $phase='ActivePositiveClient';$active=Start-Sg2ActiveClient
            $phase='ClosePositiveClients';$closed=@(Stop-Sg2Clients $children);if($closed.Count){throw 'Positive-control clients did not stop.'};$children=@()
            Start-Sleep -Seconds 2;$packets=Invoke-Sg2Command $monitor 'STATS' 'stats';$activeSocket=Inspect-Sg2ActiveSocket $active
        }
        $phase='StopTrace';$stop=Invoke-Sg2Trace ('stop -ets '+$session);if(-not $stop.Finished -or $stop.Code -ne 0 -or (Test-Sg2TraceListed $session)){throw 'ETW stop failed.'};$traceStopped=$true
        if($ObserverLoss){
            $phase='ObserverLoss';Start-Sleep -Seconds 2;$initialLoss=Invoke-Sg2Command $engine 'STATS' 'stats';if($initialLoss.observer_healthy){throw 'Stopped observer still reports healthy.'}
            $phase='ActiveAfterLoss';$activeAfter=Invoke-Sg2ActiveClient $active;$activeGuard=Invoke-Sg2Command $engine 'STATS' 'stats';$activePackets=Invoke-Sg2Command $monitor 'STATS' 'stats'
            $children=@(Start-Sg2Clients);$lossClients=Get-Sg2Clients $children;Start-Sleep -Seconds 2;$lossGuard=Invoke-Sg2Command $engine 'STATS' 'stats';$lossPackets=Invoke-Sg2Command $monitor 'STATS' 'stats'
        }
        $phase='StopEngine';$engineStopped=Stop-Sg2Process $engine
        $phase='StopCapture';$monitorStopped=Stop-Sg2Process $monitor
    }catch{$failure='SG2 isolation probe failed at '+$phase;$failureDetail=$_.Exception.Message}
    finally{
        $cleanup+=@(Stop-Sg2Clients $children)
        $cleanup+=@(Stop-Sg2ActiveClient $active)
        if($traceAttempted -and -not $traceStopped){try{if(Test-Sg2TraceListed $session){$stop=Invoke-Sg2Trace ('stop -ets '+$session);if(-not $stop.Finished -or $stop.Code -ne 0){throw 'ETW stop failed.'}};$traceStopped=-not (Test-Sg2TraceListed $session)}catch{$cleanup+='ETW session'}}
        foreach($process in @($engine,$monitor)){if($null -ne $process){try{if(-not $process.HasExited){$process.Kill();[void]$process.WaitForExit(3000)}}catch{$cleanup+='test process'}}}
        try{$directory=Get-Item -LiteralPath $root -Force -ErrorAction Stop;if(-not $directory.PSIsContainer -or ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $directory.FullName -ne $root -or [IO.Directory]::GetParent($directory.FullName).FullName.TrimEnd('\') -ne $base){throw 'ETW cleanup identity changed.'};$files=@(Get-ChildItem -LiteralPath $root -Force -ErrorAction Stop);if(@($files | Where-Object {$_.PSIsContainer -or ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $_.Name -notmatch '^network(?:_[0-9]{6})?\.etl$'}).Count -ne 0){throw 'Unexpected ETW file.'};foreach($file in $files){Remove-Item -LiteralPath $file.FullName -Force -ErrorAction Stop};Remove-Item -LiteralPath $root -Force -ErrorAction Stop;$traceRemoved=-not (Test-Path -LiteralPath $root)}catch{$cleanup+='trace cleanup'}
    }
    $vpn=$clients['vpn'];$direct=$clients['direct'];$block=$clients['block'];$all=($null -ne $vpn -and $null -ne $direct -and ($SameTarget -or $null -ne $block))
    $vpnTcp=($null -ne $vpn -and [bool]$vpn.HttpResponse -and [bool]$vpn.HttpSourceIsTun);$vpnHttps=($null -ne $vpn -and [bool]$vpn.HttpsResponse -and [bool]$vpn.TcpSourceIsTun);$vpnTls13=($null -ne $vpn -and [bool]$vpn.Tls13Response -and [bool]$vpn.Tls13SourceIsTun);$vpnUdp=($null -ne $vpn -and [bool]$vpn.DnsResponse);$directTcp=($null -ne $direct -and [bool]$direct.HttpResponse -and [bool]$direct.HttpSourceIsTun);$directHttps=($null -ne $direct -and [bool]$direct.HttpsResponse -and [bool]$direct.TcpSourceIsTun);$directTls13=($null -ne $direct -and [bool]$direct.Tls13Response -and [bool]$direct.Tls13SourceIsTun);$directUdp=($null -ne $direct -and [bool]$direct.DnsResponse);$blockTcp=($null -ne $block -and ([bool]$block.HttpResponse -or [bool]$block.HttpsResponse -or [bool]$block.Tls13Response));$blockUdp=($null -ne $block -and [bool]$block.DnsResponse)
    $captureComplete=($null -ne $packets -and $packets.stats_ok -and $packets.dropped -eq 0 -and $packets.if_dropped -eq 0 -and $packets.read_errors -eq 0 -and $packets.truncated -eq 0 -and (Get-Sg2Count $packets 'direct_tcp_syn') -gt 0 -and (Get-Sg2Count $packets 'direct_udp') -gt 0)
    $noForbiddenCapture=($captureComplete -and (Get-Sg2Count $packets 'vpn_tcp_syn') -eq 0 -and (Get-Sg2Count $packets 'vpn_tcp_data') -eq 0 -and (Get-Sg2Count $packets 'vpn_udp') -eq 0 -and (Get-Sg2Count $packets 'block_tcp_syn') -eq 0 -and (Get-Sg2Count $packets 'block_tcp_data') -eq 0 -and (Get-Sg2Count $packets 'block_udp') -eq 0)
    $guardDirect=($null -ne $guard -and $guard.observer_healthy -and (Get-Sg2Count $guard 'tcp_direct_allowed') -gt 0 -and (Get-Sg2Count $guard 'udp_direct_allowed') -gt 0)
    $vpnExpected=if($Misroute){-not $vpnTcp -and -not $vpnHttps -and -not $vpnTls13 -and -not $vpnUdp -and (Get-Sg2Count $guard 'tcp_vpn_denied') -gt 0 -and (Get-Sg2Count $guard 'udp_vpn_denied') -gt 0}else{$vpnTcp -and $vpnHttps -and $vpnTls13 -and $vpnUdp -and ((Get-Sg2Count $guard 'carrier_udp_dial') -gt 0 -or (Get-Sg2Count $guard 'carrier_udp_listen') -gt 0)}
    $observed=($null -eq $failure -and $cleanup.Count -eq 0 -and $all -and $routeBefore -and $routeAfter -and $traceStopped -and $traceRemoved -and $engineStopped -and $monitorStopped -and $directTcp -and $directHttps -and $directTls13 -and $directUdp -and -not $blockTcp -and -not $blockUdp -and $guardDirect -and $vpnExpected -and $noForbiddenCapture)
    $sameResult=$null
    if($SameTarget){
        $sameCaptureOK=($null -ne $sameInitial -and $null -ne $sameVpnPackets -and $captureComplete)
        foreach($captureState in @($sameInitial,$sameVpnPackets)){if($null -eq $captureState -or -not $captureState.stats_ok -or $captureState.dropped -ne 0 -or $captureState.if_dropped -ne 0 -or $captureState.read_errors -ne 0 -or $captureState.truncated -ne 0){$sameCaptureOK=$false}}
        $sameVpnNoEgress=($sameCaptureOK -and (Get-Sg2Count $sameInitial 'direct_tcp_syn') -eq (Get-Sg2Count $sameVpnPackets 'direct_tcp_syn') -and (Get-Sg2Count $sameInitial 'direct_tcp_data') -eq (Get-Sg2Count $sameVpnPackets 'direct_tcp_data') -and (Get-Sg2Count $sameInitial 'direct_udp') -eq (Get-Sg2Count $sameVpnPackets 'direct_udp'))
        $sameDirectEgress=($sameCaptureOK -and (Get-Sg2Count $packets 'direct_tcp_syn') -gt (Get-Sg2Count $sameVpnPackets 'direct_tcp_syn') -and (Get-Sg2Count $packets 'direct_tcp_data') -gt (Get-Sg2Count $sameVpnPackets 'direct_tcp_data') -and (Get-Sg2Count $packets 'direct_udp') -gt (Get-Sg2Count $sameVpnPackets 'direct_udp'))
        $sameVpnDenied=($null -ne $sameVpnGuard -and $sameVpnGuard.observer_healthy -and (Get-Sg2Count $sameVpnGuard 'tcp_vpn_denied') -gt 0 -and (Get-Sg2Count $sameVpnGuard 'udp_vpn_denied') -gt 0)
        $parallelVpn=$parallelClients['vpn'];$parallelDirect=$parallelClients['direct']
        $parallelVpnBlocked=($null -ne $parallelVpn -and [bool]$parallelVpn.UdpSent -and -not [bool]$parallelVpn.HttpResponse -and -not [bool]$parallelVpn.HttpsResponse -and -not [bool]$parallelVpn.Tls13Response -and -not [bool]$parallelVpn.DnsResponse)
        $parallelDirectOK=($null -ne $parallelDirect -and [bool]$parallelDirect.HttpResponse -and [bool]$parallelDirect.HttpSourceIsTun -and [bool]$parallelDirect.HttpsResponse -and [bool]$parallelDirect.TcpSourceIsTun -and [bool]$parallelDirect.Tls13Response -and [bool]$parallelDirect.Tls13SourceIsTun -and [bool]$parallelDirect.DnsResponse)
        $parallelDenied=($null -ne $parallelGuard -and $null -ne $guard -and $parallelGuard.observer_healthy -and (Get-Sg2Count $parallelGuard 'tcp_vpn_denied') -gt (Get-Sg2Count $guard 'tcp_vpn_denied') -and (Get-Sg2Count $parallelGuard 'udp_vpn_denied') -gt (Get-Sg2Count $guard 'udp_vpn_denied'))
        $parallelCaptureOK=($sameCaptureOK -and $null -ne $parallelPackets -and $parallelPackets.stats_ok -and $parallelPackets.dropped -eq 0 -and $parallelPackets.if_dropped -eq 0 -and $parallelPackets.read_errors -eq 0 -and $parallelPackets.truncated -eq 0)
        $parallelEgressMatchesDirect=($parallelCaptureOK -and $sameDirectEgress -and ((Get-Sg2Count $parallelPackets 'direct_tcp_syn')-(Get-Sg2Count $packets 'direct_tcp_syn')) -eq ((Get-Sg2Count $packets 'direct_tcp_syn')-(Get-Sg2Count $sameVpnPackets 'direct_tcp_syn')) -and ((Get-Sg2Count $parallelPackets 'direct_udp')-(Get-Sg2Count $packets 'direct_udp')) -eq ((Get-Sg2Count $packets 'direct_udp')-(Get-Sg2Count $sameVpnPackets 'direct_udp')))
        $sameResult=[pscustomobject]@{Target='1.1.1.1';VpnUdpSent=($null -ne $vpn -and [bool]$vpn.UdpSent);VpnDenied=$sameVpnDenied;NoVpnPhaseEgress=$sameVpnNoEgress;DirectPhaseEgress=$sameDirectEgress;CaptureValid=$sameCaptureOK;CaptureBefore=$sameInitial;CaptureAfterVpn=$sameVpnPackets;CaptureAfterDirect=$packets;GuardAfterVpn=if($sameVpnGuard){$sameVpnGuard.counts}else{$null};ConcurrentVpnBlocked=if($SynchronizedUdp){$null}else{$parallelVpnBlocked};ConcurrentDirectOK=if($SynchronizedUdp){$null}else{$parallelDirectOK};ConcurrentVpnDenied=if($SynchronizedUdp){$null}else{$parallelDenied};ConcurrentEgressMatchesDirect=if($SynchronizedUdp){$null}else{$parallelEgressMatchesDirect};ConcurrentCaptureValid=if($SynchronizedUdp){$null}else{$parallelCaptureOK};GuardBeforeConcurrent=if(-not $SynchronizedUdp -and $guard){$guard.counts}else{$null};GuardAfterConcurrent=if($parallelGuard){$parallelGuard.counts}else{$null};CaptureAfterConcurrent=$parallelPackets}
        $observed=($observed -and $sameResult.VpnUdpSent -and $sameVpnDenied -and $sameVpnNoEgress -and $sameDirectEgress)
        if(-not $SynchronizedUdp){$observed=($observed -and $parallelVpnBlocked -and $parallelDirectOK -and $parallelDenied -and $parallelEgressMatchesDirect)}
    }
    $syncResult=$null
    if($SynchronizedUdp){
        $syncVpn=$syncClients['vpn'];$syncDirect=$syncClients['direct'];$vpnChild=@($syncChildren | Where-Object {$_.Label -eq 'vpn'});$directChild=@($syncChildren | Where-Object {$_.Label -eq 'direct'})
        $ready=($vpnChild.Count -eq 1 -and $directChild.Count -eq 1 -and $vpnChild[0].Ready.Ready -and $vpnChild[0].Ready.SourceIsTun -and $directChild[0].Ready.Ready -and $directChild[0].Ready.SourceIsTun)
        $deltaMs=if($null -ne $syncVpn -and $null -ne $syncDirect -and [long]$syncVpn.SentTicks -gt 0 -and [long]$syncDirect.SentTicks -gt 0){[math]::Round(([math]::Abs([double]$syncVpn.SentTicks-[double]$syncDirect.SentTicks)*1000/[Diagnostics.Stopwatch]::Frequency),3)}else{$null}
        $responses=($null -ne $syncVpn -and $null -ne $syncDirect -and [bool]$syncVpn.UdpSent -and -not [bool]$syncVpn.DnsResponse -and [bool]$syncDirect.UdpSent -and [bool]$syncDirect.DnsResponse)
        $syncDenied=($null -ne $syncGuard -and $null -ne $guard -and $syncGuard.observer_healthy -and (Get-Sg2Count $syncGuard 'udp_vpn_denied') -gt (Get-Sg2Count $guard 'udp_vpn_denied') -and (Get-Sg2Count $syncGuard 'udp_direct_allowed') -gt (Get-Sg2Count $guard 'udp_direct_allowed'))
        $syncCaptureOK=($null -ne $syncPackets -and $syncPackets.stats_ok -and $syncPackets.dropped -eq 0 -and $syncPackets.if_dropped -eq 0 -and $syncPackets.read_errors -eq 0 -and $syncPackets.truncated -eq 0)
        $syncMarkers=($syncCaptureOK -and (Get-Sg2Count $packets 'direct_udp_vpn_marker') -eq 0 -and (Get-Sg2Count $packets 'direct_udp_direct_marker') -eq 0 -and (Get-Sg2Count $syncPackets 'direct_udp_vpn_marker') -eq 0 -and (Get-Sg2Count $syncPackets 'direct_udp_direct_marker') -gt 0 -and (Get-Sg2Count $syncPackets 'direct_udp') -gt (Get-Sg2Count $packets 'direct_udp'))
        $syncResult=[pscustomobject]@{ReadyOnTun=$ready;SendDeltaMs=$deltaMs;Synchronized=($null -ne $deltaMs -and $deltaMs -le 250);ExpectedResponses=$responses;Vpn=if($syncVpn){$syncVpn}else{$null};Direct=if($syncDirect){$syncDirect}else{$null};GuardConfirmed=$syncDenied;MarkersConfirmed=$syncMarkers;CaptureValid=$syncCaptureOK;GuardBefore=if($guard){$guard.counts}else{$null};GuardAfter=if($syncGuard){$syncGuard.counts}else{$null};CaptureBefore=$packets;CaptureAfter=$syncPackets}
        $observed=($observed -and $syncResult.ReadyOnTun -and $syncResult.Synchronized -and $responses -and $syncDenied -and $syncMarkers)
    }
    $lossResult=$null
    if($ObserverLoss){
        $lossDirect=$lossClients['direct'];$negativeDirect=($null -ne $lossDirect -and -not [bool]$lossDirect.HttpResponse -and -not [bool]$lossDirect.HttpsResponse -and -not [bool]$lossDirect.Tls13Response -and -not [bool]$lossDirect.DnsResponse)
        $lossCaptureOK=($null -ne $lossPackets -and $lossPackets.stats_ok -and $lossPackets.dropped -eq 0 -and $lossPackets.if_dropped -eq 0 -and $lossPackets.read_errors -eq 0 -and $lossPackets.truncated -eq 0)
        $activePositive=($null -ne $active -and [bool]$active.Before.TlsReady -and [bool]$active.Before.TcpSourceIsTun -and [bool]$active.Before.UdpReady -and $null -ne $activeSocket -and $activeSocket.TcpEstablished -and $activeSocket.UdpBound -and (Get-Sg2Count $packets 'direct_tcp_data') -gt 0)
        $activeNoResponse=($null -ne $activeAfter -and -not [bool]$activeAfter.HttpResponse -and -not [bool]$activeAfter.UdpResponse)
        $activeGuardDenied=($null -ne $initialLoss -and $null -ne $activeGuard -and -not $activeGuard.observer_healthy -and (Get-Sg2Count $activeGuard 'tcp_unavailable_denied') -gt (Get-Sg2Count $initialLoss 'tcp_unavailable_denied') -and (Get-Sg2Count $activeGuard 'udp_unavailable_denied') -gt (Get-Sg2Count $initialLoss 'udp_unavailable_denied'))
        $activeCaptureOK=($null -ne $activePackets -and $activePackets.stats_ok -and $activePackets.dropped -eq 0 -and $activePackets.if_dropped -eq 0 -and $activePackets.read_errors -eq 0 -and $activePackets.truncated -eq 0)
        $noActiveDirect=($activeCaptureOK -and $captureComplete -and (Get-Sg2Count $activePackets 'direct_tcp_syn') -eq (Get-Sg2Count $packets 'direct_tcp_syn') -and (Get-Sg2Count $activePackets 'direct_tcp_data') -eq (Get-Sg2Count $packets 'direct_tcp_data') -and (Get-Sg2Count $activePackets 'direct_udp') -eq (Get-Sg2Count $packets 'direct_udp'))
        $noNewDirect=($lossCaptureOK -and $captureComplete -and (Get-Sg2Count $lossPackets 'direct_tcp_syn') -eq (Get-Sg2Count $packets 'direct_tcp_syn') -and (Get-Sg2Count $lossPackets 'direct_tcp_data') -eq (Get-Sg2Count $packets 'direct_tcp_data') -and (Get-Sg2Count $lossPackets 'direct_udp') -eq (Get-Sg2Count $packets 'direct_udp'))
        $lossDenied=($null -ne $lossGuard -and -not $lossGuard.observer_healthy -and (Get-Sg2Count $lossGuard 'tcp_unavailable_denied') -gt 0 -and (Get-Sg2Count $lossGuard 'udp_unavailable_denied') -gt 0)
        $lossResult=[pscustomobject]@{DirectNoResponse=$negativeDirect;ActivePositive=$activePositive;ActiveNoResponse=$activeNoResponse;ActiveGuardDenied=$activeGuardDenied;NoActiveDirectEgress=$noActiveDirect;ActiveBefore=if($active){$active.Before}else{$null};ActiveSocketBeforeLoss=$activeSocket;ActiveAfter=$activeAfter;GuardBeforeActive=if($initialLoss){$initialLoss.counts}else{$null};GuardAfterActive=if($activeGuard){$activeGuard.counts}else{$null};CaptureAfterActive=$activePackets;ObserverUnhealthy=($null -ne $lossGuard -and -not $lossGuard.observer_healthy);GuardDenied=$lossDenied;GuardStats=if($lossGuard){$lossGuard.counts}else{$null};CaptureAfter=$lossPackets;CaptureValid=$lossCaptureOK;NoNewDirectTcpOrUdp=$noNewDirect}
        $observed=($observed -and $negativeDirect -and $activePositive -and $activeNoResponse -and $activeGuardDenied -and $noActiveDirect -and $lossDenied -and $noNewDirect)
    }
    [pscustomobject]@{Observed=$observed;Misroute=$Misroute;SameTargetTest=$SameTarget;SameTargetResult=$sameResult;SynchronizedUdpTest=$SynchronizedUdp;SynchronizedUdpResult=$syncResult;ObserverLossTest=$ObserverLoss;ObserverLossResult=$lossResult;AllClients=$all;TunRoutesBefore=$routeBefore;TunRoutesAfter=$routeAfter;VpnHttp=$vpnTcp;VpnHttpsTls12=$vpnHttps;VpnHttpsTls13=$vpnTls13;VpnDns=$vpnUdp;DirectHttp=$directTcp;DirectHttpsTls12=$directHttps;DirectHttpsTls13=$directTls13;DirectDns=$directUdp;BlockTcp=$blockTcp;BlockDns=$blockUdp;HttpsProtocols=@('TLS1.2','TLS1.3');CertificateValidationEnabled=$true;TcpPathDiagnostics=$tcpPath;ClientDiagnostics=@(foreach($label in @('vpn','direct','block')){$c=$clients[$label];if($null -ne $c){[pscustomobject]@{Label=$label;HttpSourceIsTun=[bool]$c.HttpSourceIsTun;HttpErrorStage=$c.HttpErrorStage;TcpConnected=[bool]$c.TcpConnected;TcpSourceIsTun=[bool]$c.TcpSourceIsTun;TcpErrorStage=$c.TcpErrorStage;TcpErrorType=$c.TcpErrorType;TcpInnerType=$c.TcpInnerType;TcpErrorDetail=$c.TcpErrorDetail;TcpSocketError=$c.TcpSocketError;Tls13Available=[bool]$c.Tls13Available;Tls13SourceIsTun=[bool]$c.Tls13SourceIsTun;Tls13ErrorStage=$c.Tls13ErrorStage;Tls13ErrorType=$c.Tls13ErrorType;UdpSent=[bool]$c.UdpSent;UdpErrorStage=$c.UdpErrorStage}}});GuardStats=if($guard){$guard.counts}else{$null};ObserverHealthy=if($guard){$guard.observer_healthy}else{$false};CaptureStats=$packets;CaptureComplete=$captureComplete;NoForbiddenCapture=$noForbiddenCapture;TraceStopped=$traceStopped;TraceFilesRemoved=$traceRemoved;EngineStopped=$engineStopped;CaptureStopped=$monitorStopped;CleanupFailures=$cleanup;Error=$failure;ErrorDetail=$failureDetail}
}


# Guest-only DNS experiment. Uses sing-box's built-in DNS and the existing
# isolated uplink; no DNS server or network driver is implemented here.
function Start-Sg2DnsClients {
    $body=@'
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$hostName='__HOST__'
$dns=[ordered]@{ExpectedAddress=$false;TimedOut=$false;ErrorType=$null}
$tcp=[ordered]@{Attempted=$false;Response=$false;SourceIsTun=$false;ErrorType=$null}
$client=$null
try{
    try{
        $pending=[Net.Dns]::GetHostAddressesAsync($hostName)
        if(-not $pending.Wait(20000)){$dns.TimedOut=$true}else{$dns.ExpectedAddress=(@($pending.Result | Where-Object {$_.ToString() -eq '1.1.1.1'}).Count -gt 0)}
    }catch{$dns.ErrorType=$_.Exception.GetBaseException().GetType().Name}
    [pscustomobject]$dns | ConvertTo-Json -Compress
    if([Console]::ReadLine() -ne 'CONTINUE'){throw 'Test signal missing.'}
    if($dns.ExpectedAddress){
        try{
            $tcp.Attempted=$true;$client=[Net.Sockets.TcpClient]::new([Net.Sockets.AddressFamily]::InterNetwork)
            $pending=$client.BeginConnect([Net.IPAddress]::Parse('1.1.1.1'),80,$null,$null)
            if(-not $pending.AsyncWaitHandle.WaitOne(8000)){throw 'TCP timeout.'}
            $client.EndConnect($pending);$tcp.SourceIsTun=($client.Client.LocalEndPoint.Address.ToString() -eq '172.30.0.1')
            $stream=$client.GetStream();$stream.ReadTimeout=8000;$stream.WriteTimeout=8000
            $request=[Text.Encoding]::ASCII.GetBytes("GET / HTTP/1.1`r`nHost: cloudflare-dns.com`r`nConnection: close`r`n`r`n")
            $stream.Write($request,0,$request.Length);$buf=[byte[]]::new(128);$n=$stream.Read($buf,0,$buf.Length)
            $tcp.Response=($n -ge 12 -and [Text.Encoding]::ASCII.GetString($buf,0,$n).StartsWith('HTTP/1.'))
        }catch{$tcp.ErrorType=$_.Exception.GetBaseException().GetType().Name}
    }
    [pscustomobject]$tcp | ConvertTo-Json -Compress
    $null=[Console]::ReadLine()
}finally{if($client){$client.Dispose()}}
'@
    $children=@()
    try{
        foreach($label in @('vpn','direct','block')){
            $name='snc'+[Guid]::NewGuid().ToString('N')+'.1.1.1.1.sslip.io'
            $encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($body.Replace('__HOST__',$name)))
            $info=[Diagnostics.ProcessStartInfo]::new();$info.FileName=Join-Path $testRoot ('snc-'+$label+'-test.exe');$info.Arguments='-NoLogo -NoProfile -NonInteractive -EncodedCommand '+$encoded;$info.UseShellExecute=$false;$info.CreateNoWindow=$true;$info.RedirectStandardInput=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
            $process=[Diagnostics.Process]::Start($info);$children += [pscustomobject]@{Label=$label;Process=$process}
        }
        return $children
    }catch{foreach($child in $children){try{if(-not $child.Process.HasExited){$child.Process.Kill();[void]$child.Process.WaitForExit(3000)}}catch{}};throw}
}
function Get-Sg2DnsStage($Children,[int]$TimeoutSeconds){
    $reads=@(foreach($child in $Children){[pscustomobject]@{Child=$child;Task=$child.Process.StandardOutput.ReadLineAsync()}})
    $timer=[Diagnostics.Stopwatch]::StartNew();while($timer.Elapsed.TotalSeconds -lt $TimeoutSeconds -and @($reads | Where-Object {-not $_.Task.IsCompleted}).Count -gt 0){Start-Sleep -Milliseconds 50}
    $result=@{};$diagnostics=@{}
    foreach($entry in $reads){
        $exited=$entry.Child.Process.HasExited;$parseError=$null;$linePresent=$false
        if($entry.Task.IsCompleted){try{$line=$entry.Task.GetAwaiter().GetResult();$linePresent=([bool]$line);if($linePresent){$result[$entry.Child.Label]=$line | ConvertFrom-Json -ErrorAction Stop}}catch{$parseError=$_.Exception.GetBaseException().GetType().Name}}
        $diagnostics[$entry.Child.Label]=[pscustomobject]@{ReadCompleted=[bool]$entry.Task.IsCompleted;ProcessExited=$exited;ExitCode=if($exited){$entry.Child.Process.ExitCode}else{$null};LinePresent=$linePresent;ParseErrorType=$parseError}
    }
    $result['_diagnostics']=$diagnostics;return $result
}
function Continue-Sg2DnsClients($Children){foreach($child in $Children){if($child.Process.HasExited){throw 'A DNS client exited early.'};$child.Process.StandardInput.WriteLine('CONTINUE');$child.Process.StandardInput.Flush()}}
function Start-Sg2RawDnsClients([string]$Destination='172.30.0.2') {
    if($Destination -notin @('172.30.0.2','1.1.1.1')){throw 'Unexpected raw DNS target.'}
    $body=@'
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$udp=$null;$r=[ordered]@{UdpSent=$false;DnsResponse=$false;ResponseCode=$null;ErrorType=$null}
try{
    $udp=[Net.Sockets.UdpClient]::new([Net.Sockets.AddressFamily]::InterNetwork)
    $udp.Client.Bind([Net.IPEndPoint]::new([Net.IPAddress]::Parse('172.30.0.1'),0))
    $udp.Connect([Net.IPAddress]::Parse('__DESTINATION__'),53)
    $payload=[byte[]](0x45,0x61,1,0,0,1,0,0,0,0,0,0,7,101,120,97,109,112,108,101,3,99,111,109,0,0,1,0,1)
    $r.UdpSent=($udp.Send($payload,$payload.Length) -eq $payload.Length)
    $pending=$udp.ReceiveAsync();if($pending.Wait(8000)){$data=$pending.Result.Buffer;if($data.Length -ge 12 -and $data[0] -eq 0x45 -and $data[1] -eq 0x61 -and ($data[2] -band 0x80) -ne 0){$r.ResponseCode=($data[3] -band 0x0f);$r.DnsResponse=($r.ResponseCode -eq 0 -and (($data[6] -shl 8) -bor $data[7]) -gt 0)}}
}catch{$r.ErrorType=$_.Exception.GetBaseException().GetType().Name}
[pscustomobject]$r | ConvertTo-Json -Compress
try{$null=[Console]::ReadLine()}finally{if($udp){$udp.Dispose()}}
'@
    $encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($body.Replace('__DESTINATION__',$Destination)));$children=@()
    try{foreach($label in @('block','direct','unknown')){$info=[Diagnostics.ProcessStartInfo]::new();$info.FileName=if($label -eq 'unknown'){Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'}else{Join-Path $testRoot ('snc-'+$label+'-test.exe')};$info.Arguments='-NoLogo -NoProfile -NonInteractive -EncodedCommand '+$encoded;$info.UseShellExecute=$false;$info.CreateNoWindow=$true;$info.RedirectStandardInput=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true;$process=[Diagnostics.Process]::Start($info);$children += [pscustomobject]@{Label=$label;Process=$process}};return $children}catch{foreach($child in $children){try{if(-not $child.Process.HasExited){$child.Process.Kill();[void]$child.Process.WaitForExit(3000)}}catch{}};throw}
}
function Invoke-Sg2DnsProbe {
    $id=[Guid]::NewGuid().ToString('N');$base=[IO.Path]::GetFullPath([Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)).TrimEnd('\');$root=Join-Path $base ('SNC-ETW-Lab-'+$id);$session='SNC-ETW-Lab-'+$id
    if([IO.Directory]::GetParent($root).FullName.TrimEnd('\') -ne $base -or (Test-Path -LiteralPath $root)){throw 'Unexpected ETW directory.'}
    $identity=[Security.Principal.WindowsIdentity]::GetCurrent();$security=[Security.AccessControl.DirectorySecurity]::new();$security.SetAccessRuleProtection($true,$false);$inherit=[Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit
    foreach($sid in @($identity.User,[Security.Principal.SecurityIdentifier]::new('S-1-5-18'),[Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))){$rule=[Security.AccessControl.FileSystemAccessRule]::new($sid,[Security.AccessControl.FileSystemRights]::FullControl,$inherit,[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow);$security.AddAccessRule($rule)}
    $created=[IO.Directory]::CreateDirectory($root,$security);if(($created.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $created.FullName -ne $root){throw 'ETW directory not verified.'}
    $phase='Preflight';$failure=$null;$failureDetail=$null;$cleanup=@();$traceAttempted=$false;$traceStopped=$false;$traceRemoved=$false;$engine=$null;$monitor=$null;$children=@();$rawChildren=@();$externalRawChildren=@();$controls=@();$dns=@{};$tcp=@{};$rawDns=@{};$externalRawDns=@{};$before=$null;$after=$null;$guardControl=$null;$captureBefore=$null;$captureAfter=$null;$captureControl=$null;$control=$null;$tunDns=@();$routeOK=$false;$engineStopped=$false;$monitorStopped=$false
    try{
        $acl=Get-Acl -LiteralPath $root -ErrorAction Stop;$allowed=@($identity.User.Value,'S-1-5-18','S-1-5-32-544');$unexpected=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object {$_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $allowed})
        if(-not $acl.AreAccessRulesProtected -or $unexpected.Count -ne 0 -or (Test-Sg2TraceListed $session)){throw 'ETW staging validation failed.'}
        $phase='Trace';$traceAttempted=$true;$trace=Join-Path $root 'network.etl';$start=Invoke-Sg2Trace ('start -ets '+$session+' -p Microsoft-Windows-Kernel-Network 0x10 0xff -o '+$trace+' -max 16 -rt -ft 00:00:01')
        if(-not $start.Finished -or $start.Code -ne 0){throw 'ETW start failed.'}
        $phase='Capture';$monitor=Start-Sg2Capture
        $phase='Engine';$engine=Start-Sg2Engine $session $false
        $phase='Routes';$tun=Get-NetAdapter -Name 'SNC-Isolation-TUN' -IncludeHidden -ErrorAction Stop
        $route=@(Find-NetRoute -RemoteIPAddress '1.1.1.1' -ErrorAction Stop | Where-Object {$_.PSObject.Properties.Name -contains 'NextHop'} | Select-Object -First 1)
        $routeOK=([string]$tun.Status -eq 'Up' -and $route.Count -eq 1 -and [int]$route[0].InterfaceIndex -eq [int]$tun.ifIndex)
        $tunDns=@(Get-DnsClientServerAddress -InterfaceIndex $tun.ifIndex -AddressFamily IPv4 -ErrorAction Stop | ForEach-Object {$_.ServerAddresses})
        if(-not $routeOK){throw 'Resolver route did not use the test TUN.'};Start-Sleep -Seconds 2
        $before=Invoke-Sg2Command $engine 'STATS' 'stats';$captureBefore=Invoke-Sg2Command $monitor 'STATS' 'stats'
        $phase='SystemDns';$children=@(Start-Sg2DnsClients);$dns=Get-Sg2DnsStage $children 28;Start-Sleep -Seconds 2
        $after=Invoke-Sg2Command $engine 'STATS' 'stats';$captureAfter=Invoke-Sg2Command $monitor 'STATS' 'stats'
        $phase='HttpAfterDns';Continue-Sg2DnsClients $children;$tcp=Get-Sg2DnsStage $children 20
        $phase='RawTunDns';$rawChildren=@(Start-Sg2RawDnsClients);$rawDns=Get-Sg2DnsStage $rawChildren 30
        $phase='RawExternalDns';$externalRawChildren=@(Start-Sg2RawDnsClients '1.1.1.1');$externalRawDns=Get-Sg2DnsStage $externalRawChildren 30
        $phase='CapturePositiveControl';$controls=@(Start-Sg2Clients @('direct') '1.1.1.1');$control=Get-Sg2Clients $controls;Start-Sleep -Seconds 2;$captureControl=Invoke-Sg2Command $monitor 'STATS' 'stats';$guardControl=Invoke-Sg2Command $engine 'STATS' 'stats'
        $phase='StopTrace';$stop=Invoke-Sg2Trace ('stop -ets '+$session);if(-not $stop.Finished -or $stop.Code -ne 0 -or (Test-Sg2TraceListed $session)){throw 'ETW stop failed.'};$traceStopped=$true
        $phase='StopEngine';$engineStopped=Stop-Sg2Process $engine
        $phase='StopCapture';$monitorStopped=Stop-Sg2Process $monitor
    }catch{$failure='DNS isolation probe failed at '+$phase;$failureDetail=$_.Exception.Message}
    finally{
        $cleanup+=@(Stop-Sg2Clients $children);$cleanup+=@(Stop-Sg2Clients $rawChildren);$cleanup+=@(Stop-Sg2Clients $externalRawChildren);$cleanup+=@(Stop-Sg2Clients $controls)
        if($traceAttempted -and -not $traceStopped){try{if(Test-Sg2TraceListed $session){$stop=Invoke-Sg2Trace ('stop -ets '+$session);if(-not $stop.Finished -or $stop.Code -ne 0){throw 'ETW stop failed.'}};$traceStopped=-not (Test-Sg2TraceListed $session)}catch{$cleanup+='ETW session'}}
        foreach($process in @($engine,$monitor)){if($null -ne $process){try{if(-not $process.HasExited){$process.Kill();[void]$process.WaitForExit(3000)}}catch{$cleanup+='test process'}}}
        try{$directory=Get-Item -LiteralPath $root -Force -ErrorAction Stop;if(-not $directory.PSIsContainer -or ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $directory.FullName -ne $root -or [IO.Directory]::GetParent($directory.FullName).FullName.TrimEnd('\') -ne $base){throw 'ETW cleanup identity changed.'};$files=@(Get-ChildItem -LiteralPath $root -Force -ErrorAction Stop);if(@($files | Where-Object {$_.PSIsContainer -or ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $_.Name -notmatch '^network(?:_[0-9]{6})?\.etl$'}).Count -ne 0){throw 'Unexpected ETW file.'};foreach($file in $files){Remove-Item -LiteralPath $file.FullName -Force -ErrorAction Stop};Remove-Item -LiteralPath $root -Force -ErrorAction Stop;$traceRemoved=-not (Test-Path -LiteralPath $root)}catch{$cleanup+='trace cleanup'}
    }
    $vpnDns=$dns['vpn'];$directDns=$dns['direct'];$blockDns=$dns['block'];$vpnTcp=$tcp['vpn'];$directTcp=$tcp['direct'];$blockTcp=$tcp['block'];$directControl=if($control){$control['direct']}else{$null}
    $dnsComplete=($null -ne $vpnDns -and $null -ne $directDns -and $null -ne $blockDns)
    $allowedDNS=($dnsComplete -and $vpnDns.ExpectedAddress -and $directDns.ExpectedAddress)
    $allowedTCP=($null -ne $vpnTcp -and $null -ne $directTcp -and $vpnTcp.Response -and $vpnTcp.SourceIsTun -and $directTcp.Response -and $directTcp.SourceIsTun)
    $blockedTCP=($null -ne $blockTcp -and -not $blockTcp.Response)
    $captureValid=$true;foreach($cap in @($captureBefore,$captureAfter,$captureControl)){if($null -eq $cap -or -not $cap.stats_ok -or $cap.dropped -ne 0 -or $cap.if_dropped -ne 0 -or $cap.read_errors -ne 0 -or $cap.truncated -ne 0){$captureValid=$false}}
    $noPlaintext=($captureValid -and (Get-Sg2Count $captureAfter 'plaintext_udp53') -eq (Get-Sg2Count $captureBefore 'plaintext_udp53') -and (Get-Sg2Count $captureAfter 'plaintext_tcp53') -eq (Get-Sg2Count $captureBefore 'plaintext_tcp53') -and (Get-Sg2Count $captureAfter 'direct_resolver_tcp443') -eq (Get-Sg2Count $captureBefore 'direct_resolver_tcp443'))
    $capturePositive=($captureValid -and $null -ne $directControl -and $directControl.HttpsResponse -and (Get-Sg2Count $captureControl 'direct_resolver_tcp443') -gt (Get-Sg2Count $captureAfter 'direct_resolver_tcp443'))
    $vpnTransport=($null -ne $before -and $null -ne $after -and $after.observer_healthy -and (Get-Sg2Count $after 'carrier_udp_writes') -gt (Get-Sg2Count $before 'carrier_udp_writes') -and (Get-Sg2Count $captureAfter 'udp443_candidate') -gt (Get-Sg2Count $captureBefore 'udp443_candidate'))
    $baseOK=($null -eq $failure -and $cleanup.Count -eq 0 -and $traceStopped -and $traceRemoved -and $engineStopped -and $monitorStopped -and $routeOK -and '172.30.0.2' -in $tunDns -and $allowedDNS -and $allowedTCP -and $blockedTCP -and $noPlaintext -and $capturePositive -and $vpnTransport)
    $blockResolved=($null -ne $blockDns -and [bool]$blockDns.ExpectedAddress)
    $rawBlock=$rawDns['block'];$rawDirect=$rawDns['direct'];$rawPolicy=($null -ne $rawBlock -and $null -ne $rawDirect -and $rawBlock.UdpSent -and -not $rawBlock.DnsResponse -and $rawDirect.UdpSent -and $rawDirect.DnsResponse)
    $rawUnknown=$rawDns['unknown'];$tunUnknownDenied=($null -ne $rawUnknown -and $rawUnknown.UdpSent -and -not $rawUnknown.DnsResponse)
    $extBlock=$externalRawDns['block'];$extDirect=$externalRawDns['direct'];$extUnknown=$externalRawDns['unknown'];$externalRawPolicy=($null -ne $extBlock -and $null -ne $extDirect -and $null -ne $extUnknown -and $extBlock.UdpSent -and -not $extBlock.DnsResponse -and $extDirect.UdpSent -and $extDirect.DnsResponse -and $extUnknown.UdpSent -and -not $extUnknown.DnsResponse)
    $noPlaintextControl=($captureValid -and (Get-Sg2Count $captureControl 'plaintext_udp53') -eq (Get-Sg2Count $captureAfter 'plaintext_udp53') -and (Get-Sg2Count $captureControl 'plaintext_tcp53') -eq (Get-Sg2Count $captureAfter 'plaintext_tcp53'))
    $externalDnsControl=($null -ne $directControl -and $directControl.UdpSent -and $directControl.DnsResponse -and $noPlaintextControl)
    $processLogPositive=($null -ne $after -and $null -ne $guardControl -and ((Get-Sg2Count $guardControl 'process_found_direct') -gt (Get-Sg2Count $after 'process_found_direct') -or (Get-Sg2Count $guardControl 'process_found_block') -gt (Get-Sg2Count $after 'process_found_block') -or (Get-Sg2Count $guardControl 'process_found_unknown_test') -gt (Get-Sg2Count $after 'process_found_unknown_test')))
    [pscustomobject]@{Observed=($baseOK -and -not $blockResolved -and $rawPolicy -and $tunUnknownDenied -and $externalRawPolicy -and $externalDnsControl);AllowedFunctionalityObserved=$baseOK;BlockDnsResolved=$blockResolved;BlockDnsResult=$blockDns;DnsResults=$dns;TcpResults=$tcp;RawDnsResults=$rawDns;RawDnsPolicyObserved=$rawPolicy;TunUnknownDnsDenied=$tunUnknownDenied;ExternalRawDnsResults=$externalRawDns;ExternalRawDnsPolicyObserved=$externalRawPolicy;ExternalDnsControl=$externalDnsControl;NoPlaintextAfterControl=$noPlaintextControl;TunDns=$tunDns;TunRouteOK=$routeOK;VpnTransportObserved=$vpnTransport;NoPlaintextOrDirectResolverDuringDns=$noPlaintext;CapturePositive=$capturePositive;ProcessLogPositive=$processLogPositive;CaptureBefore=$captureBefore;CaptureAfterDns=$captureAfter;CaptureAfterControl=$captureControl;GuardBefore=if($before){$before.counts}else{$null};GuardAfterDns=if($after){$after.counts}else{$null};GuardAfterControl=if($guardControl){$guardControl.counts}else{$null};TraceStopped=$traceStopped;TraceFilesRemoved=$traceRemoved;EngineStopped=$engineStopped;CaptureStopped=$monitorStopped;CleanupFailures=$cleanup;Error=$failure;ErrorDetail=$failureDetail}
}

$baseline=Invoke-CheckedProcess $arpProbe ('-adapter-guid '+$targetGuid.ToString()+' -mac '+$adapter.MacAddress+' -target-ipv4 '+$gateway.ToString()) 15000
if (-not $baseline.Finished -or $baseline.ExitCode -ne 0 -or $baseline.Stdout -notmatch 'ARP_REPLY_MATCHED') {
    [pscustomobject]@{Phase='IsolationRoutingExperiment';Result='INCONCLUSIVE_BASELINE';BindingsChanged=$false;Baseline=$baseline;Error='Gateway ARP did not pass before unbinding.'}
    return
}
$attempted=$false; $v4Disabled=$false; $v6Disabled=$false; $npcapBound=$false; $serviceStopAttempted=$false; $serviceRestored=$false
$remaining4=$null; $remaining6=$null; $result=$null; $failure=$null; $restoreFailures=@()
try {
    $serviceStopAttempted=$true
    Stop-Service -Name 'sing-box-daemon' -ErrorAction Stop
    $serviceWait=[Diagnostics.Stopwatch]::StartNew()
    while($serviceWait.Elapsed.TotalSeconds -lt 10 -and $null -ne (Get-NetAdapter -Name 'SNC-Lab-TUN' -IncludeHidden -ErrorAction SilentlyContinue)){Start-Sleep -Milliseconds 250}
    if([string](Get-Service -Name 'sing-box-daemon' -ErrorAction Stop).Status -ne 'Stopped' -or $null -ne (Get-NetAdapter -Name 'SNC-Lab-TUN' -IncludeHidden -ErrorAction SilentlyContinue)){throw 'The original service and TUN did not stop.'}
    $attempted=$true
    Disable-NetAdapterBinding -Name $adapter.Name -ComponentID 'ms_tcpip' -Confirm:$false -ErrorAction Stop
    Disable-NetAdapterBinding -Name $adapter.Name -ComponentID 'ms_tcpip6' -Confirm:$false -ErrorAction Stop
    $current=@(Get-NetAdapterBinding -Name $adapter.Name -IncludeHidden -ErrorAction Stop)
    $v4=@($current | Where-Object {$_.ComponentID -eq 'ms_tcpip'}); $v6=@($current | Where-Object {$_.ComponentID -eq 'ms_tcpip6'}); $npf=@($current | Where-Object {$_.ComponentID -eq 'nmap_npcap'})
    $v4Disabled=($v4.Count -eq 1 -and -not $v4[0].Enabled); $v6Disabled=($v6.Count -eq 1 -and -not $v6[0].Enabled); $npcapBound=($npf.Count -eq 1 -and $npf[0].Enabled)
    if (-not $v4Disabled -or -not $v6Disabled -or -not $npcapBound) { throw 'The isolated adapter state was not confirmed.' }
    $addresses=@(Get-NetIPAddress -ErrorAction Stop | Where-Object {$_.InterfaceIndex -eq $adapter.ifIndex})
    $remaining4=@($addresses | Where-Object {[string]$_.AddressFamily -eq 'IPv4'}).Count
    $remaining6=@($addresses | Where-Object {[string]$_.AddressFamily -eq 'IPv6'}).Count
    if ($remaining4 -ne 0 -or $remaining6 -ne 0) { throw 'Windows still reports IP addresses on the selected adapter.' }
    $normal=Invoke-Sg2DnsProbe
    $result=[pscustomobject]@{Observed=$normal.Observed;Normal=$normal;Misroute=$null}
    if($normal.Error -or @($normal.CleanupFailures).Count -ne 0){throw 'The DNS phase did not finish cleanly.'}
} catch { $failure=$_.Exception.Message }
finally {
    if ($attempted) {
        foreach ($component in @('ms_tcpip','ms_tcpip6')) {
            try {
                $binding=@(Get-NetAdapterBinding -Name $adapter.Name -ComponentID $component -IncludeHidden -ErrorAction Stop)
                if ($binding.Count -ne 1) { throw 'Binding was not found uniquely.' }
                if (-not $binding[0].Enabled) { Enable-NetAdapterBinding -Name $adapter.Name -ComponentID $component -Confirm:$false -ErrorAction Stop }
            } catch { $restoreFailures += ($component+': '+$_.Exception.Message) }
        }
    }
    if($serviceStopAttempted){
        try{if([string](Get-Service -Name 'sing-box-daemon' -ErrorAction Stop).Status -ne 'Running'){Start-Service -Name 'sing-box-daemon' -ErrorAction Stop};$serviceRestored=([string](Get-Service -Name 'sing-box-daemon' -ErrorAction Stop).Status -eq 'Running')}catch{$restoreFailures += ('sing-box-daemon: '+$_.Exception.Message)}
    }
}
$final=@(Get-NetAdapterBinding -Name $adapter.Name -IncludeHidden -ErrorAction SilentlyContinue | Where-Object {$_.ComponentID -in @('ms_tcpip','ms_tcpip6')})
$restored=($final.Count -eq 2 -and @($final | Where-Object {-not $_.Enabled}).Count -eq 0 -and $restoreFailures.Count -eq 0)
$status=if ($failure -or -not $restored -or -not $serviceRestored) {'ERROR'} elseif ($null -ne $result -and $result.Observed) {'ROUTING_OBSERVED'} else {'ROUTING_INCONCLUSIVE_OR_FAILED'}
[pscustomobject]@{Phase='IsolationRoutingExperiment';Result=$status;BaselineMatched=$true;BindingsChanged=$attempted;IPv4Disabled=$v4Disabled;IPv6Disabled=$v6Disabled;NpcapBound=$npcapBound;RemainingIPv4Addresses=$remaining4;RemainingIPv6Addresses=$remaining6;RoutingProbe=$result;BindingsRestored=$restored;OriginalServiceRestored=$serviceRestored;RestoreFailures=$restoreFailures;Error=$failure}
