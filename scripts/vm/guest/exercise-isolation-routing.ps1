#requires -Version 5.1
<# Future separately authorised routing experiment; never run directly on host. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$targetGuid=[Guid]'B4A6E992-7AA9-46F5-9A1D-3136153713DE'
$directory='C:\ProgramData\SNC-Isolation-Lab-ddfa9ff5706241d988fe46c0ac1eb0b6'
$probe=Join-Path $directory 'integration-probe.exe'
$arpProbe=Join-Path $directory 'arp-probe.exe'
$profilePath='C:\ProgramData\SNC-Lab-7d9acfe97bf34e608a60948a556df0bd\hysteria-outbound.json'
$desktopProfilePath='C:\ProgramData\sing-box\profiles\26d3ee3b-d339-4922-935e-8a3d78ef0cb4.json'
$expectedProbeHash='7FAEEE2A5B0C4E130EBA585799E924F94F6EB319141B7AD3C477E55708C0342D'
$expectedArpHash='4945C6E83F0C71AADD9141CAE4B66B5E0F80A177160B4A3C26626C8D9E61781E'
$driver='C:\Windows\System32\drivers\npcap.sys'
if (-not (Test-Path -LiteralPath $probe -PathType Leaf) -or (Get-FileHash -LiteralPath $probe -Algorithm SHA256).Hash -ne $expectedProbeHash) { throw 'The approved uplink probe is missing or changed.' }
if (-not (Test-Path -LiteralPath $arpProbe -PathType Leaf) -or (Get-FileHash -LiteralPath $arpProbe -Algorithm SHA256).Hash -ne $expectedArpHash) { throw 'The approved ARP probe is missing or changed.' }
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

function Invoke-RoutingProbe {
    $engine=$null;$children=@();$secret=$null;$source=$null;$desktop=$null;$reference=$null
    $stage='Start';$failure=$null;$ready=$false;$routesBefore=$false;$routesAfter=$false;$graceful=$false;$items=@{}
    try {
        $psi=[Diagnostics.ProcessStartInfo]::new();$psi.FileName=$probe;$psi.Arguments='-adapter-guid '+$targetGuid.ToString()+' -mac '+$adapter.MacAddress
        $psi.UseShellExecute=$false;$psi.CreateNoWindow=$true;$psi.RedirectStandardInput=$true;$psi.RedirectStandardOutput=$true;$psi.RedirectStandardError=$true
        $engine=[Diagnostics.Process]::Start($psi)
        try {
            $source=[IO.File]::ReadAllText($profilePath,[Text.Encoding]::UTF8) | ConvertFrom-Json -ErrorAction Stop
            $desktop=[IO.File]::ReadAllText($desktopProfilePath,[Text.Encoding]::UTF8) | ConvertFrom-Json -ErrorAction Stop
            $reference=@($desktop.outbounds | Where-Object {$_.type -eq 'hysteria2' -and $_.tag -eq 'vpn'})
            if($reference.Count -ne 1){throw 'Reference outbound unavailable.'};$reference=$reference[0]
            if([string]$source.password -cne [string]$reference.password -or [int]$source.server_port -ne [int]$reference.server_port -or [string]$source.tls.server_name -cne [string]$reference.tls.server_name -or [string]$source.obfs.type -cne [string]$reference.obfs.type -or [string]$source.obfs.password -cne [string]$reference.obfs.password){throw 'VPN profiles differ.'}
            $ip=[Net.IPAddress]::None
            if(-not [Net.IPAddress]::TryParse([string]$reference.server,[ref]$ip) -or $ip.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork){throw 'Reference endpoint invalid.'}
            $source | Add-Member -MemberType NoteProperty -Name 'lab_reference_ipv4' -Value $ip.ToString() -Force
            $secret=$source | ConvertTo-Json -Depth 10 -Compress
            $engine.StandardInput.WriteLine($secret);$engine.StandardInput.Flush()
        } catch {throw 'Restricted guest profile could not be provided.'}
        finally {$secret=$null;$source=$null;$desktop=$null;$reference=$null;$ip=$null}
        $stage='WaitForTun'
        $read=$engine.StandardOutput.ReadLineAsync()
        if(-not $read.Wait(40000) -or [string]::IsNullOrWhiteSpace($read.Result)){throw 'Integration engine did not become ready.'}
        try {$message=$read.Result | ConvertFrom-Json -ErrorAction Stop}catch{throw 'Integration engine returned invalid readiness status.'}
        if($message.phase -ne 'ready'){throw 'Integration engine did not report ready.'};$ready=$true
        $tun=Get-NetAdapter -Name 'SNC-Isolation-TUN' -IncludeHidden -ErrorAction Stop
        $body=[IO.File]::ReadAllText($observer)
        $observerAddresses=[regex]::Matches($body,"(?i)\[Net\.IPAddress\]::Parse\('(?<ip>[0-9.]+)'\)")
        if($observerAddresses.Count -ne 2){throw 'The two literal observer addresses could not be identified.'}
        $targets=@('1.1.1.1','208.67.222.222')
        foreach($match in $observerAddresses){$address=[Net.IPAddress]::None;if(-not [Net.IPAddress]::TryParse($match.Groups['ip'].Value,[ref]$address) -or $address.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork){throw 'An observer address is invalid.'};$targets+=$address.ToString()}
        $targets=@($targets | Select-Object -Unique)
        $checks=@(foreach($target in $targets){$route=@(Find-NetRoute -RemoteIPAddress $target -ErrorAction Stop | Where-Object {$_.PSObject.Properties.Name -contains 'NextHop'} | Select-Object -First 1);($route.Count -eq 1 -and [int]$route[0].InterfaceIndex -eq [int]$tun.ifIndex)})
        $routesBefore=([string]$tun.Status -eq 'Up' -and $checks.Count -eq $targets.Count -and @($checks | Where-Object {-not $_}).Count -eq 0)
        if(-not $routesBefore){throw 'A test route does not use the integration TUN.'}
        $stage='ApplicationProbes'
        $encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($body))
        foreach($label in @('vpn','direct','block')){
            $p=[Diagnostics.ProcessStartInfo]::new();$p.FileName=Join-Path $testRoot ('snc-'+$label+'-test.exe');$p.Arguments='-NoLogo -NoProfile -NonInteractive -EncodedCommand '+$encoded
            $p.UseShellExecute=$false;$p.CreateNoWindow=$true;$p.RedirectStandardOutput=$true;$p.RedirectStandardError=$true
            $children += [pscustomobject]@{Label=$label;Process=[Diagnostics.Process]::Start($p)}
        }
        $watch=[Diagnostics.Stopwatch]::StartNew()
        while($watch.Elapsed.TotalSeconds -lt 30 -and @($children | Where-Object {-not $_.Process.HasExited}).Count -gt 0){Start-Sleep -Milliseconds 200}
        foreach($child in $children){
            if(-not $child.Process.HasExited){$child.Process.Kill();[void]$child.Process.WaitForExit(3000);$items[$child.Label]=$null;continue}
            $stdout=$child.Process.StandardOutput.ReadToEnd();$null=$child.Process.StandardError.ReadToEnd()
            if($child.Process.ExitCode -ne 0){$items[$child.Label]=$null;continue}
            try{
                $value=$stdout | ConvertFrom-Json -ErrorAction Stop
                if($null -eq $value -or $null -eq $value.Tcp -or $null -eq $value.Udp -or $value.Tcp.Success -isnot [bool] -or $value.Udp.Success -isnot [bool]){throw 'Unexpected observer fields.'}
                if(($value.Tcp.Success -and [string]$value.Tcp.IpHash -notmatch '^[a-fA-F0-9]{64}$') -or ($value.Udp.Success -and [string]$value.Udp.IpHash -notmatch '^[a-fA-F0-9]{64}$')){throw 'Invalid observer fingerprint.'}
                $items[$child.Label]=$value
            }catch{$items[$child.Label]=$null}
        }
        $after=@(foreach($target in $targets){$route=@(Find-NetRoute -RemoteIPAddress $target -ErrorAction Stop | Where-Object {$_.PSObject.Properties.Name -contains 'NextHop'} | Select-Object -First 1);($route.Count -eq 1 -and [int]$route[0].InterfaceIndex -eq [int]$tun.ifIndex)})
        $routesAfter=($after.Count -eq $targets.Count -and @($after | Where-Object {-not $_}).Count -eq 0)
        $stage='StopEngine'
        if(-not $engine.HasExited){$engine.StandardInput.WriteLine('STOP');$engine.StandardInput.Flush();$engine.StandardInput.Close()}
        $graceful=$engine.WaitForExit(10000) -and $engine.ExitCode -eq 0
        if(-not $graceful){throw 'Integration engine did not stop within the watchdog.'}
    } catch {$failure='Routing probe failed at '+$stage}
    finally {
        foreach($child in $children){try{if(-not $child.Process.HasExited){$child.Process.Kill();[void]$child.Process.WaitForExit(3000)}}catch{}}
        if($null -ne $engine){try{if(-not $engine.HasExited){$engine.Kill();[void]$engine.WaitForExit(3000)}}catch{}}
        $secret=$null;$source=$null;$desktop=$null;$reference=$null
    }
    $vpn=$items['vpn'];$direct=$items['direct'];$block=$items['block']
    $vpnTcp=($null -ne $vpn -and [bool]$vpn.Tcp.Success);$vpnUdp=($null -ne $vpn -and [bool]$vpn.Udp.Success)
    $directTcp=($null -ne $direct -and [bool]$direct.Tcp.Success);$directUdp=($null -ne $direct -and [bool]$direct.Udp.Success)
    $blockParsed=($null -ne $block);$blockTcp=($blockParsed -and [bool]$block.Tcp.Success);$blockUdp=($blockParsed -and [bool]$block.Udp.Success)
    $tcpDistinct=($vpnTcp -and $directTcp -and $vpn.Tcp.IpHash -ne $direct.Tcp.IpHash)
    $udpDistinct=($vpnUdp -and $directUdp -and $vpn.Udp.IpHash -ne $direct.Udp.IpHash)
    $observed=($null -eq $failure -and $ready -and $routesBefore -and $routesAfter -and $graceful -and $vpnTcp -and $vpnUdp -and $directTcp -and $directUdp -and $blockParsed -and -not $blockTcp -and -not $blockUdp -and $tcpDistinct -and $udpDistinct)
    [pscustomobject]@{Finished=$graceful;Observed=$observed;EngineReady=$ready;TunRoutesBefore=$routesBefore;TunRoutesAfter=$routesAfter;VpnTcp=$vpnTcp;VpnUdp=$vpnUdp;DirectTcp=$directTcp;DirectUdp=$directUdp;BlockParsed=$blockParsed;BlockTcp=$blockTcp;BlockUdp=$blockUdp;TcpEgressDistinct=$tcpDistinct;UdpEgressDistinct=$udpDistinct;Error=$failure}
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
    $result=Invoke-RoutingProbe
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
