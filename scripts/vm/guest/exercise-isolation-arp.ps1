#requires -Version 5.1
<# ARP-only isolation experiment; invoke only through the verified VM gate. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$targetGuid=[Guid]'B4A6E992-7AA9-46F5-9A1D-3136153713DE'
$probe='C:\ProgramData\SNC-Isolation-Lab-ddfa9ff5706241d988fe46c0ac1eb0b6\arp-probe.exe'
$expectedHash='4945C6E83F0C71AADD9141CAE4B66B5E0F80A177160B4A3C26626C8D9E61781E'
if (-not (Test-Path -LiteralPath $probe -PathType Leaf) -or (Get-FileHash -LiteralPath $probe -Algorithm SHA256).Hash -ne $expectedHash) { throw 'The verified ARP probe is missing or changed.' }
$npcap=Get-Service -Name 'npcap' -ErrorAction Stop
if ([string]$npcap.Status -ne 'Running') { throw 'Npcap is not running.' }
$adapters=@(Get-NetAdapter -IncludeHidden -ErrorAction Stop | Where-Object { [Guid]$_.InterfaceGuid -eq $targetGuid })
if ($adapters.Count -ne 1 -or $adapters[0].Name -ne 'Ethernet 2' -or -not $adapters[0].HardwareInterface -or [string]$adapters[0].Status -ne 'Up' -or $adapters[0].InterfaceDescription -notmatch 'Hyper-V') { throw 'The exact guest Ethernet adapter was not confirmed.' }
$adapter=$adapters[0]
$initial=@(Get-NetAdapterBinding -Name $adapter.Name -IncludeHidden -ErrorAction Stop | Where-Object { $_.ComponentID -in @('ms_tcpip','ms_tcpip6') })
if ($initial.Count -ne 2 -or @($initial | Where-Object {-not $_.Enabled}).Count -ne 0) { throw 'Both original IPv4 and IPv6 bindings must be enabled.' }
$routes=@(Get-NetRoute -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction Stop | Where-Object { $_.NextHop -and $_.NextHop -ne '0.0.0.0' } | Sort-Object RouteMetric)
if ($routes.Count -lt 1) { throw 'No IPv4 gateway is configured on the selected guest adapter.' }
$gateway=[System.Net.IPAddress]::Parse([string]$routes[0].NextHop)
if ($gateway.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or [Net.IPAddress]::IsLoopback($gateway)) { throw 'The selected gateway is not a suitable IPv4 peer.' }

function Invoke-Probe {
    $psi=[Diagnostics.ProcessStartInfo]::new()
    $psi.FileName=$probe
    $psi.Arguments='-adapter-guid '+$targetGuid.ToString()+' -mac '+$adapter.MacAddress+' -target-ipv4 '+$gateway.ToString()
    $psi.UseShellExecute=$false
    $psi.CreateNoWindow=$true
    $psi.RedirectStandardOutput=$true
    $psi.RedirectStandardError=$true
    $process=[Diagnostics.Process]::Start($psi)
    if (-not $process.WaitForExit(15000)) {
        $process.Kill()
        [void]$process.WaitForExit(3000)
        return [pscustomobject]@{Finished=$false;ExitCode=$null;ReplyMatched=$false;Error='Timeout: peer may ignore zero-source ARP; result inconclusive.'}
    }
    $stdout=$process.StandardOutput.ReadToEnd()
    $stderr=$process.StandardError.ReadToEnd()
    return [pscustomobject]@{Finished=$true;ExitCode=$process.ExitCode;ReplyMatched=($process.ExitCode -eq 0 -and $stdout -match 'ARP_REPLY_MATCHED');Error=if($process.ExitCode -eq 0){$null}else{$stderr.Trim()}}
}

$baseline=Invoke-Probe
if (-not $baseline.ReplyMatched) {
    [pscustomobject]@{Phase='IsolationArpExperiment';Baseline=$baseline;BindingsChanged=$false;AfterUnbind=$null;Result='INCONCLUSIVE_BASELINE';Error='No responsive peer before unbinding.'}
    return
}
$originalIpv4=@(Get-NetIPAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notlike '169.254.*' -and $_.IPAddress -ne '0.0.0.0' } | Select-Object -ExpandProperty IPAddress)
$attempted=$false
$after=$null
$ipv4Disabled=$false
$ipv6Disabled=$false
$npcapBound=$null
$remainingIPv4=$null
$remainingIPv6=$null
$oldIPv4BindRejected=$null
$failure=$null
$restoreFailures=@()
try {
    $attempted=$true
    Disable-NetAdapterBinding -Name $adapter.Name -ComponentID 'ms_tcpip' -Confirm:$false -ErrorAction Stop
    Disable-NetAdapterBinding -Name $adapter.Name -ComponentID 'ms_tcpip6' -Confirm:$false -ErrorAction Stop
    $current=@(Get-NetAdapterBinding -Name $adapter.Name -IncludeHidden -ErrorAction Stop | Where-Object { $_.ComponentID -in @('ms_tcpip','ms_tcpip6') })
    $v4=@($current | Where-Object {$_.ComponentID -eq 'ms_tcpip'})
    $v6=@($current | Where-Object {$_.ComponentID -eq 'ms_tcpip6'})
    $ipv4Disabled=($v4.Count -eq 1 -and -not $v4[0].Enabled)
    $ipv6Disabled=($v6.Count -eq 1 -and -not $v6[0].Enabled)
    if (-not $ipv4Disabled -or -not $ipv6Disabled) { throw 'Both IPv4 and IPv6 bindings could not be confirmed disabled.' }
    $npf=@(Get-NetAdapterBinding -Name $adapter.Name -IncludeHidden -ErrorAction SilentlyContinue | Where-Object { $_.ComponentID -eq 'nmap_npcap' })
    if ($npf.Count -eq 1) { $npcapBound=[bool]$npf[0].Enabled }
    $remainingIPv4=@(Get-NetIPAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).Count
    $remainingIPv6=@(Get-NetIPAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv6 -ErrorAction SilentlyContinue).Count
    if ($originalIpv4.Count -gt 0) {
        $socket=[Net.Sockets.Socket]::new([Net.Sockets.AddressFamily]::InterNetwork,[Net.Sockets.SocketType]::Dgram,[Net.Sockets.ProtocolType]::Udp)
        try { $socket.Bind([Net.IPEndPoint]::new([Net.IPAddress]::Parse($originalIpv4[0]),0)); $oldIPv4BindRejected=$false }
        catch {
            $exception=$_.Exception
            while ($null -ne $exception -and $exception -isnot [Net.Sockets.SocketException]) { $exception=$exception.InnerException }
            if ($null -eq $exception) { throw }
            $oldIPv4BindRejected=($exception.SocketErrorCode -eq [Net.Sockets.SocketError]::AddressNotAvailable)
        }
        finally { $socket.Dispose() }
    }
    $after=Invoke-Probe
} catch { $failure=$_.Exception.Message }
finally {
    if ($attempted) {
        foreach ($component in @('ms_tcpip','ms_tcpip6')) {
            try {
                $binding=@(Get-NetAdapterBinding -Name $adapter.Name -ComponentID $component -IncludeHidden -ErrorAction Stop)
                if ($binding.Count -ne 1) { throw 'Binding not found uniquely.' }
                if (-not $binding[0].Enabled) { Enable-NetAdapterBinding -Name $adapter.Name -ComponentID $component -Confirm:$false -ErrorAction Stop }
            } catch { $restoreFailures += ($component+': '+$_.Exception.Message) }
        }
    }
}
$final=@(Get-NetAdapterBinding -Name $adapter.Name -IncludeHidden -ErrorAction SilentlyContinue | Where-Object { $_.ComponentID -in @('ms_tcpip','ms_tcpip6') })
$bindingsRestored=($final.Count -eq 2 -and @($final | Where-Object {-not $_.Enabled}).Count -eq 0 -and $restoreFailures.Count -eq 0)
$result=if($failure){'ERROR'}elseif($null -ne $after -and $after.ReplyMatched){'L2_ROUND_TRIP_OBSERVED'}else{'INCONCLUSIVE_OR_FAILED_AFTER_UNBIND'}
[pscustomobject]@{Phase='IsolationArpExperiment';Baseline=$baseline;BindingsChanged=$attempted;IPv4Disabled=$ipv4Disabled;IPv6Disabled=$ipv6Disabled;NpcapBindingEnabledAfterUnbind=$npcapBound;RemainingIPv4Addresses=$remainingIPv4;RemainingIPv6Addresses=$remainingIPv6;OldIPv4BindRejected=$oldIPv4BindRejected;AfterUnbind=$after;BindingsRestored=$bindingsRestored;RestoreFailures=$restoreFailures;Result=$result;Error=$failure}
