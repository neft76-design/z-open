#requires -Version 5.1
<# Future separately authorised Hysteria experiment; never run directly on host. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$targetGuid=[Guid]'B4A6E992-7AA9-46F5-9A1D-3136153713DE'
$directory='C:\ProgramData\SNC-Isolation-Lab-ddfa9ff5706241d988fe46c0ac1eb0b6'
$probe=Join-Path $directory 'hysteria-probe-v6.exe'
$arpProbe=Join-Path $directory 'arp-probe.exe'
$profilePath='C:\ProgramData\SNC-Lab-7d9acfe97bf34e608a60948a556df0bd\hysteria-outbound.json'
$desktopProfilePath='C:\ProgramData\sing-box\profiles\26d3ee3b-d339-4922-935e-8a3d78ef0cb4.json'
$expectedProbeHash='1C2D7CCBAB58787F6304962340F532D37A45876D5A82187929930D9D3D0D2181'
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
$adapters=@(Get-NetAdapter -IncludeHidden -ErrorAction Stop | Where-Object {[Guid]$_.InterfaceGuid -eq $targetGuid})
if ($adapters.Count -ne 1 -or $adapters[0].Name -ne 'Ethernet 2' -or -not $adapters[0].HardwareInterface -or [string]$adapters[0].Status -ne 'Up' -or $adapters[0].InterfaceDescription -notmatch 'Hyper-V') { throw 'The exact guest Ethernet adapter was not confirmed.' }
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

$baseline=Invoke-CheckedProcess $arpProbe ('-adapter-guid '+$targetGuid.ToString()+' -mac '+$adapter.MacAddress+' -target-ipv4 '+$gateway.ToString()) 15000
if (-not $baseline.Finished -or $baseline.ExitCode -ne 0 -or $baseline.Stdout -notmatch 'ARP_REPLY_MATCHED') {
    [pscustomobject]@{Phase='IsolationHysteriaExperiment';Result='INCONCLUSIVE_BASELINE';BindingsChanged=$false;Baseline=$baseline;Error='Gateway ARP did not pass before unbinding.'}
    return
}
$attempted=$false; $v4Disabled=$false; $v6Disabled=$false; $npcapBound=$false
$remaining4=$null; $remaining6=$null; $result=$null; $failure=$null; $restoreFailures=@()
try {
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
    $result=Invoke-CheckedProcess $probe ('-adapter-guid '+$targetGuid.ToString()+' -mac '+$adapter.MacAddress) 90000 $profilePath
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
}
$final=@(Get-NetAdapterBinding -Name $adapter.Name -IncludeHidden -ErrorAction SilentlyContinue | Where-Object {$_.ComponentID -in @('ms_tcpip','ms_tcpip6')})
$restored=($final.Count -eq 2 -and @($final | Where-Object {-not $_.Enabled}).Count -eq 0 -and $restoreFailures.Count -eq 0)
$status=if ($failure -or -not $restored) {'ERROR'} elseif ($null -ne $result -and $result.Finished -and $result.ExitCode -eq 0) {'HYSTERIA_ROUND_TRIPS_OBSERVED'} else {'HYSTERIA_INCONCLUSIVE_OR_FAILED'}
[pscustomobject]@{Phase='IsolationHysteriaExperiment';Result=$status;BaselineMatched=$true;BindingsChanged=$attempted;IPv4Disabled=$v4Disabled;IPv6Disabled=$v6Disabled;NpcapBound=$npcapBound;RemainingIPv4Addresses=$remaining4;RemainingIPv6Addresses=$remaining6;HysteriaProcess=$result;BindingsRestored=$restored;RestoreFailures=$restoreFailures;Error=$failure}
