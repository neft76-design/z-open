#requires -Version 5.1
<# Guest-only: open one verified TUN capture handle, inspect link type, close it.
   Does not read or send packets and does not change adapter configuration. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if($env:SystemRoot -ne 'C:\Windows'){throw 'Unexpected guest Windows directory.'}
$adapter=@(Get-NetAdapter -Name 'SNC-Lab-TUN' -IncludeHidden -ErrorAction Stop)
if($adapter.Count -ne 1 -or [string]$adapter[0].Status -ne 'Up' -or $adapter[0].HardwareInterface -or $adapter[0].InterfaceDescription -notmatch 'sing-tun'){throw 'Expected lab TUN not confirmed.'}
$binding=@(Get-NetAdapterBinding -Name $adapter[0].Name -ComponentID 'nmap_npcap' -IncludeHidden -ErrorAction Stop)
if($binding.Count -ne 1 -or -not $binding[0].Enabled -or [string](Get-Service -Name 'npcap' -ErrorAction Stop).Status -ne 'Running'){throw 'Npcap is not bound or running.'}
$dll='C:\Windows\System32\Npcap\wpcap.dll'
if(-not (Test-Path -LiteralPath $dll -PathType Leaf)){throw 'Guest Npcap library missing.'}
if(-not ('SncTunPcapInventory' -as [type])){
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class SncTunPcapInventory {
    [DllImport(@"C:\Windows\System32\Npcap\wpcap.dll", CallingConvention=CallingConvention.Cdecl, CharSet=CharSet.Ansi)] public static extern IntPtr pcap_open_live(string name, int snaplen, int promiscuous, int timeout, byte[] error);
    [DllImport(@"C:\Windows\System32\Npcap\wpcap.dll", CallingConvention=CallingConvention.Cdecl)] public static extern int pcap_datalink(IntPtr handle);
    [DllImport(@"C:\Windows\System32\Npcap\wpcap.dll", CallingConvention=CallingConvention.Cdecl)] public static extern void pcap_close(IntPtr handle);
}
'@
}
$device='\Device\NPF_{'+([Guid]$adapter[0].InterfaceGuid).ToString().ToUpperInvariant()+'}'
$errorBuffer=[byte[]]::new(256);$handle=[IntPtr]::Zero;$linkType=$null;$opened=$false;$closed=$false
try{
    $handle=[SncTunPcapInventory]::pcap_open_live($device,65536,0,100,$errorBuffer)
    if($handle -ne [IntPtr]::Zero){$opened=$true;$linkType=[SncTunPcapInventory]::pcap_datalink($handle)}
}finally{if($handle -ne [IntPtr]::Zero){[SncTunPcapInventory]::pcap_close($handle);$closed=$true}}
[pscustomobject]@{Phase='TunPcapHandleInventory';NpcapOpen=$opened;DataLinkType=$linkType;HandleClosed=$closed;PacketsRead=$false;PacketsSent=$false;NetworkConfigurationChanged=$false}
