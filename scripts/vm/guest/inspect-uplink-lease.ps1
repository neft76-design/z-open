#requires -Version 5.1
<# Read-only test NIC address and lease inventory. No network is changed. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$targetGuid=[Guid]'B4A6E992-7AA9-46F5-9A1D-3136153713DE'
$adapter=@(Get-NetAdapter -IncludeHidden | Where-Object {[Guid]$_.InterfaceGuid -eq $targetGuid})
if($adapter.Count -ne 1 -or $adapter[0].Name -ne 'Ethernet 2'){throw 'The exact guest adapter was not found.'}
$idx=[int]$adapter[0].ifIndex
$addresses=@(Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object {[pscustomobject]@{IPAddress=$_.IPAddress;PrefixLength=$_.PrefixLength;PrefixOrigin=[string]$_.PrefixOrigin;SuffixOrigin=[string]$_.SuffixOrigin;AddressState=[string]$_.AddressState;ValidLifetimeSeconds=if($_.ValidLifetime){[int64]$_.ValidLifetime.TotalSeconds}else{$null}}})
$routes=@(Get-NetRoute -InterfaceIndex $idx -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | ForEach-Object {[pscustomobject]@{NextHop=$_.NextHop;RouteMetric=$_.RouteMetric}})
$interface=Get-NetIPInterface -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue
[pscustomobject]@{Phase='UplinkLeaseInventory';AdapterGuid=$targetGuid.ToString();AdapterStatus=[string]$adapter[0].Status;MacAddress=$adapter[0].MacAddress;Dhcp=if($interface){[string]$interface.Dhcp}else{$null};Addresses=$addresses;DefaultRoutes=$routes;ChangesMade=$false}
