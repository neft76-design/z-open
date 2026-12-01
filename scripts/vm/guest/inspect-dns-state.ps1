#requires -Version 5.1
<# Read-only DNS inventory for the confirmed PowerShell Direct guest session. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$servers=@(Get-DnsClientServerAddress -ErrorAction Stop | ForEach-Object {[pscustomobject]@{InterfaceAlias=[string]$_.InterfaceAlias;InterfaceIndex=[int]$_.InterfaceIndex;AddressFamily=[string]$_.AddressFamily;ServerAddresses=@($_.ServerAddresses)}})
$adapters=@(Get-NetAdapter -IncludeHidden -ErrorAction Stop | Where-Object {$_.Status -eq 'Up'} | ForEach-Object {[pscustomobject]@{Name=[string]$_.Name;InterfaceIndex=[int]$_.ifIndex;InterfaceGuid=$_.InterfaceGuid.ToString();Description=[string]$_.InterfaceDescription}})
$service=Get-CimInstance -ClassName Win32_Service -Filter "Name='Dnscache'" -ErrorAction Stop
[pscustomobject]@{Phase='ReadOnlyDnsState';Servers=$servers;UpAdapters=$adapters;DnsCache=[pscustomobject]@{State=[string]$service.State;StartMode=[string]$service.StartMode;ProcessId=[int]$service.ProcessId};ChangesMade=$false}
