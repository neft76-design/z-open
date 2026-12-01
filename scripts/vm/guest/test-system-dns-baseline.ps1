#requires -Version 5.1
<# One unique public DNS lookup in the confirmed guest; it may populate the guest DNS cache. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$name='snc'+[Guid]::NewGuid().ToString('N')+'.1.1.1.1.sslip.io'
$result=[ordered]@{ExpectedAddress=$false;TimedOut=$false;ErrorType=$null;DnsCacheMayChange=$true}
try{$pending=[Net.Dns]::GetHostAddressesAsync($name);if(-not $pending.Wait(20000)){$result.TimedOut=$true}else{$result.ExpectedAddress=(@($pending.Result | Where-Object {$_.ToString() -eq '1.1.1.1'}).Count -gt 0)}}catch{$result.ErrorType=$_.Exception.GetBaseException().GetType().Name}
[pscustomobject]$result
