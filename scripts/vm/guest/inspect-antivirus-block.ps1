#requires -Version 5.1
<# Read-only status of guest antivirus and recent Defender events. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$status=Get-MpComputerStatus -ErrorAction Stop
$preference=Get-MpPreference -ErrorAction Stop
$events=@(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational';StartTime=(Get-Date).AddHours(-24);Id=@(1116,1117,1121,1122)} -ErrorAction SilentlyContinue | Select-Object -First 12 | ForEach-Object {[pscustomobject]@{Id=[int]$_.Id;TimeUtc=$_.TimeCreated.ToUniversalTime().ToString('o');ProviderName=[string]$_.ProviderName}})
$threats=@(Get-MpThreat -ErrorAction SilentlyContinue | Select-Object -First 12 | ForEach-Object {[pscustomobject]@{ThreatId=[string]$_.ThreatID;ThreatName=[string]$_.ThreatName;IsActive=[bool]$_.IsActive}})
[pscustomobject]@{AntivirusEnabled=[bool]$status.AntivirusEnabled;RealTimeProtectionEnabled=[bool]$status.RealTimeProtectionEnabled;DisableRealtimeMonitoring=[bool]$preference.DisableRealtimeMonitoring;IsTamperProtected=if($status.PSObject.Properties['IsTamperProtected']){[bool]$status.IsTamperProtected}else{$null};BehaviorMonitorEnabled=[bool]$status.BehaviorMonitorEnabled;RecentEvents=$events;Threats=$threats;ChangesMade=$false}
