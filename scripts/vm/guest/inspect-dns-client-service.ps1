Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$service=Get-CimInstance -ClassName Win32_Service -Filter "Name='Dnscache'" -ErrorAction Stop
if($null -eq $service -or $service.Name -ne 'Dnscache' -or [int]$service.ProcessId -le 0){throw 'DNS Client service identity is unavailable.'}
$process=Get-Process -Id $service.ProcessId -ErrorAction Stop
[pscustomobject]@{ServiceName=$service.Name;State=$service.State;ProcessId=[int]$service.ProcessId;ProcessName=$process.ProcessName;ProcessPath=$process.Path;ChangesMade=$false}
