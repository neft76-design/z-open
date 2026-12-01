#requires -Version 5.1
<# Read provider metadata only; no ETW session is started and no traffic is sent. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$names=@('Microsoft-Windows-Kernel-Network','Microsoft-Windows-TCPIP')
$providers=@(foreach($name in $names){
    try {
        $provider=Get-WinEvent -ListProvider $name -ErrorAction Stop
        $keywords=if($name -eq 'Microsoft-Windows-Kernel-Network'){@(foreach($keyword in $provider.Keywords){[pscustomobject]@{Name=[string]$keyword.Name;Value=[string]$keyword.Value}})}else{@()}
        $targets=if($name -eq 'Microsoft-Windows-Kernel-Network'){@(foreach($event in @($provider.Events | Where-Object {$_.Id -in @(12,42)})){[pscustomobject]@{Id=[int]$event.Id;Keywords=@($event.Keywords | ForEach-Object {[string]$_.Name})}})}else{@()}
        [pscustomobject]@{Name=$name;Available=$true;Guid=$provider.Id.ToString();EventCount=@($provider.Events).Count;Keywords=$keywords;TargetEvents=$targets}
    } catch {
        [pscustomobject]@{Name=$name;Available=$false;Guid=$null;EventCount=0;Keywords=@();TargetEvents=@()}
    }
})
[pscustomobject]@{Phase='ReadOnlyEtwProviderInventory';Providers=$providers;TraceSessionStarted=$false;ChangesMade=$false}
