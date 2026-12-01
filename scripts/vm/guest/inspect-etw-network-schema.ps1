#requires -Version 5.1
<# Read static event schema only; no tracing session is started. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$provider=Get-WinEvent -ListProvider 'Microsoft-Windows-Kernel-Network' -ErrorAction Stop
$events=@(foreach($event in $provider.Events){
    $fieldNames=@()
    if(-not [string]::IsNullOrWhiteSpace([string]$event.Template)){
        try{$template=[xml]$event.Template;$fieldNames=@($template.SelectNodes("//*[local-name()='data']") | ForEach-Object {[string]$_.name})}catch{$fieldNames=@()}
    }
    [pscustomobject]@{Id=[int]$event.Id;Version=[int]$event.Version;Opcode=if($event.Opcode){[string]$event.Opcode.Name}else{$null};Description=[string]$event.Description;Fields=$fieldNames}
})
[pscustomobject]@{Phase='ReadOnlyEtwNetworkSchema';ProviderGuid=$provider.Id.ToString();Events=$events;TraceSessionStarted=$false;ChangesMade=$false}
