#requires -Version 5.1
<# Guest-only, user-authorized capability check; restores its initial setting. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$beforeStatus=Get-MpComputerStatus -ErrorAction Stop
$beforePreference=Get-MpPreference -ErrorAction Stop
if(-not $beforeStatus.RealTimeProtectionEnabled -or $beforePreference.DisableRealtimeMonitoring){throw 'The expected enabled Defender baseline is unavailable.'}
$attempted=$false;$disabled=$false;$disableError=$null;$restoreError=$null;$restored=$false
try{
    $attempted=$true
    Set-MpPreference -DisableRealtimeMonitoring $true -ErrorAction Stop
    $timer=[Diagnostics.Stopwatch]::StartNew()
    do{
        $preference=Get-MpPreference -ErrorAction Stop;$status=Get-MpComputerStatus -ErrorAction Stop
        $disabled=([bool]$preference.DisableRealtimeMonitoring -and -not [bool]$status.RealTimeProtectionEnabled)
        if(-not $disabled){Start-Sleep -Milliseconds 300}
    }while(-not $disabled -and $timer.Elapsed.TotalSeconds -lt 4)
}catch{$disableError=$_.Exception.GetType().Name}
finally{
    try{
        $preference=Get-MpPreference -ErrorAction Stop;$status=Get-MpComputerStatus -ErrorAction Stop
        if($preference.DisableRealtimeMonitoring -or -not $status.RealTimeProtectionEnabled){Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction Stop}
        $timer=[Diagnostics.Stopwatch]::StartNew()
        do{
            $preference=Get-MpPreference -ErrorAction Stop;$status=Get-MpComputerStatus -ErrorAction Stop
            $restored=(-not [bool]$preference.DisableRealtimeMonitoring -and [bool]$status.RealTimeProtectionEnabled)
            if(-not $restored){Start-Sleep -Milliseconds 300}
        }while(-not $restored -and $timer.Elapsed.TotalSeconds -lt 8)
    }catch{$restoreError=$_.Exception.GetType().Name}
}
[pscustomobject]@{Attempted=$attempted;TemporarilyDisabled=$disabled;DisableErrorType=$disableError;Restored=$restored;RestoreErrorType=$restoreError;TamperProtected=if($beforeStatus.PSObject.Properties['IsTamperProtected']){[bool]$beforeStatus.IsTamperProtected}else{$null}}
