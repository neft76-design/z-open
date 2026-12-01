#requires -Version 5.1
<# Launch only the installed GUI in the existing guest user session. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$gui=Join-Path $env:ProgramFiles 'sing-box\sing-box.exe'
if(-not (Test-Path -LiteralPath $gui -PathType Leaf)){throw 'The Desktop executable is missing.'}
$account=[Security.Principal.WindowsIdentity]::GetCurrent().Name
$matching=@(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop | Where-Object {$_.ExecutablePath -and $_.ExecutablePath -ieq $gui -and $_.SessionId -ne 0})
if($matching.Count -gt 0){[pscustomobject]@{Phase='DesktopGuiLaunch';AlreadyRunning=$true;GuiProcesses=@($matching | ForEach-Object {[pscustomobject]@{ProcessId=$_.ProcessId;SessionId=$_.SessionId}});ScheduledTaskRemoved=$true;TestTunPresent=($null -ne (Get-NetAdapter -Name 'SNC-Lab-TUN' -IncludeHidden -ErrorAction SilentlyContinue))};return}
$taskName='SNC-Desktop-'+[Guid]::NewGuid().ToString('N');$registered=$false;$cleanup=$null;$processes=@();$lastResult=$null;$failure=$null;$timer=[Diagnostics.Stopwatch]::StartNew()
try{
    $action=New-ScheduledTaskAction -Execute $gui
    $principal=New-ScheduledTaskPrincipal -UserId $account -LogonType Interactive -RunLevel Highest
    $settings=New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    $null=Register-ScheduledTask -TaskName $taskName -Action $action -Principal $principal -Settings $settings -ErrorAction Stop;$registered=$true
    Start-ScheduledTask -TaskName $taskName -ErrorAction Stop
    while($timer.Elapsed.TotalSeconds -lt 25){
        $processes=@(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop | Where-Object {$_.ExecutablePath -and $_.ExecutablePath -ieq $gui -and $_.SessionId -ne 0} | ForEach-Object {[pscustomobject]@{ProcessId=$_.ProcessId;SessionId=$_.SessionId}})
        if($processes.Count -gt 0){break};Start-Sleep -Milliseconds 500
    }
    $info=Get-ScheduledTaskInfo -TaskName $taskName -ErrorAction SilentlyContinue;if($info){$lastResult=$info.LastTaskResult}
}catch{$failure=$_.Exception.Message}finally{
    if($registered){try{Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction Stop}catch{$cleanup='Could not remove the temporary GUI launch task.'}}
}
Start-Sleep -Seconds 2
$stillRunning=@(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop | Where-Object {$_.ExecutablePath -and $_.ExecutablePath -ieq $gui -and $_.SessionId -ne 0} | ForEach-Object {[pscustomobject]@{ProcessId=$_.ProcessId;SessionId=$_.SessionId}})
$taskLeft=Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
[pscustomobject]@{Phase='DesktopGuiLaunch';AlreadyRunning=$false;StartedInGuestSession=($processes.Count -gt 0);GuiProcesses=$stillRunning;ScheduledTaskRemoved=($null -eq $taskLeft);LastTaskResult=$lastResult;Failure=$failure;CleanupError=$cleanup;TestTunPresent=($null -ne (Get-NetAdapter -Name 'SNC-Lab-TUN' -IncludeHidden -ErrorAction SilentlyContinue));Seconds=[Math]::Round($timer.Elapsed.TotalSeconds,2)}
