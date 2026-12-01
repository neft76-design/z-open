#requires -Version 5.1
<# Start the verified official GUI installer in the existing guest session. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root='C:\ProgramData\SNC-Isolation-Lab-ddfa9ff5706241d988fe46c0ac1eb0b6'
$installer=Join-Path $root 'npcap-1.90.exe'
$expected='682B57E1C05EF375931975C9D6DED40888F4BFDF9F4B11571E654F962F1199B6'
if (-not (Test-Path -LiteralPath $installer -PathType Leaf)) { throw 'The verified installer is missing.' }
if ((Get-FileHash -LiteralPath $installer -Algorithm SHA256 -ErrorAction Stop).Hash -ne $expected) { throw 'The installer hash does not match.' }
$signature=Get-AuthenticodeSignature -LiteralPath $installer -ErrorAction Stop
if ($signature.Status -ne 'Valid' -or $null -eq $signature.SignerCertificate -or $signature.SignerCertificate.Subject -notmatch 'CN=Nmap Software LLC') { throw 'The installer signature is invalid.' }
if (Get-Service -Name 'npcap' -ErrorAction SilentlyContinue) { throw 'An existing Npcap service was found; stop.' }
$account=[Security.Principal.WindowsIdentity]::GetCurrent().Name
if ($account -ne 'WINDEV2407EVAL\User') { throw 'Unexpected guest account.' }
$taskName='SNC-NpcapInstaller-'+[Guid]::NewGuid().ToString('N')
$registered=$false
$failure=$null
$cleanup=$null
$processes=@()
try {
    $action=New-ScheduledTaskAction -Execute $installer -Argument '/admin_only=yes /winpcap_mode=no /loopback_support=no /dot11_support=no'
    $principal=New-ScheduledTaskPrincipal -UserId $account -LogonType Interactive -RunLevel Highest
    $settings=New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    $null=Register-ScheduledTask -TaskName $taskName -Action $action -Principal $principal -Settings $settings -ErrorAction Stop
    $registered=$true
    Start-ScheduledTask -TaskName $taskName -ErrorAction Stop
    $timer=[Diagnostics.Stopwatch]::StartNew()
    while ($timer.Elapsed.TotalSeconds -lt 25) {
        $processes=@(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop | Where-Object {$_.ExecutablePath -and $_.ExecutablePath -ieq $installer -and $_.SessionId -ne 0} | ForEach-Object {[pscustomobject]@{ProcessId=$_.ProcessId;SessionId=$_.SessionId}})
        if ($processes.Count -gt 0) { break }
        Start-Sleep -Milliseconds 500
    }
} catch { $failure=$_.Exception.Message }
finally {
    if ($registered) { try { Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction Stop } catch { $cleanup='Could not remove the temporary installer launch task.' } }
}
$left=Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
[pscustomobject]@{Phase='StartNpcapGuiInstaller';StartedInGuestSession=($processes.Count -gt 0);Processes=$processes;ScheduledTaskRemoved=($null -eq $left);Failure=$failure;CleanupError=$cleanup}
