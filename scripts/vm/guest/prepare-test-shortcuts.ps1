#requires -Version 5.1
<# Add three lab-only shortcut probes in the existing guest user's desktop. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root='C:\ProgramData\SNC-Lab-7d9acfe97bf34e608a60948a556df0bd';$clientDir=Join-Path $root 'test-clients';$probePath=Join-Path $root 'show-route-probe.ps1';$desktop=[Environment]::GetFolderPath([Environment+SpecialFolder]::DesktopDirectory)
if([string]::IsNullOrWhiteSpace($desktop) -or -not (Test-Path -LiteralPath $desktop -PathType Container)){throw 'The guest desktop directory is unavailable.'}
if(Test-Path -LiteralPath $probePath){throw 'The lab probe display script already exists.'}
$routes=@('vpn','direct','block');$links=@(foreach($r in $routes){[pscustomobject]@{Route=$r;Path=(Join-Path $desktop ('SNC LAB - '+$r.ToUpperInvariant()+'.lnk'));Client=(Join-Path $clientDir ('snc-'+$r+'-test.exe'))}})
foreach($item in $links){if(Test-Path -LiteralPath $item.Path){throw 'A proposed desktop shortcut already exists.'};if(-not (Test-Path -LiteralPath $item.Client -PathType Leaf)){throw 'A test client is missing.'}}
$script=@'
param([ValidateSet('vpn','direct','block')][string]$Route,[switch]$CheckOnly)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root='C:\ProgramData\SNC-Lab-7d9acfe97bf34e608a60948a556df0bd'
$observer=(& (Join-Path $root 'probe-external-observer-v2.ps1') | Out-String) | ConvertFrom-Json
$basic=(& (Join-Path $root 'probe-network.ps1') | Out-String) | ConvertFrom-Json
$result=[pscustomobject]@{Route=$Route;Tcp=[bool]$observer.Tcp.Success;Udp=[bool]$observer.Udp.Success;Dns=[bool]$basic.Udp.ValidDnsResponse;TcpIpHash=$observer.Tcp.IpHash;UdpIpHash=$observer.Udp.IpHash}
if($CheckOnly){$result | ConvertTo-Json -Compress;return}
Add-Type -AssemblyName System.Windows.Forms
$tcp=if($result.Tcp){'ответ получен'}else{'нет ответа'}
$udp=if($result.Udp){'ответ получен'}else{'нет ответа'}
$dns=if($result.Dns){'ответ получен'}else{'нет ответа'}
$fingerprint=if($result.TcpIpHash){$result.TcpIpHash.Substring(0,12)}else{'—'}
$message="Тест: $($Route.ToUpperInvariant())`r`nTCP: $tcp`r`nUDP: $udp`r`nDNS: $dns`r`nМетка внешнего адреса: $fingerprint`r`n`r`nЛабораторный прототип. Защита не подтверждена."
$null=[Windows.Forms.MessageBox]::Show($message,'Secure Network Controller — лабораторный тест',[Windows.Forms.MessageBoxButtons]::OK,[Windows.Forms.MessageBoxIcon]::Information)
'@
$created=@();$scriptCreated=$false;$failure=$null;$cleanup=$null
try{
    $stream=[IO.File]::Open($probePath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read);$scriptCreated=$true
    try{$encoding=[Text.UTF8Encoding]::new($true);$bytes=$encoding.GetPreamble()+$encoding.GetBytes($script);$stream.Write($bytes,0,$bytes.Length)}finally{$stream.Dispose()}
    $shell=New-Object -ComObject WScript.Shell
    foreach($item in $links){$link=$shell.CreateShortcut($item.Path);$link.TargetPath=$item.Client;$link.Arguments='-NoLogo -NoProfile -ExecutionPolicy Bypass -File "'+$probePath+'" -Route '+$item.Route;$link.WorkingDirectory=$root;$link.WindowStyle=7;$link.Description='Лабораторная проверка маршрута; защита не подтверждена';$link.Save();$created += $item.Path}
}catch{$failure='CreateShortcuts'}finally{
    if($failure){foreach($path in $created){try{Remove-Item -LiteralPath $path -Force -ErrorAction Stop}catch{$cleanup='Shortcut rollback failed.'}};if($scriptCreated){try{Remove-Item -LiteralPath $probePath -Force -ErrorAction Stop}catch{$cleanup='Probe rollback failed.'}}}
}
[pscustomobject]@{Status=if($failure -or $cleanup){'Error'}else{'Completed'};Phase='PrepareLabShortcuts';Desktop=$desktop;CreatedShortcutNames=if(-not $failure){@($links | ForEach-Object {[IO.Path]::GetFileName($_.Path)})}else{@()};ProbeScriptPath=if(-not $failure){$probePath}else{$null};CleanupError=$cleanup}
