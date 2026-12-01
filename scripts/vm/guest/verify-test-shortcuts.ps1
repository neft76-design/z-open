#requires -Version 5.1
<# Verify owned shortcut targets and run the same probes without showing dialogs. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root='C:\ProgramData\SNC-Lab-7d9acfe97bf34e608a60948a556df0bd';$desktop=[Environment]::GetFolderPath([Environment+SpecialFolder]::DesktopDirectory);$probe=Join-Path $root 'show-route-probe.ps1';$clients=Join-Path $root 'test-clients'
$shell=New-Object -ComObject WScript.Shell;$links=@();$results=@()
foreach($route in @('vpn','direct','block')){
    $path=Join-Path $desktop ('SNC LAB - '+$route.ToUpperInvariant()+'.lnk');$client=Join-Path $clients ('snc-'+$route+'-test.exe')
    if(-not (Test-Path -LiteralPath $path -PathType Leaf)){throw 'A lab shortcut is missing.'}
    $link=$shell.CreateShortcut($path);$links += [pscustomobject]@{Route=$route;TargetMatches=([string]$link.TargetPath -ieq $client);ProbePathIncluded=([string]$link.Arguments -like ('*'+$probe+'*'));RouteIncluded=([string]$link.Arguments -like ('* -Route '+$route))}
    $output=@(& $client -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $probe -Route $route -CheckOnly 2>&1);$value=$null
    if($LASTEXITCODE -eq 0){try{$value=($output | Out-String) | ConvertFrom-Json -ErrorAction Stop}catch{$value=$null}}
    $results += [pscustomobject]@{Route=$route;Parsed=($null -ne $value);Tcp=if($value){[bool]$value.Tcp}else{$false};Udp=if($value){[bool]$value.Udp}else{$false};Dns=if($value){[bool]$value.Dns}else{$false};TcpIpHash=if($value){$value.TcpIpHash}else{$null};UdpIpHash=if($value){$value.UdpIpHash}else{$null}}
}
[pscustomobject]@{Phase='VerifyLabShortcuts';Links=$links;Results=$results;DialogVisuallyVerified=$false}
