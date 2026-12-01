#requires -Version 5.1
<# Confirm guest TCP/UDP reachability after the temporary TUN process stopped. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root='C:\ProgramData\SNC-Lab-7d9acfe97bf34e608a60948a556df0bd'
$probePath=Join-Path $root 'probe-network.ps1'
$clientDir=Join-Path $root 'test-clients'
if(-not (Test-Path -LiteralPath $probePath -PathType Leaf)){throw 'The prepared probe is absent.'}
$encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes([IO.File]::ReadAllText($probePath)))
$results=@(foreach($route in @('vpn','direct','block')){
    $exe=Join-Path $clientDir ('snc-'+$route+'-test.exe')
    $lines=@(& $exe -NoLogo -NoProfile -NonInteractive -EncodedCommand $encoded 2>&1)
    $exitCode=$LASTEXITCODE
    if($exitCode -ne 0){[pscustomobject]@{Route=$route;ExitCode=$exitCode;Probe=$null;Error=($lines | Out-String).Trim()};continue}
    try{$data=($lines | Out-String) | ConvertFrom-Json -ErrorAction Stop;$errorText=$null}catch{$data=$null;$errorText='The client did not return valid JSON.'}
    [pscustomobject]@{Route=$route;ExitCode=$exitCode;Probe=$data;Error=$errorText}
})
$tun=Get-NetAdapter -Name 'SNC-Lab-TUN' -IncludeHidden -ErrorAction SilentlyContinue
[pscustomobject]@{Phase='AfterTunStopped';TunAdapterPresent=($null -ne $tun);Results=$results}
