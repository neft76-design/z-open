#requires -Version 5.1
<# Temporarily exercise stock sing-box TUN with DIRECT, BLOCK and unknown→BLOCK. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root='C:\ProgramData\SNC-Lab-7d9acfe97bf34e608a60948a556df0bd'
$exe=Join-Path $root 'sing-box.exe'
$clientDir=Join-Path $root 'test-clients'
$probePath=Join-Path $root 'probe-network.ps1'
$configPath=Join-Path $root 'tun-direct-block-test.json'
$stdoutPath=Join-Path $root 'tun-direct-block-stdout.log'
$stderrPath=Join-Path $root 'tun-direct-block-stderr.log'
$alias='SNC-Lab-TUN'
foreach($required in @($exe,$probePath)){if(-not (Test-Path -LiteralPath $required -PathType Leaf)){throw 'A required verified test file is missing.'}}
foreach($newFile in @($configPath,$stdoutPath,$stderrPath)){if(Test-Path -LiteralPath $newFile){throw 'A test output file already exists; refusing to overwrite.'}}
if($null -ne (Get-NetAdapter -Name $alias -IncludeHidden -ErrorAction SilentlyContinue)){throw 'A network adapter already uses the test alias.'}
$directExe=Join-Path $clientDir 'snc-direct-test.exe'
$blockExe=Join-Path $clientDir 'snc-block-test.exe'
$vpnExe=Join-Path $clientDir 'snc-vpn-test.exe'
$config=[ordered]@{
    log=[ordered]@{level='debug';timestamp=$true}
    inbounds=@([ordered]@{type='tun';tag='tun-in';interface_name=$alias;address=@('172.19.0.1/30');mtu=1500;auto_route=$true;strict_route=$true;dns_mode='disabled';stack='mixed'})
    outbounds=@([ordered]@{type='direct';tag='direct'})
    route=[ordered]@{auto_detect_interface=$true;rules=@(
        [ordered]@{process_path=@($directExe);action='route';outbound='direct'},
        [ordered]@{process_path=@($blockExe);action='reject'},
        [ordered]@{action='reject'}
    )}
}
$bytes=[Text.UTF8Encoding]::new($false).GetBytes(($config | ConvertTo-Json -Depth 12))
$file=[IO.File]::Open($configPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
try{$file.Write($bytes,0,$bytes.Length)}finally{$file.Dispose()}
$check=@(& $exe check -c $configPath 2>&1);$checkExit=$LASTEXITCODE
if($checkExit -ne 0){throw "sing-box check rejected the test config: $(($check | Out-String).Trim())"}
$process=$null;$tests=@();$adapterInfo=$null;$signedDrivers=@();$testError=$null;$cleanupError=$null;$remainingAdapter=$null;$logLines=@()
try{
    $process=Start-Process -FilePath $exe -ArgumentList @('run','-c',$configPath) -WindowStyle Hidden -RedirectStandardOutput $stdoutPath -RedirectStandardError $stderrPath -PassThru -ErrorAction Stop
    $ready=$false;$timer=[Diagnostics.Stopwatch]::StartNew()
    while($timer.Elapsed.TotalSeconds -lt 30){
        $process.Refresh();if($process.HasExited){throw "sing-box exited before TUN became ready; exit code $($process.ExitCode)."}
        $adapter=Get-NetAdapter -Name $alias -IncludeHidden -ErrorAction SilentlyContinue
        if($null -ne $adapter -and [string]$adapter.Status -eq 'Up'){$ready=$true;break}
        Start-Sleep -Milliseconds 500
    }
    if(-not $ready){throw 'The TUN adapter did not become ready in time.'}
    $adapterInfo=$adapter | Select-Object Name,InterfaceDescription,Status,DriverInformation
    try{$signedDrivers=@(Get-CimInstance Win32_PnPSignedDriver -ErrorAction Stop | Where-Object {$_.DeviceName -like '*SNC-Lab-TUN*' -or $_.DeviceName -like '*Wintun*'} | Select-Object DeviceName,DriverVersion,DriverProviderName,IsSigned)}catch{$signedDrivers=@()}
    $probe=[IO.File]::ReadAllText($probePath)
    $encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($probe))
    foreach($route in @('direct','block','vpn')){
        $client=Join-Path $clientDir ('snc-'+$route+'-test.exe')
        $lines=@(& $client -NoLogo -NoProfile -NonInteractive -EncodedCommand $encoded 2>&1)
        $exitCode=$LASTEXITCODE
        if($exitCode -ne 0){$tests+=[pscustomobject]@{Route=$route;ExitCode=$exitCode;Probe=$null;Error=($lines | Out-String).Trim()};continue}
        try{$probeResult=($lines | Out-String) | ConvertFrom-Json -ErrorAction Stop;$parseError=$null}catch{$probeResult=$null;$parseError='The client did not return valid JSON.'}
        $tests+=[pscustomobject]@{Route=$route;ExitCode=$exitCode;Probe=$probeResult;Error=$parseError}
    }
}catch{$testError=$_.Exception.Message}finally{
    if($null -ne $process){
        try{$process.Refresh();if(-not $process.HasExited){Stop-Process -Id $process.Id -ErrorAction Stop; $process.WaitForExit(10000) | Out-Null}}catch{$cleanupError=$_.Exception.Message}
    }
    Start-Sleep -Seconds 2
    $remainingAdapter=Get-NetAdapter -Name $alias -IncludeHidden -ErrorAction SilentlyContinue
    if(Test-Path -LiteralPath $stderrPath){$logLines=@(Get-Content -LiteralPath $stderrPath -ErrorAction SilentlyContinue | Where-Object {$_ -match 'snc-(direct|block|vpn)-test|1\.1\.1\.1|error|fatal' } | Select-Object -Last 35 | ForEach-Object {[string]$_})}
}
[pscustomobject]@{
    Status=if($null -eq $testError -and $null -eq $cleanupError){'Completed'}else{'Error'}
    Phase='PreliminaryTunDirectBlock';ConfigPath=$configPath;ConfigCheckExitCode=$checkExit;Adapter=$adapterInfo;SignedDrivers=$signedDrivers
    Results=$tests;AfterStopAdapter=if($remainingAdapter){$remainingAdapter | Select-Object Name,Status}else{$null};CleanupError=$cleanupError;Error=$testError;RelevantLogLines=$logLines
}
