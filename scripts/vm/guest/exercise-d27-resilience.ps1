#requires -Version 5.1
<#
.SYNOPSIS
  Guest-side resilience verification suite (H6..H9) for D27 inside the Windows 11 VM:
    H6: Full Microsoft Edge (Chromium) HTTP + HTTPS + no-sandbox + auto-attach empirical check
    H7: NIC disconnect/disable and reconnect recovery (fail-closed -> auto-recover)
    H8: xray.exe crash -> immediate TUN permit revoke & controller auto-restart
    H9: Clean service install + start -> clean --mode=uninstall --remove-barrier
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$LabDir,
    [string]$MsEdgePath = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$svcExe      = Join-Path $LabDir 'snc-service.exe'
$dllPath     = Join-Path $LabDir 'snc-env-guard.dll'
$policyPath  = Join-Path $LabDir 'policy.json'
$dpapiPath   = Join-Path $LabDir 'vless.dpapi'
$nettExe     = Join-Path $LabDir 'Pool1\nett-probe.exe'
$maxExe      = Join-Path $LabDir 'Pool2\max-probe.exe'
$null = & icacls.exe $LabDir /grant '*S-1-15-2-1:(OI)(CI)RX' 2>&1
$null = & icacls.exe $LabDir /grant '*S-1-15-2-2:(OI)(CI)RX' 2>&1

function Read-TextSafe([string]$Path) {
    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        try {
            $v = [IO.File]::ReadAllText($Path)
            if ($null -ne $v) { return [string]$v }
        } catch {}
    }
    return ''
}

function Invoke-ProbeJson([string]$ExePath, [string[]]$ArgsList) {
    $raw = & $ExePath @ArgsList 2>&1
    $exitCode = $LASTEXITCODE
    $text = ($raw | Out-String).Trim()
    $parsed = $null
    try { $parsed = $text | ConvertFrom-Json -ErrorAction Stop } catch {}
    [pscustomobject]@{
        ExitCode = $exitCode
        Parsed   = $parsed
        RawText  = if ($parsed) { $null } else { $text }
    }
}

function Invoke-EdgeDump(
    [string]$ExePath,
    [string]$Url,
    [string]$ProfileDir,
    [bool]$ViaLauncher,
    [bool]$NoSandbox,
    [string]$PolicyFile,
    [string]$DllFile,
    [string]$SvcFile
) {
    New-Item -ItemType Directory -Force -Path $ProfileDir | Out-Null
    $outTxt = Join-Path $ProfileDir 'edge-out.txt'
    $errTxt = Join-Path $ProfileDir 'edge-err.txt'
    Remove-Item -LiteralPath $outTxt, $errTxt -Force -ErrorAction SilentlyContinue

    $stB = Get-NetAdapterStatistics -Name 'SNC-Pool1-TUN' -ErrorAction SilentlyContinue
    $edgeArgs = @(
        '--headless=new',
        '--disable-gpu',
        '--disable-background-networking',
        '--no-first-run'
    )
    if ($NoSandbox) {
        $edgeArgs += '--no-sandbox'
    }
    $edgeArgs += @(
        "`"--user-data-dir=$ProfileDir`"",
        '--dump-dom',
        $Url
    )

    if ($ViaLauncher) {
        $allArgs = @(
            '--mode=launch-pool1',
            "`"--policy=$PolicyFile`"",
            "`"--dll=$DllFile`"",
            "`"--target=$ExePath`"",
            '--'
        ) + $edgeArgs
        $p = Start-Process -FilePath $SvcFile -ArgumentList $allArgs -PassThru -WindowStyle Hidden -RedirectStandardOutput $outTxt -RedirectStandardError $errTxt
    } else {
        $p = Start-Process -FilePath $ExePath -ArgumentList $edgeArgs -PassThru -WindowStyle Hidden -RedirectStandardOutput $outTxt -RedirectStandardError $errTxt
    }
    $null = $p.Handle
    $finished = $p.WaitForExit(25000)
    if (-not $finished) {
        Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
    }
    Get-Process -Name 'msedge' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 300

    $stA = Get-NetAdapterStatistics -Name 'SNC-Pool1-TUN' -ErrorAction SilentlyContinue
    $txDelta = if ($stB -and $stA) { [int64]($stA.SentBytes - $stB.SentBytes) } else { 0 }
    $rxDelta = if ($stB -and $stA) { [int64]($stA.ReceivedBytes - $stB.ReceivedBytes) } else { 0 }

    $stdout = Read-TextSafe $outTxt
    $stderr = Read-TextSafe $errTxt
    $errTrim = if ($stderr) { ($stderr.Trim() -replace '\b(?:\d{1,3}\.){3}\d{1,3}\b', '[ip]') } else { '' }
    if ($errTrim.Length -gt 600) { $errTrim = $errTrim.Substring(0, 600) }
    $sawHtml = ($stdout -match '<html|<body')
    $sawIPv4 = ($stdout -match '\b(?:\d{1,3}\.){3}\d{1,3}\b')
    $exitVal = if ($finished) { [int]$p.ExitCode } else { -1 }

    [pscustomobject]@{
        Url             = $Url
        ViaLauncher     = $ViaLauncher
        NoSandbox       = $NoSandbox
        CompletedInTime = $finished
        ExitCode        = $exitVal
        OutLen          = $stdout.Length
        SawHtmlTag      = $sawHtml
        SawExternalIPv4 = $sawIPv4
        TunTxDeltaBytes = $txDelta
        TunRxDeltaBytes = $rxDelta
        ErrLen          = $stderr.Length
        ErrText         = $errTrim
    }
}

function Wait-TunnelReady([string]$SvcExePath, [int]$TimeoutSec) {
    $dl = [Diagnostics.Stopwatch]::StartNew()
    while ($dl.Elapsed.TotalSeconds -lt $TimeoutSec) {
        $ad = Get-NetAdapter -Name 'SNC-Pool1-TUN' -ErrorAction SilentlyContinue
        if ($ad -and $ad.Status -eq 'Up') {
            $vbOut = (& $SvcExePath --mode=verify-barrier 2>&1 | Out-String).Trim()
            if ($LASTEXITCODE -eq 0) {
                $vb = $vbOut | ConvertFrom-Json -ErrorAction SilentlyContinue
                if ($vb -and $vb.tunnel_filters -gt 0) {
                    return $vb
                }
            }
        }
        Start-Sleep -Milliseconds 300
    }
    return $null
}

# Stop and disable legacy sing-box-daemon if present.
$oldSvc = Get-Service -Name 'sing-box-daemon' -ErrorAction SilentlyContinue
if ($oldSvc) {
    Set-Service -Name 'sing-box-daemon' -StartupType Disabled -ErrorAction Stop
    if ($oldSvc.Status -eq 'Running') {
        Stop-Service -Name 'sing-box-daemon' -Force -ErrorAction Stop
    }
}

$applyOut = (& $svcExe --mode=apply-barrier --policy="$policyPath" 2>&1 | Out-String).Trim()
if ($LASTEXITCODE -ne 0) { throw ("apply-barrier failed (exit=$LASTEXITCODE): " + $applyOut) }
$staticBarrier = $applyOut | ConvertFrom-Json -ErrorAction Stop

$ctrlLog = Join-Path $LabDir 'controller.log'
$ctrlErr = Join-Path $LabDir 'controller.err.log'
$proc = Start-Process -FilePath $svcExe -ArgumentList @('--mode=run-foreground', "--policy=$policyPath", "--vless-dpapi-file=$dpapiPath") -PassThru -WindowStyle Hidden -RedirectStandardOutput $ctrlLog -RedirectStandardError $ctrlErr

$h6Http = $null
$h6Https = $null
$h6NoSandbox = $null
$h6Auto = $null
$h7Result = $null
$h8Result = $null
$h9Result = $null

try {
    $vbReady = Wait-TunnelReady -SvcExePath $svcExe -TimeoutSec 25
    if (-not $vbReady) {
        $errText = Read-TextSafe $ctrlErr
        throw ("Timed out waiting for SNC-Pool1-TUN: " + $errText)
    }

    $tunDns = (Get-DnsClientServerAddress -InterfaceAlias 'SNC-Pool1-TUN' -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses

    # H6: Full Microsoft Edge (Chromium) matrix
    $edgeFound = [bool]($MsEdgePath -and (Test-Path -LiteralPath $MsEdgePath -PathType Leaf))
    if ($edgeFound) {
        $h6Http      = Invoke-EdgeDump -ExePath $MsEdgePath -Url 'http://api.ipify.org/'  -ProfileDir (Join-Path $LabDir 'EdgeHttp')      -ViaLauncher $true  -NoSandbox $false -PolicyFile $policyPath -DllFile $dllPath -SvcFile $svcExe
        $h6Https     = Invoke-EdgeDump -ExePath $MsEdgePath -Url 'https://api.ipify.org/' -ProfileDir (Join-Path $LabDir 'EdgeHttps')     -ViaLauncher $true  -NoSandbox $false -PolicyFile $policyPath -DllFile $dllPath -SvcFile $svcExe
        $h6NoSandbox = Invoke-EdgeDump -ExePath $MsEdgePath -Url 'http://api.ipify.org/'  -ProfileDir (Join-Path $LabDir 'EdgeNoSandbox') -ViaLauncher $true  -NoSandbox $true  -PolicyFile $policyPath -DllFile $dllPath -SvcFile $svcExe
        $h6Auto      = Invoke-EdgeDump -ExePath $MsEdgePath -Url 'http://api.ipify.org/'  -ProfileDir (Join-Path $LabDir 'EdgeAuto')      -ViaLauncher $false -NoSandbox $false -PolicyFile $policyPath -DllFile $dllPath -SvcFile $svcExe
    }

    # H7: NIC disconnect/disable -> fail-closed -> re-enable -> recovery
    $h7DownPool1 = $null
    $h7RecoveredNic = $false
    $h7RecPool1 = $null
    $h7RecPool2 = $null
    $h7TxDelta = 0
    $h7RxDelta = 0
    try {
        Disable-NetAdapter -Name 'Ethernet 2' -Confirm:$false -ErrorAction Stop
        Start-Sleep -Seconds 2
        $h7DownPool1 = (Invoke-ProbeJson $svcExe @('--mode=launch-pool1', "--policy=$policyPath", "--dll=$dllPath", "--target=$nettExe", '--', '--host', 'api.ipify.org', '--port', '80', '--retry-seconds=0')).Parsed
    } finally {
        Enable-NetAdapter -Name 'Ethernet 2' -Confirm:$false -ErrorAction SilentlyContinue
        $nicSw = [Diagnostics.Stopwatch]::StartNew()
        while ($nicSw.Elapsed.TotalSeconds -lt 25) {
            $eth = Get-NetAdapter -Name 'Ethernet 2' -ErrorAction SilentlyContinue
            $ip4 = Get-NetIPAddress -InterfaceAlias 'Ethernet 2' -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notlike '169.254.*' }
            if ($eth -and $eth.Status -eq 'Up' -and $ip4) {
                $h7RecoveredNic = $true
                break
            }
            Start-Sleep -Milliseconds 300
        }
    }
    if ($h7RecoveredNic) {
        $null = Wait-TunnelReady -SvcExePath $svcExe -TimeoutSec 20
        $xrayProcH7 = Get-Process -Name 'xray' -ErrorAction SilentlyContinue | Select-Object -First 1
        $xrayPidH7 = if ($xrayProcH7) { $xrayProcH7.Id } else { 0 }
        $stB7 = Get-NetAdapterStatistics -Name 'SNC-Pool1-TUN' -ErrorAction SilentlyContinue
        $h7RecPool1 = (Invoke-ProbeJson $svcExe @('--mode=launch-pool1', "--policy=$policyPath", "--dll=$dllPath", "--target=$nettExe", '--', '--host', 'api.ipify.org', '--port', '80', '--retry-seconds=15', '--expect-pool=pool1', "--forbidden-pid=$xrayPidH7")).Parsed
        $stA7 = Get-NetAdapterStatistics -Name 'SNC-Pool1-TUN' -ErrorAction SilentlyContinue
        $h7TxDelta = if ($stB7 -and $stA7) { [int64]($stA7.SentBytes - $stB7.SentBytes) } else { 0 }
        $h7RxDelta = if ($stB7 -and $stA7) { [int64]($stA7.ReceivedBytes - $stB7.ReceivedBytes) } else { 0 }
        $h7RecPool2 = (Invoke-ProbeJson $svcExe @('--mode=launch-pool2', "--policy=$policyPath", "--dll=$dllPath", "--target=$maxExe", '--', '--host', 'api.ipify.org', '--port', '80', '--test-tun-bind', "--forbidden-pid=$xrayPidH7")).Parsed
    }
    $h7Result = [pscustomobject]@{
        DuringOutagePool1     = $h7DownPool1
        NicRecovered          = $h7RecoveredNic
        RecoveredPool1        = $h7RecPool1
        RecoveredPool2        = $h7RecPool2
        RecoveredTunTxDelta   = $h7TxDelta
        RecoveredTunRxDelta   = $h7RxDelta
    }

    # H8: Kill xray.exe -> fail-closed revoke + controller auto-restart
    $xrayBefore = Get-Process -Name 'xray' -ErrorAction SilentlyContinue | Select-Object -First 1
    $xrayPidBefore = if ($xrayBefore) { [int]$xrayBefore.Id } else { 0 }
    if ($xrayPidBefore -gt 0) {
        Stop-Process -Id $xrayPidBefore -Force -ErrorAction Stop
    }
    $sawTransientRevoke = $false
    $newXrayPid = 0
    $restartSw = [Diagnostics.Stopwatch]::StartNew()
    while ($restartSw.Elapsed.TotalSeconds -lt 25) {
        $vbMidOut = (& $svcExe --mode=verify-barrier 2>&1 | Out-String).Trim()
        if ($LASTEXITCODE -eq 0) {
            $vbMid = $vbMidOut | ConvertFrom-Json -ErrorAction SilentlyContinue
            if ($vbMid -and $vbMid.tunnel_filters -eq 0) {
                $sawTransientRevoke = $true
            }
        }
        $xrNow = Get-Process -Name 'xray' -ErrorAction SilentlyContinue | Select-Object -First 1
        $adNow = Get-NetAdapter -Name 'SNC-Pool1-TUN' -ErrorAction SilentlyContinue
        if ($xrNow -and ($xrNow.Id -ne $xrayPidBefore) -and $adNow -and $adNow.Status -eq 'Up') {
            $vbNowOut = (& $svcExe --mode=verify-barrier 2>&1 | Out-String).Trim()
            if ($LASTEXITCODE -eq 0) {
                $vbNow = $vbNowOut | ConvertFrom-Json -ErrorAction SilentlyContinue
                if ($vbNow -and $vbNow.tunnel_filters -gt 0) {
                    $newXrayPid = [int]$xrNow.Id
                    break
                }
            }
        }
        Start-Sleep -Milliseconds 250
    }
    $h8Pool1 = $null
    $h8Pool2 = $null
    if ($newXrayPid -gt 0) {
        $h8Pool1 = (Invoke-ProbeJson $svcExe @('--mode=launch-pool1', "--policy=$policyPath", "--dll=$dllPath", "--target=$nettExe", '--', '--host', 'api.ipify.org', '--port', '80', "--forbidden-pid=$newXrayPid")).Parsed
        $h8Pool2 = (Invoke-ProbeJson $svcExe @('--mode=launch-pool2', "--policy=$policyPath", "--dll=$dllPath", "--target=$maxExe", '--', '--host', 'api.ipify.org', '--port', '80', '--test-tun-bind', "--forbidden-pid=$newXrayPid")).Parsed
    }
    $h8Result = [pscustomobject]@{
        XrayPidBefore      = $xrayPidBefore
        XrayPidAfter       = $newXrayPid
        SawTransientRevoke = $sawTransientRevoke
        Pool1AfterRestart  = $h8Pool1
        Pool2AfterRestart  = $h8Pool2
    }

    # Stop foreground controller before H9 service install/uninstall test
    if ($proc -and -not $proc.HasExited) {
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
        $null = $proc.WaitForExit(5000)
    }
    Get-Process -Name 'xray' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 500

    # H9: Install Windows service -> verify active barriers -> clean --mode=uninstall --remove-barrier
    $installOut = (& $svcExe --mode=install --policy="$policyPath" --vless-dpapi-file="$dpapiPath" 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -ne 0) { throw ("install failed: " + $installOut) }
    Start-Service -Name 'SNCNetworkController' -ErrorAction Stop
    $beforeBarriers = Wait-TunnelReady -SvcExePath $svcExe -TimeoutSec 20
    $svcBefore = Get-Service -Name 'SNCNetworkController' -ErrorAction SilentlyContinue

    $uninstallOut = (& $svcExe --mode=uninstall --remove-barrier 2>&1 | Out-String).Trim()
    $uninstallExit = $LASTEXITCODE
    Start-Sleep -Milliseconds 500

    $svcAfter = Get-Service -Name 'SNCNetworkController' -ErrorAction SilentlyContinue
    $afterBarriers = ((& $svcExe --mode=verify-barrier 2>&1 | Out-String).Trim()) | ConvertFrom-Json -ErrorAction Stop
    $mpsSvc = Get-Service -Name 'MpsSvc' -ErrorAction SilentlyContinue
    $postUninstallDirect = (Invoke-ProbeJson $nettExe @('--host', 'api.ipify.org', '--port', '80')).Parsed

    $h9Result = [pscustomobject]@{
        ServiceStatusBefore      = if ($svcBefore) { [string]$svcBefore.Status } else { 'Missing' }
        BeforeBarriers           = $beforeBarriers
        UninstallExitCode        = $uninstallExit
        UninstallOutput          = $uninstallOut
        ServiceAbsentAfter       = ($null -eq $svcAfter)
        AfterBarriers            = $afterBarriers
        MpsSvcStatus             = if ($mpsSvc) { [string]$mpsSvc.Status } else { 'Missing' }
        UnshieldedPool1AfterPass = $postUninstallDirect
    }

    $ctrlErrTail = Read-TextSafe $ctrlErr
    $ctrlErrTail = ($ctrlErrTail -replace '\b(?:\d{1,3}\.){3}\d{1,3}\b', '[ip]')
    if ($ctrlErrTail.Length -gt 2000) {
        $ctrlErrTail = $ctrlErrTail.Substring($ctrlErrTail.Length - 2000)
    }

    [pscustomobject]@{
        Phase                 = 'Resilience_H6_H9'
        StaticBarrier         = $staticBarrier
        TunIpv4DnsServers     = @($tunDns)
        H6_MsEdgeFound        = $edgeFound
        H6_MsEdgeHttp         = $h6Http
        H6_MsEdgeHttps        = $h6Https
        H6_MsEdgeNoSandbox    = $h6NoSandbox
        H6_MsEdgeAutoAttach   = $h6Auto
        H7_NicDisruptRecover  = $h7Result
        H8_XrayAutoRestart    = $h8Result
        H9_CleanUninstall     = $h9Result
        ControllerErrTail     = $ctrlErrTail
    }
} finally {
    Enable-NetAdapter -Name 'Ethernet 2' -Confirm:$false -ErrorAction SilentlyContinue
    if ($proc -and -not $proc.HasExited) {
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
    }
    Get-Process -Name 'xray' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
}
