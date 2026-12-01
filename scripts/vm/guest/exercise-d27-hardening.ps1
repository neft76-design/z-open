#requires -Version 5.1
<#
.SYNOPSIS
  Guest-side hardening verification suite (H1..H6) for D27 inside the Windows 11 VM:
    H1: 32-bit x86 Pool 1 + Pool 2 + WFP pre-tunnel block
    H2: Cross-architecture x64 parent -> x86 child inheritance
    H3: Heavy Winsock hooks (GetAddrInfoExW + WSASendMsg QUIC-style UDP/443->TUN)
    H4: Real Pool1Services Windows Service (LocalService + Service SID ALE_USER_ID + auto-attach)
    H5: Automatic ProcessWatcher attach without CLI launcher (Pool 1 & Pool 2)
    H6: Empirical real Microsoft Edge (Chromium) test in Pool 1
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
$nettX86Exe  = Join-Path $LabDir 'Pool1\nett-probe-x86.exe'
$maxExe      = Join-Path $LabDir 'Pool2\max-probe.exe'
$maxX86Exe   = Join-Path $LabDir 'Pool2\max-probe-x86.exe'
$svcProbeExe = Join-Path $LabDir 'Pool1Svc\svc-probe.exe'
$svcOutDir   = Join-Path $LabDir 'SvcOut'
New-Item -ItemType Directory -Force -Path $svcOutDir | Out-Null
$null = & icacls.exe $LabDir /grant '*S-1-5-19:(OI)(CI)RX' 2>&1
$null = & icacls.exe $svcOutDir /grant '*S-1-5-19:(OI)(CI)F' 2>&1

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

function Initialize-GuestTestService {
    $svcName = 'SNCGuestTestSvc'
    if (Get-Service -Name $svcName -ErrorAction SilentlyContinue) {
        Stop-Service -Name $svcName -Force -ErrorAction SilentlyContinue
        $null = & sc.exe delete $svcName 2>&1
        Start-Sleep -Milliseconds 300
    }
    $initCmd = "`"$svcProbeExe`" --service-name=$svcName --host=api.ipify.org --port=80 --retry-seconds=0"
    $null = New-Service -Name $svcName -BinaryPathName $initCmd -StartupType Manual -ErrorAction Stop
    $cfgOut = (& sc.exe config $svcName obj= 'NT AUTHORITY\LocalService' 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -ne 0) { throw ("sc config LocalService failed (exit=$LASTEXITCODE): " + $cfgOut) }
    $sidOut = (& sc.exe sidtype $svcName unrestricted 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -ne 0) { throw ("sc sidtype unrestricted failed (exit=$LASTEXITCODE): " + $sidOut) }
}

function Run-GuestTestService([string]$OutFile, [int]$RetrySeconds, [int]$WaitSeconds) {
    Remove-Item -LiteralPath $OutFile -Force -ErrorAction SilentlyContinue
    $svcName = 'SNCGuestTestSvc'
    Stop-Service -Name $svcName -Force -ErrorAction SilentlyContinue
    $binCmd = "`"$svcProbeExe`" --service-name=$svcName --host=api.ipify.org --port=80 --retry-seconds=$RetrySeconds --out-file=`"$OutFile`""
    Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$svcName" -Name 'ImagePath' -Value $binCmd -ErrorAction Stop

    Start-Service -Name $svcName -ErrorAction Stop
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $parsed = $null
    while ($sw.Elapsed.TotalSeconds -lt $WaitSeconds) {
        if (Test-Path -LiteralPath $OutFile) {
            Start-Sleep -Milliseconds 150
            $txt = Get-Content -LiteralPath $OutFile -Raw -ErrorAction SilentlyContinue
            if ($txt) {
                try { $parsed = $txt | ConvertFrom-Json -ErrorAction Stop; break } catch {}
            }
        }
        Start-Sleep -Milliseconds 250
    }
    Stop-Service -Name $svcName -Force -ErrorAction SilentlyContinue
    return $parsed
}

function Invoke-EdgeHeadless([string]$ExePath, [string]$ProfileDir, [bool]$ViaLauncher, [string]$PolicyFile, [string]$DllFile, [string]$SvcFile) {
    New-Item -ItemType Directory -Force -Path $ProfileDir | Out-Null
    $outTxt = Join-Path $ProfileDir 'edge-out.txt'
    $errTxt = Join-Path $ProfileDir 'edge-err.txt'
    $edgeArgs = @(
        '--headless=new',
        '--disable-gpu',
        '--disable-background-networking',
        '--no-first-run',
        "`"--user-data-dir=$ProfileDir`"",
        '--dump-dom',
        'http://api.ipify.org/'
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
    $finished = $p.WaitForExit(20000)
    if (-not $finished) {
        Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
    }
    Get-Process -Name 'msedge' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    $stdout = (Get-Content -LiteralPath $outTxt -Raw -ErrorAction SilentlyContinue)
    $stderr = (Get-Content -LiteralPath $errTxt -Raw -ErrorAction SilentlyContinue)
    $errTrim = if ($stderr) { $stderr.Trim() } else { '' }
    if ($errTrim.Length -gt 600) { $errTrim = $errTrim.Substring(0, 600) }
    $sawIPv4 = $false
    if ($stdout -and ($stdout -match '\b(?:\d{1,3}\.){3}\d{1,3}\b')) {
        $sawIPv4 = $true
    }
    [pscustomobject]@{
        CompletedInTime = $finished
        ExitCode        = if ($finished) { $p.ExitCode } else { -1 }
        SawExternalIPv4 = $sawIPv4
        ErrLen          = if ($stderr) { $stderr.Length } else { 0 }
        ErrText         = $errTrim
    }
}

# Stop and disable legacy sing-box-daemon if present.
$oldSvc = Get-Service -Name 'sing-box-daemon' -ErrorAction SilentlyContinue
if ($oldSvc) {
    Set-Service -Name 'sing-box-daemon' -StartupType Disabled -ErrorAction Stop
    if ($oldSvc.Status -eq 'Running') {
        Stop-Service -Name 'sing-box-daemon' -Force -ErrorAction Stop
    }
}

# Register SNCGuestTestSvc BEFORE ApplyStaticBarriers so LookupSID(NT SERVICE\SNCGuestTestSvc) resolves.
Initialize-GuestTestService

# Pre-tunnel static WFP barrier check (x86 Pool1 app + LocalService Pool1Services + optional Edge).
$applyOut = (& $svcExe --mode=apply-barrier --policy="$policyPath" 2>&1 | Out-String).Trim()
if ($LASTEXITCODE -ne 0) { throw ("apply-barrier failed (exit=$LASTEXITCODE): " + $applyOut) }
$staticBarrier = $applyOut | ConvertFrom-Json -ErrorAction Stop

$preNettX86 = Invoke-ProbeJson $nettX86Exe @('--host', 'api.ipify.org', '--port', '80')
$preSvcOut  = Join-Path $svcOutDir 'svc-pre.json'
$preSvc     = Run-GuestTestService -OutFile $preSvcOut -RetrySeconds 0 -WaitSeconds 10

$edgePre = $null
if ($MsEdgePath -and (Test-Path -LiteralPath $MsEdgePath)) {
    $edgePre = Invoke-EdgeHeadless -ExePath $MsEdgePath -ProfileDir (Join-Path $LabDir 'EdgePre') -ViaLauncher $false -PolicyFile $policyPath -DllFile $dllPath -SvcFile $svcExe
}

# Start SNCNetworkController (run-foreground includes SharedStatePublisher + ProcessWatcher).
$ctrlLog = Join-Path $LabDir 'controller.log'
$ctrlErr = Join-Path $LabDir 'controller.err.log'
$proc = Start-Process -FilePath $svcExe -ArgumentList @('--mode=run-foreground', "--policy=$policyPath", "--vless-dpapi-file=$dpapiPath") -PassThru -WindowStyle Hidden -RedirectStandardOutput $ctrlLog -RedirectStandardError $ctrlErr

try {
    $tunReady = $false
    $deadline = [Diagnostics.Stopwatch]::StartNew()
    while ($deadline.Elapsed.TotalSeconds -lt 25) {
        if ($proc.HasExited) {
            $errText = (Get-Content -LiteralPath $ctrlErr -Raw -ErrorAction SilentlyContinue)
            throw ("snc-service exited prematurely: " + $errText)
        }
        $ad = Get-NetAdapter -Name 'SNC-Pool1-TUN' -ErrorAction SilentlyContinue
        if ($ad -and $ad.Status -eq 'Up') {
            $vbOut = (& $svcExe --mode=verify-barrier 2>&1 | Out-String).Trim()
            if ($LASTEXITCODE -eq 0) {
                $vb = $vbOut | ConvertFrom-Json -ErrorAction SilentlyContinue
                if ($vb -and $vb.tunnel_filters -gt 0) {
                    $tunReady = $true
                    break
                }
            }
        }
        Start-Sleep -Milliseconds 300
    }
    if (-not $tunReady) {
        $errText = (Get-Content -LiteralPath $ctrlErr -Raw -ErrorAction SilentlyContinue)
        throw ("Timed out waiting for SNC-Pool1-TUN: " + $errText)
    }

    $xrayProc = Get-Process -Name 'xray' -ErrorAction SilentlyContinue | Select-Object -First 1
    $xrayPid = if ($xrayProc) { $xrayProc.Id } else { 0 }

    # H1: 32-bit x86 Pool 1 & Pool 2
    $h1Pool1X86 = Invoke-ProbeJson $svcExe @('--mode=launch-pool1', "--policy=$policyPath", "--dll=$dllPath", "--target=$nettX86Exe", '--', '--host', 'api.ipify.org', '--port', '80', "--forbidden-pid=$xrayPid")
    $h1Pool2X86 = Invoke-ProbeJson $svcExe @('--mode=launch-pool2', "--policy=$policyPath", "--dll=$dllPath", "--target=$maxX86Exe", '--', '--host', 'api.ipify.org', '--port', '80', '--test-tun-bind', "--forbidden-pid=$xrayPid")

    # H2: Cross-architecture x64 parent spawning x86 child in Pool 1
    $h2Cross = Invoke-ProbeJson $svcExe @('--mode=launch-pool1', "--policy=$policyPath", "--dll=$dllPath", "--target=$nettExe", '--', '--host', 'api.ipify.org', '--port', '80', '--spawn-child', "--spawn-child-exe=$nettX86Exe", "--forbidden-pid=$xrayPid")

    # H3: Heavy Winsock APIs (GetAddrInfoExW + WSASendMsg QUIC-style UDP over TUN)
    $stBefore3 = Get-NetAdapterStatistics -Name 'SNC-Pool1-TUN' -ErrorAction Stop
    $h3Heavy = Invoke-ProbeJson $svcExe @('--mode=launch-pool1', "--policy=$policyPath", "--dll=$dllPath", "--target=$nettExe", '--', '--host', 'api.ipify.org', '--port', '80', '--test-getaddrinfoex', '--test-wsasendmsg', "--forbidden-pid=$xrayPid")
    $stAfter3 = Get-NetAdapterStatistics -Name 'SNC-Pool1-TUN' -ErrorAction Stop
    $h3TxDelta = [int64]($stAfter3.SentBytes - $stBefore3.SentBytes)
    $h3RxDelta = [int64]($stAfter3.ReceivedBytes - $stBefore3.ReceivedBytes)

    # H4: Real Pool1Services Windows Service (LocalService + Service SID + Watcher auto-attach)
    $liveSvcOut = Join-Path $svcOutDir 'svc-live.json'
    $h4SvcLive = Run-GuestTestService -OutFile $liveSvcOut -RetrySeconds 10 -WaitSeconds 20

    # H5: Direct OS start WITHOUT --mode=launch-pool1 (ProcessWatcher auto-attach for Pool 1 & Pool 2)
    $autoP1Out = Join-Path $LabDir 'auto-p1.json'
    Remove-Item -LiteralPath $autoP1Out -Force -ErrorAction SilentlyContinue
    $pAuto1 = Start-Process -FilePath $nettExe -ArgumentList @('--host', 'api.ipify.org', '--port', '80', '--retry-seconds=10', '--expect-pool=pool1', "--forbidden-pid=$xrayPid", "--out-file=$autoP1Out") -PassThru -WindowStyle Hidden
    $null = $pAuto1.WaitForExit(15000)
    $h5AutoPool1 = $null
    if (Test-Path -LiteralPath $autoP1Out) {
        $h5AutoPool1 = (Get-Content -LiteralPath $autoP1Out -Raw) | ConvertFrom-Json
    }

    $autoP2Out = Join-Path $LabDir 'auto-p2.json'
    Remove-Item -LiteralPath $autoP2Out -Force -ErrorAction SilentlyContinue
    $pAuto2 = Start-Process -FilePath $maxExe -ArgumentList @('--host', 'api.ipify.org', '--port', '80', '--retry-seconds=15', '--expect-pool=pool2', '--test-tun-bind', "--forbidden-pid=$xrayPid", "--out-file=$autoP2Out") -PassThru -WindowStyle Hidden
    $null = $pAuto2.WaitForExit(25000)
    $h5AutoPool2 = $null
    if (Test-Path -LiteralPath $autoP2Out) {
        $h5AutoPool2 = (Get-Content -LiteralPath $autoP2Out -Raw) | ConvertFrom-Json
    }

    # H6: Empirical real Microsoft Edge (Chromium) test in Pool 1
    $edgeLive = $null
    $edgeTxDelta = 0
    $edgeRxDelta = 0
    if ($MsEdgePath -and (Test-Path -LiteralPath $MsEdgePath)) {
        $stB = Get-NetAdapterStatistics -Name 'SNC-Pool1-TUN' -ErrorAction Stop
        $edgeLive = Invoke-EdgeHeadless -ExePath $MsEdgePath -ProfileDir (Join-Path $LabDir 'EdgeLive') -ViaLauncher $true -PolicyFile $policyPath -DllFile $dllPath -SvcFile $svcExe
        $stA = Get-NetAdapterStatistics -Name 'SNC-Pool1-TUN' -ErrorAction Stop
        $edgeTxDelta = [int64]($stA.SentBytes - $stB.SentBytes)
        $edgeRxDelta = [int64]($stA.ReceivedBytes - $stB.ReceivedBytes)
    }

    $ctrlErrTail = [string](Get-Content -LiteralPath $ctrlErr -Raw -ErrorAction SilentlyContinue)
    if ($ctrlErrTail -and $ctrlErrTail.Length -gt 2000) {
        $ctrlErrTail = $ctrlErrTail.Substring($ctrlErrTail.Length - 2000)
    }

    [pscustomobject]@{
        Phase                 = 'Hardening_H1_H6'
        StaticBarrier         = $staticBarrier
        PreTunnelPool1X86     = $preNettX86.Parsed
        PreTunnelServicePool1 = $preSvc
        H1_Pool1X86Shielded   = $h1Pool1X86.Parsed
        H1_Pool2X86Shielded   = $h1Pool2X86.Parsed
        H2_CrossX64ToX86      = $h2Cross.Parsed
        H3_HeavyWinsock       = $h3Heavy.Parsed
        H3_TunTxDeltaBytes    = $h3TxDelta
        H3_TunRxDeltaBytes    = $h3RxDelta
        H4_LiveServicePool1   = $h4SvcLive
        H5_AutoAttachPool1    = $h5AutoPool1
        H5_AutoAttachPool2    = $h5AutoPool2
        H6_MsEdgeFound        = [bool]($MsEdgePath -and (Test-Path -LiteralPath $MsEdgePath))
        H6_MsEdgePreTunnel    = $edgePre
        H6_MsEdgeLive         = $edgeLive
        H6_MsEdgeTunTxDelta   = $edgeTxDelta
        H6_MsEdgeTunRxDelta   = $edgeRxDelta
        ControllerErrTail     = $ctrlErrTail
    }
} finally {
    if ($proc -and -not $proc.HasExited) {
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
    }
    Get-Process -Name 'xray' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
}
