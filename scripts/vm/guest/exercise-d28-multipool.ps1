#requires -Version 5.1
<#
.SYNOPSIS
  Guest-side Multi-Pool / Multi-Adapter D28 verification suite (M1..M4):
    M1: Dual simultaneous Wintun adapters (SNC-Pool1-TUN + SNC-Pool2-TUN) with distinct xray PIDs
    M2: 3-way auto-attach isolation (PoolA vs PoolB vs Direct)
    M3: Independent fault isolation (kill pool2 xray -> pool1 stays up, pool2 auto-restarts)
    M4: Admin Named Pipe IPC (status, stop-pool pool2 fail-closed, start-pool pool2 recovery)
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$LabDir
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$svcExe    = Join-Path $LabDir 'snc-service.exe'
$policyPath = Join-Path $LabDir 'policy.json'
$dpapiPath  = Join-Path $LabDir 'vless.dpapi'
$appAExe   = Join-Path $LabDir 'PoolA\app-a.exe'
$appBExe   = Join-Path $LabDir 'PoolB\app-b.exe'
$directExe = Join-Path $LabDir 'Direct\app-direct.exe'

function Read-TextSafe([string]$Path) {
    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        try {
            $fs = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
            try {
                $sr = New-Object System.IO.StreamReader($fs, [Text.Encoding]::UTF8, $true)
                try {
                    return [string]$sr.ReadToEnd()
                } finally {
                    $sr.Dispose()
                }
            } finally {
                $fs.Dispose()
            }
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

function Invoke-DirectAutoProbe([string]$ExePath, [string[]]$ArgsList, [string]$OutFile, [int]$WaitMs) {
    Remove-Item -LiteralPath $OutFile -Force -ErrorAction SilentlyContinue
    $errF = $OutFile + '.err.txt'
    $outF = $OutFile + '.out.txt'
    Remove-Item -LiteralPath $errF, $outF -Force -ErrorAction SilentlyContinue
    $allArgs = $ArgsList + @("--out-file=$OutFile")
    $p = Start-Process -FilePath $ExePath -ArgumentList $allArgs -PassThru -WindowStyle Hidden -RedirectStandardOutput $outF -RedirectStandardError $errF
    $null = $p.Handle
    $done = $p.WaitForExit($WaitMs)
    if (-not $done) {
        Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
    }
    $txt = Read-TextSafe $OutFile
    if ($txt) {
        try { return ($txt | ConvertFrom-Json -ErrorAction Stop) } catch {}
    }
    $stdoutTxt = Read-TextSafe $outF
    if ($stdoutTxt) {
        try { return ($stdoutTxt | ConvertFrom-Json -ErrorAction Stop) } catch {}
    }
    $exitVal = if ($done) { [int]$p.ExitCode } else { -1 }
    return [pscustomobject]@{
        _probe_missing = $true
        timed_out      = (-not $done)
        exit_code      = $exitVal
        stdout_tail    = $stdoutTxt
        stderr_tail    = (Read-TextSafe $errF)
    }
}

function Invoke-Ctl([string]$Cmd, [string]$PoolId) {
    $a = @('--mode=ctl', "--cmd=$Cmd")
    if ($PoolId) { $a += "--pool=$PoolId" }
    $raw = & $svcExe @a 2>&1
    $txt = ($raw | Out-String).Trim()
    try { return ($txt | ConvertFrom-Json -ErrorAction Stop) } catch {
        return [pscustomobject]@{ ok = $false; raw = $txt }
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

$applyOut = (& $svcExe --mode=apply-barrier --policy="$policyPath" 2>&1 | Out-String).Trim()
if ($LASTEXITCODE -ne 0) { throw ("apply-barrier failed (exit=$LASTEXITCODE): " + $applyOut) }
$staticBarrier = $applyOut | ConvertFrom-Json -ErrorAction Stop

$preA = (Invoke-ProbeJson $appAExe @('--host', 'api.ipify.org', '--port', '80', '--retry-seconds=0')).Parsed
$preB = (Invoke-ProbeJson $appBExe @('--host', 'api.ipify.org', '--port', '80', '--retry-seconds=0')).Parsed

$ctrlLog = Join-Path $LabDir 'controller.log'
$ctrlErr = Join-Path $LabDir 'controller.err.log'
$proc = Start-Process -FilePath $svcExe -ArgumentList @('--mode=run-foreground', "--policy=$policyPath", "--vless-dpapi-file=$dpapiPath") -PassThru -WindowStyle Hidden -RedirectStandardOutput $ctrlLog -RedirectStandardError $ctrlErr

try {
    # M1: Wait until both pool1 and pool2 TUN adapters are UP via Named Pipe status.
    $m1Status = $null
    $dl = [Diagnostics.Stopwatch]::StartNew()
    while ($dl.Elapsed.TotalSeconds -lt 35) {
        if ($proc.HasExited) {
            $errText = Read-TextSafe $ctrlErr
            throw ("snc-service exited prematurely: " + $errText)
        }
        $st = Invoke-Ctl -Cmd 'status' -PoolId ''
        if ($st -and $st.ok -and $st.pools -and $st.pools.Count -ge 2) {
            $p1 = $st.pools | Where-Object { $_.id -eq 'pool1' } | Select-Object -First 1
            $p2 = $st.pools | Where-Object { $_.id -eq 'pool2' } | Select-Object -First 1
            if ($p1 -and $p2 -and $p1.up -and $p2.up -and $p1.xray_pid -gt 0 -and $p2.xray_pid -gt 0 -and $p1.xray_pid -ne $p2.xray_pid) {
                $m1Status = $st
                break
            }
        }
        Start-Sleep -Milliseconds 350
    }
    if (-not $m1Status) {
        $errText = Read-TextSafe $ctrlErr
        throw ("M1 timed out waiting for both pools UP: " + $errText)
    }

    $p1Info = $m1Status.pools | Where-Object { $_.id -eq 'pool1' } | Select-Object -First 1
    $p2Info = $m1Status.pools | Where-Object { $_.id -eq 'pool2' } | Select-Object -First 1
    $xrayPid1 = [int]$p1Info.xray_pid
    $xrayPid2 = [int]$p2Info.xray_pid

    # M2: 3-way auto-attach isolation
    $st1B = Get-NetAdapterStatistics -Name 'SNC-Pool1-TUN' -ErrorAction Stop
    $m2PoolA = Invoke-DirectAutoProbe -ExePath $appAExe -ArgsList @('--host', 'api.ipify.org', '--port', '80', '--retry-seconds=12', '--expect-pool=pool1', '--test-tun-bind', '--tun-ip=10.240.1.2', "--forbidden-pid=$xrayPid1") -OutFile (Join-Path $LabDir 'm2-a.json') -WaitMs 20000
    $st1A = Get-NetAdapterStatistics -Name 'SNC-Pool1-TUN' -ErrorAction Stop
    $m2Tun1Tx = [int64]($st1A.SentBytes - $st1B.SentBytes)
    $m2Tun1Rx = [int64]($st1A.ReceivedBytes - $st1B.ReceivedBytes)

    $st2B = Get-NetAdapterStatistics -Name 'SNC-Pool2-TUN' -ErrorAction Stop
    $m2PoolB = Invoke-DirectAutoProbe -ExePath $appBExe -ArgsList @('--host', 'api.ipify.org', '--port', '80', '--retry-seconds=12', '--expect-pool=pool1', '--test-tun-bind', '--tun-ip=10.240.0.2', "--forbidden-pid=$xrayPid2") -OutFile (Join-Path $LabDir 'm2-b.json') -WaitMs 20000
    $st2A = Get-NetAdapterStatistics -Name 'SNC-Pool2-TUN' -ErrorAction Stop
    $m2Tun2Tx = [int64]($st2A.SentBytes - $st2B.SentBytes)
    $m2Tun2Rx = [int64]($st2A.ReceivedBytes - $st2B.ReceivedBytes)

    $m2DirectCheck1 = Invoke-DirectAutoProbe -ExePath $directExe -ArgsList @('--host', 'api.ipify.org', '--port', '80', '--retry-seconds=12', '--expect-pool=pool2', '--test-tun-bind', '--tun-ip=10.240.0.2', "--forbidden-pid=$xrayPid1") -OutFile (Join-Path $LabDir 'm2-d1.json') -WaitMs 45000
    $m2DirectCheck2 = Invoke-DirectAutoProbe -ExePath $directExe -ArgsList @('--host', 'api.ipify.org', '--port', '80', '--retry-seconds=12', '--expect-pool=pool2', '--test-tun-bind', '--tun-ip=10.240.1.2', "--forbidden-pid=$xrayPid2") -OutFile (Join-Path $LabDir 'm2-d2.json') -WaitMs 45000

    # M3: Independent fault isolation -> kill ONLY xrayPid2
    Stop-Process -Id $xrayPid2 -Force -ErrorAction Stop
    $m3PoolADuringRecovery = Invoke-DirectAutoProbe -ExePath $appAExe -ArgsList @('--host', 'api.ipify.org', '--port', '80', '--retry-seconds=10', '--expect-pool=pool1') -OutFile (Join-Path $LabDir 'm3-a.json') -WaitMs 30000

    $xrayPid2After = 0
    $xrayPid1After = 0
    $recSw = [Diagnostics.Stopwatch]::StartNew()
    while ($recSw.Elapsed.TotalSeconds -lt 25) {
        $stRec = Invoke-Ctl -Cmd 'status' -PoolId ''
        if ($stRec -and $stRec.ok -and $stRec.pools) {
            $rp1 = $stRec.pools | Where-Object { $_.id -eq 'pool1' } | Select-Object -First 1
            $rp2 = $stRec.pools | Where-Object { $_.id -eq 'pool2' } | Select-Object -First 1
            if ($rp1 -and $rp2 -and $rp1.up -and $rp2.up -and $rp2.xray_pid -gt 0 -and [int]$rp2.xray_pid -ne $xrayPid2) {
                $xrayPid1After = [int]$rp1.xray_pid
                $xrayPid2After = [int]$rp2.xray_pid
                break
            }
        }
        Start-Sleep -Milliseconds 300
    }
    $m3PoolBAfterRecovery = $null
    if ($xrayPid2After -gt 0) {
        $m3PoolBAfterRecovery = Invoke-DirectAutoProbe -ExePath $appBExe -ArgsList @('--host', 'api.ipify.org', '--port', '80', '--retry-seconds=10', '--expect-pool=pool1', "--forbidden-pid=$xrayPid2After") -OutFile (Join-Path $LabDir 'm3-b.json') -WaitMs 30000
    }

    # M4: Admin Named Pipe IPC stop-pool / start-pool on pool2
    $m4AfterStop = Invoke-Ctl -Cmd 'stop-pool' -PoolId 'pool2'
    $m4PoolBStopped = (Invoke-ProbeJson $appBExe @('--host', 'api.ipify.org', '--port', '80', '--retry-seconds=0')).Parsed
    $m4PoolAWhileStopped = Invoke-DirectAutoProbe -ExePath $appAExe -ArgsList @('--host', 'api.ipify.org', '--port', '80', '--retry-seconds=10', '--expect-pool=pool1') -OutFile (Join-Path $LabDir 'm4-a.json') -WaitMs 30000

    $m4AfterStart = Invoke-Ctl -Cmd 'start-pool' -PoolId 'pool2'
    $m4PoolBResumed = Invoke-DirectAutoProbe -ExePath $appBExe -ArgsList @('--host', 'api.ipify.org', '--port', '80', '--retry-seconds=12', '--expect-pool=pool1') -OutFile (Join-Path $LabDir 'm4-b.json') -WaitMs 30000

    $ctrlErrTail = Read-TextSafe $ctrlErr
    $ctrlErrTail = ($ctrlErrTail -replace '\b(?:\d{1,3}\.){3}\d{1,3}\b', '[ip]')
    if ($ctrlErrTail.Length -gt 2000) {
        $ctrlErrTail = $ctrlErrTail.Substring($ctrlErrTail.Length - 2000)
    }

    [pscustomobject]@{
        Phase                 = 'MultiPool_M1_M4'
        StaticBarrier         = $staticBarrier
        PreTunnelPoolA        = $preA
        PreTunnelPoolB        = $preB
        M1_DualStatus         = $m1Status
        M2_PoolA              = $m2PoolA
        M2_PoolB              = $m2PoolB
        M2_Tun1TxDelta        = $m2Tun1Tx
        M2_Tun1RxDelta        = $m2Tun1Rx
        M2_Tun2TxDelta        = $m2Tun2Tx
        M2_Tun2RxDelta        = $m2Tun2Rx
        M2_DirectPool1Check   = $m2DirectCheck1
        M2_DirectPool2Check   = $m2DirectCheck2
        M3_XrayPid1Before     = $xrayPid1
        M3_XrayPid1After      = $xrayPid1After
        M3_XrayPid2Before     = $xrayPid2
        M3_XrayPid2After      = $xrayPid2After
        M3_PoolADuringOutage  = $m3PoolADuringRecovery
        M3_PoolBAfterRestart  = $m3PoolBAfterRecovery
        M4_AfterStop          = $m4AfterStop
        M4_PoolBWhileStopped  = $m4PoolBStopped
        M4_PoolAWhileStopped  = $m4PoolAWhileStopped
        M4_AfterStart         = $m4AfterStart
        M4_PoolBResumed       = $m4PoolBResumed
        ControllerErrTail     = $ctrlErrTail
    }
} finally {
    if ($proc -and -not $proc.HasExited) {
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
    }
    Get-Process -Name 'xray' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
}
