#requires -Version 5.1
<#
.SYNOPSIS
  Guest-side verification suite for D27 Pool 1 (VLESS XHTTP TLS + WFP + Shield)
  and Pool 2 (native DIRECT + TUN/socket hiding) inside the Windows 11 VM.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('Phase1_PreReboot', 'Phase2_PostRebootPreLogon')]
    [string]$Phase,
    [Parameter(Mandatory = $true)]
    [string]$LabDir
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$svcExe     = Join-Path $LabDir 'snc-service.exe'
$dllPath    = Join-Path $LabDir 'snc-env-guard.dll'
$xrayExe    = Join-Path $LabDir 'xray.exe'
$policyPath = Join-Path $LabDir 'policy.json'
$dpapiPath  = Join-Path $LabDir 'vless.dpapi'
$nettExe    = Join-Path $LabDir 'Pool1\nett-probe.exe'
$maxExe     = Join-Path $LabDir 'Pool2\max-probe.exe'

function Get-GuestDiagnostics([string]$Dir, [string]$SvcPath) {
    $parts = New-Object System.Collections.Generic.List[string]
    foreach ($logName in @('controller.err.log', 'controller.log', 'snc-service.log')) {
        $p = Join-Path $Dir $logName
        if (Test-Path -LiteralPath $p) {
            $txt = Get-Content -LiteralPath $p -Raw -ErrorAction SilentlyContinue
            if ($txt) {
                if ($txt.Length -gt 2000) { $txt = $txt.Substring($txt.Length - 2000) }
                $parts.Add(($logName + '=' + $txt.Trim()))
            }
        }
    }
    try {
        $adapters = (Get-NetAdapter -ErrorAction SilentlyContinue | Select-Object Name, Status, ifIndex | ConvertTo-Json -Compress)
        $parts.Add(('adapters=' + $adapters))
    } catch {}
    try {
        $x = Get-Process -Name 'xray' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Id
        $parts.Add(('xray_pids=' + $(if ($x) { ($x -join ',') } else { 'none' })))
    } catch {}
    try {
        $vb = (& $SvcPath --mode=verify-barrier 2>&1 | Out-String).Trim()
        $parts.Add(('verify_barrier=' + $vb))
    } catch {}
    try {
        $s = Get-Service -Name 'SNCNetworkController' -ErrorAction SilentlyContinue
        $parts.Add(('svc=' + $(if ($s) { [string]$s.Status } else { 'missing' })))
    } catch {}
    return ($parts -join ' | ')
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

if ($Phase -eq 'Phase1_PreReboot') {
    # Stop and disable historical lab sing-box-daemon across reboot so Snc-Lab-TUN does not hijack 0.0.0.0/0 in Phase 2.
    $oldSvc = Get-Service -Name 'sing-box-daemon' -ErrorAction SilentlyContinue
    if ($oldSvc) {
        Set-Service -Name 'sing-box-daemon' -StartupType Disabled -ErrorAction Stop
        if ($oldSvc.Status -eq 'Running') {
            Stop-Service -Name 'sing-box-daemon' -Force -ErrorAction Stop
        }
    }

    # Register a harmless test Windows service for Pool1Services Service SID validation.
    if (-not (Get-Service -Name 'SNCGuestTestSvc' -ErrorAction SilentlyContinue)) {
        $null = New-Service -Name 'SNCGuestTestSvc' -BinaryPathName "`"$nettExe`" --skip-http" -StartupType Manual -ErrorAction Stop
    }

    # 1. Test 1: Static WFP barrier before tunnel exists.
    $applyOut = (& $svcExe --mode=apply-barrier --policy="$policyPath" 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -ne 0) { throw ("apply-barrier failed (exit=$LASTEXITCODE): " + $applyOut) }
    $staticBarrier = $applyOut | ConvertFrom-Json -ErrorAction Stop

    $preNett = Invoke-ProbeJson $nettExe @('--host', 'api.ipify.org', '--port', '80')
    $preMax  = Invoke-ProbeJson $maxExe  @('--host', 'api.ipify.org', '--port', '80')
    if (-not $preMax.Parsed -or -not $preMax.Parsed.http_ok) {
        throw ("Baseline Pool 2 DIRECT probe failed: " + $preMax.RawText + " err=" + $preMax.Parsed.http_error)
    }
    $directIpHash = $preMax.Parsed.external_ip_hash

    # 2. Start controller in foreground background-job and wait for SNC-Pool1-TUN + TUN filters.
    $ctrlLog = Join-Path $LabDir 'controller.log'
    $proc = Start-Process -FilePath $svcExe -ArgumentList @('--mode=run-foreground', "--policy=$policyPath", "--vless-dpapi-file=$dpapiPath") -PassThru -WindowStyle Hidden -RedirectStandardOutput $ctrlLog -RedirectStandardError (Join-Path $LabDir 'controller.err.log')

    $tunReady = $false
    $liveBarrier = $null
    $deadline = [Diagnostics.Stopwatch]::StartNew()
    while ($deadline.Elapsed.TotalSeconds -lt 25) {
        if ($proc.HasExited) {
            $errText = (Get-Content -LiteralPath (Join-Path $LabDir 'controller.err.log') -Raw -ErrorAction SilentlyContinue)
            throw ("snc-service exited prematurely: " + $errText)
        }
        $ad = Get-NetAdapter -Name 'SNC-Pool1-TUN' -ErrorAction SilentlyContinue
        if ($ad -and $ad.Status -eq 'Up') {
            $vbOut = (& $svcExe --mode=verify-barrier 2>&1 | Out-String).Trim()
            if ($LASTEXITCODE -eq 0) {
                $vb = $vbOut | ConvertFrom-Json -ErrorAction SilentlyContinue
                if ($vb -and $vb.tunnel_filters -gt 0) {
                    $liveBarrier = $vb
                    $tunReady = $true
                    break
                }
            }
        }
        Start-Sleep -Milliseconds 300
    }
    if (-not $tunReady) {
        $diag = Get-GuestDiagnostics $LabDir $svcExe
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
        throw ('Timed out waiting for SNC-Pool1-TUN and TUN WFP permits. ' + $diag)
    }

    $xrayProc = Get-Process -Name 'xray' -ErrorAction SilentlyContinue | Select-Object -First 1
    $xrayPid = if ($xrayProc) { $xrayProc.Id } else { 0 }

    $tunStatsBefore1 = Get-NetAdapterStatistics -Name 'SNC-Pool1-TUN' -ErrorAction Stop

    # 2a. Pool 1 shielded probe (must get VPN IP, see only TUN+loopback, no Ethernet, no xray PID).
    $p1Shielded = Invoke-ProbeJson $svcExe @('--mode=launch-pool1', "--policy=$policyPath", "--dll=$dllPath", "--target=$nettExe", '--', '--host', 'api.ipify.org', '--port', '80', "--forbidden-pid=$xrayPid")

    $tunStatsAfter1 = Get-NetAdapterStatistics -Name 'SNC-Pool1-TUN' -ErrorAction Stop
    $p1TxDelta = [int64]($tunStatsAfter1.SentBytes - $tunStatsBefore1.SentBytes)
    $p1RxDelta = [int64]($tunStatsAfter1.ReceivedBytes - $tunStatsBefore1.ReceivedBytes)

    # 2b. Pool 1 UNSHIELDED bypass probe (must be blocked by kernel WFP!).
    $p1Unshielded = Invoke-ProbeJson $nettExe @('--host', 'api.ipify.org', '--port', '80')

    # 2c. Pool 2 shielded probe (must get DIRECT IP, fail explicit TUN bind, NOT see TUN or xray PID).
    $p2Shielded = Invoke-ProbeJson $svcExe @('--mode=launch-pool2', "--policy=$policyPath", "--dll=$dllPath", "--target=$maxExe", '--', '--host', 'api.ipify.org', '--port', '80', '--test-tun-bind', "--forbidden-pid=$xrayPid")

    # 3. Child process inheritance inside Pool 1.
    $p1Child = Invoke-ProbeJson $svcExe @('--mode=launch-pool1', "--policy=$policyPath", "--dll=$dllPath", "--target=$nettExe", '--', '--host', 'api.ipify.org', '--port', '80', '--spawn-child', "--forbidden-pid=$xrayPid")

    # 4. Fail-closed on controller/xray termination (static PERSISTENT barrier stays active!).
    Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
    Get-Process -Name 'xray' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 500
    $postCrashBarrier = ((& $svcExe --mode=verify-barrier 2>&1 | Out-String).Trim() | ConvertFrom-Json)
    $postCrashNett = Invoke-ProbeJson $nettExe @('--host', 'api.ipify.org', '--port', '80')
    $postCrashMax  = Invoke-ProbeJson $maxExe  @('--host', 'api.ipify.org', '--port', '80')

    # 5. Install Windows Service SNCNetworkController (StartAutomatic, BFE dependency) and start it before reboot.
    $instOut = (& $svcExe --mode=install --policy="$policyPath" --vless-dpapi-file="$dpapiPath" 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -ne 0) { throw ("service install failed (exit=$LASTEXITCODE): " + $instOut) }
    Start-Service -Name 'SNCNetworkController' -ErrorAction Stop

    $svcReady = $false
    $svcTimer = [Diagnostics.Stopwatch]::StartNew()
    while ($svcTimer.Elapsed.TotalSeconds -lt 25) {
        $ad = Get-NetAdapter -Name 'SNC-Pool1-TUN' -ErrorAction SilentlyContinue
        $svc = Get-Service -Name 'SNCNetworkController'
        if ($svc.Status -eq 'Running' -and $ad -and $ad.Status -eq 'Up') {
            $vbOut = (& $svcExe --mode=verify-barrier 2>&1 | Out-String).Trim()
            if ($LASTEXITCODE -eq 0) {
                $vb = $vbOut | ConvertFrom-Json -ErrorAction SilentlyContinue
                if ($vb -and $vb.tunnel_filters -gt 0) {
                    $svcReady = $true
                    break
                }
            }
        }
        Start-Sleep -Milliseconds 300
    }
    if (-not $svcReady) {
        $diag = Get-GuestDiagnostics $LabDir $svcExe
        throw ('SNCNetworkController service did not bring SNC-Pool1-TUN up. ' + $diag)
    }

    [pscustomobject]@{
        Phase                    = 'Phase1_PreReboot'
        DirectIPHash             = $directIpHash
        StaticBarrier            = $staticBarrier
        Test1_PreTunnelPool1     = $preNett.Parsed
        Test1_PreTunnelPool2     = $preMax.Parsed
        LiveBarrier              = $liveBarrier
        TunTxDeltaBytes          = $p1TxDelta
        TunRxDeltaBytes          = $p1RxDelta
        Test2_Pool1Shielded      = $p1Shielded.Parsed
        Test2_Pool1Unshielded    = $p1Unshielded.Parsed
        Test2_Pool2Shielded      = $p2Shielded.Parsed
        Test3_Pool1ChildInherit  = $p1Child.Parsed
        PostCrashBarrier         = $postCrashBarrier
        Test4_PostCrashPool1     = $postCrashNett.Parsed
        Test4_PostCrashPool2     = $postCrashMax.Parsed
        ServiceInstalledStarted  = $svcReady
    }
}
elseif ($Phase -eq 'Phase2_PostRebootPreLogon') {
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
    $interactiveLogon = -not [string]::IsNullOrWhiteSpace($cs.UserName)

    $svcReady = $false
    $postBarrier = $null
    $timer = [Diagnostics.Stopwatch]::StartNew()
    while ($timer.Elapsed.TotalSeconds -lt 30) {
        $svc = Get-Service -Name 'SNCNetworkController' -ErrorAction SilentlyContinue
        $ad  = Get-NetAdapter -Name 'SNC-Pool1-TUN' -ErrorAction SilentlyContinue
        if ($svc -and $svc.Status -eq 'Running' -and $ad -and $ad.Status -eq 'Up') {
            $vbOut = (& $svcExe --mode=verify-barrier 2>&1 | Out-String).Trim()
            if ($LASTEXITCODE -eq 0) {
                $vb = $vbOut | ConvertFrom-Json -ErrorAction SilentlyContinue
                if ($vb -and $vb.tunnel_filters -gt 0 -and $vb.boottime_filters -gt 0 -and $vb.persistent_filters -gt 0) {
                    $postBarrier = $vb
                    $svcReady = $true
                    break
                }
            }
        }
        Start-Sleep -Milliseconds 400
    }

    $xrayProc = Get-Process -Name 'xray' -ErrorAction SilentlyContinue | Select-Object -First 1
    $xrayPid = if ($xrayProc) { $xrayProc.Id } else { 0 }

    $tunStatsBefore2 = Get-NetAdapterStatistics -Name 'SNC-Pool1-TUN' -ErrorAction SilentlyContinue
    $p1PostBoot = Invoke-ProbeJson $svcExe @('--mode=launch-pool1', "--policy=$policyPath", "--dll=$dllPath", "--target=$nettExe", '--', '--host', 'api.ipify.org', '--port', '80', "--forbidden-pid=$xrayPid")
    $tunStatsAfter2 = Get-NetAdapterStatistics -Name 'SNC-Pool1-TUN' -ErrorAction SilentlyContinue
    $p2TxDelta = if ($tunStatsBefore2 -and $tunStatsAfter2) { [int64]($tunStatsAfter2.SentBytes - $tunStatsBefore2.SentBytes) } else { 0 }
    $p2RxDelta = if ($tunStatsBefore2 -and $tunStatsAfter2) { [int64]($tunStatsAfter2.ReceivedBytes - $tunStatsBefore2.ReceivedBytes) } else { 0 }
    $p2PostBoot = Invoke-ProbeJson $svcExe @('--mode=launch-pool2', "--policy=$policyPath", "--dll=$dllPath", "--target=$maxExe", '--', '--host', 'api.ipify.org', '--port', '80', '--test-tun-bind', "--forbidden-pid=$xrayPid")

    $diag = if (-not $svcReady) { Get-GuestDiagnostics $LabDir $svcExe } else { $null }

    [pscustomobject]@{
        Phase                   = 'Phase2_PostRebootPreLogon'
        InteractiveUserLoggedIn = $interactiveLogon
        ServiceAndTunReady      = $svcReady
        PostRebootBarrier       = $postBarrier
        TunTxDeltaBytes         = $p2TxDelta
        TunRxDeltaBytes         = $p2RxDelta
        Diagnostics             = $diag
        Test5_Pool1PostBoot     = $p1PostBoot.Parsed
        Test5_Pool2PostBoot     = $p2PostBoot.Parsed
    }
}
