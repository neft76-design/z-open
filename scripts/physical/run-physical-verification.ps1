#requires -Version 5.1
#requires -RunAsAdministrator
<#
.SYNOPSIS
  Autonomous acceptance verification runner for a SEPARATE physical test Windows 11 PC.
  Refuses execution unless -ConfirmTestPhysicalMachine is explicitly supplied.
  Produces a secret-free JSON report (no URIs, passwords, or raw external IPs).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$KitDir,
    [switch]$ConfirmTestPhysicalMachine,
    [switch]$VpnUriFromClipboard,
    [string]$VpnUriDpapiFile = '',
    [switch]$IncludeInteractiveWifiSleep,
    [string]$ReportOutDir = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not $ConfirmTestPhysicalMachine) {
    throw 'Refused: pass -ConfirmTestPhysicalMachine ONLY on a dedicated test physical Windows 11 PC (never on dev host).'
}

$runId = [guid]::NewGuid().ToString('N').ToLowerInvariant()
if (-not $ReportOutDir) { $ReportOutDir = $KitDir }
New-Item -ItemType Directory -Force -Path $ReportOutDir | Out-Null
$reportPath = Join-Path $ReportOutDir ('physical-d28-verification-' + $runId + '.json')
$utf8 = [Text.UTF8Encoding]::new($false)

$labDir = 'C:\ProgramData\SNC-Physical-Test'
$p1Dir  = Join-Path $labDir 'Pool1'
$p2Dir  = Join-Path $labDir 'Pool2'
New-Item -ItemType Directory -Force -Path $labDir, $p1Dir, $p2Dir | Out-Null

$svcExe   = Join-Path $labDir 'snc-service.exe'
$probeP1  = Join-Path $p1Dir 'p1-probe.exe'
$probeP2  = Join-Path $p2Dir 'p2-probe.exe'
$polPath  = Join-Path $labDir 'policy.json'
$dpapiPath = Join-Path $labDir 'vless.dpapi'

function Invoke-ProbeJson([string]$Exe, [string[]]$ProbeArgs) {
    $raw = & $Exe @ProbeArgs 2>&1
    $txt = ($raw | Out-String).Trim()
    try { return ($txt | ConvertFrom-Json -ErrorAction Stop) } catch {
        return [pscustomobject]@{ parse_error = $txt }
    }
}

$report = [ordered]@{
    RunId = $runId
    OSCaption = (Get-CimInstance Win32_OperatingSystem).Caption
    OSBuild = (Get-CimInstance Win32_OperatingSystem).BuildNumber
    PhysicalAdapters = @((Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Select-Object Name, InterfaceDescription, Status))
    PreTunnelPool1 = $null
    LivePool1 = $null
    LivePool2 = $null
    EdgeHttpsCheck = $null
    XrayCrashRestart = $null
    InteractiveWifiSleep = $null
    CleanUninstall = $null
    AllAutomatedPassed = $false
    Error = $null
}

$installed = $false
try {
    foreach ($f in @('snc-service.exe','snc-ui.exe','snc-env-guard.dll','snc-env-guard-x64.dll','snc-env-guard-x86.dll','snc-inject-x64.exe','snc-inject-x86.exe','xray.exe','wintun.dll')) {
        Copy-Item -LiteralPath (Join-Path $KitDir $f) -Destination (Join-Path $labDir $f) -Force -ErrorAction Stop
    }
    Copy-Item -LiteralPath (Join-Path $KitDir 'snc-probe.exe') -Destination $probeP1 -Force -ErrorAction Stop
    Copy-Item -LiteralPath (Join-Path $KitDir 'snc-probe.exe') -Destination $probeP2 -Force -ErrorAction Stop

    if ($VpnUriFromClipboard) {
        Add-Type -AssemblyName System.Windows.Forms
        $uri = Get-Clipboard -Raw
        try { [System.Windows.Forms.Clipboard]::Clear() } catch {}
        try { Set-Clipboard -Value $null } catch {}
        if ($null -eq $uri -or $uri.Trim().Length -eq 0) { throw 'Clipboard empty for VPN URI.' }
        $rawUri = $uri.Trim()
        $uri = $null
    } elseif ($VpnUriDpapiFile) {
        Copy-Item -LiteralPath $VpnUriDpapiFile -Destination $dpapiPath -Force -ErrorAction Stop
        $rawUri = $null
    } else {
        throw 'Provide -VpnUriFromClipboard or -VpnUriDpapiFile.'
    }

    # Resolve server IPv4 once without logging raw endpoint in output report.
    $vpnServerIp = $null
    $vpnPort = 443
    if ($rawUri) {
        $uObj = [Uri]$rawUri
        $vpnPort = if ($uObj.Port -gt 0) { $uObj.Port } else { 443 }
        $ips = @(([System.Net.Dns]::GetHostAddresses($uObj.Host) | Where-Object { $_.AddressFamily -eq 'InterNetwork' } | ForEach-Object { $_.IPAddressToString }))
        if ($ips.Count -eq 0) { throw 'Could not resolve IPv4 of VPN server.' }
        $vpnServerIp = $ips[0]
        $sealOut = ($rawUri | & $svcExe --mode=seal-vless --out="$dpapiPath" 2>&1 | Out-String).Trim()
        $rawUri = $null
        if ($LASTEXITCODE -ne 0) { throw ("seal-vless failed: " + $sealOut) }
    } elseif (Test-Path -LiteralPath (Join-Path $KitDir 'endpoint.json')) {
        $ep = Get-Content -Raw -LiteralPath (Join-Path $KitDir 'endpoint.json') | ConvertFrom-Json
        $vpnServerIp = [string]$ep.ips[0]
        $vpnPort = [int]$ep.port
    } else {
        throw 'endpoint.json required when using pre-sealed -VpnUriDpapiFile.'
    }

    $edgePath = @(
        'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe',
        'C:\Program Files\Microsoft\Edge\Application\msedge.exe'
    ) | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1

    $p1Apps = @($probeP1)
    if ($edgePath) { $p1Apps += $edgePath }

    $polObj = [ordered]@{
        tun = [ordered]@{
            name         = 'SNC-Pool1-TUN'
            address_cidr = '10.240.0.2/24'
            gateway_ip   = '10.240.0.1'
            dns_servers  = @('1.1.1.1', '8.8.8.8')
            mtu          = 1500
            metric       = 500
        }
        pool1_apps           = $p1Apps
        pool1_services       = @()
        pool2_explicit_apps  = @($probeP2)
        xray_exe_path        = (Join-Path $labDir 'xray.exe')
        vpn_server_ips       = @($vpnServerIp)
        vpn_server_port      = $vpnPort
        block_ipv6_for_pool1 = $true
    }
    [IO.File]::WriteAllText($polPath, ($polObj | ConvertTo-Json -Depth 5), $utf8)
    $null = & icacls.exe $labDir /grant '*S-1-5-19:(OI)(CI)RX' '*S-1-15-2-1:(OI)(CI)RX' '*S-1-15-2-2:(OI)(CI)RX' 2>&1

    # 1. Pre-tunnel static WFP block
    $null = & $svcExe --mode=apply-barrier --policy="$polPath" 2>&1
    $report.PreTunnelPool1 = Invoke-ProbeJson $probeP1 @('--host', 'api.ipify.org', '--port', '80', '--retry-seconds=0')

    # 2. Install and start SNCNetworkController service
    $null = & $svcExe --mode=install --policy="$polPath" --vless-dpapi-file="$dpapiPath" 2>&1
    if ($LASTEXITCODE -ne 0) { throw 'Service install failed.' }
    $installed = $true
    Start-Service -Name 'SNCNetworkController' -ErrorAction Stop

    $dl = [Diagnostics.Stopwatch]::StartNew()
    $ctlUp = $null
    while ($dl.Elapsed.TotalSeconds -lt 25) {
        $rawSt = (& $svcExe --mode=ctl --cmd=status 2>&1 | Out-String).Trim()
        if ($LASTEXITCODE -eq 0) {
            $st = $rawSt | ConvertFrom-Json -ErrorAction SilentlyContinue
            if ($st -and $st.ok -and $st.pools -and $st.pools[0].up) { $ctlUp = $st; break }
        }
        Start-Sleep -Milliseconds 400
    }
    if (-not $ctlUp) { throw 'Timed out waiting for SNCNetworkController TUN UP.' }
    $xPidBefore = [int]$ctlUp.pools[0].xray_pid

    # 3. Auto-attach Pool 1 & Direct Pool 2 checks
    $p1Out = Join-Path $labDir 'p1-live.json'
    $p = Start-Process -FilePath $probeP1 -ArgumentList @('--host','api.ipify.org','--port','80','--retry-seconds=12','--expect-pool=pool1',"--forbidden-pid=$xPidBefore","--out-file=$p1Out") -PassThru -WindowStyle Hidden
    $null = $p.WaitForExit(35000)
    $report.LivePool1 = (Get-Content -Raw -LiteralPath $p1Out) | ConvertFrom-Json

    $p2Out = Join-Path $labDir 'p2-live.json'
    $p = Start-Process -FilePath $probeP2 -ArgumentList @('--host','api.ipify.org','--port','80','--retry-seconds=12','--expect-pool=pool2','--test-tun-bind',"--forbidden-pid=$xPidBefore","--out-file=$p2Out") -PassThru -WindowStyle Hidden
    $null = $p.WaitForExit(35000)
    $report.LivePool2 = (Get-Content -Raw -LiteralPath $p2Out) | ConvertFrom-Json

    # 4. Sandboxed Edge HTTPS check
    if ($edgePath) {
        $edgeDir = Join-Path $labDir 'EdgeProf'
        New-Item -ItemType Directory -Force -Path $edgeDir | Out-Null
        $eOut = Join-Path $labDir 'edge-out.txt'
        $pe = Start-Process -FilePath $edgePath -ArgumentList @('--headless=new','--disable-gpu','--disable-background-networking','--no-first-run',"`"--user-data-dir=$edgeDir`"",'--dump-dom','https://api.ipify.org/') -PassThru -WindowStyle Hidden -RedirectStandardOutput $eOut
        $null = $pe.Handle
        $fin = $pe.WaitForExit(25000)
        Get-Process -Name 'msedge' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        $txtOut = if (Test-Path -LiteralPath $eOut) { [string]([IO.File]::ReadAllText($eOut)) } else { '' }
        $report.EdgeHttpsCheck = [pscustomobject]@{
            CompletedInTime = $fin
            ExitCode = if ($fin) { [int]$pe.ExitCode } else { -1 }
            SawHtmlTag = ($txtOut -match '<html|<body')
            SawExternalIPv4 = ($txtOut -match '\b(?:\d{1,3}\.){3}\d{1,3}\b')
        }
    }

    # 5. xray.exe crash -> fail-closed & auto-restart
    Stop-Process -Id $xPidBefore -Force -ErrorAction Stop
    $xPidAfter = 0
    $dl2 = [Diagnostics.Stopwatch]::StartNew()
    while ($dl2.Elapsed.TotalSeconds -lt 25) {
        $rawSt = (& $svcExe --mode=ctl --cmd=status 2>&1 | Out-String).Trim()
        if ($LASTEXITCODE -eq 0) {
            $st = $rawSt | ConvertFrom-Json -ErrorAction SilentlyContinue
            if ($st -and $st.ok -and $st.pools -and $st.pools[0].up -and [int]$st.pools[0].xray_pid -ne $xPidBefore) {
                $xPidAfter = [int]$st.pools[0].xray_pid
                break
            }
        }
        Start-Sleep -Milliseconds 300
    }
    $report.XrayCrashRestart = [pscustomobject]@{
        PidBefore = $xPidBefore
        PidAfter  = $xPidAfter
        Recovered = ($xPidAfter -gt 0 -and $xPidAfter -ne $xPidBefore)
    }

    # 6. Optional interactive Wi-Fi / sleep-wake check
    if ($IncludeInteractiveWifiSleep) {
        Read-Host 'Switch Wi-Fi network or sleep/wake the test PC, then press ENTER to verify recovery'
        $p1RecOut = Join-Path $labDir 'p1-rec.json'
        $pRec = Start-Process -FilePath $probeP1 -ArgumentList @('--host','api.ipify.org','--port','80','--retry-seconds=15','--expect-pool=pool1',"--out-file=$p1RecOut") -PassThru -WindowStyle Hidden
        $null = $pRec.WaitForExit(35000)
        $report.InteractiveWifiSleep = (Get-Content -Raw -LiteralPath $p1RecOut) | ConvertFrom-Json
    }
} catch {
    $report.Error = $_.Exception.Message
} finally {
    if ($installed -or (Get-Service -Name 'SNCNetworkController' -ErrorAction SilentlyContinue)) {
        $uOut = (& $svcExe --mode=uninstall --remove-barrier 2>&1 | Out-String).Trim()
        $vb = ((& $svcExe --mode=verify-barrier 2>&1 | Out-String).Trim()) | ConvertFrom-Json -ErrorAction SilentlyContinue
        $mps = Get-Service -Name 'MpsSvc' -ErrorAction SilentlyContinue
        $report.CleanUninstall = [pscustomobject]@{
            Output = $uOut
            AfterBarriers = $vb
            MpsSvcStatus = if ($mps) { [string]$mps.Status } else { 'Missing' }
        }
    }
    $report.AllAutomatedPassed = [bool](
        ($null -eq $report.Error) -and
        ($null -ne $report.PreTunnelPool1) -and ($report.PreTunnelPool1.http_ok -eq $false) -and
        ($null -ne $report.LivePool1) -and ($report.LivePool1.http_ok -eq $true) -and ($report.LivePool1.local_ip -eq '10.240.0.2') -and
        ($null -ne $report.LivePool2) -and ($report.LivePool2.http_ok -eq $true) -and ($report.LivePool2.bind_tun_attempt_ok -eq $false) -and ($report.LivePool2.saw_tun_adapter -eq $false) -and
        ($null -ne $report.XrayCrashRestart) -and ($report.XrayCrashRestart.Recovered -eq $true) -and
        ($null -ne $report.CleanUninstall) -and ($report.CleanUninstall.AfterBarriers.total_snc_filters -eq 0) -and ($report.CleanUninstall.MpsSvcStatus -eq 'Running')
    )
    [IO.File]::WriteAllText($reportPath, ($report | ConvertTo-Json -Depth 10), $utf8)
    Write-Output ("REPORT=" + $reportPath + " ALL_PASSED=" + $report.AllAutomatedPassed)
}
