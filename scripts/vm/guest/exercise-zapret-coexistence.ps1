#requires -Version 5.1
<#
.SYNOPSIS
  Guest coexistence test of SNC Nexus (system-wide VPN pool1 + WFP + Wintun) and
  Flowseal/zapret-discord-youtube v1.10.4 (winws.exe + WinDivert64.sys) as a
  parallel DPI-Direct contour for YouTube inside the authorized Windows 11 VM.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$LabDir
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Invoke-Native {
    param(
        [Parameter(Mandatory = $true)][string]$Exe,
        [Parameter(Mandatory = $false)][string[]]$Arguments = @()
    )
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $out = (& $Exe @Arguments 2>&1 | Out-String).Trim()
        $code = $LASTEXITCODE
        return [ordered]@{
            ExitCode = [int]$code
            Output   = $out
        }
    } finally {
        $ErrorActionPreference = $prev
    }
}

function Redact-IPs([string]$Text) {
    if ([string]::IsNullOrEmpty($Text)) { return '' }
    return ($Text -replace '\b(?:\d{1,3}\.){3}\d{1,3}\b', '[redacted-ip]')
}

function Get-ShortHash([string]$Text) {
    if ([string]::IsNullOrWhiteSpace($Text)) { return '' }
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes($Text.Trim())
        $h = $sha.ComputeHash($bytes)
        return ([BitConverter]::ToString($h).Replace('-', '').ToLowerInvariant()).Substring(0, 12)
    } finally {
        $sha.Dispose()
    }
}

function Invoke-CurlProbe {
    param(
        [Parameter(Mandatory = $true)][string]$Url,
        [int]$MaxTime = 10
    )
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $r = Invoke-Native -Exe 'curl.exe' -Arguments @(
        '-4', '-sS', '-L', '-o', 'NUL',
        '-w', '%{http_code}|%{time_total}|%{size_download}',
        '--connect-timeout', '5',
        '--max-time', ([string]$MaxTime),
        $Url
    )
    $sw.Stop()
    $parts = $r.Output -split '\|'
    $httpCode = 0
    if ($parts.Count -ge 1 -and $parts[0] -match '^\d{3}$') {
        $httpCode = [int]$parts[0]
    }
    return [ordered]@{
        Url        = $Url
        ExitCode   = $r.ExitCode
        HttpCode   = $httpCode
        ElapsedMs  = [int]$sw.ElapsedMilliseconds
        Ok         = ($r.ExitCode -eq 0 -and $httpCode -ge 200 -and $httpCode -lt 400)
        RawSummary = if ($r.ExitCode -eq 0) { $r.Output } else { Redact-IPs $r.Output }
    }
}

function Get-ExternalIpProbe {
    param(
        [switch]$AllowRuFallback,
        [int]$MaxTime = 7
    )
    $endpoints = @(
        'https://api.ipify.org',
        'https://ipinfo.io/ip',
        'https://ident.me',
        'https://icanhazip.com',
        'http://ip-api.com/line/?fields=query'
    )
    if ($AllowRuFallback) {
        $endpoints += 'https://2ip.ru/'
    }
    foreach ($ep in $endpoints) {
        $r = Invoke-Native -Exe 'curl.exe' -Arguments @(
            '-4', '-sS', '--connect-timeout', '4', '--max-time', ([string]$MaxTime), $ep
        )
        if ($r.ExitCode -eq 0 -and $r.Output -match '\b(\d{1,3}(?:\.\d{1,3}){3})\b') {
            return [ordered]@{
                Hash     = (Get-ShortHash $Matches[1])
                Endpoint = $ep
            }
        }
    }
    return [ordered]@{
        Hash     = ''
        Endpoint = ''
    }
}

function Get-WinDivertServiceState {
    $r = Invoke-Native -Exe 'sc.exe' -Arguments @('query', 'WinDivert')
    if ($r.Output -match 'STATE\s*:\s*\d+\s+(\w+)') {
        return $Matches[1]
    }
    if ($r.Output -match '1060') {
        return 'Absent'
    }
    return 'Unknown'
}

$bundleDir   = Join-Path $LabDir 'SNC-Nexus'
$zapretDir   = Join-Path $LabDir 'Zapret'
$zapretBin   = Join-Path $zapretDir 'bin'
$zapretLists = Join-Path $zapretDir 'lists'
$svcExe      = Join-Path $bundleDir 'snc-service.exe'
$policyPath  = Join-Path $LabDir 'live-policy.json'
$vlessDpapi  = Join-Path $LabDir 'vless-live.dpapi'
$sncIpsetEx  = Join-Path $LabDir 'ipset-exclude-snc.txt'
$winwsExe    = Join-Path $zapretBin 'winws.exe'

$res = [ordered]@{
    PreCleanupInventory       = $null
    WfpAfterPreCleanup        = $null
    PhysIfIndex               = 0
    GuestPrivateIpv4          = ''
    GuestGateway              = ''
    InitialConnectivityProbe  = $null
    DhcpRenewAttempted        = $false
    DirectIspIpHash           = ''
    DirectIpEndpoint          = ''
    VpnIpHashBefore           = ''
    VpnIpEndpointBefore       = ''
    VpnDiffersFromDirectOk    = $false
    YoutubeWithoutWinws       = $null
    RuWhitelistBefore         = $null
    WfpBeforeWinws            = $null
    StrategiesTested          = @()
    WinningStrategy           = $null
    Z1_CoexistenceAliveOk     = $false
    Z2_VpnIntactWithWinwsOk   = $false
    Z3_YoutubeDpiDirectOk     = $false
    Z4_RuDirectAndTeardownOk  = $false
    WinDivertStateDuring      = ''
    WinDivertStateAfter       = ''
    WfpAfterTeardown          = $null
    MpsSvcAfterTeardown       = ''
    Error                     = $null
}

$svcProc = $null
$winwsProc = $null

try {
    # -1. Mandatory pre-cleanup of any leftover SNC/WinDivert/sing-box processes, services, drivers, WFP filters, and split routes
    $prevProcs = @(Get-Process -ErrorAction SilentlyContinue |
        Where-Object { $_.ProcessName -match '^(SNC-Client|snc-service|snc-singbox|sing-box|xray|winws|SNC-TestStand|SNC-Nexus-Setup|Uninstall-SNC-Nexus)$' } |
        ForEach-Object { "$($_.ProcessName)($($_.Id))" })
    $prevSvcs = @(Get-Service -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match '^(SNC|WinDivert|sing-box)' } |
        ForEach-Object { "$($_.Name):$($_.Status)" })
    $prevDrivers = @(Get-CimInstance Win32_SystemDriver -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match '(WinDivert|wintun|snc|npcap)' } |
        ForEach-Object { "$($_.Name):$($_.State)" })
    $prevFwRules = @(Get-NetFirewallRule -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName -match 'SNC|Zapret|winws' } |
        ForEach-Object { $_.DisplayName })
    $prevSplitRoutes = @(Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.DestinationPrefix -in @('0.0.0.0/1', '128.0.0.0/1') -or $_.InterfaceAlias -like 'SNC-*' } |
        ForEach-Object { "$($_.DestinationPrefix)->$($_.InterfaceAlias)" })
    $wfpPre = $null
    $wfpPreRes = Invoke-Native -Exe $svcExe -Arguments @('--mode=verify-barrier')
    if ($wfpPreRes.Output.StartsWith('{')) {
        $wfpPre = $wfpPreRes.Output | ConvertFrom-Json
    }
    $res.PreCleanupInventory = [ordered]@{
        Processes   = $prevProcs
        Services    = $prevSvcs
        Drivers     = $prevDrivers
        FwRules     = $prevFwRules
        SplitRoutes = $prevSplitRoutes
        WfpBefore   = $wfpPre
    }

    $null = Invoke-Native -Exe $svcExe -Arguments @('--mode=uninstall', '--remove-barrier')
    $null = Invoke-Native -Exe $svcExe -Arguments @('--mode=clear-barrier')
    foreach ($svcName in @('SNCNetworkController', 'sing-box-daemon', 'WinDivert', 'WinDivert1.4')) {
        $null = Invoke-Native -Exe 'sc.exe' -Arguments @('stop', $svcName)
        $null = Invoke-Native -Exe 'sc.exe' -Arguments @('delete', $svcName)
    }
    foreach ($s in @(Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(SNC|WinDivert|sing-box)' })) {
        try { Stop-Service -Name $s.Name -Force -ErrorAction SilentlyContinue } catch {}
        $null = Invoke-Native -Exe 'sc.exe' -Arguments @('delete', $s.Name)
    }
    foreach ($pn in @('SNC-Client', 'snc-service', 'snc-singbox', 'sing-box', 'xray', 'winws', 'SNC-TestStand', 'SNC-Nexus-Setup', 'Uninstall-SNC-Nexus')) {
        Get-Process -Name $pn -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    }
    $null = Invoke-Native -Exe 'logman.exe' -Arguments @('stop', 'SNC-ProcessStart-ETW', '-ets')
    Start-Sleep -Milliseconds 500
    $null = Invoke-Native -Exe $svcExe -Arguments @('--mode=clear-barrier')

    Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.DestinationPrefix -in @('0.0.0.0/1', '128.0.0.0/1') -or $_.InterfaceAlias -like 'SNC-*' } |
        ForEach-Object { Remove-NetRoute -InputObject $_ -Confirm:$false -ErrorAction SilentlyContinue }
    Get-NetFirewallRule -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName -match 'SNC|Zapret|winws' } |
        Remove-NetFirewallRule -ErrorAction SilentlyContinue

    foreach ($runPath in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run')) {
        if (Test-Path -LiteralPath $runPath) {
            $props = Get-ItemProperty -LiteralPath $runPath -ErrorAction SilentlyContinue
            if ($null -ne $props) {
                foreach ($p in $props.PSObject.Properties) {
                    if ($p.Name -match 'SNC|Zapret|winws') {
                        Remove-ItemProperty -LiteralPath $runPath -Name $p.Name -ErrorAction SilentlyContinue
                    }
                }
            }
        }
    }
    Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -match 'SNC|Zapret|winws' } |
        ForEach-Object { Unregister-ScheduledTask -TaskName $_.TaskName -Confirm:$false -ErrorAction SilentlyContinue }

    $wfpPostCleanRes = Invoke-Native -Exe $svcExe -Arguments @('--mode=verify-barrier')
    if ($wfpPostCleanRes.Output.StartsWith('{')) {
        $res.WfpAfterPreCleanup = $wfpPostCleanRes.Output | ConvertFrom-Json
    }

    # 0. Wait for guest network uplink (renew DHCP once if needed)
    $netReady = $false
    $netSw = [Diagnostics.Stopwatch]::StartNew()
    $attempt = 0
    while ($netSw.Elapsed.TotalSeconds -lt 25) {
        $attempt++
        $physRoute = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
            Where-Object { $_.NextHop -ne '0.0.0.0' -and $_.InterfaceAlias -notlike 'SNC-*' } |
            Sort-Object RouteMetric, InterfaceMetric |
            Select-Object -First 1
        if ($null -ne $physRoute) {
            $res.PhysIfIndex = [int]$physRoute.InterfaceIndex
            $res.GuestGateway = [string]$physRoute.NextHop
            $ipObj = Get-NetIPAddress -InterfaceIndex $res.PhysIfIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($null -ne $ipObj) { $res.GuestPrivateIpv4 = [string]$ipObj.IPAddress }

            $probe = Invoke-CurlProbe -Url 'https://ya.ru/' -MaxTime 5
            $res.InitialConnectivityProbe = $probe
            if ($probe.Ok) {
                $netReady = $true
                break
            }
        }
        if (-not $res.DhcpRenewAttempted -and $attempt -ge 1) {
            $res.DhcpRenewAttempted = $true
            $null = Invoke-Native -Exe 'ipconfig.exe' -Arguments @('/renew')
            Start-Sleep -Seconds 2
            continue
        }
        Start-Sleep -Seconds 1
    }
    if (-not $netReady -or $res.PhysIfIndex -le 0) {
        $detail = if ($null -ne $res.InitialConnectivityProbe) { $res.InitialConnectivityProbe.RawSummary } else { 'no default route' }
        throw ("Guest network uplink did not become ready within 25s (gw=" + $res.GuestGateway + ", probe=" + $detail + ").")
    }

    # Baseline direct ISP external IP hash before VPN
    $dirIp = Get-ExternalIpProbe -AllowRuFallback -MaxTime 7
    $res.DirectIspIpHash = $dirIp.Hash
    $res.DirectIpEndpoint = $dirIp.Endpoint

    # Enable TCP timestamps (required by Flowseal --dpi-desync-fooling=ts)
    $null = Invoke-Native -Exe 'netsh.exe' -Arguments @('interface', 'tcp', 'set', 'global', 'timestamps=enabled')

    # Generate ipset-exclude for winws: private networks + SNC Wintun subnets + VPN server IPs
    $polObj = Get-Content -Raw -Encoding UTF8 -LiteralPath $policyPath | ConvertFrom-Json
    $exLines = @(
        '127.0.0.0/8',
        '10.0.0.0/8',
        '172.16.0.0/12',
        '192.168.0.0/16',
        '169.254.0.0/16',
        '10.240.0.0/16',
        '77.88.8.8/32'
    )
    foreach ($vip in @($polObj.vpn_server_ips)) {
        if (-not [string]::IsNullOrWhiteSpace($vip)) {
            $exLines += ($vip.Trim() + '/32')
        }
    }
    [IO.File]::WriteAllLines($sncIpsetEx, $exLines, [Text.UTF8Encoding]::new($false))

    # 1. Start snc-service in system-wide mode (pool1 = 0.0.0.0/1 + 128.0.0.0/1 + WFP + Split-DNS)
    $valRes = Invoke-Native -Exe $svcExe -Arguments @('--mode=validate-config', "--policy=$policyPath", "--vless-dpapi-file=$vlessDpapi")
    if ($valRes.ExitCode -ne 0) {
        throw ("snc-service validate-config failed: " + (Redact-IPs $valRes.Output))
    }

    $svcStdout = Join-Path $LabDir 'snc-fg-out.log'
    $svcStderr = Join-Path $LabDir 'snc-fg-err.log'
    $svcProc = Start-Process -FilePath $svcExe -ArgumentList @(
        '--mode=run-foreground',
        ("--policy=" + $policyPath),
        ("--vless-dpapi-file=" + $vlessDpapi)
    ) -WorkingDirectory $bundleDir -RedirectStandardOutput $svcStdout -RedirectStandardError $svcStderr -WindowStyle Hidden -PassThru
    $null = $svcProc.Handle

    # Wait for SNC-Pool1-TUN UP via IPC
    $tunReady = $false
    $dl = [Diagnostics.Stopwatch]::StartNew()
    while ($dl.Elapsed.TotalSeconds -lt 25) {
        if ($svcProc.HasExited) {
            $errTail = if (Test-Path $svcStderr) { Get-Content -Raw -LiteralPath $svcStderr } else { '' }
            throw ("snc-service exited early (" + $svcProc.ExitCode + "): " + (Redact-IPs $errTail))
        }
        $ctlRes = Invoke-Native -Exe $svcExe -Arguments @('--mode=ctl', '--cmd=status')
        if ($ctlRes.ExitCode -eq 0 -and $ctlRes.Output.StartsWith('{')) {
            $ctl = $ctlRes.Output | ConvertFrom-Json
            if ($ctl.ok -and $ctl.pools -and $ctl.pools[0].up -eq $true) {
                $tunReady = $true
                break
            }
        }
        Start-Sleep -Milliseconds 600
    }
    if (-not $tunReady) {
        throw 'Timed out waiting for SNC-Pool1-TUN to become UP in system-wide mode.'
    }
    Start-Sleep -Seconds 2

    $vbBefore = Invoke-Native -Exe $svcExe -Arguments @('--mode=verify-barrier')
    if ($vbBefore.Output.StartsWith('{')) {
        $res.WfpBeforeWinws = $vbBefore.Output | ConvertFrom-Json
    }

    # 2. Baseline probes with system-wide VPN active BEFORE starting winws.exe
    $vpnIpBefore = Get-ExternalIpProbe -MaxTime 8
    $res.VpnIpHashBefore = $vpnIpBefore.Hash
    $res.VpnIpEndpointBefore = $vpnIpBefore.Endpoint
    $res.VpnDiffersFromDirectOk = (
        -not [string]::IsNullOrWhiteSpace($res.VpnIpHashBefore) -and
        -not [string]::IsNullOrWhiteSpace($res.DirectIspIpHash) -and
        $res.VpnIpHashBefore -ne $res.DirectIspIpHash
    )
    $res.RuWhitelistBefore = Invoke-CurlProbe -Url 'https://ya.ru/' -MaxTime 8
    $res.YoutubeWithoutWinws = Invoke-CurlProbe -Url 'https://www.youtube.com/generate_204' -MaxTime 8

    # 3. Test Flowseal v1.10.4 strategies (winws.exe + WinDivert64.sys) strictly bound to physical uplink (--wf-iface)
    $listGoogle  = Join-Path $zapretLists 'list-google.txt'
    $listExclude = Join-Path $zapretLists 'list-exclude.txt'
    $fakeQuic    = Join-Path $zapretBin 'quic_initial_www_google_com.bin'
    $fakeTlsG    = Join-Path $zapretBin 'tls_clienthello_www_google_com.bin'
    $wfCommon    = @("--wf-iface=$($res.PhysIfIndex)", '--wf-l3=ipv4', '--wf-tcp=80,443', '--wf-udp=443')

    $strategies = @(
        [ordered]@{
            Name = 'Flowseal-general (multisplit seqovl)'
            Args = $wfCommon + @(
                '--filter-udp=443', "--hostlist=$listGoogle", "--hostlist-exclude=$listExclude", "--ipset-exclude=$sncIpsetEx",
                '--dpi-desync=fake', '--dpi-desync-repeats=6', "--dpi-desync-fake-quic=$fakeQuic", '--new',
                '--filter-tcp=443', "--hostlist=$listGoogle", "--hostlist-exclude=$listExclude", "--ipset-exclude=$sncIpsetEx",
                '--ip-id=zero', '--dpi-desync=multisplit', '--dpi-desync-split-seqovl=681', '--dpi-desync-split-pos=1',
                "--dpi-desync-split-seqovl-pattern=$fakeTlsG"
            )
        },
        [ordered]@{
            Name = 'Flowseal-ALT11 (fake,multisplit seqovl ts)'
            Args = $wfCommon + @(
                '--filter-udp=443', "--hostlist=$listGoogle", "--hostlist-exclude=$listExclude", "--ipset-exclude=$sncIpsetEx",
                '--dpi-desync=fake', '--dpi-desync-repeats=11', "--dpi-desync-fake-quic=$fakeQuic", '--new',
                '--filter-tcp=443', "--hostlist=$listGoogle", "--hostlist-exclude=$listExclude", "--ipset-exclude=$sncIpsetEx",
                '--ip-id=zero', '--dpi-desync=fake,multisplit', '--dpi-desync-split-seqovl=681', '--dpi-desync-split-pos=1',
                '--dpi-desync-fooling=ts', '--dpi-desync-repeats=8',
                "--dpi-desync-split-seqovl-pattern=$fakeTlsG", "--dpi-desync-fake-tls=$fakeTlsG"
            )
        },
        [ordered]@{
            Name = 'Flowseal-ALT (fake,fakedsplit fooling=ts)'
            Args = $wfCommon + @(
                '--filter-udp=443', "--hostlist=$listGoogle", "--hostlist-exclude=$listExclude", "--ipset-exclude=$sncIpsetEx",
                '--dpi-desync=fake', '--dpi-desync-repeats=6', "--dpi-desync-fake-quic=$fakeQuic", '--new',
                '--filter-tcp=443', "--hostlist=$listGoogle", "--hostlist-exclude=$listExclude", "--ipset-exclude=$sncIpsetEx",
                '--ip-id=zero', '--dpi-desync=fake,fakedsplit', '--dpi-desync-repeats=6', '--dpi-desync-fooling=ts',
                '--dpi-desync-fakedsplit-pattern=0x00', "--dpi-desync-fake-tls=$fakeTlsG"
            )
        },
        [ordered]@{
            Name = 'Flowseal-FAKE-TLS-AUTO (fake,multidisorder badseq)'
            Args = $wfCommon + @(
                '--filter-udp=443', "--hostlist=$listGoogle", "--hostlist-exclude=$listExclude", "--ipset-exclude=$sncIpsetEx",
                '--dpi-desync=fake', '--dpi-desync-repeats=11', "--dpi-desync-fake-quic=$fakeQuic", '--new',
                '--filter-tcp=443', "--hostlist=$listGoogle", "--hostlist-exclude=$listExclude", "--ipset-exclude=$sncIpsetEx",
                '--ip-id=zero', '--dpi-desync=fake,multidisorder', '--dpi-desync-split-pos=1,midsld', '--dpi-desync-repeats=11',
                '--dpi-desync-fooling=badseq', '--dpi-desync-fake-tls=0x00000000', '--dpi-desync-fake-tls=!',
                '--dpi-desync-fake-tls-mod=rnd,dupsid,sni=www.google.com'
            )
        }
    )

    foreach ($strat in $strategies) {
        if ($null -ne $winwsProc -and -not $winwsProc.HasExited) {
            try { $winwsProc.Kill(); $winwsProc.WaitForExit(3000) | Out-Null } catch {}
        }
        $winwsProc = $null

        $wOut = Join-Path $LabDir 'winws-out.log'
        $wErr = Join-Path $LabDir 'winws-err.log'
        $winwsProc = Start-Process -FilePath $winwsExe -ArgumentList $strat.Args -WorkingDirectory $zapretBin -RedirectStandardOutput $wOut -RedirectStandardError $wErr -WindowStyle Hidden -PassThru
        $null = $winwsProc.Handle
        Start-Sleep -Seconds 2

        $winwsAlive = (-not $winwsProc.HasExited)
        $divertState = Get-WinDivertServiceState
        $res.WinDivertStateDuring = $divertState

        $ctlDuring = $null
        $ctlRes2 = Invoke-Native -Exe $svcExe -Arguments @('--mode=ctl', '--cmd=status')
        if ($ctlRes2.ExitCode -eq 0 -and $ctlRes2.Output.StartsWith('{')) {
            $ctlDuring = $ctlRes2.Output | ConvertFrom-Json
        }
        $tunStillUp = ($null -ne $ctlDuring -and $ctlDuring.ok -and $ctlDuring.pools[0].up -eq $true)
        $xrayAlive  = ($null -ne (Get-Process -Name 'xray' -ErrorAction SilentlyContinue))

        $vpnProbeDuring = Get-ExternalIpProbe -MaxTime 8
        $vpnIpDuring    = $vpnProbeDuring.Hash
        $vpnStillOk     = (-not [string]::IsNullOrWhiteSpace($vpnIpDuring) -and $vpnIpDuring -eq $res.VpnIpHashBefore)
        $yt204          = Invoke-CurlProbe -Url 'https://www.youtube.com/generate_204' -MaxTime 10
        $ytImg          = Invoke-CurlProbe -Url 'https://i.ytimg.com/vi/dQw4w9WgXcQ/hqdefault.jpg' -MaxTime 10
        $ruDuring       = Invoke-CurlProbe -Url 'https://ya.ru/' -MaxTime 8

        $errTail = if (Test-Path $wErr) { Get-Content -Raw -LiteralPath $wErr } else { '' }
        $outTail = if (Test-Path $wOut) { Get-Content -Raw -LiteralPath $wOut } else { '' }
        $sRec = [ordered]@{
            Strategy        = $strat.Name
            WinwsAlive      = $winwsAlive
            WinDivertState  = $divertState
            TunStillUp      = $tunStillUp
            XrayAlive       = $xrayAlive
            VpnIpHashDuring = $vpnIpDuring
            VpnIntactOk     = $vpnStillOk
            Youtube204      = $yt204
            YoutubeThumb    = $ytImg
            RuDirectDuring  = $ruDuring
            WinwsStderr     = if ($errTail) { Redact-IPs ($errTail.Substring(0, [Math]::Min(400, $errTail.Length))) } else { '' }
            WinwsStdout     = if ($outTail) { Redact-IPs ($outTail.Substring(0, [Math]::Min(300, $outTail.Length))) } else { '' }
        }
        $res.StrategiesTested += $sRec

        if ($winwsAlive -and $tunStillUp -and $xrayAlive) {
            $res.Z1_CoexistenceAliveOk = $true
        }
        if ($vpnStillOk) {
            $res.Z2_VpnIntactWithWinwsOk = $true
        }
        if ($yt204.Ok -and $ytImg.Ok) {
            $res.Z3_YoutubeDpiDirectOk = $true
            $res.WinningStrategy = $strat.Name
            if ($ruDuring.Ok) {
                break
            }
        }
    }
} catch {
    $res.Error = Redact-IPs $_.Exception.Message
} finally {
    # 4. Clean stop of winws + WinDivert unload + snc-service teardown and WFP clear
    if ($null -ne $winwsProc) {
        if (-not $winwsProc.HasExited) {
            try { $winwsProc.Kill(); $winwsProc.WaitForExit(4000) | Out-Null } catch {}
        }
        $winwsProc = $null
    }
    Get-Process -Name 'winws' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    $null = Invoke-Native -Exe 'sc.exe' -Arguments @('stop', 'WinDivert')
    Start-Sleep -Milliseconds 700
    $null = Invoke-Native -Exe 'sc.exe' -Arguments @('delete', 'WinDivert')
    Start-Sleep -Milliseconds 500
    $res.WinDivertStateAfter = Get-WinDivertServiceState

    if ($null -ne $svcProc -and -not $svcProc.HasExited) {
        try { $svcProc.Kill(); $svcProc.WaitForExit(4000) | Out-Null } catch {}
    }
    Get-Process -Name 'xray', 'snc-singbox', 'snc-service' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    $null = Invoke-Native -Exe $svcExe -Arguments @('--mode=clear-barrier')

    $vbAfter = Invoke-Native -Exe $svcExe -Arguments @('--mode=verify-barrier')
    if ($vbAfter.Output.StartsWith('{')) {
        $res.WfpAfterTeardown = $vbAfter.Output | ConvertFrom-Json
    }
    $mps = Get-Service -Name 'MpsSvc' -ErrorAction SilentlyContinue
    $res.MpsSvcAfterTeardown = if ($mps) { [string]$mps.Status } else { 'Missing' }

    $ruOk = $false
    foreach ($st in $res.StrategiesTested) {
        if ($st.RuDirectDuring -and $st.RuDirectDuring.Ok) { $ruOk = $true; break }
    }
    $wfpClean = ($null -ne $res.WfpAfterTeardown -and $res.WfpAfterTeardown.total_snc_filters -eq 0)
    $divertClean = ($res.WinDivertStateAfter -in @('Stopped', 'Absent'))
    $res.Z4_RuDirectAndTeardownOk = [bool]($ruOk -and $wfpClean -and $divertClean -and $res.MpsSvcAfterTeardown -eq 'Running')
}

return $res
