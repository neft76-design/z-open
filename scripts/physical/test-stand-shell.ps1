#requires -Version 5.1
#requires -RunAsAdministrator
<#
.SYNOPSIS
  Interactive Physical-PC Test Stand Shell (D27/D28) for a separate test Windows 11 PC.
  Runs numbered tests (0..10), logs secret-free results to JSON + TXT after every step,
  persists state across reboots (Test 9), and packages logs into a ZIP for analysis.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Add-Type -AssemblyName System.Windows.Forms
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
[Console]::InputEncoding  = [Text.UTF8Encoding]::new($false)

$StandDir  = Split-Path -Parent $MyInvocation.MyCommand.Path
$BinDir    = Join-Path $StandDir 'bin'
$LogsDir   = Join-Path $StandDir 'logs'
$LabDir    = 'C:\ProgramData\SNC-Physical-Test'
$StateFile = Join-Path $LogsDir 'session-state.json'
$ManifestPath = Join-Path $StandDir 'MANIFEST_SHA256.txt'
$Utf8NoBom = [Text.UTF8Encoding]::new($false)

New-Item -ItemType Directory -Force -Path $LogsDir | Out-Null

$svcExe      = Join-Path $LabDir 'snc-service.exe'
$uiExe       = Join-Path $LabDir 'snc-ui.exe'
$dllPath     = Join-Path $LabDir 'snc-env-guard.dll'
$p1ProbeExe  = Join-Path $LabDir 'Pool1\p1-probe.exe'
$p1ProbeX86  = Join-Path $LabDir 'Pool1\p1-probe-x86.exe'
$pmProbeExe  = Join-Path $LabDir 'Pool2M\pm-probe.exe'
$p2ProbeExe  = Join-Path $LabDir 'Direct\p2-probe.exe'
$policyPath  = Join-Path $LabDir 'policy.json'
$multiPolPath = Join-Path $LabDir 'policy-multipool.json'
$dpapi1Path  = Join-Path $LabDir 'vless.dpapi'
$dpapi2Path  = Join-Path $LabDir 'vless-pool2.dpapi'

function Get-Sha256Hex([string]$Text) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes($Text.Trim())
        $hash = $sha.ComputeHash($bytes)
        return ([BitConverter]::ToString($hash) -replace '-', '').ToLowerInvariant()
    } finally {
        $sha.Dispose()
    }
}

function Sanitize-LogText([string]$Text) {
    if ([string]::IsNullOrEmpty($Text)) { return '' }
    $out = $Text
    $out = $out -replace '(?i)(vless|trojan|ss)://[^\s"''<>]+', '$1://[redacted]'
    if ($script:State -and $script:State.SensitiveIPs) {
        foreach ($ip in $script:State.SensitiveIPs) {
            if ($ip -and ($ip -ne '127.0.0.1')) {
                $escaped = [regex]::Escape([string]$ip)
                $out = $out -replace "\b$escaped\b", '[redacted-ip]'
            }
        }
    }
    return $out
}

function Read-TextShared([string]$Path) {
    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        try {
            $fs = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
            try {
                $sr = New-Object System.IO.StreamReader($fs, [Text.Encoding]::UTF8, $true)
                try { return [string]$sr.ReadToEnd() } finally { $sr.Dispose() }
            } finally { $fs.Dispose() }
        } catch {}
    }
    return ''
}

function Initialize-OrLoadSession {
    if (Test-Path -LiteralPath $StateFile -PathType Leaf) {
        try {
            $loaded = (Read-TextShared $StateFile) | ConvertFrom-Json -ErrorAction Stop
            if ($loaded -and $loaded.SessionId) {
                $repPath = Join-Path $LogsDir ("snc-physical-report-$($loaded.SessionId).json")
                if (Test-Path -LiteralPath $repPath -PathType Leaf) {
                    $rep = (Read-TextShared $repPath) | ConvertFrom-Json -ErrorAction Stop
                    $script:State = $loaded
                    $script:Report = $rep
                    return
                }
            }
        } catch {}
    }

    $sid = [guid]::NewGuid().ToString('N').Substring(0, 12).ToLowerInvariant()
    $script:State = [pscustomobject]@{
        SessionId         = $sid
        LabDir            = $LabDir
        SensitiveIPs      = @()
        PreRebootBootTime = ''
        Pool2Configured   = $false
        Vpn1ServerIPs     = @()
        Vpn1Port          = 443
        Vpn2ServerIPs     = @()
        Vpn2Port          = 443
        HasEdge           = $false
        EdgePath          = ''
    }
    $script:Report = [pscustomobject]@{
        SessionId      = $sid
        CreatedAt      = (Get-Date).ToString('o')
        LastUpdatedAt  = (Get-Date).ToString('o')
        Preflight      = $null
        Test01_Barrier = $null
        Test02_Service = $null
        Test03_Edge    = $null
        Test04_MultiPool = $null
        Test05_XrayCrash = $null
        Test06_WifiSwitch = $null
        Test07_SleepWake  = $null
        Test08_UiChecklist = $null
        Test09_RebootT10  = $null
        Test10_Uninstall  = $null
        Notes             = @()
    }
    Save-SessionFiles
}

function Save-SessionFiles {
    $script:Report.LastUpdatedAt = (Get-Date).ToString('o')
    $repPath = Join-Path $LogsDir ("snc-physical-report-$($script:State.SessionId).json")
    [IO.File]::WriteAllText($StateFile, ($script:State | ConvertTo-Json -Depth 8), $Utf8NoBom)
    [IO.File]::WriteAllText($repPath, ($script:Report | ConvertTo-Json -Depth 14), $Utf8NoBom)
}

function Write-Journal([string]$Message) {
    $clean = Sanitize-LogText $Message
    $ts = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    $line = "[$ts] $clean"
    Write-Host $line
    $logPath = Join-Path $LogsDir ("snc-physical-log-$($script:State.SessionId).txt")
    Add-Content -LiteralPath $logPath -Value $line -Encoding UTF8
}

function Add-SensitiveIP([string]$IP) {
    if ([string]::IsNullOrWhiteSpace($IP)) { return }
    $cur = @($script:State.SensitiveIPs)
    if ($cur -notcontains $IP) {
        $script:State.SensitiveIPs = @($cur + $IP)
    }
}

function Invoke-ProbeJson([string]$ExePath, [string[]]$ProbeArgs) {
    $raw = & $ExePath @ProbeArgs 2>&1
    $txt = ($raw | Out-String).Trim()
    try { return ($txt | ConvertFrom-Json -ErrorAction Stop) } catch {
        return [pscustomobject]@{ parse_error = (Sanitize-LogText $txt) }
    }
}

function Invoke-DirectAutoProbe([string]$ExePath, [string[]]$ProbeArgs, [string]$OutFile, [int]$WaitMs) {
    Remove-Item -LiteralPath $OutFile -Force -ErrorAction SilentlyContinue
    $errF = $OutFile + '.err.txt'
    $outF = $OutFile + '.out.txt'
    Remove-Item -LiteralPath $errF, $outF -Force -ErrorAction SilentlyContinue
    $allArgs = $ProbeArgs + @("--out-file=$OutFile")
    $p = Start-Process -FilePath $ExePath -ArgumentList $allArgs -PassThru -WindowStyle Hidden -RedirectStandardOutput $outF -RedirectStandardError $errF
    $null = $p.Handle
    $done = $p.WaitForExit($WaitMs)
    if (-not $done) {
        Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
    }
    $txt = Read-TextShared $OutFile
    if ($txt) {
        try { return ($txt | ConvertFrom-Json -ErrorAction Stop) } catch {}
    }
    $stdoutTxt = Read-TextShared $outF
    if ($stdoutTxt) {
        try { return ($stdoutTxt | ConvertFrom-Json -ErrorAction Stop) } catch {}
    }
    return [pscustomobject]@{
        _probe_missing = $true
        timed_out      = (-not $done)
        exit_code      = if ($done) { [int]$p.ExitCode } else { -1 }
        stderr_tail    = (Sanitize-LogText (Read-TextShared $errF))
    }
}

function Invoke-Ctl([string]$Cmd, [string]$PoolId = '') {
    $a = @('--mode=ctl', "--cmd=$Cmd")
    if ($PoolId) { $a += "--pool=$PoolId" }
    $raw = & $svcExe @a 2>&1
    $txt = ($raw | Out-String).Trim()
    try { return ($txt | ConvertFrom-Json -ErrorAction Stop) } catch {
        return [pscustomobject]@{ ok = $false; error = (Sanitize-LogText $txt) }
    }
}

function Wait-PoolUp([string]$PoolId = 'pool1', [int]$TimeoutSec = 25) {
    $dl = [Diagnostics.Stopwatch]::StartNew()
    while ($dl.Elapsed.TotalSeconds -lt $TimeoutSec) {
        $st = Invoke-Ctl -Cmd 'status'
        if ($st -and $st.ok -and $st.pools) {
            $p = $st.pools | Where-Object { $_.id -eq $PoolId } | Select-Object -First 1
            if ($p -and $p.up -and $p.xray_pid -gt 0) {
                return $st
            }
        }
        Start-Sleep -Milliseconds 350
    }
    return $null
}

function Verify-StagedReady {
    if (-not (Test-Path -LiteralPath $svcExe -PathType Leaf) -or -not (Test-Path -LiteralPath $policyPath -PathType Leaf) -or -not (Test-Path -LiteralPath $dpapi1Path -PathType Leaf)) {
        throw 'Сначала выполните пункт [0] (Preflight и настройка ключей).'
    }
}

function Get-PhysicalNicSnapshot {
    return @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Select-Object Name, InterfaceDescription, DriverDescription, DriverVersion, Status, LinkSpeed)
}

function Test-EdgeHttpOrHttps([string]$Url, [string]$ProfileDir) {
    New-Item -ItemType Directory -Force -Path $ProfileDir | Out-Null
    $outTxt = Join-Path $ProfileDir 'edge-out.txt'
    $errTxt = Join-Path $ProfileDir 'edge-err.txt'
    Remove-Item -LiteralPath $outTxt, $errTxt -Force -ErrorAction SilentlyContinue
    $stB = Get-NetAdapterStatistics -Name 'SNC-Pool1-TUN' -ErrorAction SilentlyContinue
    $p = Start-Process -FilePath $script:State.EdgePath -ArgumentList @(
        '--headless=new', '--disable-gpu', '--disable-background-networking', '--no-first-run',
        "`"--user-data-dir=$ProfileDir`"", '--dump-dom', $Url
    ) -PassThru -WindowStyle Hidden -RedirectStandardOutput $outTxt -RedirectStandardError $errTxt
    $null = $p.Handle
    $fin = $p.WaitForExit(25000)
    if (-not $fin) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
    Get-Process -Name 'msedge' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 300
    $stA = Get-NetAdapterStatistics -Name 'SNC-Pool1-TUN' -ErrorAction SilentlyContinue

    $stdout = Read-TextShared $outTxt
    $stderr = Read-TextShared $errTxt
    $extHash = ''
    $sawIPv4 = $false
    if ($stdout -match '\b((?:\d{1,3}\.){3}\d{1,3})\b') {
        $sawIPv4 = $true
        $extHash = Get-Sha256Hex $Matches[1]
    }
    $errShort = Sanitize-LogText $stderr.Trim()
    if ($errShort.Length -gt 400) { $errShort = $errShort.Substring(0, 400) }
    return [pscustomobject]@{
        Url             = $Url
        CompletedInTime = $fin
        ExitCode        = if ($fin) { [int]$p.ExitCode } else { -1 }
        SawHtmlTag      = ($stdout -match '<html|<body')
        SawExternalIPv4 = $sawIPv4
        ExternalIPHash  = $extHash
        TunTxDeltaBytes = if ($stB -and $stA) { [int64]($stA.SentBytes - $stB.SentBytes) } else { 0 }
        TunRxDeltaBytes = if ($stB -and $stA) { [int64]($stA.ReceivedBytes - $stB.ReceivedBytes) } else { 0 }
        ErrTail         = $errShort
    }
}

function Intake-VpnUriFromClipboard([string]$PromptTitle, [string]$OutDpapiPath) {
    Write-Host ""
    Write-Host $PromptTitle -ForegroundColor Cyan
    Write-Host "Скопируйте ссылку вида vless://..., trojan://... или ss://... в буфер обмена и нажмите ENTER."
    $null = Read-Host "ENTER для чтения из буфера"
    $raw = Get-Clipboard -Raw
    try { [System.Windows.Forms.Clipboard]::Clear() } catch {}
    try { Set-Clipboard -Value $null } catch {}
    if ([string]::IsNullOrWhiteSpace($raw)) { throw 'Буфер обмена пуст.' }
    $uriStr = $raw.Trim()
    $raw = $null
    $u = [Uri]$uriStr
    $port = if ($u.Port -gt 0) { [int]$u.Port } else { 443 }
    $ips = @()
    $parsedIp = $null
    if ([System.Net.IPAddress]::TryParse($u.Host, [ref]$parsedIp)) {
        if ($parsedIp.AddressFamily -eq 'InterNetwork') { $ips = @($parsedIp.IPAddressToString) }
    } else {
        $ips = @([System.Net.Dns]::GetHostAddresses($u.Host) | Where-Object { $_.AddressFamily -eq 'InterNetwork' } | ForEach-Object { $_.IPAddressToString } | Select-Object -Unique)
    }
    if ($ips.Count -eq 0) { throw ("Не удалось разрешить IPv4 адрес сервера: " + $u.Host) }
    foreach ($ip in $ips) { Add-SensitiveIP $ip }
    $sealOut = ($uriStr | & $svcExe --mode=seal-vless --out="$OutDpapiPath" 2>&1 | Out-String).Trim()
    $uriStr = $null
    if ($LASTEXITCODE -ne 0) { throw ("seal-vless завершился с ошибкой: " + (Sanitize-LogText $sealOut)) }
    Write-Journal ("Ключ запечатан в DPAPI: " + (Sanitize-LogText $sealOut))
    return [pscustomobject]@{ IPs = $ips; Port = $port }
}

function Run-Test0 {
    Write-Journal '=== [0] Preflight, проверка целостности и настройка ключей ==='
    $manifestOk = $true
    $hashDetails = @()
    if (Test-Path -LiteralPath $ManifestPath -PathType Leaf) {
        $lines = Get-Content -LiteralPath $ManifestPath -Encoding UTF8 | Where-Object { $_.Trim() -ne '' }
        foreach ($ln in $lines) {
            if ($ln -match '^([a-fA-F0-9]{64})\s+\*?(.+)$') {
                $expHash = $Matches[1].ToLowerInvariant()
                $relName = $Matches[2].Trim()
                $full = Join-Path $BinDir $relName
                $act = if (Test-Path -LiteralPath $full) { (Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash.ToLowerInvariant() } else { 'MISSING' }
                $ok = ($act -eq $expHash)
                if (-not $ok) { $manifestOk = $false }
                $hashDetails += [pscustomobject]@{ File = $relName; Match = $ok }
            }
        }
    } else {
        $manifestOk = $false
    }
    if (-not $manifestOk) { throw 'Проверка SHA-256 бинарников в bin\ не пройдена!' }

    New-Item -ItemType Directory -Force -Path $LabDir, (Join-Path $LabDir 'Pool1'), (Join-Path $LabDir 'Pool2M'), (Join-Path $LabDir 'Direct'), (Join-Path $LabDir 'Pool1Svc') | Out-Null
    foreach ($f in @('snc-service.exe','snc-ui.exe','snc-env-guard.dll','snc-env-guard-x64.dll','snc-env-guard-x86.dll','snc-inject-x64.exe','snc-inject-x86.exe','xray.exe','wintun.dll')) {
        Copy-Item -LiteralPath (Join-Path $BinDir $f) -Destination (Join-Path $LabDir $f) -Force
    }
    Copy-Item -LiteralPath (Join-Path $BinDir 'snc-probe.exe')     -Destination $p1ProbeExe -Force
    Copy-Item -LiteralPath (Join-Path $BinDir 'snc-probe-x86.exe') -Destination $p1ProbeX86 -Force
    Copy-Item -LiteralPath (Join-Path $BinDir 'snc-probe.exe')     -Destination $pmProbeExe -Force
    Copy-Item -LiteralPath (Join-Path $BinDir 'snc-probe.exe')     -Destination $p2ProbeExe -Force
    $null = & icacls.exe $LabDir /grant '*S-1-5-19:(OI)(CI)RX' '*S-1-15-2-1:(OI)(CI)RX' '*S-1-15-2-2:(OI)(CI)RX' 2>&1

    $os = Get-CimInstance Win32_OperatingSystem
    $dg = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard -ErrorAction SilentlyContinue
    $hvci = if ($dg) { (@($dg.SecurityServicesRunning) -contains 2) } else { $null }
    $edge = @(
        'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe',
        'C:\Program Files\Microsoft\Edge\Application\msedge.exe'
    ) | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
    $script:State.HasEdge = [bool]$edge
    $script:State.EdgePath = [string]$edge

    # Baseline direct probe (hash only, never raw external IP)
    Write-Journal 'Снимаем базовый DIRECT external_ip_hash...'
    $baseProbe = Invoke-ProbeJson $p2ProbeExe @('--host', 'api.ipify.org', '--port', '80', '--retry-seconds=0')
    $baseHash = if ($baseProbe -and $baseProbe.external_ip_hash) { [string]$baseProbe.external_ip_hash } else { '' }

    $ep1 = Intake-VpnUriFromClipboard -PromptTitle 'Шаг 1: Основной VPN-ключ для Пула 1 (SNC-Pool1-TUN)' -OutDpapiPath $dpapi1Path
    $script:State.Vpn1ServerIPs = $ep1.IPs
    $script:State.Vpn1Port      = $ep1.Port

    Write-Host ""
    $ans2 = Read-Host "Есть ли второй VPN-ключ для отдельного Теста 4 (мульти-пул)? [y/N]"
    $ep2 = $ep1
    $dpapiForPool2 = ''
    $script:State.Pool2Configured = $false
    if ($ans2 -match '^[yYdDдД]') {
        $ep2 = Intake-VpnUriFromClipboard -PromptTitle 'Шаг 2: Второй VPN-ключ для Пула 2 (SNC-Pool2-TUN)' -OutDpapiPath $dpapi2Path
        $dpapiForPool2 = $dpapi2Path
        $script:State.Pool2Configured = $true
    }
    $script:State.Vpn2ServerIPs = $ep2.IPs
    $script:State.Vpn2Port      = $ep2.Port

    $p1Apps = @($p1ProbeExe, $p1ProbeX86)
    if ($edge) { $p1Apps += [string]$edge }

    $polObj = [ordered]@{
        tun = [ordered]@{ name = 'SNC-Pool1-TUN'; address_cidr = '10.240.0.2/24'; gateway_ip = '10.240.0.1'; dns_servers = @('1.1.1.1','8.8.8.8'); mtu = 1500; metric = 500 }
        pool1_apps = $p1Apps
        pool1_services = @()
        pool2_explicit_apps = @($p2ProbeExe)
        xray_exe_path = (Join-Path $LabDir 'xray.exe')
        vpn_server_ips = @($ep1.IPs)
        vpn_server_port = $ep1.Port
        block_ipv6_for_pool1 = $true
    }
    [IO.File]::WriteAllText($policyPath, ($polObj | ConvertTo-Json -Depth 6), $Utf8NoBom)

    $extraPool2 = [ordered]@{
        id = 'pool2'
        tun = [ordered]@{ name = 'SNC-Pool2-TUN'; address_cidr = '10.240.1.2/24'; gateway_ip = '10.240.1.1'; dns_servers = @('1.1.1.1','8.8.8.8'); mtu = 1500; metric = 510 }
        apps = @($pmProbeExe)
        vpn_server_ips = @($ep2.IPs)
        vpn_server_port = $ep2.Port
    }
    if ($dpapiForPool2) { $extraPool2['vless_dpapi_file'] = $dpapiForPool2 }
    $multiObj = [ordered]@{
        tun = $polObj.tun
        pool1_apps = @($p1ProbeExe)
        pool1_services = @()
        pool2_explicit_apps = @($p2ProbeExe)
        extra_pools = @($extraPool2)
        xray_exe_path = (Join-Path $LabDir 'xray.exe')
        vpn_server_ips = @($ep1.IPs)
        vpn_server_port = $ep1.Port
        block_ipv6_for_pool1 = $true
    }
    [IO.File]::WriteAllText($multiPolPath, ($multiObj | ConvertTo-Json -Depth 6), $Utf8NoBom)

    $val1 = (& $svcExe --mode=validate-config --policy="$policyPath" --vless-dpapi-file="$dpapi1Path" 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -ne 0) { throw ("validate-config policy.json ошибка: " + (Sanitize-LogText $val1)) }
    $val2 = (& $svcExe --mode=validate-config --policy="$multiPolPath" --vless-dpapi-file="$dpapi1Path" 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -ne 0) { throw ("validate-config multi ошибка: " + (Sanitize-LogText $val2)) }

    $svcs = @('BFE','MpsSvc','WinDefend') | ForEach-Object {
        $s = Get-Service -Name $_ -ErrorAction SilentlyContinue
        [pscustomobject]@{ Name = $_; Status = if ($s) { [string]$s.Status } else { 'Missing' } }
    }

    $script:Report.Preflight = [pscustomobject]@{
        Timestamp             = (Get-Date).ToString('o')
        OSCaption             = $os.Caption
        OSVersion             = $os.Version
        OSBuild               = $os.BuildNumber
        HVCIRunning           = $hvci
        SecurityServices      = $svcs
        PhysicalAdapters      = (Get-PhysicalNicSnapshot)
        ManifestVerified      = $manifestOk
        VerifiedFiles         = $hashDetails
        EdgeFound             = $script:State.HasEdge
        DirectBaselineOk      = [bool]($baseProbe -and $baseProbe.http_ok)
        DirectBaselineIpHash  = $baseHash
        DualKeyConfigured     = $script:State.Pool2Configured
        ConfigValidateSingle  = (Sanitize-LogText $val1)
        ConfigValidateMulti   = (Sanitize-LogText $val2)
    }
    Save-SessionFiles
    Write-Journal "Preflight завершён успешно. OS=$($os.BuildNumber), HVCI=$hvci, Edge=$($script:State.HasEdge)."
}

function Run-Test1 {
    Verify-StagedReady
    Write-Journal '=== [1] Статический WFP-барьер до туннеля (Fail-Closed) ==='
    $exSvc = Get-Service -Name 'SNCNetworkController' -ErrorAction SilentlyContinue
    if ($exSvc -and $exSvc.Status -eq 'Running') { Stop-Service -Name 'SNCNetworkController' -Force }

    $appOut = (& $svcExe --mode=apply-barrier --policy="$policyPath" 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -ne 0) { throw ("apply-barrier ошибка: " + (Sanitize-LogText $appOut)) }
    $barrier = $appOut | ConvertFrom-Json
    $p1 = Invoke-ProbeJson $p1ProbeExe @('--host','api.ipify.org','--port','80','--retry-seconds=0')
    $p1x86 = Invoke-ProbeJson $p1ProbeX86 @('--host','api.ipify.org','--port','80','--retry-seconds=0')
    $p2 = Invoke-ProbeJson $p2ProbeExe @('--host','api.ipify.org','--port','80','--retry-seconds=0')

    $passed = [bool]($barrier.provider_present -and $barrier.boottime_filters -gt 0 -and $barrier.persistent_filters -gt 0 -and (-not $p1.http_ok) -and (-not $p1x86.http_ok) -and $p2.http_ok)
    $script:Report.Test01_Barrier = [pscustomobject]@{
        Passed         = $passed
        StaticBarrier  = $barrier
        Pool1X64Pre    = $p1
        Pool1X86Pre    = $p1x86
        Pool2DirectPre = $p2
    }
    Save-SessionFiles
    Write-Journal "Тест 1 завершён: Passed=$passed (boot=$($barrier.boottime_filters), persistent=$($barrier.persistent_filters))."
}

function Ensure-SinglePoolServiceRunning {
    $svc = Get-Service -Name 'SNCNetworkController' -ErrorAction SilentlyContinue
    if (-not $svc) {
        $out = (& $svcExe --mode=install --policy="$policyPath" --vless-dpapi-file="$dpapi1Path" 2>&1 | Out-String).Trim()
        if ($LASTEXITCODE -ne 0) { throw ("install службы ошибка: " + (Sanitize-LogText $out)) }
    }
    $svc = Get-Service -Name 'SNCNetworkController' -ErrorAction Stop
    if ($svc.Status -ne 'Running') {
        Start-Service -Name 'SNCNetworkController' -ErrorAction Stop
    }
    $ctl = Wait-PoolUp -PoolId 'pool1' -TimeoutSec 25
    if (-not $ctl) { throw 'Таймаут ожидания SNC-Pool1-TUN в службе SNCNetworkController.' }
    return $ctl
}

function Run-Test2 {
    Verify-StagedReady
    Write-Journal '=== [2] Служба SNCNetworkController, изоляция Пула 1 (x64/x86/child/WSASendMsg) и Пула 2 ==='
    $ctl = Ensure-SinglePoolServiceRunning
    $xPid = [int]$ctl.pools[0].xray_pid

    $stB = Get-NetAdapterStatistics -Name 'SNC-Pool1-TUN' -ErrorAction Stop
    $p1X64 = Invoke-DirectAutoProbe $p1ProbeExe @('--host','api.ipify.org','--port','80','--retry-seconds=15','--expect-pool=pool1',"--forbidden-pid=$xPid") (Join-Path $LabDir 't2-p1-64.json') 35000
    $stA = Get-NetAdapterStatistics -Name 'SNC-Pool1-TUN' -ErrorAction Stop
    $p1X86 = Invoke-DirectAutoProbe $p1ProbeX86 @('--host','api.ipify.org','--port','80','--retry-seconds=15','--expect-pool=pool1',"--forbidden-pid=$xPid") (Join-Path $LabDir 't2-p1-86.json') 35000
    $cross = Invoke-DirectAutoProbe $p1ProbeExe @('--host','api.ipify.org','--port','80','--retry-seconds=15','--expect-pool=pool1','--spawn-child',"--spawn-child-exe=$p1ProbeX86","--forbidden-pid=$xPid") (Join-Path $LabDir 't2-cross.json') 40000
    $heavy = Invoke-DirectAutoProbe $p1ProbeExe @('--host','api.ipify.org','--port','80','--retry-seconds=15','--expect-pool=pool1','--test-getaddrinfoex','--test-wsasendmsg',"--forbidden-pid=$xPid") (Join-Path $LabDir 't2-heavy.json') 40000
    $p2    = Invoke-DirectAutoProbe $p2ProbeExe @('--host','api.ipify.org','--port','80','--retry-seconds=15','--expect-pool=pool2','--test-tun-bind',"--forbidden-pid=$xPid") (Join-Path $LabDir 't2-p2.json') 45000

    $differs = [bool]($p1X64 -and $p2 -and $p1X64.external_ip_hash -and $p2.external_ip_hash -and ($p1X64.external_ip_hash -ne $p2.external_ip_hash))
    $passed = [bool](
        $p1X64 -and $p1X64.http_ok -and ($p1X64.local_ip -eq '10.240.0.2') -and (-not $p1X64.saw_ethernet) -and
        $p1X86 -and $p1X86.http_ok -and ($p1X86.local_ip -eq '10.240.0.2') -and
        $cross -and $cross.child_report -and $cross.child_report.http_ok -and ($cross.child_report.local_ip -eq '10.240.0.2') -and
        $heavy -and $heavy.getaddrinfoex_ok -and $heavy.wsasendmsg_ok -and ($heavy.wsasendmsg_local_ip -eq '10.240.0.2') -and
        $p2 -and $p2.http_ok -and (-not $p2.bind_tun_attempt_ok) -and (-not $p2.saw_tun_adapter) -and (-not $p2.saw_forbidden_pid)
    )
    $script:Report.Test02_Service = [pscustomobject]@{
        Passed                  = $passed
        ExitIPDiffersFromDirect = $differs
        ControllerStatus        = $ctl
        Pool1X64                = $p1X64
        Pool1X86                = $p1X86
        CrossArchX64ToX86       = $cross
        HeavyWinsock            = $heavy
        Pool2Direct             = $p2
        TunTxDeltaBytes         = [int64]($stA.SentBytes - $stB.SentBytes)
        TunRxDeltaBytes         = [int64]($stA.ReceivedBytes - $stB.ReceivedBytes)
    }
    Save-SessionFiles
    Write-Journal "Тест 2 завершён: Passed=$passed, ExitIPDiffersFromDirect=$differs."
}

function Run-Test3 {
    Verify-StagedReady
    Write-Journal '=== [3] Реальный Microsoft Edge (штатная песочница HTTP + HTTPS + автоподхват) ==='
    if (-not $script:State.HasEdge) {
        $script:Report.Test03_Edge = [pscustomobject]@{ EdgeFound = $false; Passed = $false }
        Save-SessionFiles
        Write-Journal 'Microsoft Edge не обнаружен; Тест 3 пропущен.'
        return
    }
    $null = Ensure-SinglePoolServiceRunning
    $eHttp  = Test-EdgeHttpOrHttps 'http://api.ipify.org/'  (Join-Path $LabDir 'EdgeHttp')
    $eHttps = Test-EdgeHttpOrHttps 'https://api.ipify.org/' (Join-Path $LabDir 'EdgeHttps')

    $svcLogTail = Sanitize-LogText (Read-TextShared (Join-Path $LabDir 'snc-service.log'))
    if ($svcLogTail.Length -gt 1800) { $svcLogTail = $svcLogTail.Substring($svcLogTail.Length - 1800) }
    $passed = [bool]($eHttp.ExitCode -eq 0 -and $eHttp.SawExternalIPv4 -and $eHttps.ExitCode -eq 0 -and $eHttps.SawExternalIPv4)

    $script:Report.Test03_Edge = [pscustomobject]@{
        Passed         = $passed
        EdgeFound      = $true
        EdgeHttp       = $eHttp
        EdgeHttps      = $eHttps
        ServiceLogTail = $svcLogTail
    }
    Save-SessionFiles
    Write-Journal "Тест 3 завершён: Passed=$passed (HTTP Exit=$($eHttp.ExitCode) IP=$($eHttp.SawExternalIPv4), HTTPS Exit=$($eHttps.ExitCode) IP=$($eHttps.SawExternalIPv4))."
}

function Run-Test4 {
    Verify-StagedReady
    Write-Journal '=== [4] Многопуловость D28 (2 одновременных TUN + Direct + Named Pipe IPC) ==='
    $exSvc = Get-Service -Name 'SNCNetworkController' -ErrorAction SilentlyContinue
    $wasRunning = ($exSvc -and $exSvc.Status -eq 'Running')
    if ($wasRunning) {
        Stop-Service -Name 'SNCNetworkController' -Force -ErrorAction Stop
        Start-Sleep -Seconds 1
    }
    Get-Process -Name 'xray' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue

    $mpLog = Join-Path $LabDir 'mp-ctrl.log'
    $mpErr = Join-Path $LabDir 'mp-ctrl.err.log'
    $pCtrl = Start-Process -FilePath $svcExe -ArgumentList @('--mode=run-foreground',"--policy=$multiPolPath","--vless-dpapi-file=$dpapi1Path") -PassThru -WindowStyle Hidden -RedirectStandardOutput $mpLog -RedirectStandardError $mpErr
    try {
        $m1 = $null
        $dl = [Diagnostics.Stopwatch]::StartNew()
        while ($dl.Elapsed.TotalSeconds -lt 35) {
            if ($pCtrl.HasExited) { throw ('run-foreground вышел досрочно: ' + (Sanitize-LogText (Read-TextShared $mpErr))) }
            $st = Invoke-Ctl 'status'
            if ($st -and $st.ok -and $st.pools -and $st.pools.Count -ge 2) {
                $a = $st.pools | Where-Object { $_.id -eq 'pool1' } | Select-Object -First 1
                $b = $st.pools | Where-Object { $_.id -eq 'pool2' } | Select-Object -First 1
                if ($a -and $b -and $a.up -and $b.up -and $a.xray_pid -ne $b.xray_pid) { $m1 = $st; break }
            }
            Start-Sleep -Milliseconds 350
        }
        if (-not $m1) { throw 'Таймаут поднятия 2 одновременных TUN в Тесте 4.' }

        $xp1 = [int](($m1.pools | Where-Object { $_.id -eq 'pool1' }).xray_pid)
        $xp2 = [int](($m1.pools | Where-Object { $_.id -eq 'pool2' }).xray_pid)

        $m2A = Invoke-DirectAutoProbe $p1ProbeExe @('--host','api.ipify.org','--port','80','--retry-seconds=12','--expect-pool=pool1','--test-tun-bind','--tun-ip=10.240.1.2',"--forbidden-pid=$xp1") (Join-Path $LabDir 'm2a.json') 40000
        $m2B = Invoke-DirectAutoProbe $pmProbeExe @('--host','api.ipify.org','--port','80','--retry-seconds=12','--expect-pool=pool1','--test-tun-bind','--tun-ip=10.240.0.2',"--forbidden-pid=$xp2") (Join-Path $LabDir 'm2b.json') 40000
        $m2D = Invoke-DirectAutoProbe $p2ProbeExe @('--host','api.ipify.org','--port','80','--retry-seconds=12','--expect-pool=pool2','--test-tun-bind','--tun-ip=10.240.0.2',"--forbidden-pid=$xp1") (Join-Path $LabDir 'm2d.json') 45000

        $stopResp = Invoke-Ctl 'stop-pool' 'pool2'
        $bStopped = Invoke-ProbeJson $pmProbeExe @('--host','api.ipify.org','--port','80','--retry-seconds=0')
        $aStopped = Invoke-DirectAutoProbe $p1ProbeExe @('--host','api.ipify.org','--port','80','--retry-seconds=10','--expect-pool=pool1') (Join-Path $LabDir 'm4a.json') 35000
        $startResp = Invoke-Ctl 'start-pool' 'pool2'
        $bResumed  = Invoke-DirectAutoProbe $pmProbeExe @('--host','api.ipify.org','--port','80','--retry-seconds=12','--expect-pool=pool1') (Join-Path $LabDir 'm4b.json') 40000

        $passed = [bool](
            $m2A.http_ok -and ($m2A.local_ip -eq '10.240.0.2') -and (-not $m2A.bind_tun_attempt_ok) -and
            $m2B.http_ok -and ($m2B.local_ip -eq '10.240.1.2') -and (-not $m2B.bind_tun_attempt_ok) -and
            $m2D.http_ok -and (-not $m2D.saw_tun_adapter) -and (-not $m2D.bind_tun_attempt_ok) -and
            (-not $bStopped.http_ok) -and $aStopped.http_ok -and $bResumed.http_ok -and ($bResumed.local_ip -eq '10.240.1.2')
        )
        $script:Report.Test04_MultiPool = [pscustomobject]@{
            Passed            = $passed
            M1_DualStatus     = $m1
            M2_Pool1          = $m2A
            M2_Pool2          = $m2B
            M2_Direct         = $m2D
            M4_AfterStop      = $stopResp
            M4_Pool2Stopped   = $bStopped
            M4_Pool1Working   = $aStopped
            M4_AfterStart     = $startResp
            M4_Pool2Resumed   = $bResumed
        }
        Save-SessionFiles
        Write-Journal "Тест 4 завершён: Passed=$passed."
    } finally {
        if ($pCtrl -and -not $pCtrl.HasExited) { Stop-Process -Id $pCtrl.Id -Force -ErrorAction SilentlyContinue }
        Get-Process -Name 'xray' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        if ($wasRunning) {
            $null = & $svcExe --mode=apply-barrier --policy="$policyPath" 2>&1
            Start-Service -Name 'SNCNetworkController' -ErrorAction SilentlyContinue
            $null = Wait-PoolUp -PoolId 'pool1' -TimeoutSec 20
        }
    }
}

function Run-Test5 {
    Verify-StagedReady
    Write-Journal '=== [5] Аварийное падение xray.exe и авто-перезапуск ==='
    $ctl = Ensure-SinglePoolServiceRunning
    $pidBefore = [int]$ctl.pools[0].xray_pid
    Stop-Process -Id $pidBefore -Force -ErrorAction Stop

    $sawRevoke = $false
    $pidAfter = 0
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.Elapsed.TotalSeconds -lt 25) {
        $vb = ((& $svcExe --mode=verify-barrier 2>&1 | Out-String).Trim()) | ConvertFrom-Json -ErrorAction SilentlyContinue
        if ($vb -and $vb.tunnel_filters -eq 0) { $sawRevoke = $true }
        $st = Invoke-Ctl 'status'
        if ($st -and $st.ok -and $st.pools -and $st.pools[0].up -and [int]$st.pools[0].xray_pid -ne $pidBefore) {
            $pidAfter = [int]$st.pools[0].xray_pid
            break
        }
        Start-Sleep -Milliseconds 250
    }
    $p1 = Invoke-DirectAutoProbe $p1ProbeExe @('--host','api.ipify.org','--port','80','--retry-seconds=12','--expect-pool=pool1',"--forbidden-pid=$pidAfter") (Join-Path $LabDir 't5-p1.json') 35000
    $p2 = Invoke-DirectAutoProbe $p2ProbeExe @('--host','api.ipify.org','--port','80','--retry-seconds=12','--expect-pool=pool2','--test-tun-bind',"--forbidden-pid=$pidAfter") (Join-Path $LabDir 't5-p2.json') 40000

    $passed = [bool]($pidAfter -gt 0 -and $pidAfter -ne $pidBefore -and $p1.http_ok -and ($p1.local_ip -eq '10.240.0.2') -and $p2.http_ok -and (-not $p2.bind_tun_attempt_ok))
    $script:Report.Test05_XrayCrash = [pscustomobject]@{
        Passed             = $passed
        XrayPidBefore      = $pidBefore
        XrayPidAfter       = $pidAfter
        SawTransientRevoke = $sawRevoke
        Pool1After         = $p1
        Pool2After         = $p2
    }
    Save-SessionFiles
    Write-Journal "Тест 5 завершён: Passed=$passed ($pidBefore -> $pidAfter, TransientRevoke=$sawRevoke)."
}

function Run-Test6 {
    Verify-StagedReady
    Write-Journal '=== [6] Интерактивный тест: обрыв и смена физического Wi-Fi / сети ==='
    $null = Ensure-SinglePoolServiceRunning
    $nicBefore = Get-PhysicalNicSnapshot

    Write-Host ""
    Write-Host "ШАГ 6.1: Отключите Wi-Fi или выньте сетевой кабель на этом тестовом ПК." -ForegroundColor Yellow
    $null = Read-Host "После отключения сети нажмите ENTER"
    $duringOutage = Invoke-DirectAutoProbe $p1ProbeExe @('--host','api.ipify.org','--port','80','--retry-seconds=0') (Join-Path $LabDir 't6-outage.json') 15000

    Write-Host ""
    Write-Host "ШАГ 6.2: Подключитесь к ДРУГОЙ сети Wi-Fi (или восстановите кабель/Wi-Fi)." -ForegroundColor Yellow
    $null = Read-Host "Когда Windows покажет наличие интернета, нажмите ENTER"
    $null = Wait-PoolUp -PoolId 'pool1' -TimeoutSec 25
    $nicAfter = Get-PhysicalNicSnapshot

    $stB = Get-NetAdapterStatistics -Name 'SNC-Pool1-TUN' -ErrorAction SilentlyContinue
    $p1Rec = Invoke-DirectAutoProbe $p1ProbeExe @('--host','api.ipify.org','--port','80','--retry-seconds=15','--expect-pool=pool1') (Join-Path $LabDir 't6-p1.json') 40000
    $stA = Get-NetAdapterStatistics -Name 'SNC-Pool1-TUN' -ErrorAction SilentlyContinue
    $p2Rec = Invoke-DirectAutoProbe $p2ProbeExe @('--host','api.ipify.org','--port','80','--retry-seconds=15','--expect-pool=pool2','--test-tun-bind') (Join-Path $LabDir 't6-p2.json') 40000

    $passed = [bool]((-not $duringOutage.http_ok) -and $p1Rec.http_ok -and ($p1Rec.local_ip -eq '10.240.0.2') -and $p2Rec.http_ok -and (-not $p2Rec.bind_tun_attempt_ok))
    $script:Report.Test06_WifiSwitch = [pscustomobject]@{
        Passed          = $passed
        NicBefore       = $nicBefore
        DuringOutage    = $duringOutage
        NicAfter        = $nicAfter
        RecoveredPool1  = $p1Rec
        RecoveredPool2  = $p2Rec
        TunTxDeltaBytes = if ($stB -and $stA) { [int64]($stA.SentBytes - $stB.SentBytes) } else { 0 }
        TunRxDeltaBytes = if ($stB -and $stA) { [int64]($stA.ReceivedBytes - $stB.ReceivedBytes) } else { 0 }
    }
    Save-SessionFiles
    Write-Journal "Тест 6 завершён: Passed=$passed."
}

function Run-Test7 {
    Verify-StagedReady
    Write-Journal '=== [7] Интерактивный тест: сон / гибернация Windows и пробуждение ==='
    $null = Ensure-SinglePoolServiceRunning
    $tStart = Get-Date
    Write-Host ""
    Write-Host "Переведите тестовый ПК в Сон или Гибернацию (Пуск -> Завершение работы -> Сон/Гибернация), подождите ~10 сек и разбудите его." -ForegroundColor Yellow
    $null = Read-Host "После пробуждения Windows нажмите ENTER"
    $elapsedSec = [math]::Round(((Get-Date) - $tStart).TotalSeconds, 1)

    $ctl = Wait-PoolUp -PoolId 'pool1' -TimeoutSec 25
    $vb  = ((& $svcExe --mode=verify-barrier 2>&1 | Out-String).Trim()) | ConvertFrom-Json -ErrorAction SilentlyContinue
    $p1  = Invoke-DirectAutoProbe $p1ProbeExe @('--host','api.ipify.org','--port','80','--retry-seconds=15','--expect-pool=pool1') (Join-Path $LabDir 't7-p1.json') 40000
    $p2  = Invoke-DirectAutoProbe $p2ProbeExe @('--host','api.ipify.org','--port','80','--retry-seconds=15','--expect-pool=pool2','--test-tun-bind') (Join-Path $LabDir 't7-p2.json') 40000
    $edgeRes = $null
    if ($script:State.HasEdge) {
        $edgeRes = Test-EdgeHttpOrHttps 'https://api.ipify.org/' (Join-Path $LabDir 'EdgeWake')
    }

    $passed = [bool]($ctl -and $p1.http_ok -and ($p1.local_ip -eq '10.240.0.2') -and $p2.http_ok -and (-not $p2.bind_tun_attempt_ok))
    $script:Report.Test07_SleepWake = [pscustomobject]@{
        Passed            = $passed
        WallSecondsSlept  = $elapsedSec
        ControllerStatus  = $ctl
        BarriersAfterWake = $vb
        Pool1AfterWake    = $p1
        Pool2AfterWake    = $p2
        EdgeHttpsAfterWake = $edgeRes
    }
    Save-SessionFiles
    Write-Journal "Тест 7 завершён: Passed=$passed (длительность паузы ${elapsedSec} с)."
}

function Run-Test8 {
    Verify-StagedReady
    Write-Journal '=== [8] Интерактивный тест: визуальная проверка GUI и трея snc-ui.exe ==='
    $null = Ensure-SinglePoolServiceRunning
    $uiProc = Start-Process -FilePath $uiExe -ArgumentList @("--policy=$policyPath","--service-exe=$svcExe") -PassThru
    Write-Host ""
    Write-Host "Открыто окно snc-ui.exe. Проверьте по пунктам и закройте окно (или сверните в трей):" -ForegroundColor Cyan
    $c1 = (Read-Host "1) Отображаются ли статусы WFP (BOOTTIME/PERSISTENT/TUNNEL) и pool1 UP? [y/n]") -match '^[yYdDдД]'
    $c2 = (Read-Host "2) Работают ли кнопки 'Стоп пула' / 'Старт пула'? [y/n]") -match '^[yYdDдД]'
    $c3 = (Read-Host "3) Сворачивается ли окно в системный трей и восстанавливается двойным кликом? [y/n]") -match '^[yYdDдД]'
    $c4 = (Read-Host "4) Читается ли интерфейс без наложения шрифтов/артефактов? [y/n]") -match '^[yYdDдД]'
    $note = Read-Host "Комментарий (Enter если без замечаний)"
    if ($uiProc -and -not $uiProc.HasExited) { Stop-Process -Id $uiProc.Id -Force -ErrorAction SilentlyContinue }

    $passed = ($c1 -and $c2 -and $c3 -and $c4)
    $script:Report.Test08_UiChecklist = [pscustomobject]@{
        Passed           = $passed
        StatusVisible    = $c1
        PoolButtonsWork  = $c2
        TrayMinimizeWork = $c3
        LayoutReadable   = $c4
        UserNote         = (Sanitize-LogText $note)
    }
    Save-SessionFiles
    Write-Journal "Тест 8 завершён: Passed=$passed."
}

function Run-Test9 {
    Verify-StagedReady
    Write-Journal '=== [9] Перезагрузка Windows и автозапуск службы до входа пользователя (T10) ==='
    $curBoot = [string](Get-CimInstance Win32_OperatingSystem).LastBootUpTime
    if (-not $script:State.PreRebootBootTime) {
        $null = Ensure-SinglePoolServiceRunning
        $script:State.PreRebootBootTime = $curBoot
        Save-SessionFiles
        Write-Journal "Зафиксировано время загрузки ДО перезагрузки: $curBoot"
        Write-Host ""
        Write-Host "ШАГ 9.1: Сейчас перезагрузите Windows (Пуск -> Перезагрузка)." -ForegroundColor Yellow
        Write-Host "После перезагрузки снова откройте RUN_TEST_STAND.cmd и выберите пункт [9]!" -ForegroundColor Yellow
        return
    }

    if ($curBoot -eq $script:State.PreRebootBootTime) {
        Write-Journal 'Предупреждение: LastBootUpTime не изменилось — перезагрузка ещё не выполнялась!'
        return
    }

    Write-Journal "Обнаружена перезагрузка ($($script:State.PreRebootBootTime) -> $curBoot). Проверяем автозапуск..."
    $svc = Get-Service -Name 'SNCNetworkController' -ErrorAction SilentlyContinue
    $ctl = Wait-PoolUp -PoolId 'pool1' -TimeoutSec 25
    $vb  = ((& $svcExe --mode=verify-barrier 2>&1 | Out-String).Trim()) | ConvertFrom-Json -ErrorAction SilentlyContinue
    $p1  = Invoke-DirectAutoProbe $p1ProbeExe @('--host','api.ipify.org','--port','80','--retry-seconds=15','--expect-pool=pool1') (Join-Path $LabDir 't9-p1.json') 40000
    $p2  = Invoke-DirectAutoProbe $p2ProbeExe @('--host','api.ipify.org','--port','80','--retry-seconds=15','--expect-pool=pool2','--test-tun-bind') (Join-Path $LabDir 't9-p2.json') 40000

    $passed = [bool]($svc -and ($svc.Status -eq 'Running') -and $ctl -and $vb.boottime_filters -gt 0 -and $vb.persistent_filters -gt 0 -and $p1.http_ok -and ($p1.local_ip -eq '10.240.0.2') -and $p2.http_ok -and (-not $p2.bind_tun_attempt_ok))
    $script:Report.Test09_RebootT10 = [pscustomobject]@{
        Passed               = $passed
        PreRebootBootTime    = $script:State.PreRebootBootTime
        PostRebootBootTime   = $curBoot
        ServiceAutoStarted   = ($svc -and $svc.Status -eq 'Running')
        ControllerStatus     = $ctl
        BarriersAfterReboot  = $vb
        Pool1AfterReboot     = $p1
        Pool2AfterReboot     = $p2
    }
    $script:State.PreRebootBootTime = ''
    Save-SessionFiles
    Write-Journal "Тест 9 (T10 после перезагрузки) завершён: Passed=$passed."
}

function Run-Test10 {
    Write-Journal '=== [10] Чистое удаление службы и снятие только SNC WFP-барьеров (D09) ==='
    $srcSvc = if (Test-Path -LiteralPath $svcExe) { $svcExe } else { Join-Path $BinDir 'snc-service.exe' }
    $uOut = (& $srcSvc --mode=uninstall --remove-barrier 2>&1 | Out-String).Trim()
    $uExit = $LASTEXITCODE
    $svcAfter = Get-Service -Name 'SNCNetworkController' -ErrorAction SilentlyContinue
    $vbAfter  = ((& $srcSvc --mode=verify-barrier 2>&1 | Out-String).Trim()) | ConvertFrom-Json -ErrorAction SilentlyContinue
    $mps = Get-Service -Name 'MpsSvc' -ErrorAction SilentlyContinue
    $directAfter = if (Test-Path -LiteralPath $p1ProbeExe) {
        Invoke-ProbeJson $p1ProbeExe @('--host','api.ipify.org','--port','80','--retry-seconds=0')
    } else {
        Invoke-ProbeJson (Join-Path $BinDir 'snc-probe.exe') @('--host','api.ipify.org','--port','80','--retry-seconds=0')
    }
    if (Test-Path -LiteralPath $LabDir) {
        Start-Sleep -Milliseconds 300
        Remove-Item -LiteralPath $LabDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    $passed = [bool]($uExit -eq 0 -and ($null -eq $svcAfter) -and $vbAfter -and ($vbAfter.total_snc_filters -eq 0) -and (-not $vbAfter.provider_present) -and $mps -and ($mps.Status -eq 'Running') -and $directAfter.http_ok)
    $script:Report.Test10_Uninstall = [pscustomobject]@{
        Passed                  = $passed
        UninstallExitCode       = $uExit
        UninstallOutput         = (Sanitize-LogText $uOut)
        ServiceAbsentAfter      = ($null -eq $svcAfter)
        BarriersAfter           = $vbAfter
        MpsSvcStatus            = if ($mps) { [string]$mps.Status } else { 'Missing' }
        UnshieldedDirectAfter   = $directAfter
    }
    Save-SessionFiles
    Write-Journal "Тест 10 завершён: Passed=$passed (WFP фильтры=$($vbAfter.total_snc_filters), MpsSvc=$($script:Report.Test10_Uninstall.MpsSvcStatus))."
}

function Export-ReportZip {
    Save-SessionFiles
    $repJson = Join-Path $LogsDir ("snc-physical-report-$($script:State.SessionId).json")
    $logTxt  = Join-Path $LogsDir ("snc-physical-log-$($script:State.SessionId).txt")
    $zipPath = Join-Path $LogsDir ("SNC-Physical-Report-$($script:State.SessionId).zip")
    $toZip = @($repJson)
    if (Test-Path -LiteralPath $logTxt) { $toZip += $logTxt }
    Compress-Archive -Path $toZip -DestinationPath $zipPath -Force
    Write-Journal "Журнал упакован для передачи агенту: $zipPath"
    Write-Host "Передайте агенту файл: $zipPath (секретов и ключей внутри нет)." -ForegroundColor Green
}

Initialize-OrLoadSession

while ($true) {
    Write-Host ""
    Write-Host "================ SNC Physical-PC Test Stand (Session: $($script:State.SessionId)) ================" -ForegroundColor Cyan
    if ($script:State.PreRebootBootTime) {
        Write-Host " [!] ОБНАРУЖЕНА НЕЗАВЕРШЁННАЯ ПРОВЕРКА ПЕРЕЗАГРУЗКИ (Тест 9) — выберите [9] для завершения!" -ForegroundColor Yellow
    }
    Write-Host "  [0] Preflight + запечатывание VPN-ключей (обязательно первым)"
    Write-Host "  [1] Тест 1  — Статический WFP-барьер до туннеля (Fail-Closed)"
    Write-Host "  [2] Тест 2  — Служба, Пул 1 (x64/x86/child/WSASendMsg) и Пул 2 (DIRECT)"
    Write-Host "  [3] Тест 3  — Реальный Microsoft Edge (песочница HTTP + HTTPS + автоподхват)"
    Write-Host "  [4] Тест 4  — Многопуловость D28 (2 TUN + Direct + Named Pipe stop/start)"
    Write-Host "  [5] Тест 5  — Аварийное падение xray.exe и авто-перезапуск"
    Write-Host "  [6] Тест 6  — (Интерактивный) Обрыв и смена физического Wi-Fi / сети"
    Write-Host "  [7] Тест 7  — (Интерактивный) Сон / гибернация Windows и восстановление"
    Write-Host "  [8] Тест 8  — (Интерактивный) Визуальная проверка GUI и трея snc-ui.exe"
    Write-Host "  [9] Тест 9  — (Перезагрузка) Автозапуск службы до входа пользователя (T10)"
    Write-Host " [10] Тест 10 — Чистое удаление службы и снятие только SNC-фильтров WFP"
    Write-Host "  [A] Пакетный автопрогон (0 -> 1 -> 2 -> 3 -> 4 -> 5)"
    Write-Host "  [S] Сохранить и упаковать журнал в ZIP для агента"
    Write-Host "  [X] Аварийная очистка (удалить службу и все WFP-барьеры SNC)"
    Write-Host "  [Q] Выход"
    $choice = (Read-Host "Выберите пункт").Trim().ToUpperInvariant()

    try {
        switch ($choice) {
            '0'  { Run-Test0 }
            '1'  { Run-Test1 }
            '2'  { Run-Test2 }
            '3'  { Run-Test3 }
            '4'  { Run-Test4 }
            '5'  { Run-Test5 }
            '6'  { Run-Test6 }
            '7'  { Run-Test7 }
            '8'  { Run-Test8 }
            '9'  { Run-Test9 }
            '10' { Run-Test10 }
            'A'  { Run-Test0; Run-Test1; Run-Test2; Run-Test3; Run-Test4; Run-Test5 }
            'S'  { Export-ReportZip }
            'X'  { Run-Test10 }
            'Q'  { Save-SessionFiles; Write-Journal 'Выход из тестового стенда.'; exit 0 }
            default { Write-Host "Неизвестный пункт: $choice" -ForegroundColor Red }
        }
    } catch {
        $errClean = Sanitize-LogText $_.Exception.Message
        Write-Journal "ОШИБКА в пункте [$choice]: $errClean"
        $script:Report.Notes = @($script:Report.Notes + "[$choice] ERROR: $errClean")
        Save-SessionFiles
    }
}
