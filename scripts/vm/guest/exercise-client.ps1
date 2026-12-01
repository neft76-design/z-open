#requires -Version 5.1
<#
.SYNOPSIS
  Гостевой комплексный прогон SNC Nexus внутри тестовой Windows 11 VM:
    C1: SNC-Client.exe --self-check (DPAPI vault, импорт протоколов, поиск приложений включая Edge, пулы) + отсутствие открытых секретов в vault.json
    C2: snc-service.exe --mode=validate-config для Xray (VLESS, VMess, SOCKS5) и SingBox (AmneziaWG 2.0, Hysteria2, TUIC, WireGuard)
    C3: Двухдвижковый запуск (Pool1 = xray.exe VLESS, Pool2 = snc-singbox.exe AmneziaWG), проверка WFP-блокировки до старта и изоляции Direct vs Pool1 после старта
    C4: Полный teardown (uninstall --remove-barrier) -> total_snc_filters = 0, MpsSvc = Running
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$LabDir
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$clientDir  = Join-Path $LabDir 'SNC-Nexus'
$clientExe  = Join-Path $clientDir 'SNC-Client.exe'
$svcExe     = Join-Path $clientDir 'snc-service.exe'
$xrayExe    = Join-Path $clientDir 'xray.exe'
$singboxExe = Join-Path $clientDir 'snc-singbox.exe'
$appAExe    = Join-Path $LabDir 'PoolA\app-a.exe'
$directExe  = Join-Path $LabDir 'Direct\app-direct.exe'
$liveDpapi  = Join-Path $LabDir 'vless-live.dpapi'

function Read-TextSafe([string]$Path) {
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

function Invoke-SealUri([string]$Uri, [string]$OutFile) {
    $res = ($Uri | & $svcExe --mode=seal-vless --out="$OutFile" 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -ne 0) {
        throw ("seal-vless failed for $OutFile ($LASTEXITCODE): " + $res)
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
    if (-not $done) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
    $txt = Read-TextSafe $OutFile
    if ($txt) { try { return ($txt | ConvertFrom-Json -ErrorAction Stop) } catch {} }
    $stdoutTxt = Read-TextSafe $outF
    if ($stdoutTxt) { try { return ($stdoutTxt | ConvertFrom-Json -ErrorAction Stop) } catch {} }
    return [pscustomobject]@{
        _probe_missing = $true
        timed_out      = (-not $done)
        exit_code      = if ($done) { [int]$p.ExitCode } else { -1 }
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

$oldSvc = Get-Service -Name 'sing-box-daemon' -ErrorAction SilentlyContinue
if ($oldSvc) {
    Set-Service -Name 'sing-box-daemon' -StartupType Disabled -ErrorAction Stop
    if ($oldSvc.Status -eq 'Running') { Stop-Service -Name 'sing-box-daemon' -Force -ErrorAction Stop }
}

# --- C1: SNC-Client.exe --self-check ---
$dataDir = Join-Path $LabDir 'client-data'
New-Item -ItemType Directory -Force -Path $dataDir | Out-Null
$scOut = Join-Path $LabDir 'selfcheck.out.json'
$scErr = Join-Path $LabDir 'selfcheck.err.txt'
$scProc = Start-Process -FilePath $clientExe -ArgumentList @('--self-check', "--data-dir=$dataDir") -PassThru -WindowStyle Hidden -RedirectStandardOutput $scOut -RedirectStandardError $scErr
$null = $scProc.Handle
if (-not $scProc.WaitForExit(30000)) {
    Stop-Process -Id $scProc.Id -Force -ErrorAction SilentlyContinue
    throw 'SNC-Client.exe --self-check timed out'
}
$scRaw = Read-TextSafe $scOut
if ($scProc.ExitCode -ne 0 -or -not $scRaw) {
    throw ("SNC-Client.exe --self-check failed (exit=$($scProc.ExitCode)): " + (Read-TextSafe $scErr) + " | " + $scRaw)
}
$selfCheck = $scRaw | ConvertFrom-Json -ErrorAction Stop

$vaultRaw = Read-TextSafe (Join-Path $dataDir 'vault.json')
$vaultRedactedOk = ($vaultRaw -match 'secret_dpapi') -and ($vaultRaw -notmatch 'PRIVKEY123') -and ($vaultRaw -notmatch 'UUID1234-1111')

# --- C2: Multi-protocol engine validation (Xray + SingBox) ---
$utf8 = [Text.UTF8Encoding]::new($false)
$privKeyB64 = 'AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA='
$pubKeyB64  = 'ISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+P0A='
$vmessJson  = '{"v":"2","ps":"test-vmess","add":"203.0.113.10","port":"443","id":"11111111-2222-3333-4444-555555555555","aid":"0","net":"ws","type":"none","host":"cdn.example.invalid","path":"/ws","tls":"tls"}'
$vmessUri   = 'vmess://' + [Convert]::ToBase64String($utf8.GetBytes($vmessJson))
$socksUri   = 'socks5://testuser:testpass@203.0.113.10:1080#socks-test'
$awgUri     = "awg://$([uri]::EscapeDataString($privKeyB64))@203.0.113.11:51820?public_key=$([uri]::EscapeDataString($pubKeyB64))&Jc=4&Jmin=10&Jmax=50&S1=15&S2=25&H1=100-200&H2=300-400#awg-test"
$wgUri      = "wg://$([uri]::EscapeDataString($privKeyB64))@203.0.113.12:51820?public_key=$([uri]::EscapeDataString($pubKeyB64))#wg-test"
$hy2Uri     = 'hy2://testpass@203.0.113.13:443?sni=example.invalid&insecure=1#hy2-test'
$tuicUri    = 'tuic://11111111-2222-3333-4444-555555555555:testpass@203.0.113.14:443?congestion_control=bbr&sni=example.invalid&allow_insecure=1#tuic-test'

$dpVmess = Join-Path $LabDir 'vmess.dpapi'
$dpSocks = Join-Path $LabDir 'socks.dpapi'
$dpAwg   = Join-Path $LabDir 'awg.dpapi'
$dpWg    = Join-Path $LabDir 'wg.dpapi'
$dpHy2   = Join-Path $LabDir 'hy2.dpapi'
$dpTuic  = Join-Path $LabDir 'tuic.dpapi'

Invoke-SealUri $vmessUri $dpVmess
Invoke-SealUri $socksUri $dpSocks
Invoke-SealUri $awgUri   $dpAwg
Invoke-SealUri $wgUri    $dpWg
Invoke-SealUri $hy2Uri   $dpHy2
Invoke-SealUri $tuicUri  $dpTuic

$valBatch1Policy = [ordered]@{
    tun = [ordered]@{ name = 'SNC-Pool1-TUN'; address_cidr = '10.240.0.2/24'; gateway_ip = '10.240.0.1'; dns_servers = @('1.1.1.1'); mtu = 1500; metric = 500 }
    pool1_apps = @($appAExe)
    pool1_services = @()
    pool2_explicit_apps = @($directExe)
    extra_pools = @(
        [ordered]@{ id = 'pool2'; tun = [ordered]@{ name = 'SNC-Pool2-TUN'; address_cidr = '10.240.1.2/24'; gateway_ip = '10.240.1.1'; dns_servers = @('1.1.1.1'); mtu = 1500; metric = 510 }; apps = @('C:\Windows\notepad.exe'); vpn_server_ips = @('203.0.113.11'); vpn_server_port = 51820; vless_dpapi_file = $dpAwg },
        [ordered]@{ id = 'pool3'; tun = [ordered]@{ name = 'SNC-Pool3-TUN'; address_cidr = '10.240.2.2/24'; gateway_ip = '10.240.2.1'; dns_servers = @('1.1.1.1'); mtu = 1500; metric = 520 }; apps = @('C:\Windows\write.exe'); vpn_server_ips = @('203.0.113.13'); vpn_server_port = 443; vless_dpapi_file = $dpHy2 },
        [ordered]@{ id = 'pool4'; tun = [ordered]@{ name = 'SNC-Pool4-TUN'; address_cidr = '10.240.3.2/24'; gateway_ip = '10.240.3.1'; dns_servers = @('1.1.1.1'); mtu = 1500; metric = 530 }; apps = @('C:\Windows\explorer.exe'); vpn_server_ips = @('203.0.113.14'); vpn_server_port = 443; vless_dpapi_file = $dpTuic }
    )
    xray_exe_path = $xrayExe
    singbox_exe_path = $singboxExe
    vpn_server_ips = @('203.0.113.10')
    vpn_server_port = 443
    block_ipv6_for_pool1 = $true
}
$valBatch1Path = Join-Path $LabDir 'validate1.json'
[IO.File]::WriteAllText($valBatch1Path, ($valBatch1Policy | ConvertTo-Json -Depth 6), $utf8)
$val1Out = (& $svcExe --mode=validate-config --policy="$valBatch1Path" --vless-dpapi-file="$dpVmess" 2>&1 | Out-String).Trim()
if ($LASTEXITCODE -ne 0) { throw ("validate-config batch1 failed: " + $val1Out) }

$valBatch2Policy = [ordered]@{
    tun = [ordered]@{ name = 'SNC-Pool1-TUN'; address_cidr = '10.240.0.2/24'; gateway_ip = '10.240.0.1'; dns_servers = @('1.1.1.1'); mtu = 1500; metric = 500 }
    pool1_apps = @($appAExe)
    pool1_services = @()
    pool2_explicit_apps = @($directExe)
    extra_pools = @(
        [ordered]@{ id = 'pool2'; tun = [ordered]@{ name = 'SNC-Pool2-TUN'; address_cidr = '10.240.1.2/24'; gateway_ip = '10.240.1.1'; dns_servers = @('1.1.1.1'); mtu = 1500; metric = 510 }; apps = @('C:\Windows\notepad.exe'); vpn_server_ips = @('203.0.113.12'); vpn_server_port = 51820; vless_dpapi_file = $dpWg }
    )
    xray_exe_path = $xrayExe
    singbox_exe_path = $singboxExe
    vpn_server_ips = @('203.0.113.10')
    vpn_server_port = 1080
    block_ipv6_for_pool1 = $true
}
$valBatch2Path = Join-Path $LabDir 'validate2.json'
[IO.File]::WriteAllText($valBatch2Path, ($valBatch2Policy | ConvertTo-Json -Depth 6), $utf8)
$val2Out = (& $svcExe --mode=validate-config --policy="$valBatch2Path" --vless-dpapi-file="$dpSocks" 2>&1 | Out-String).Trim()
if ($LASTEXITCODE -ne 0) { throw ("validate-config batch2 failed: " + $val2Out) }

# --- C3: Live Dual-Engine Launch (Pool1=Xray real VLESS + Pool2=SingBox AmneziaWG) ---
$livePolicyPath = Join-Path $LabDir 'live-policy.json'

$valLiveOut = (& $svcExe --mode=validate-config --policy="$livePolicyPath" --vless-dpapi-file="$liveDpapi" 2>&1 | Out-String).Trim()
if ($LASTEXITCODE -ne 0) { throw ("validate-config live dual-engine failed: " + $valLiveOut) }

$applyOut = (& $svcExe --mode=apply-barrier --policy="$livePolicyPath" 2>&1 | Out-String).Trim()
if ($LASTEXITCODE -ne 0) { throw ("apply-barrier failed: " + $applyOut) }
$staticBarrier = $applyOut | ConvertFrom-Json -ErrorAction Stop

$prevEap = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
try {
    $preRaw = (& $appAExe --host api.ipify.org --port 80 --retry-seconds=0 2>&1 | Out-String).Trim()
} finally {
    $ErrorActionPreference = $prevEap
}
$preBlocked = ($preRaw | ConvertFrom-Json -ErrorAction Stop)

$ctrlLog = Join-Path $LabDir 'ctrl.out.log'
$ctrlErr = Join-Path $LabDir 'ctrl.err.log'
$proc = Start-Process -FilePath $svcExe -ArgumentList @('--mode=run-foreground', "--policy=$livePolicyPath", "--vless-dpapi-file=$liveDpapi") -PassThru -WindowStyle Hidden -RedirectStandardOutput $ctrlLog -RedirectStandardError $ctrlErr
$null = $proc.Handle

$teardownStatus = $null
$xrayProcObj = $null
$sbProcObj = $null
$poolAProbe = $null
$directProbe = $null
try {
    $dualStatus = $null
    $dl = [Diagnostics.Stopwatch]::StartNew()
    while ($dl.Elapsed.TotalSeconds -lt 35) {
        if ($proc.HasExited) {
            throw ("snc-service exited prematurely: " + (Read-TextSafe $ctrlErr))
        }
        $st = Invoke-Ctl -Cmd 'status' -PoolId ''
        if ($st -and $st.ok -and $st.pools -and $st.pools.Count -ge 2) {
            $p1 = $st.pools | Where-Object { $_.id -eq 'pool1' } | Select-Object -First 1
            $p2 = $st.pools | Where-Object { $_.id -eq 'pool2' } | Select-Object -First 1
            if ($p1 -and $p2 -and $p1.up -and $p2.up -and $p1.xray_pid -gt 0 -and $p2.xray_pid -gt 0 -and $p1.xray_pid -ne $p2.xray_pid) {
                $dualStatus = $st
                break
            }
        }
        Start-Sleep -Milliseconds 350
    }
    if (-not $dualStatus) {
        throw ("Timed out waiting for dual-engine (Xray+SingBox) UP: " + (Read-TextSafe $ctrlErr))
    }

    $p1Info = $dualStatus.pools | Where-Object { $_.id -eq 'pool1' } | Select-Object -First 1
    $p2Info = $dualStatus.pools | Where-Object { $_.id -eq 'pool2' } | Select-Object -First 1
    $xrayProcObj = Get-Process -Id ([int]$p1Info.xray_pid) -ErrorAction SilentlyContinue
    $sbProcObj   = Get-Process -Id ([int]$p2Info.xray_pid) -ErrorAction SilentlyContinue

    $poolAProbe = Invoke-DirectAutoProbe -ExePath $appAExe -ArgsList @('--host', 'api.ipify.org', '--port', '80', '--retry-seconds=12', '--expect-pool=pool1', '--test-tun-bind', '--tun-ip=10.240.1.2', "--forbidden-pid=$($p1Info.xray_pid)") -OutFile (Join-Path $LabDir 'poola.json') -WaitMs 25000
    $directProbe = Invoke-DirectAutoProbe -ExePath $directExe -ArgsList @('--host', 'api.ipify.org', '--port', '80', '--retry-seconds=12', '--expect-pool=pool2', '--test-tun-bind', '--tun-ip=10.240.0.2', "--forbidden-pid=$($p1Info.xray_pid)") -OutFile (Join-Path $LabDir 'direct.json') -WaitMs 45000
} finally {
    if ($proc -and -not $proc.HasExited) {
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
    }
    Get-Process -Name 'xray', 'snc-singbox' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    $unOut = (& $svcExe --mode=uninstall --remove-barrier 2>&1 | Out-String).Trim()
    $jsonStart = $unOut.IndexOf('{')
    if ($jsonStart -ge 0) {
        try { $teardownStatus = ($unOut.Substring($jsonStart) | ConvertFrom-Json -ErrorAction Stop) } catch {}
    }
}

$mpsState = [string](Get-Service -Name 'MpsSvc' -ErrorAction Stop).Status
$valSummary = ($val1Out + "`n" + $val2Out) -replace '\b(?:\d{1,3}\.){3}\d{1,3}\b', '[ip]'

[pscustomobject]@{
    SelfCheck           = $selfCheck
    VaultRedactedOk     = $vaultRedactedOk
    ValidateProtocolsOk = $true
    ValidateSummary     = $valSummary
    StaticBarrier       = $staticBarrier
    PreTunnelBlockedOk  = ($preBlocked.http_ok -eq $false)
    DualEngineStatus    = $dualStatus
    Pool1ProcessName    = if ($xrayProcObj) { $xrayProcObj.ProcessName } else { '' }
    Pool2ProcessName    = if ($sbProcObj) { $sbProcObj.ProcessName } else { '' }
    PoolAProbe          = $poolAProbe
    DirectProbe         = $directProbe
    TeardownStatus      = $teardownStatus
    MpsSvcAfterTeardown = $mpsState
}
