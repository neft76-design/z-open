#requires -Version 5.1
<# Exercise stock sing-box with three process paths. Profile data stays in the guest. #>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = 'C:\ProgramData\SNC-Lab-7d9acfe97bf34e608a60948a556df0bd'
$exe = Join-Path $root 'sing-box.exe'
$profilePath = Join-Path $root 'hysteria-outbound.json'
$probePath = Join-Path $root 'probe-external-observer-v2.ps1'
$clientDir = Join-Path $root 'test-clients'
$alias = 'SNC-Lab-TUN'
$configPath = Join-Path $root ('hysteria-routing-' + [Guid]::NewGuid().ToString('N') + '.json')
$process = $null
$createdConfig = $false
$stage = 'Prerequisites'
$problem = $null
$cleanupProblem = $null
$checkExit = $null
$adapterInfo = $null
$remainingAdapter = $null
$results = @()
$timer = [Diagnostics.Stopwatch]::StartNew()
try {
    foreach ($path in @($exe, $profilePath, $probePath)) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw 'Missing prerequisite.' }
    }
    if ($null -ne (Get-NetAdapter -Name $alias -IncludeHidden -ErrorAction SilentlyContinue)) { throw 'Test adapter name already in use.' }
    $stage = 'ProfileAndBootstrap'
    $outbound = Get-Content -LiteralPath $profilePath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
    if ($outbound.type -ne 'hysteria2' -or $outbound.tag -ne 'vpn' -or -not $outbound.tls.enabled -or $outbound.tls.insecure) { throw 'Unsupported profile.' }
    $address = @([Net.Dns]::GetHostAddresses([string]$outbound.server) | Where-Object { $_.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork } | Select-Object -First 1)
    if ($address.Count -ne 1) { throw 'Bootstrap resolution failed.' }
    $outbound.server = $address[0].ToString()
    $vpnExe = Join-Path $clientDir 'snc-vpn-test.exe'
    $directExe = Join-Path $clientDir 'snc-direct-test.exe'
    $blockExe = Join-Path $clientDir 'snc-block-test.exe'
    foreach ($path in @($vpnExe, $directExe, $blockExe)) { if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw 'Missing test client.' } }
    $config = [ordered]@{
        log = [ordered]@{ disabled = $true }
        inbounds = @([ordered]@{ type='tun'; tag='tun-in'; interface_name=$alias; address=@('172.19.0.1/30'); mtu=1500; auto_route=$true; strict_route=$true; dns_mode='disabled'; stack='mixed' })
        outbounds = @($outbound, [ordered]@{ type='direct'; tag='direct' })
        route = [ordered]@{ auto_detect_interface=$true; rules=@(
            [ordered]@{ process_path=@($vpnExe); action='route'; outbound='vpn' },
            [ordered]@{ process_path=@($directExe); action='route'; outbound='direct' },
            [ordered]@{ process_path=@($blockExe); action='reject' },
            [ordered]@{ action='reject' }
        ) }
    }
    $stage = 'ConfigWriteAndCheck'
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes(($config | ConvertTo-Json -Depth 12))
    $file = [IO.File]::Open($configPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
    $createdConfig = $true
    try { $file.Write($bytes, 0, $bytes.Length) } finally { $file.Dispose() }
    try { $discard = @(& $exe check -c $configPath 2>&1); $checkExit = $LASTEXITCODE } catch { $checkExit = -1 }
    if ($checkExit -ne 0) { throw 'Config rejected.' }
    $stage = 'StartTun'
    $process = Start-Process -FilePath $exe -ArgumentList @('run', '-c', $configPath) -WindowStyle Hidden -PassThru -ErrorAction Stop
    $ready = $false
    $wait = [Diagnostics.Stopwatch]::StartNew()
    while ($wait.Elapsed.TotalSeconds -lt 30) {
        $process.Refresh()
        if ($process.HasExited) { throw 'Engine stopped before TUN became ready.' }
        $adapter = Get-NetAdapter -Name $alias -IncludeHidden -ErrorAction SilentlyContinue
        if ($null -ne $adapter -and [string]$adapter.Status -eq 'Up') { $ready = $true; break }
        Start-Sleep -Milliseconds 500
    }
    if (-not $ready) { throw 'TUN did not become ready.' }
    $adapterInfo = $adapter | Select-Object Name, InterfaceDescription, Status
    $stage = 'Probes'
    $probe = [IO.File]::ReadAllText($probePath)
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($probe))
    foreach ($route in @('direct', 'vpn', 'block')) {
        $client = Join-Path $clientDir ('snc-' + $route + '-test.exe')
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $lines = @(& $client -NoLogo -NoProfile -NonInteractive -EncodedCommand $encoded 2>&1)
        $clientExit = $LASTEXITCODE
        $value = $null
        if ($clientExit -eq 0) { try { $value = ($lines | Out-String) | ConvertFrom-Json -ErrorAction Stop } catch { $value = $null } }
        if ($null -eq $value) {
            $results += [pscustomobject]@{ Route=$route; ProbeParsed=$false; TcpSuccess=$false; TcpIpHash=$null; UdpSuccess=$false; UdpIpHash=$null; Seconds=[Math]::Round($sw.Elapsed.TotalSeconds,2) }
        } else {
            $results += [pscustomobject]@{ Route=$route; ProbeParsed=$true; TcpSuccess=[bool]$value.Tcp.Success; TcpIpHash=$value.Tcp.IpHash; UdpSuccess=[bool]$value.Udp.Success; UdpIpHash=$value.Udp.IpHash; Seconds=[Math]::Round($sw.Elapsed.TotalSeconds,2) }
        }
    }
    $stage = 'Completed'
} catch { $problem = $stage } finally {
    if ($null -ne $process) {
        try { $process.Refresh(); if (-not $process.HasExited) { Stop-Process -Id $process.Id -ErrorAction Stop; $null = $process.WaitForExit(10000) } } catch { $cleanupProblem = 'Could not stop the test engine.' }
    }
    Start-Sleep -Seconds 2
    $remainingAdapter = Get-NetAdapter -Name $alias -IncludeHidden -ErrorAction SilentlyContinue
    if ($createdConfig) { try { Remove-Item -LiteralPath $configPath -Force -ErrorAction Stop } catch { $cleanupProblem = 'Could not remove the temporary guest config.' } }
    $config = $null; $outbound = $null; $bytes = $null
}
[pscustomobject]@{
    Status = if ($null -eq $problem -and $null -eq $cleanupProblem) { 'Completed' } else { 'Error' }
    Phase = 'HysteriaRouting'; FailedStage = $problem; ConfigCheckExitCode = $checkExit; Adapter = $adapterInfo
    Results = $results; AfterStopAdapterPresent = ($null -ne $remainingAdapter); CleanupError = $cleanupProblem
    DnsMode = 'disabled'; Bootstrap = 'System DNS before TUN'; RawPublicIpsReturned = $false; Seconds = [Math]::Round($timer.Elapsed.TotalSeconds, 2)
}
