#requires -Version 5.1
<#
.SYNOPSIS
  Оркестратор верификации клиента SNC Nexus (SNC-Client.exe + dual-engine Xray/SingBox + WFP)
  строго внутри авторизованной Windows 11 VM с обязательным откатом контрольной точки ae365d7d...
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[a-f0-9]{32}$')]
    [string]$RunId,
    [switch]$FromClipboard
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Add-Type -AssemblyName System.Security, System.Windows.Forms
. (Join-Path $PSScriptRoot 'common-vm-credential.ps1')

$vmId           = [Guid]'129430c7-1424-4c24-8407-55a5ca29acac'
$checkpointId   = [Guid]'ae365d7d-28c9-4603-adc0-60fcf0b0deff'
$checkpointName = 'SNC-Win11-Recovery-f04890e80b7747d48f6a3c27114665c7'
$root           = 'C:\android\globalnet\artifacts'
$reportPath     = Join-Path $root ('win11-client-verification-' + $RunId + '.json')
$utf8           = [Text.UTF8Encoding]::new($false)

$report = [ordered]@{
    Status          = 'Running'
    Phase           = 'Init'
    AuthorizedVmId  = $vmId.ToString()
    CheckpointId    = $checkpointId.ToString()
    ClientResult    = $null
    AllClientPassed = $false
    RestoreStatus   = $null
    DurationSeconds = $null
    Error           = $null
    RestoreError    = $null
}

$timer = [Diagnostics.Stopwatch]::StartNew()
function Save-Report([string]$Phase) {
    $report.Phase = $Phase
    $report.DurationSeconds = [math]::Round($timer.Elapsed.TotalSeconds, 1)
    [IO.File]::WriteAllText($reportPath, ($report | ConvertTo-Json -Depth 12), $utf8)
    $labels = @{
        Preflight                  = 'Предварительная проверка VM и контрольной точки'
        LoadGuestCredential        = 'Загрузка DPAPI-учётных данных гостя'
        ConnectDirect              = 'Подключение к VM по PowerShell Direct'
        DeployClientBundleToGuest  = 'Копирование комплекта SNC-Nexus внутрь VM (~130 МБ)'
        RunGuestClientVerification = 'Запуск проверок C1..C4 (self-check, протоколы, Xray+SingBox, WFP) внутри VM'
        RestoreCheckpoint          = 'Откат VM к чистой контрольной точке'
        Finished                   = 'Завершено'
    }
    $desc = if ($labels.ContainsKey($Phase)) { $labels[$Phase] } else { $Phase }
    Write-Host ("[{0:0.0}с] {1}" -f $report.DurationSeconds, $desc)
}

$stream = [IO.File]::Open($reportPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
try {
    $bytes = $utf8.GetBytes(($report | ConvertTo-Json -Depth 12))
    $stream.Write($bytes, 0, $bytes.Length)
} finally {
    $stream.Dispose()
}

$credential = $null
$session = $null
$restoreRequired = $false
$plainUri = $null

try {
    Import-Module Hyper-V -ErrorAction Stop
    Save-Report 'Preflight'

    $gate = Get-Content -Raw -Encoding UTF8 -LiteralPath (Join-Path $root 'vm-win11-isolation-recovery-verified-f04890e80b7747d48f6a3c27114665c7.json') | ConvertFrom-Json -ErrorAction Stop
    if ($gate.Status -ne 'Success' -or $gate.CheckpointId -ne $checkpointId.ToString() -or -not $gate.MarkerAbsentAfterRestore) {
        throw 'Verified recovery checkpoint gate invalid.'
    }

    $vm = Get-VM -Id $vmId -ErrorAction Stop
    if ($null -eq $vm -or $vm.Id -ne $vmId -or [string]$vm.State -ne 'Running') {
        throw 'Authorized VM is not Running.'
    }
    $snap = @(Get-VMSnapshot -VM $vm -ErrorAction Stop | Where-Object { $_.Id -eq $checkpointId -and $_.Name -eq $checkpointName })
    if ($snap.Count -ne 1) {
        throw 'Expected verified recovery checkpoint ae365d7d... not found.'
    }

    $bundleDir = Join-Path $root 'snc-client'
    $buildDir  = Join-Path $root 'snc-build'
    $required = @(
        (Join-Path $bundleDir 'SNC-Client.exe'),
        (Join-Path $bundleDir 'snc-service.exe'),
        (Join-Path $bundleDir 'snc-singbox.exe'),
        (Join-Path $bundleDir 'xray.exe'),
        (Join-Path $bundleDir 'wintun.dll'),
        (Join-Path $bundleDir 'snc-env-guard.dll'),
        (Join-Path $buildDir 'snc-probe.exe'),
        (Join-Path $root 'local-vless.dpapi'),
        (Join-Path $root 'local-endpoint.dpapi')
    )
    foreach ($rf in $required) {
        if (-not (Test-Path -LiteralPath $rf -PathType Leaf)) {
            throw ("Missing required client/sealed artifact: " + $rf)
        }
    }

    $vlessEnc = [IO.File]::ReadAllBytes((Join-Path $root 'local-vless.dpapi'))
    $vlessPlainBytes = [System.Security.Cryptography.ProtectedData]::Unprotect($vlessEnc, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
    $plainUri = [Text.Encoding]::UTF8.GetString($vlessPlainBytes).Trim()
    [Array]::Clear($vlessPlainBytes, 0, $vlessPlainBytes.Length)

    $epEnc = [IO.File]::ReadAllBytes((Join-Path $root 'local-endpoint.dpapi'))
    $epPlainBytes = [System.Security.Cryptography.ProtectedData]::Unprotect($epEnc, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
    $epObj = ([Text.Encoding]::UTF8.GetString($epPlainBytes)) | ConvertFrom-Json -ErrorAction Stop
    [Array]::Clear($epPlainBytes, 0, $epPlainBytes.Length)

    Save-Report 'LoadGuestCredential'
    $credential = Get-SncVmCredential -FromClipboard:$FromClipboard

    Save-Report 'ConnectDirect'
    $session = New-PSSession -VMId $vmId -Credential $credential -ErrorAction Stop
    $guestInfo = Invoke-Command -Session $session -ScriptBlock {
        (Get-CimInstance Win32_OperatingSystem).Caption
    } -ErrorAction Stop
    if ($guestInfo -notmatch 'Windows 11') { throw 'Guest did not confirm Windows 11.' }

    $restoreRequired = $true
    $labDir = 'C:\ProgramData\SNC-Client-Lab'
    $guestBundleDir = Join-Path $labDir 'SNC-Nexus'

    Save-Report 'DeployClientBundleToGuest'
    Invoke-Command -Session $session -ArgumentList $labDir, $guestBundleDir -ScriptBlock {
        param($Dir, $Bundle)
        New-Item -ItemType Directory -Force -Path $Dir, $Bundle, (Join-Path $Dir 'PoolA'), (Join-Path $Dir 'Direct') | Out-Null
    } -ErrorAction Stop

    Get-ChildItem -LiteralPath $bundleDir -File | ForEach-Object {
        Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $guestBundleDir $_.Name) -ToSession $session -Force -ErrorAction Stop
    }
    Copy-Item -LiteralPath (Join-Path $buildDir 'snc-probe.exe') -Destination (Join-Path $labDir 'PoolA\app-a.exe') -ToSession $session -Force -ErrorAction Stop
    Copy-Item -LiteralPath (Join-Path $buildDir 'snc-probe.exe') -Destination (Join-Path $labDir 'Direct\app-direct.exe') -ToSession $session -Force -ErrorAction Stop

    $livePolicy = [ordered]@{
        tun = [ordered]@{ name = 'SNC-Pool1-TUN'; address_cidr = '10.240.0.2/24'; gateway_ip = '10.240.0.1'; dns_servers = @('1.1.1.1', '8.8.8.8'); mtu = 1500; metric = 500 }
        pool1_apps = @((Join-Path $labDir 'PoolA\app-a.exe'))
        pool1_services = @()
        pool2_explicit_apps = @((Join-Path $labDir 'Direct\app-direct.exe'))
        extra_pools = @(
            [ordered]@{
                id = 'pool2'
                tun = [ordered]@{ name = 'SNC-Pool2-TUN'; address_cidr = '10.240.1.2/24'; gateway_ip = '10.240.1.1'; dns_servers = @('1.1.1.1'); mtu = 1500; metric = 510 }
                apps = @('C:\Windows\notepad.exe')
                vpn_server_ips = @('203.0.113.11')
                vpn_server_port = 51820
                vless_dpapi_file = (Join-Path $labDir 'awg.dpapi')
            }
        )
        xray_exe_path = (Join-Path $guestBundleDir 'xray.exe')
        singbox_exe_path = (Join-Path $guestBundleDir 'snc-singbox.exe')
        vpn_server_ips = @($epObj.ips)
        vpn_server_port = [int]$epObj.port
        block_ipv6_for_pool1 = $true
    }
    $livePolicyJson = $livePolicy | ConvertTo-Json -Depth 6

    Invoke-Command -Session $session -ArgumentList $labDir, $guestBundleDir, $livePolicyJson, $plainUri -ScriptBlock {
        param($Dir, $Bundle, $PolJson, $Uri)
        [IO.File]::WriteAllText((Join-Path $Dir 'live-policy.json'), $PolJson, [Text.UTF8Encoding]::new($false))
        $svc = Join-Path $Bundle 'snc-service.exe'
        $outBlob = Join-Path $Dir 'vless-live.dpapi'
        $res = ($Uri | & $svc --mode=seal-vless --out="$outBlob" 2>&1 | Out-String).Trim()
        if ($LASTEXITCODE -ne 0) { throw ("Guest live seal-vless failed: " + $res) }
    } -ErrorAction Stop
    $plainUri = $null

    Save-Report 'RunGuestClientVerification'
    $guestScript = Join-Path $PSScriptRoot 'guest\exercise-client.ps1'
    $cr = Invoke-Command -Session $session -FilePath $guestScript -ArgumentList $labDir -ErrorAction Stop
    $report.ClientResult = $cr

    $scOk = ($null -ne $cr.SelfCheck) -and ($cr.SelfCheck.ok -eq $true) -and ($cr.SelfCheck.elevated -eq $true) -and
            ($cr.SelfCheck.protocols_tested -ge 3) -and ($cr.SelfCheck.import_count -ge 3) -and
            ($cr.SelfCheck.running_apps_count -gt 0) -and ($cr.SelfCheck.installed_apps_count -gt 0) -and
            ($cr.SelfCheck.edge_found -eq $true) -and ($cr.SelfCheck.pools_created -ge 2) -and
            ($cr.SelfCheck.engines.xray_present -eq $true) -and ($cr.SelfCheck.engines.singbox_present -eq $true) -and
            ($cr.SelfCheck.engines.service_present -eq $true) -and ($cr.SelfCheck.engines.wintun_present -eq $true)

    $dualOk = ($cr.Pool1ProcessName -ieq 'xray') -and ($cr.Pool2ProcessName -ieq 'snc-singbox') -and
              ($null -ne $cr.PoolAProbe) -and ($cr.PoolAProbe.http_ok -eq $true) -and ($cr.PoolAProbe.local_ip -eq '10.240.0.2') -and
              ($cr.PoolAProbe.saw_ethernet -eq $false) -and ($cr.PoolAProbe.bind_tun_attempt_ok -eq $false) -and ($cr.PoolAProbe.saw_forbidden_pid -eq $false) -and
              ($null -ne $cr.DirectProbe) -and ($cr.DirectProbe.http_ok -eq $true) -and
              (($cr.DirectProbe.visible_adapters -join ',') -notmatch 'SNC-Pool1-TUN|SNC-Pool2-TUN')

    $cleanOk = ($cr.VaultRedactedOk -eq $true) -and ($cr.ValidateProtocolsOk -eq $true) -and
               ($cr.PreTunnelBlockedOk -eq $true) -and
               ($null -ne $cr.TeardownStatus) -and ($cr.TeardownStatus.total_snc_filters -eq 0) -and
               ($cr.MpsSvcAfterTeardown -eq 'Running')

    $report.AllClientPassed = [bool]($scOk -and $dualOk -and $cleanOk)
} catch {
    $report.Error = "$($_.Exception.Message) | $($_.InvocationInfo.PositionMessage)"
} finally {
    $plainUri = $null
    if ($null -ne $session) {
        Remove-PSSession -Session $session -ErrorAction SilentlyContinue
        $session = $null
    }
    if ($restoreRequired) {
        Save-Report 'RestoreCheckpoint'
        try {
            $vm = Get-VM -Id $vmId -ErrorAction Stop
            $snap = Get-VMSnapshot -VM $vm -ErrorAction Stop | Where-Object { $_.Id -eq $checkpointId }
            if ($null -eq $snap) { throw 'Recovery checkpoint missing during restore.' }
            Restore-VMSnapshot -VMSnapshot $snap -Confirm:$false -ErrorAction Stop
            $vm = Get-VM -Id $vmId -ErrorAction Stop
            if ($vm.State -ne 'Running') {
                Start-VM -VM $vm -ErrorAction Stop
            }
            $hbDeadline = [Diagnostics.Stopwatch]::StartNew()
            while ($hbDeadline.Elapsed.TotalSeconds -lt 90) {
                $hb = Get-VMIntegrationService -VM $vm -ErrorAction SilentlyContinue | Where-Object { $_.Id -like '*84EAAE65-2F2E-45F5-9BB5-0E857DC8EB47*' } | Select-Object -First 1
                if ($hb -and $hb.PrimaryOperationalStatus -eq 'Ok') { break }
                Start-Sleep -Seconds 2
            }
            $report.RestoreStatus = 'Success'
        } catch {
            $report.RestoreStatus = 'Error'
            $report.RestoreError = $_.Exception.Message
        }
    }
    $credential = $null
    $report.Status = if ($report.Error -or $report.RestoreError) { 'Error' } else { 'Complete' }
    Save-Report 'Finished'
    Write-Host ("Итог: Status={0}; AllClientPassed={1}; RestoreStatus={2}; Отчёт={3}" -f $report.Status, $report.AllClientPassed, $report.RestoreStatus, $reportPath)
    if ($report.Error) {
        Write-Host ("Ошибка: " + $report.Error)
    }
}
