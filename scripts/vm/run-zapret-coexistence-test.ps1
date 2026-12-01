#requires -Version 5.1
<#
.SYNOPSIS
  Coexistence test of SNC Nexus (system-wide VPN pool1 + WFP + Wintun) and
  Flowseal/zapret-discord-youtube v1.10.4 (winws.exe + WinDivert64.sys) as a
  parallel DPI-Direct pool for YouTube strictly inside the authorized Windows 11 VM
  (129430c7-1424-4c24-8407-55a5ca29acac) with restore to the clean checkpoint.
.DESCRIPTION
  Run in Windows PowerShell as Administrator on the host.
  Does not rebuild the app, does not alter host network/drivers, and never logs secrets.
#>
[CmdletBinding()]
param(
    [string]$RunId = '',
    [switch]$FromClipboard,
    [switch]$SkipRestore
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$pr = [Security.Principal.WindowsPrincipal]::new($id)
if (-not $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script in PowerShell as Administrator (Hyper-V and PowerShell Direct permissions required).'
}

if ([string]::IsNullOrWhiteSpace($RunId)) {
    $RunId = [Guid]::NewGuid().ToString('N')
}

Add-Type -AssemblyName System.Security, System.Windows.Forms
. (Join-Path $PSScriptRoot 'common-vm-credential.ps1')

$vmId           = [Guid]'129430c7-1424-4c24-8407-55a5ca29acac'
$checkpointId   = [Guid]'2aa49161-7f78-4ac9-a651-f47a1f69b372'
$checkpointName = 'SNC-Win11-Purged-Clean-20261130-212129'
$root           = 'C:\android\globalnet\artifacts'
$bundleDir      = Join-Path $root 'snc-client'
$zapretSrcDir   = Join-Path $root 'zapret-flowseal\unpacked\zapret-discord-youtube-1.10.4'
$reportPath     = Join-Path $root ('win11-zapret-coexistence-' + $RunId + '.json')
$utf8           = [Text.UTF8Encoding]::new($false)

$report = [ordered]@{
    Status          = 'Running'
    Phase           = 'Init'
    AuthorizedVmId  = $vmId.ToString()
    CheckpointId    = $checkpointId.ToString()
    ZapretVersion   = 'Flowseal/zapret-discord-youtube 1.10.4'
    GuestResult     = $null
    AllChecksPassed = $false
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
        Preflight           = 'Checking VM, clean checkpoint, and artifacts (SNC + Flowseal v1.10.4)'
        LoadGuestCredential = 'Loading DPAPI guest credential'
        ConnectDirect       = 'Connecting to VM via PowerShell Direct'
        DeployToGuest       = 'Copying snc-service/xray/wintun and Flowseal v1.10.4 into VM'
        RunCoexistenceTest  = 'Running Z1..Z4 test (System VPN + WFP + WinDivert/winws for YouTube)'
        RestoreCheckpoint   = 'Restoring VM to clean checkpoint'
        Finished            = 'Finished'
    }
    $desc = if ($labels.ContainsKey($Phase)) { $labels[$Phase] } else { $Phase }
    Write-Host ("[{0:0.0}s] {1}" -f $report.DurationSeconds, $desc)
}

$session = $null
$restoreRequired = $false
$plainUri = $null
$credential = $null

try {
    Import-Module Hyper-V -ErrorAction Stop
    Save-Report 'Preflight'

    $vm = Get-VM -Id $vmId -ErrorAction Stop
    if ($null -eq $vm -or $vm.Id -ne $vmId) { throw "Authorized VM $vmId not found." }
    if ([string]$vm.State -ne 'Running') {
        Write-Host '    VM is not running - starting and waiting for Heartbeat...'
        Start-VM -VM $vm -ErrorAction Stop
        $hbWait = [Diagnostics.Stopwatch]::StartNew()
        while ($hbWait.Elapsed.TotalSeconds -lt 120) {
            $hb = Get-VMIntegrationService -VM $vm -ErrorAction SilentlyContinue |
                Where-Object { $_.Id -like '*84EAAE65-2F2E-45F5-9BB5-0E857DC8EB47*' } |
                Select-Object -First 1
            if ($hb -and $hb.PrimaryOperationalStatus -eq 'Ok') { break }
            Start-Sleep -Seconds 2
        }
    }

    $snap = @(Get-VMSnapshot -VM $vm -ErrorAction Stop | Where-Object { $_.Id -eq $checkpointId -and $_.Name -eq $checkpointName })
    if ($snap.Count -ne 1) {
        throw "Clean checkpoint $checkpointName ($checkpointId) not found."
    }

    foreach ($rf in @(
        (Join-Path $bundleDir 'snc-service.exe'),
        (Join-Path $bundleDir 'xray.exe'),
        (Join-Path $bundleDir 'wintun.dll'),
        (Join-Path $bundleDir 'snc-env-guard.dll'),
        (Join-Path $zapretSrcDir 'bin\winws.exe'),
        (Join-Path $zapretSrcDir 'bin\WinDivert64.sys'),
        (Join-Path $zapretSrcDir 'bin\WinDivert.dll'),
        (Join-Path $zapretSrcDir 'bin\cygwin1.dll'),
        (Join-Path $zapretSrcDir 'lists\list-google.txt'),
        (Join-Path $zapretSrcDir 'lists\list-exclude.txt'),
        (Join-Path $root 'local-vless.dpapi'),
        (Join-Path $root 'local-endpoint.dpapi')
    )) {
        if (-not (Test-Path -LiteralPath $rf -PathType Leaf)) {
            throw ("Missing required file for test: " + $rf)
        }
    }

    # Unprotect local DPAPI VLESS URI strictly in process memory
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
    $guestCaption = Invoke-Command -Session $session -ScriptBlock {
        (Get-CimInstance Win32_OperatingSystem).Caption
    } -ErrorAction Stop
    if ($guestCaption -notmatch 'Windows 11') {
        throw ("Guest OS is not confirmed as Windows 11: " + $guestCaption)
    }

    $restoreRequired = (-not $SkipRestore)
    $labDir       = 'C:\ProgramData\SNC-Zapret-Lab'
    $guestBundle  = Join-Path $labDir 'SNC-Nexus'
    $guestZapret  = Join-Path $labDir 'Zapret'

    Save-Report 'DeployToGuest'
    Invoke-Command -Session $session -ArgumentList $labDir, $guestBundle, $guestZapret -ScriptBlock {
        param($Dir, $Bundle, $Zap)
        if (Test-Path -LiteralPath $Dir) { Remove-Item -LiteralPath $Dir -Recurse -Force -ErrorAction SilentlyContinue }
        New-Item -ItemType Directory -Force -Path $Dir, $Bundle, (Join-Path $Zap 'bin'), (Join-Path $Zap 'lists') | Out-Null
    } -ErrorAction Stop

    foreach ($f in @('snc-service.exe', 'xray.exe', 'wintun.dll', 'snc-env-guard.dll', 'snc-env-guard-x64.dll', 'snc-env-guard-x86.dll', 'snc-inject-x64.exe', 'snc-inject-x86.exe')) {
        $src = Join-Path $bundleDir $f
        if (Test-Path -LiteralPath $src -PathType Leaf) {
            Copy-Item -LiteralPath $src -Destination (Join-Path $guestBundle $f) -ToSession $session -Force -ErrorAction Stop
        }
    }
    Get-ChildItem -LiteralPath (Join-Path $zapretSrcDir 'bin') -File | ForEach-Object {
        Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $guestZapret ('bin\' + $_.Name)) -ToSession $session -Force -ErrorAction Stop
    }
    Get-ChildItem -LiteralPath (Join-Path $zapretSrcDir 'lists') -File | ForEach-Object {
        Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $guestZapret ('lists\' + $_.Name)) -ToSession $session -Force -ErrorAction Stop
    }

    # Build system-wide SNC policy: default -> pool1 (VPN), RU whitelist -> direct, dpi-youtube -> direct (for winws.exe)
    $ytDomains = @(Get-Content -Encoding UTF8 -LiteralPath (Join-Path $zapretSrcDir 'lists\list-google.txt') |
        ForEach-Object { $_.Trim().ToLowerInvariant() } |
        Where-Object { $_ -ne '' -and -not $_.StartsWith('#') })

    $livePolicy = [ordered]@{
        tun = [ordered]@{
            name         = 'SNC-Pool1-TUN'
            address_cidr = '10.240.0.2/24'
            gateway_ip   = '10.240.0.1'
            dns_servers  = @('1.1.1.1', '8.8.8.8')
            mtu          = 1500
            metric       = 500
        }
        system_wide_default = $true
        pool1_apps          = @()
        pool1_services      = @()
        pool2_explicit_apps = @()
        domain_routing      = [ordered]@{
            enabled        = $true
            default_target = 'pool1'
            zone_rules     = @(
                [ordered]@{ pattern = 'localhost'; display = 'localhost'; target = 'direct' },
                [ordered]@{ pattern = 'xn--p1ai';  display = '.xn--p1ai'; target = 'direct' },
                [ordered]@{ pattern = 'ru';        display = '.ru';       target = 'direct' }
            )
            site_rules     = @()
            groups         = @(
                [ordered]@{
                    id       = 'ru-whitelist'
                    name     = 'RU Whitelist'
                    built_in = $true
                    enabled  = $true
                    target   = 'direct'
                    domains  = @('gosuslugi.ru', 'ya.ru', 'yandex.ru', 'vk.com', 'sberbank.ru', 'ozon.ru')
                },
                [ordered]@{
                    id      = 'dpi-youtube'
                    name    = 'DPI-Direct YouTube (Flowseal winws)'
                    enabled = $true
                    target  = 'direct'
                    domains = $ytDomains
                }
            )
        }
        xray_exe_path        = (Join-Path $guestBundle 'xray.exe')
        vpn_server_ips       = @($epObj.ips)
        vpn_server_port      = [int]$epObj.port
        block_ipv6_for_pool1 = $true
    }
    $livePolicyJson = $livePolicy | ConvertTo-Json -Depth 10

    Invoke-Command -Session $session -ArgumentList $labDir, $guestBundle, $livePolicyJson, $plainUri -ScriptBlock {
        param($Dir, $Bundle, $PolJson, $Uri)
        [IO.File]::WriteAllText((Join-Path $Dir 'live-policy.json'), $PolJson, [Text.UTF8Encoding]::new($false))
        $svc = Join-Path $Bundle 'snc-service.exe'
        $outBlob = Join-Path $Dir 'vless-live.dpapi'
        $sealOut = ($Uri | & $svc --mode=seal-vless --out="$outBlob" 2>&1 | Out-String).Trim()
        if ($LASTEXITCODE -ne 0) { throw ("Guest seal-vless failed: " + $sealOut) }
    } -ErrorAction Stop
    $plainUri = $null

    Save-Report 'RunCoexistenceTest'
    $guestScript = Join-Path $PSScriptRoot 'guest\exercise-zapret-coexistence.ps1'
    $gr = Invoke-Command -Session $session -FilePath $guestScript -ArgumentList $labDir -ErrorAction Stop
    $report.GuestResult = $gr
    $report.AllChecksPassed = [bool](
        $null -ne $gr -and
        $gr.VpnDiffersFromDirectOk -and
        $gr.Z1_CoexistenceAliveOk -and
        $gr.Z2_VpnIntactWithWinwsOk -and
        $gr.Z3_YoutubeDpiDirectOk -and
        $gr.Z4_RuDirectAndTeardownOk
    )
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
            if ($null -eq $snap) { throw 'Clean checkpoint missing during restore.' }
            Restore-VMSnapshot -VMSnapshot $snap -Confirm:$false -ErrorAction Stop
            $vm = Get-VM -Id $vmId -ErrorAction Stop
            if ($vm.State -ne 'Running') {
                Start-VM -VM $vm -ErrorAction Stop
            }
            $hbDeadline = [Diagnostics.Stopwatch]::StartNew()
            while ($hbDeadline.Elapsed.TotalSeconds -lt 90) {
                $hb = Get-VMIntegrationService -VM $vm -ErrorAction SilentlyContinue |
                    Where-Object { $_.Id -like '*84EAAE65-2F2E-45F5-9BB5-0E857DC8EB47*' } |
                    Select-Object -First 1
                if ($hb -and $hb.PrimaryOperationalStatus -eq 'Ok') { break }
                Start-Sleep -Seconds 2
            }
            $report.RestoreStatus = 'Success'
        } catch {
            $report.RestoreStatus = 'Error'
            $report.RestoreError = $_.Exception.Message
        }
    } else {
        $report.RestoreStatus = 'Skipped'
    }
    $credential = $null
    $report.Status = if ($report.Error -or $report.RestoreError) { 'Error' } else { 'Complete' }
    Save-Report 'Finished'
    Write-Host ''
    Write-Host ("Result: Status={0}; AllChecksPassed={1}; RestoreStatus={2}" -f $report.Status, $report.AllChecksPassed, $report.RestoreStatus)
    Write-Host ("Report (no secrets): " + $reportPath)
    if ($report.Error) {
        Write-Host ("Error: " + $report.Error)
    }
}
