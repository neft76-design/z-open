#requires -Version 5.1
<#
.SYNOPSIS
  Orchestrate live D28 Multi-Pool / Multi-Adapter verification (M1..M4) inside the
  authorized Windows 11 VM using the sealed DPAPI VM credential, then cleanly restore
  checkpoint ae365d7d...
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

$vmId = [Guid]'129430c7-1424-4c24-8407-55a5ca29acac'
$checkpointId = [Guid]'ae365d7d-28c9-4603-adc0-60fcf0b0deff'
$checkpointName = 'SNC-Win11-Recovery-f04890e80b7747d48f6a3c27114665c7'
$root = 'C:\android\globalnet\artifacts'
$reportPath = Join-Path $root ('win11-d28-multipool-' + $RunId + '.json')
$utf8 = [Text.UTF8Encoding]::new($false)

$report = [ordered]@{
    Status = 'Running'
    Phase = 'Init'
    AuthorizedVmId = $vmId.ToString()
    CheckpointId = $checkpointId.ToString()
    MultiPoolResult = $null
    AllMultiPoolPassed = $false
    RestoreStatus = $null
    DurationSeconds = $null
    Error = $null
    RestoreError = $null
}

$timer = [Diagnostics.Stopwatch]::StartNew()
function Save-Report([string]$Phase) {
    $report.Phase = $Phase
    $report.DurationSeconds = [math]::Round($timer.Elapsed.TotalSeconds, 1)
    [IO.File]::WriteAllText($reportPath, ($report | ConvertTo-Json -Depth 12), $utf8)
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
$epObj = $null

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

    $buildDir = Join-Path $root 'snc-build'
    $xrayDir  = Join-Path $root 'xray-core'
    $requiredFiles = @(
        (Join-Path $buildDir 'snc-service.exe'),
        (Join-Path $buildDir 'snc-env-guard.dll'),
        (Join-Path $buildDir 'snc-env-guard-x64.dll'),
        (Join-Path $buildDir 'snc-env-guard-x86.dll'),
        (Join-Path $buildDir 'snc-inject-x64.exe'),
        (Join-Path $buildDir 'snc-inject-x86.exe'),
        (Join-Path $buildDir 'snc-probe.exe'),
        (Join-Path $xrayDir 'xray.exe'),
        (Join-Path $xrayDir 'wintun.dll'),
        (Join-Path $root 'local-vless.dpapi'),
        (Join-Path $root 'local-endpoint.dpapi')
    )
    foreach ($rf in $requiredFiles) {
        if (-not (Test-Path -LiteralPath $rf -PathType Leaf)) {
            throw ("Missing required build/sealed artifact: " + $rf)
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
    $labDir = 'C:\ProgramData\SNC-D28-Lab'

    Save-Report 'DeployArtifactsToGuest'
    Invoke-Command -Session $session -ArgumentList $labDir -ScriptBlock {
        param($Dir)
        New-Item -ItemType Directory -Force -Path $Dir, (Join-Path $Dir 'PoolA'), (Join-Path $Dir 'PoolB'), (Join-Path $Dir 'Direct') | Out-Null
    } -ErrorAction Stop

    Copy-Item -LiteralPath (Join-Path $buildDir 'snc-service.exe')       -Destination (Join-Path $labDir 'snc-service.exe')       -ToSession $session -Force -ErrorAction Stop
    Copy-Item -LiteralPath (Join-Path $buildDir 'snc-env-guard.dll')     -Destination (Join-Path $labDir 'snc-env-guard.dll')     -ToSession $session -Force -ErrorAction Stop
    Copy-Item -LiteralPath (Join-Path $buildDir 'snc-env-guard-x64.dll') -Destination (Join-Path $labDir 'snc-env-guard-x64.dll') -ToSession $session -Force -ErrorAction Stop
    Copy-Item -LiteralPath (Join-Path $buildDir 'snc-env-guard-x86.dll') -Destination (Join-Path $labDir 'snc-env-guard-x86.dll') -ToSession $session -Force -ErrorAction Stop
    Copy-Item -LiteralPath (Join-Path $buildDir 'snc-inject-x64.exe')    -Destination (Join-Path $labDir 'snc-inject-x64.exe')    -ToSession $session -Force -ErrorAction Stop
    Copy-Item -LiteralPath (Join-Path $buildDir 'snc-inject-x86.exe')    -Destination (Join-Path $labDir 'snc-inject-x86.exe')    -ToSession $session -Force -ErrorAction Stop
    Copy-Item -LiteralPath (Join-Path $buildDir 'snc-probe.exe')         -Destination (Join-Path $labDir 'PoolA\app-a.exe')        -ToSession $session -Force -ErrorAction Stop
    Copy-Item -LiteralPath (Join-Path $buildDir 'snc-probe.exe')         -Destination (Join-Path $labDir 'PoolB\app-b.exe')        -ToSession $session -Force -ErrorAction Stop
    Copy-Item -LiteralPath (Join-Path $buildDir 'snc-probe.exe')         -Destination (Join-Path $labDir 'Direct\app-direct.exe')  -ToSession $session -Force -ErrorAction Stop
    Copy-Item -LiteralPath (Join-Path $xrayDir 'xray.exe')               -Destination (Join-Path $labDir 'xray.exe')               -ToSession $session -Force -ErrorAction Stop
    Copy-Item -LiteralPath (Join-Path $xrayDir 'wintun.dll')             -Destination (Join-Path $labDir 'wintun.dll')             -ToSession $session -Force -ErrorAction Stop

    $policyObj = [ordered]@{
        tun = [ordered]@{
            name         = 'SNC-Pool1-TUN'
            address_cidr = '10.240.0.2/24'
            gateway_ip   = '10.240.0.1'
            dns_servers  = @('1.1.1.1', '8.8.8.8')
            mtu          = 1500
            metric       = 500
        }
        pool1_apps          = @((Join-Path $labDir 'PoolA\app-a.exe'))
        pool1_services      = @()
        pool2_explicit_apps = @((Join-Path $labDir 'Direct\app-direct.exe'))
        extra_pools         = @(
            [ordered]@{
                id = 'pool2'
                tun = [ordered]@{
                    name         = 'SNC-Pool2-TUN'
                    address_cidr = '10.240.1.2/24'
                    gateway_ip   = '10.240.1.1'
                    dns_servers  = @('1.1.1.1', '8.8.8.8')
                    mtu          = 1500
                    metric       = 510
                }
                apps = @((Join-Path $labDir 'PoolB\app-b.exe'))
            }
        )
        xray_exe_path        = (Join-Path $labDir 'xray.exe')
        vpn_server_ips       = @($epObj.ips)
        vpn_server_port      = [int]$epObj.port
        block_ipv6_for_pool1 = $true
    }
    $policyJson = $policyObj | ConvertTo-Json -Depth 6

    Invoke-Command -Session $session -ArgumentList $labDir, $policyJson, $plainUri -ScriptBlock {
        param($Dir, $PolJson, $Uri)
        [IO.File]::WriteAllText((Join-Path $Dir 'policy.json'), $PolJson, [Text.UTF8Encoding]::new($false))
        $svc = Join-Path $Dir 'snc-service.exe'
        $outBlob = Join-Path $Dir 'vless.dpapi'
        $res = ($Uri | & $svc --mode=seal-vless --out="$outBlob" 2>&1 | Out-String).Trim()
        if ($LASTEXITCODE -ne 0) { throw ("Guest seal-vless failed: " + $res) }
    } -ErrorAction Stop
    $plainUri = $null

    Save-Report 'RunMultiPoolSuite_M1_M4'
    $guestScript = 'C:\android\globalnet\scripts\vm\guest\exercise-d28-multipool.ps1'
    $mp = Invoke-Command -Session $session -FilePath $guestScript -ArgumentList $labDir -ErrorAction Stop
    $report.MultiPoolResult = $mp

    $hasPool1Only = ($null -ne $mp.M2_PoolA) -and (($mp.M2_PoolA.visible_adapters -join ',') -match 'SNC-Pool1-TUN') -and (($mp.M2_PoolA.visible_adapters -join ',') -notmatch 'SNC-Pool2-TUN')
    $hasPool2Only = ($null -ne $mp.M2_PoolB) -and (($mp.M2_PoolB.visible_adapters -join ',') -match 'SNC-Pool2-TUN') -and (($mp.M2_PoolB.visible_adapters -join ',') -notmatch 'SNC-Pool1-TUN')
    $directHidesBoth = (
        ($null -ne $mp.M2_DirectPool1Check) -and ($null -ne $mp.M2_DirectPool2Check) -and
        (-not ($mp.M2_DirectPool1Check.PSObject.Properties.Name -contains '_probe_missing')) -and
        (-not ($mp.M2_DirectPool2Check.PSObject.Properties.Name -contains '_probe_missing')) -and
        (($mp.M2_DirectPool1Check.visible_adapters -join ',') -notmatch 'SNC-Pool1-TUN|SNC-Pool2-TUN') -and
        (($mp.M2_DirectPool2Check.visible_adapters -join ',') -notmatch 'SNC-Pool1-TUN|SNC-Pool2-TUN') -and
        ($mp.M2_DirectPool1Check.bind_tun_attempt_ok -eq $false) -and
        ($mp.M2_DirectPool2Check.bind_tun_attempt_ok -eq $false) -and
        ($mp.M2_DirectPool1Check.saw_forbidden_pid -eq $false) -and
        ($mp.M2_DirectPool2Check.saw_forbidden_pid -eq $false)
    )

    $ok = (
        ($null -ne $mp.PreTunnelPoolA) -and ($mp.PreTunnelPoolA.http_ok -eq $false) -and
        ($null -ne $mp.PreTunnelPoolB) -and ($mp.PreTunnelPoolB.http_ok -eq $false) -and
        ($null -ne $mp.M1_DualStatus) -and ($mp.M1_DualStatus.ok -eq $true) -and
        ($mp.M3_XrayPid1Before -gt 0) -and ($mp.M3_XrayPid2Before -gt 0) -and ($mp.M3_XrayPid1Before -ne $mp.M3_XrayPid2Before) -and
        ($null -ne $mp.M2_PoolA) -and ($mp.M2_PoolA.http_ok -eq $true) -and ($mp.M2_PoolA.local_ip -eq '10.240.0.2') -and ($mp.M2_PoolA.saw_ethernet -eq $false) -and ($mp.M2_PoolA.bind_tun_attempt_ok -eq $false) -and ($mp.M2_PoolA.saw_forbidden_pid -eq $false) -and $hasPool1Only -and
        ($null -ne $mp.M2_PoolB) -and ($mp.M2_PoolB.http_ok -eq $true) -and ($mp.M2_PoolB.local_ip -eq '10.240.1.2') -and ($mp.M2_PoolB.saw_ethernet -eq $false) -and ($mp.M2_PoolB.bind_tun_attempt_ok -eq $false) -and ($mp.M2_PoolB.saw_forbidden_pid -eq $false) -and $hasPool2Only -and
        ($mp.M2_Tun1TxDelta -gt 0) -and ($mp.M2_Tun1RxDelta -gt 0) -and ($mp.M2_Tun2TxDelta -gt 0) -and ($mp.M2_Tun2RxDelta -gt 0) -and
        $directHidesBoth -and ($mp.M2_DirectPool1Check.http_ok -eq $true) -and
        ($mp.M3_XrayPid1After -eq $mp.M3_XrayPid1Before) -and ($mp.M3_XrayPid2After -gt 0) -and ($mp.M3_XrayPid2After -ne $mp.M3_XrayPid2Before) -and
        ($null -ne $mp.M3_PoolADuringOutage) -and ($mp.M3_PoolADuringOutage.http_ok -eq $true) -and ($mp.M3_PoolADuringOutage.local_ip -eq '10.240.0.2') -and
        ($null -ne $mp.M3_PoolBAfterRestart) -and ($mp.M3_PoolBAfterRestart.http_ok -eq $true) -and ($mp.M3_PoolBAfterRestart.local_ip -eq '10.240.1.2') -and
        ($null -ne $mp.M4_PoolBWhileStopped) -and ($mp.M4_PoolBWhileStopped.http_ok -eq $false) -and
        ($null -ne $mp.M4_PoolAWhileStopped) -and ($mp.M4_PoolAWhileStopped.http_ok -eq $true) -and ($mp.M4_PoolAWhileStopped.local_ip -eq '10.240.0.2') -and
        ($null -ne $mp.M4_PoolBResumed) -and ($mp.M4_PoolBResumed.http_ok -eq $true) -and ($mp.M4_PoolBResumed.local_ip -eq '10.240.1.2')
    )
    $report.AllMultiPoolPassed = [bool]$ok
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
}
