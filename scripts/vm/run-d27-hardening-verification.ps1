#requires -Version 5.1
<#
.SYNOPSIS
  Orchestrate live D27 hardening verification (H1..H6: x86, cross-arch x64->x86,
  WSASendMsg/GetAddrInfoExW, real Pool1Services via Service SID, auto-attach watcher,
  and real Microsoft Edge empirical test) inside the authorized Windows 11 VM
  (129430c7-1424-4c24-8407-55a5ca29acac), then cleanly restore checkpoint ae365d7d...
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
$vmId = [Guid]'129430c7-1424-4c24-8407-55a5ca29acac'
$checkpointId = [Guid]'ae365d7d-28c9-4603-adc0-60fcf0b0deff'
$checkpointName = 'SNC-Win11-Recovery-f04890e80b7747d48f6a3c27114665c7'
$root = 'C:\android\globalnet\artifacts'
$reportPath = Join-Path $root ('win11-d27-hardening-' + $RunId + '.json')
$utf8 = [Text.UTF8Encoding]::new($false)

$report = [ordered]@{
    Status = 'Running'
    Phase = 'Init'
    AuthorizedVmId = $vmId.ToString()
    CheckpointId = $checkpointId.ToString()
    HardeningResult = $null
    AllCoreHardeningPassed = $false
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
        (Join-Path $buildDir 'snc-probe-x86.exe'),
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

    Save-Report 'WaitGuestCredential'
    if (-not $FromClipboard) { throw '-FromClipboard is required in non-interactive orchestration.' }
    $clip = Get-Clipboard -Raw
    try { [System.Windows.Forms.Clipboard]::Clear() } catch {}
    try { Set-Clipboard -Value $null } catch {}
    if ($null -eq $clip) { $clip = '' }
    $clip = $clip -replace "[\r\n]+$", ""
    if ($clip.Length -eq 0) { throw 'Clipboard is empty; guest password not found.' }
    $sec = New-Object System.Security.SecureString
    foreach ($ch in $clip.ToCharArray()) { $sec.AppendChar($ch) }
    $clip = $null
    $sec.MakeReadOnly()
    $credential = [System.Management.Automation.PSCredential]::new('.\user', $sec)

    Save-Report 'ConnectDirect'
    $session = New-PSSession -VMId $vmId -Credential $credential -ErrorAction Stop
    $guestInfo = Invoke-Command -Session $session -ScriptBlock {
        $os = Get-CimInstance Win32_OperatingSystem
        $edge = @(
            'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe',
            'C:\Program Files\Microsoft\Edge\Application\msedge.exe'
        ) | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
        [pscustomobject]@{ Caption = $os.Caption; EdgePath = [string]$edge }
    } -ErrorAction Stop
    if ($guestInfo.Caption -notmatch 'Windows 11') { throw 'Guest did not confirm Windows 11.' }

    $restoreRequired = $true
    $labDir = 'C:\ProgramData\SNC-D27-Lab'

    Save-Report 'DeployArtifactsToGuest'
    Invoke-Command -Session $session -ArgumentList $labDir -ScriptBlock {
        param($Dir)
        New-Item -ItemType Directory -Force -Path $Dir, (Join-Path $Dir 'Pool1'), (Join-Path $Dir 'Pool2'), (Join-Path $Dir 'Pool1Svc') | Out-Null
    } -ErrorAction Stop

    Copy-Item -LiteralPath (Join-Path $buildDir 'snc-service.exe')       -Destination (Join-Path $labDir 'snc-service.exe')       -ToSession $session -Force -ErrorAction Stop
    Copy-Item -LiteralPath (Join-Path $buildDir 'snc-env-guard.dll')     -Destination (Join-Path $labDir 'snc-env-guard.dll')     -ToSession $session -Force -ErrorAction Stop
    Copy-Item -LiteralPath (Join-Path $buildDir 'snc-env-guard-x64.dll') -Destination (Join-Path $labDir 'snc-env-guard-x64.dll') -ToSession $session -Force -ErrorAction Stop
    Copy-Item -LiteralPath (Join-Path $buildDir 'snc-env-guard-x86.dll') -Destination (Join-Path $labDir 'snc-env-guard-x86.dll') -ToSession $session -Force -ErrorAction Stop
    Copy-Item -LiteralPath (Join-Path $buildDir 'snc-inject-x64.exe')    -Destination (Join-Path $labDir 'snc-inject-x64.exe')    -ToSession $session -Force -ErrorAction Stop
    Copy-Item -LiteralPath (Join-Path $buildDir 'snc-inject-x86.exe')    -Destination (Join-Path $labDir 'snc-inject-x86.exe')    -ToSession $session -Force -ErrorAction Stop
    Copy-Item -LiteralPath (Join-Path $buildDir 'snc-probe.exe')         -Destination (Join-Path $labDir 'Pool1\nett-probe.exe')    -ToSession $session -Force -ErrorAction Stop
    Copy-Item -LiteralPath (Join-Path $buildDir 'snc-probe-x86.exe')     -Destination (Join-Path $labDir 'Pool1\nett-probe-x86.exe') -ToSession $session -Force -ErrorAction Stop
    Copy-Item -LiteralPath (Join-Path $buildDir 'snc-probe.exe')         -Destination (Join-Path $labDir 'Pool2\max-probe.exe')     -ToSession $session -Force -ErrorAction Stop
    Copy-Item -LiteralPath (Join-Path $buildDir 'snc-probe-x86.exe')     -Destination (Join-Path $labDir 'Pool2\max-probe-x86.exe') -ToSession $session -Force -ErrorAction Stop
    Copy-Item -LiteralPath (Join-Path $buildDir 'snc-probe.exe')         -Destination (Join-Path $labDir 'Pool1Svc\svc-probe.exe')  -ToSession $session -Force -ErrorAction Stop
    Copy-Item -LiteralPath (Join-Path $xrayDir 'xray.exe')               -Destination (Join-Path $labDir 'xray.exe')               -ToSession $session -Force -ErrorAction Stop
    Copy-Item -LiteralPath (Join-Path $xrayDir 'wintun.dll')             -Destination (Join-Path $labDir 'wintun.dll')             -ToSession $session -Force -ErrorAction Stop

    $p1Apps = @(
        (Join-Path $labDir 'Pool1\nett-probe.exe'),
        (Join-Path $labDir 'Pool1\nett-probe-x86.exe')
    )
    if ($guestInfo.EdgePath) {
        $p1Apps += $guestInfo.EdgePath
    }
    $p2Apps = @(
        (Join-Path $labDir 'Pool2\max-probe.exe'),
        (Join-Path $labDir 'Pool2\max-probe-x86.exe')
    )

    $policyObj = [ordered]@{
        tun = [ordered]@{
            name         = 'SNC-Pool1-TUN'
            address_cidr = '10.240.0.2/24'
            gateway_ip   = '10.240.0.1'
            dns_servers  = @('10.240.0.1')
            mtu          = 1500
            metric       = 500
        }
        pool1_apps           = $p1Apps
        pool1_services       = @('SNCGuestTestSvc')
        pool2_explicit_apps  = $p2Apps
        xray_exe_path        = (Join-Path $labDir 'xray.exe')
        vpn_server_ips       = @($epObj.ips)
        vpn_server_port      = [int]$epObj.port
        block_ipv6_for_pool1 = $true
    }
    $policyJson = $policyObj | ConvertTo-Json -Depth 5

    Invoke-Command -Session $session -ArgumentList $labDir, $policyJson, $plainUri -ScriptBlock {
        param($Dir, $PolJson, $Uri)
        [IO.File]::WriteAllText((Join-Path $Dir 'policy.json'), $PolJson, [Text.UTF8Encoding]::new($false))
        $svc = Join-Path $Dir 'snc-service.exe'
        $outBlob = Join-Path $Dir 'vless.dpapi'
        $res = ($Uri | & $svc --mode=seal-vless --out="$outBlob" 2>&1 | Out-String).Trim()
        if ($LASTEXITCODE -ne 0) { throw ("Guest seal-vless failed: " + $res) }
    } -ErrorAction Stop
    $plainUri = $null

    Save-Report 'RunHardeningSuite_H1_H6'
    $guestScript = 'C:\android\globalnet\scripts\vm\guest\exercise-d27-hardening.ps1'
    $hr = Invoke-Command -Session $session -FilePath $guestScript -ArgumentList $labDir, $guestInfo.EdgePath -ErrorAction Stop
    $report.HardeningResult = $hr

    $ok = (
        ($null -ne $hr.PreTunnelPool1X86) -and ($hr.PreTunnelPool1X86.http_ok -eq $false) -and
        ($null -ne $hr.PreTunnelServicePool1) -and ($hr.PreTunnelServicePool1.http_ok -eq $false) -and
        ($null -ne $hr.H1_Pool1X86Shielded) -and
        ($hr.H1_Pool1X86Shielded.http_ok -eq $true) -and
        ($hr.H1_Pool1X86Shielded.local_ip -eq '10.240.0.2') -and
        ($hr.H1_Pool1X86Shielded.saw_ethernet -eq $false) -and
        ($hr.H1_Pool1X86Shielded.saw_forbidden_pid -eq $false) -and
        ($null -ne $hr.H1_Pool2X86Shielded) -and
        ($hr.H1_Pool2X86Shielded.http_ok -eq $true) -and
        ($hr.H1_Pool2X86Shielded.local_ip -and ($hr.H1_Pool2X86Shielded.local_ip -ne '10.240.0.2')) -and
        ($hr.H1_Pool2X86Shielded.bind_tun_attempt_ok -eq $false) -and
        ($hr.H1_Pool2X86Shielded.saw_tun_adapter -eq $false) -and
        ($hr.H1_Pool2X86Shielded.saw_forbidden_pid -eq $false) -and
        ($null -ne $hr.H2_CrossX64ToX86) -and ($null -ne $hr.H2_CrossX64ToX86.child_report) -and
        ($hr.H2_CrossX64ToX86.child_report.http_ok -eq $true) -and
        ($hr.H2_CrossX64ToX86.child_report.local_ip -eq '10.240.0.2') -and
        ($hr.H2_CrossX64ToX86.child_report.saw_ethernet -eq $false) -and
        ($hr.H2_CrossX64ToX86.child_report.saw_forbidden_pid -eq $false) -and
        ($null -ne $hr.H3_HeavyWinsock) -and
        ($hr.H3_HeavyWinsock.getaddrinfoex_ok -eq $true) -and
        ($hr.H3_HeavyWinsock.wsasendmsg_ok -eq $true) -and
        ($hr.H3_HeavyWinsock.wsasendmsg_local_ip -eq '10.240.0.2') -and
        ($hr.H3_TunTxDeltaBytes -gt 0) -and
        ($hr.H3_TunRxDeltaBytes -gt 0) -and
        ($null -ne $hr.H4_LiveServicePool1) -and
        ($hr.H4_LiveServicePool1.http_ok -eq $true) -and
        ($hr.H4_LiveServicePool1.local_ip -eq '10.240.0.2') -and
        ($hr.H4_LiveServicePool1.saw_ethernet -eq $false) -and
        ($null -ne $hr.H5_AutoAttachPool1) -and
        ($hr.H5_AutoAttachPool1.http_ok -eq $true) -and
        ($hr.H5_AutoAttachPool1.local_ip -eq '10.240.0.2') -and
        ($hr.H5_AutoAttachPool1.saw_ethernet -eq $false) -and
        ($hr.H5_AutoAttachPool1.saw_forbidden_pid -eq $false) -and
        ($null -ne $hr.H5_AutoAttachPool2) -and
        ($hr.H5_AutoAttachPool2.http_ok -eq $true) -and
        ($hr.H5_AutoAttachPool2.bind_tun_attempt_ok -eq $false) -and
        ($hr.H5_AutoAttachPool2.saw_tun_adapter -eq $false) -and
        ($hr.H5_AutoAttachPool2.saw_forbidden_pid -eq $false)
    )
    $report.AllCoreHardeningPassed = [bool]$ok
} catch {
    $report.Error = $_.Exception.Message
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
