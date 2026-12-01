#requires -Version 5.1
<#
.SYNOPSIS
  Orchestrate live D27 end-to-end verification (Tests 1..5 including pre-logon reboot T10)
  inside the authorized Windows 11 VM (129430c7-1424-4c24-8407-55a5ca29acac),
  then cleanly restore the verified checkpoint ae365d7d-28c9-4603-adc0-60fcf0b0deff.
.DESCRIPTION
  Decrypts local DPAPI VLESS URI and endpoint strictly in process memory.
  Never writes plaintext secrets to disk or logs, and never modifies host networking/WFP.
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

Add-Type -AssemblyName System.Security, System.Windows.Forms, System.Drawing
$vmId = [Guid]'129430c7-1424-4c24-8407-55a5ca29acac'
$checkpointId = [Guid]'ae365d7d-28c9-4603-adc0-60fcf0b0deff'
$checkpointName = 'SNC-Win11-Recovery-f04890e80b7747d48f6a3c27114665c7'
$root = 'C:\android\globalnet\artifacts'
$reportPath = Join-Path $root ('win11-d27-verification-' + $RunId + '.json')
$utf8 = [Text.UTF8Encoding]::new($false)

$report = [ordered]@{
    Status = 'Running'
    Phase = 'Init'
    AuthorizedVmId = $vmId.ToString()
    CheckpointId = $checkpointId.ToString()
    Phase1Result = $null
    Phase2Result = $null
    ExitIPDiffersFromHostDirect = $false
    AllChecksPassed = $false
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
    $backup = Get-Content -Raw -Encoding UTF8 -LiteralPath (Join-Path $root 'vm-win11-isolation-backup-verified-ddfa9ff5706241d988fe46c0ac1eb0b6.json') | ConvertFrom-Json -ErrorAction Stop
    if ($gate.Status -ne 'Success' -or $gate.CheckpointId -ne $checkpointId.ToString() -or -not $gate.MarkerAbsentAfterRestore) {
        throw 'Verified recovery checkpoint gate invalid.'
    }
    if ($backup.Status -ne 'Success' -or -not $backup.AllResolvedDiskParentsInsideBackup -or -not (Test-Path -LiteralPath $backup.BackupDirectory -PathType Container)) {
        throw 'Verified backup invalid.'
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

    # Decrypt VLESS URI and resolved endpoint strictly in memory.
    $vlessEnc = [IO.File]::ReadAllBytes((Join-Path $root 'local-vless.dpapi'))
    $vlessPlainBytes = [System.Security.Cryptography.ProtectedData]::Unprotect($vlessEnc, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
    $plainUri = [Text.Encoding]::UTF8.GetString($vlessPlainBytes).Trim()
    [Array]::Clear($vlessPlainBytes, 0, $vlessPlainBytes.Length)

    $epEnc = [IO.File]::ReadAllBytes((Join-Path $root 'local-endpoint.dpapi'))
    $epPlainBytes = [System.Security.Cryptography.ProtectedData]::Unprotect($epEnc, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
    $epObj = ([Text.Encoding]::UTF8.GetString($epPlainBytes)) | ConvertFrom-Json -ErrorAction Stop
    [Array]::Clear($epPlainBytes, 0, $epPlainBytes.Length)

    Save-Report 'WaitGuestCredential'
    if ($FromClipboard) {
        $clip = Get-Clipboard -Raw
        try { [System.Windows.Forms.Clipboard]::Clear() } catch {}
        try { Set-Clipboard -Value $null } catch {}
        if ($null -eq $clip) { $clip = '' }
        $clip = $clip -replace "[\r\n]+$", ""
        if ($clip.Length -eq 0) { throw 'Clipboard is empty; guest password not found.' }
        $sec = New-Object System.Security.SecureString
        foreach ($ch in $clip.ToCharArray()) {
            $sec.AppendChar($ch)
        }
        $clip = $null
        $sec.MakeReadOnly()
        $credential = [System.Management.Automation.PSCredential]::new('.\user', $sec)
    } else {
        $credential = & {
        [System.Windows.Forms.Application]::EnableVisualStyles()
        $form = New-Object System.Windows.Forms.Form
        $form.Text = 'Windows 11 VM Login - SNC D27'
        $form.Size = New-Object System.Drawing.Size(420, 210)
        $form.StartPosition = 'CenterScreen'
        $form.FormBorderStyle = 'FixedDialog'
        $form.MaximizeBox = $false
        $form.MinimizeBox = $false
        $form.TopMost = $true
        $form.ShowInTaskbar = $true

        $lblInfo = New-Object System.Windows.Forms.Label
        $lblInfo.Location = New-Object System.Drawing.Point(15, 14)
        $lblInfo.Size = New-Object System.Drawing.Size(380, 32)
        $lblInfo.Text = 'Enter guest account password inside Windows 11 VM (129430c7...):'
        $form.Controls.Add($lblInfo)

        $lblUser = New-Object System.Windows.Forms.Label
        $lblUser.Location = New-Object System.Drawing.Point(15, 56)
        $lblUser.Size = New-Object System.Drawing.Size(100, 20)
        $lblUser.Text = 'User:'
        $form.Controls.Add($lblUser)

        $txtUser = New-Object System.Windows.Forms.TextBox
        $txtUser.Location = New-Object System.Drawing.Point(125, 53)
        $txtUser.Size = New-Object System.Drawing.Size(260, 23)
        $txtUser.Text = '.\user'
        $form.Controls.Add($txtUser)

        $lblPwd = New-Object System.Windows.Forms.Label
        $lblPwd.Location = New-Object System.Drawing.Point(15, 90)
        $lblPwd.Size = New-Object System.Drawing.Size(100, 20)
        $lblPwd.Text = 'Password:'
        $form.Controls.Add($lblPwd)

        $txtPwd = New-Object System.Windows.Forms.TextBox
        $txtPwd.Location = New-Object System.Drawing.Point(125, 87)
        $txtPwd.Size = New-Object System.Drawing.Size(260, 23)
        $txtPwd.UseSystemPasswordChar = $true
        $form.Controls.Add($txtPwd)

        $btnOk = New-Object System.Windows.Forms.Button
        $btnOk.Text = 'OK'
        $btnOk.Location = New-Object System.Drawing.Point(220, 128)
        $btnOk.Size = New-Object System.Drawing.Size(80, 28)
        $btnOk.DialogResult = [System.Windows.Forms.DialogResult]::OK
        $form.Controls.Add($btnOk)

        $btnCancel = New-Object System.Windows.Forms.Button
        $btnCancel.Text = 'Cancel'
        $btnCancel.Location = New-Object System.Drawing.Point(305, 128)
        $btnCancel.Size = New-Object System.Drawing.Size(80, 28)
        $btnCancel.DialogResult = [System.Windows.Forms.DialogResult]::Cancel
        $form.Controls.Add($btnCancel)

        $form.AcceptButton = $btnOk
        $form.CancelButton = $btnCancel
        $form.Add_Shown({ $form.Activate(); $txtPwd.Focus() })

        try {
            if ($form.ShowDialog() -ne [System.Windows.Forms.DialogResult]::OK) {
                return $null
            }
            $sec = New-Object System.Security.SecureString
            foreach ($ch in $txtPwd.Text.ToCharArray()) {
                $sec.AppendChar($ch)
            }
            $sec.MakeReadOnly()
            return [System.Management.Automation.PSCredential]::new($txtUser.Text, $sec)
        } finally {
            $txtPwd.Text = ''
            $form.Dispose()
        }
        }
    }
    if ($null -eq $credential) { throw 'Credential entry canceled.' }

    Save-Report 'ConnectDirect'
    $session = New-PSSession -VMId $vmId -Credential $credential -ErrorAction Stop
    $osCheck = Invoke-Command -Session $session -ScriptBlock {
        $os = Get-CimInstance Win32_OperatingSystem
        [pscustomobject]@{ Caption = $os.Caption; Hostname = $env:COMPUTERNAME }
    } -ErrorAction Stop
    if ($osCheck.Caption -notmatch 'Windows 11') { throw 'Guest did not confirm Windows 11.' }

    $restoreRequired = $true
    $labDir = 'C:\ProgramData\SNC-D27-Lab'

    Save-Report 'DeployArtifactsToGuest'
    Invoke-Command -Session $session -ArgumentList $labDir -ScriptBlock {
        param($Dir)
        New-Item -ItemType Directory -Force -Path $Dir, (Join-Path $Dir 'Pool1'), (Join-Path $Dir 'Pool2') | Out-Null
    } -ErrorAction Stop

    Copy-Item -LiteralPath (Join-Path $buildDir 'snc-service.exe')   -Destination (Join-Path $labDir 'snc-service.exe')   -ToSession $session -Force -ErrorAction Stop
    Copy-Item -LiteralPath (Join-Path $buildDir 'snc-env-guard.dll') -Destination (Join-Path $labDir 'snc-env-guard.dll') -ToSession $session -Force -ErrorAction Stop
    Copy-Item -LiteralPath (Join-Path $buildDir 'snc-probe.exe')     -Destination (Join-Path $labDir 'Pool1\nett-probe.exe') -ToSession $session -Force -ErrorAction Stop
    Copy-Item -LiteralPath (Join-Path $buildDir 'snc-probe.exe')     -Destination (Join-Path $labDir 'Pool2\max-probe.exe')  -ToSession $session -Force -ErrorAction Stop
    Copy-Item -LiteralPath (Join-Path $xrayDir 'xray.exe')           -Destination (Join-Path $labDir 'xray.exe')           -ToSession $session -Force -ErrorAction Stop
    Copy-Item -LiteralPath (Join-Path $xrayDir 'wintun.dll')         -Destination (Join-Path $labDir 'wintun.dll')         -ToSession $session -Force -ErrorAction Stop

    $policyObj = [ordered]@{
        tun = [ordered]@{
            name         = 'SNC-Pool1-TUN'
            address_cidr = '10.240.0.2/24'
            gateway_ip   = '10.240.0.1'
            dns_servers  = @('10.240.0.1')
            mtu          = 1500
            metric       = 500
        }
        pool1_apps          = @((Join-Path $labDir 'Pool1\nett-probe.exe'))
        pool1_services      = @('SNCGuestTestSvc')
        xray_exe_path       = (Join-Path $labDir 'xray.exe')
        vpn_server_ips      = @($epObj.ips)
        vpn_server_port     = [int]$epObj.port
        block_ipv6_for_pool1 = $true
    }
    $policyJson = $policyObj | ConvertTo-Json -Depth 5

    # Write policy & seal VLESS URI inside guest strictly from memory.
    Invoke-Command -Session $session -ArgumentList $labDir, $policyJson, $plainUri -ScriptBlock {
        param($Dir, $PolJson, $Uri)
        [IO.File]::WriteAllText((Join-Path $Dir 'policy.json'), $PolJson, [Text.UTF8Encoding]::new($false))
        $svc = Join-Path $Dir 'snc-service.exe'
        $outBlob = Join-Path $Dir 'vless.dpapi'
        $res = ($Uri | & $svc --mode=seal-vless --out="$outBlob" 2>&1 | Out-String).Trim()
        if ($LASTEXITCODE -ne 0) { throw ("Guest seal-vless failed: " + $res) }
    } -ErrorAction Stop
    $plainUri = $null

    Save-Report 'Phase1_PreReboot'
    $guestScript = 'C:\android\globalnet\scripts\vm\guest\exercise-d27-pools.ps1'
    $p1 = Invoke-Command -Session $session -FilePath $guestScript -ArgumentList 'Phase1_PreReboot', $labDir -ErrorAction Stop
    $report.Phase1Result = $p1

    Save-Report 'RebootVM_T10'
    $preBootTime = Invoke-Command -Session $session -ScriptBlock { (Get-CimInstance Win32_OperatingSystem).LastBootUpTime } -ErrorAction Stop
    Invoke-Command -Session $session -ScriptBlock { Restart-Computer -Force } -ErrorAction SilentlyContinue
    Remove-PSSession -Session $session -ErrorAction SilentlyContinue
    $session = $null

    Start-Sleep -Seconds 10
    $hbTimer = [Diagnostics.Stopwatch]::StartNew()
    $reconnected = $false
    while ($hbTimer.Elapsed.TotalSeconds -lt 180) {
        $vmCur = Get-VM -Id $vmId -ErrorAction SilentlyContinue
        if ($vmCur -and [string]$vmCur.State -eq 'Running') {
            $candSession = $null
            try {
                $candSession = New-PSSession -VMId $vmId -Credential $credential -ErrorAction Stop
                $curBootTime = Invoke-Command -Session $candSession -ScriptBlock { (Get-CimInstance Win32_OperatingSystem).LastBootUpTime } -ErrorAction Stop
                if ($curBootTime -gt $preBootTime) {
                    $session = $candSession
                    $reconnected = $true
                    break
                }
                Remove-PSSession -Session $candSession -ErrorAction SilentlyContinue
            } catch {
                if ($null -ne $candSession) { Remove-PSSession -Session $candSession -ErrorAction SilentlyContinue }
            }
        }
        Start-Sleep -Seconds 3
    }
    if (-not $reconnected) {
        throw 'Timed out reconnecting PowerShell Direct after VM reboot.'
    }

    Save-Report 'Phase2_PostRebootPreLogon'
    $p2 = Invoke-Command -Session $session -FilePath $guestScript -ArgumentList 'Phase2_PostRebootPreLogon', $labDir -ErrorAction Stop
    $report.Phase2Result = $p2

    # Evaluate strict pass/fail assertions across all 5 tests.
    $dHash = $p1.DirectIPHash
    $report.ExitIPDiffersFromHostDirect = [bool]($p1.Test2_Pool1Shielded.external_ip_hash -and ($p1.Test2_Pool1Shielded.external_ip_hash -ne $dHash))
    $ok = (
        $dHash -and
        ($p1.Test1_PreTunnelPool1.http_ok -eq $false) -and
        ($p1.Test1_PreTunnelPool2.http_ok -eq $true) -and
        ($p1.Test2_Pool1Shielded.http_ok -eq $true) -and
        ($p1.Test2_Pool1Shielded.dns_resolved -eq $true) -and
        ($p1.Test2_Pool1Shielded.local_ip -eq '10.240.0.2') -and
        ($p1.TunTxDeltaBytes -gt 0) -and
        ($p1.TunRxDeltaBytes -gt 0) -and
        ($p1.Test2_Pool1Shielded.saw_tun_adapter -eq $true) -and
        ($p1.Test2_Pool1Shielded.saw_ethernet -eq $false) -and
        ($p1.Test2_Pool1Shielded.saw_forbidden_pid -eq $false) -and
        ($p1.Test2_Pool1Unshielded.http_ok -eq $false) -and
        ($p1.Test2_Pool2Shielded.http_ok -eq $true) -and
        ($p1.Test2_Pool2Shielded.local_ip -and ($p1.Test2_Pool2Shielded.local_ip -ne '10.240.0.2')) -and
        ($p1.Test2_Pool2Shielded.bind_tun_attempt_ok -eq $false) -and
        ($p1.Test2_Pool2Shielded.saw_tun_adapter -eq $false) -and
        ($p1.Test2_Pool2Shielded.saw_ethernet -eq $true) -and
        ($p1.Test2_Pool2Shielded.saw_forbidden_pid -eq $false) -and
        ($p1.Test2_Pool2Shielded.saw_tun_local_addr -eq $false) -and
        ($p1.Test3_Pool1ChildInherit.child_report.http_ok -eq $true) -and
        ($p1.Test3_Pool1ChildInherit.child_report.dns_resolved -eq $true) -and
        ($p1.Test3_Pool1ChildInherit.child_report.local_ip -eq '10.240.0.2') -and
        ($p1.Test3_Pool1ChildInherit.child_report.saw_tun_adapter -eq $true) -and
        ($p1.Test3_Pool1ChildInherit.child_report.saw_ethernet -eq $false) -and
        ($p1.Test3_Pool1ChildInherit.child_report.saw_forbidden_pid -eq $false) -and
        ($p1.PostCrashBarrier.tunnel_filters -eq 0) -and
        ($p1.PostCrashBarrier.persistent_filters -gt 0) -and
        ($p1.Test4_PostCrashPool1.http_ok -eq $false) -and
        ($p1.Test4_PostCrashPool2.http_ok -eq $true) -and
        ($p2.InteractiveUserLoggedIn -eq $false) -and
        ($p2.ServiceAndTunReady -eq $true) -and
        ($p2.TunTxDeltaBytes -gt 0) -and
        ($p2.TunRxDeltaBytes -gt 0) -and
        ($p2.Test5_Pool1PostBoot.http_ok -eq $true) -and
        ($p2.Test5_Pool1PostBoot.dns_resolved -eq $true) -and
        ($p2.Test5_Pool1PostBoot.local_ip -eq '10.240.0.2') -and
        ($p2.Test5_Pool1PostBoot.saw_tun_adapter -eq $true) -and
        ($p2.Test5_Pool1PostBoot.saw_ethernet -eq $false) -and
        ($p2.Test5_Pool1PostBoot.saw_forbidden_pid -eq $false) -and
        ($p2.Test5_Pool2PostBoot.http_ok -eq $true) -and
        ($p2.Test5_Pool2PostBoot.local_ip -and ($p2.Test5_Pool2PostBoot.local_ip -ne '10.240.0.2')) -and
        ($p2.Test5_Pool2PostBoot.bind_tun_attempt_ok -eq $false) -and
        ($p2.Test5_Pool2PostBoot.saw_tun_adapter -eq $false) -and
        ($p2.Test5_Pool2PostBoot.saw_ethernet -eq $true) -and
        ($p2.Test5_Pool2PostBoot.saw_forbidden_pid -eq $false) -and
        ($p2.Test5_Pool2PostBoot.saw_tun_local_addr -eq $false)
    )
    $report.AllChecksPassed = [bool]$ok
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
