#requires -Version 5.1
<#
.SYNOPSIS
  Hold one PowerShell Direct session for the user-confirmed Windows 11 VM.
.DESCRIPTION
  Guest credentials are requested through the local credential dialog and kept
  only in this process. It accepts a restricted, file-based set of operations;
  every guest operation is sent to the PSSession created with the exact VM GUID.
  It never runs guest commands locally and never changes host networking.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{32}$')][string]$RunId,
    [ValidatePattern('^$|^[a-f0-9]{32}$')][string]$IsolationRecoveryRunId='',
    [ValidatePattern('^$|^[a-f0-9]{32}$')][string]$IsolationBackupRunId=''
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if ([bool]$IsolationRecoveryRunId -ne [bool]$IsolationBackupRunId) { throw 'Both isolation gate identifiers are required together.' }
$targetId=[Guid]'129430c7-1424-4c24-8407-55a5ca29acac'
$artifactRoot='C:\android\globalnet\artifacts'
$sessionDir=Join-Path $artifactRoot ('win11-direct-session-' + $RunId)
if (Test-Path -LiteralPath $sessionDir) { throw 'The session directory already exists.' }
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$acl=[Security.AccessControl.DirectorySecurity]::new()
$acl.SetAccessRuleProtection($true,$false)
$inherit=[Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit
foreach($sid in @($identity.User,[Security.Principal.SecurityIdentifier]::new('S-1-5-18'),[Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))) {
    $rule=[Security.AccessControl.FileSystemAccessRule]::new($sid,[Security.AccessControl.FileSystemRights]::FullControl,$inherit,[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow)
    $acl.AddAccessRule($rule)
}
$created=[IO.Directory]::CreateDirectory($sessionDir,$acl)
if (($created.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $created.FullName -ne $sessionDir) { throw 'Unexpected session directory.' }
$applied=Get-Acl -LiteralPath $sessionDir -ErrorAction Stop
$allowed=@($identity.User.Value,'S-1-5-18','S-1-5-32-544')
$unexpected=@($applied.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object {$_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $allowed})
if (-not $applied.AreAccessRulesProtected -or $unexpected.Count -gt 0) { throw 'Session directory ACL is not sufficiently restricted.' }
$statePath=Join-Path $sessionDir 'state.json'
$utf8=[Text.UTF8Encoding]::new($false)
function Write-State([string]$status,[string]$phase,$guest,[string]$errorMessage) {
    $state=[pscustomobject]@{Status=$status;Phase=$phase;AuthorizedVmId=$targetId.ToString();UpdatedUtc=[DateTime]::UtcNow.ToString('o');Guest=$guest;Error=$errorMessage}
    [IO.File]::WriteAllText($statePath,($state | ConvertTo-Json -Depth 6),$utf8)
}
function Get-ExpectedVm {
    $candidate=Get-VM -Id $targetId -ErrorAction Stop
    if ($null -eq $candidate -or $candidate.Id -ne $targetId -or [string]$candidate.State -ne 'Running') { throw 'The authorized VM identity or Running state could not be confirmed.' }
    return $candidate
}
function Get-GuestInfo([System.Management.Automation.Runspaces.PSSession]$GuestSession) {
    if ($null -eq $GuestSession -or $GuestSession.State -ne 'Opened') { throw 'No open PowerShell Direct session.' }
    $result=Invoke-Command -Session $GuestSession -ErrorAction Stop -ScriptBlock {
        $os=Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        $current=[Security.Principal.WindowsIdentity]::GetCurrent()
        $principal=[Security.Principal.WindowsPrincipal]::new($current)
        [pscustomobject]@{Caption=$os.Caption;Version=$os.Version;BuildNumber=$os.BuildNumber;OSArchitecture=$os.OSArchitecture;GuestAccount=$current.Name;IsAdministrator=$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)}
    }
    return $result | Select-Object Caption,Version,BuildNumber,OSArchitecture,GuestAccount,IsAdministrator
}
function Assert-GuestOperationGate {
    $gatePath=if($IsolationRecoveryRunId){Join-Path $artifactRoot ('vm-win11-isolation-recovery-verified-'+$IsolationRecoveryRunId+'.json')}else{Join-Path $artifactRoot 'vm-win11-recovery-verified.json'}
    $backupPath=if($IsolationBackupRunId){Join-Path $artifactRoot ('vm-win11-isolation-backup-verified-'+$IsolationBackupRunId+'.json')}else{Join-Path $artifactRoot 'vm-win11-backup-verified.json'}
    $gate=Get-Content -LiteralPath $gatePath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
    if ($gate.Status -ne 'Success' -or $gate.AuthorizedVmId -ne $targetId.ToString() -or $gate.MarkerAbsentAfterRestore -ne $true) { throw 'The Windows 11 recovery gate is not verified.' }
    if ($IsolationRecoveryRunId -and $gate.RecoveryRunId -ne $IsolationRecoveryRunId) { throw 'The isolation recovery run did not match.' }
    $checkpointId=[Guid]$gate.CheckpointId
    $candidate=Get-ExpectedVm
    $checkpoints=@(Get-VMSnapshot -VM $candidate -ErrorAction Stop | Where-Object { $_.Id -eq $checkpointId -and $_.VMId -eq $targetId -and $_.Name -eq $gate.CheckpointName })
    if ($checkpoints.Count -ne 1) { throw 'The verified recovery checkpoint is no longer present on the authorized VM.' }
    $backup=Get-Content -LiteralPath $backupPath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
    if ($backup.Status -ne 'Success' -or $backup.AuthorizedVmId -ne $targetId.ToString() -or $backup.AllResolvedDiskParentsInsideBackup -ne $true -or -not (Test-Path -LiteralPath $backup.BackupDirectory -PathType Container)) { throw 'The verified backup directory is unavailable.' }
    if ($IsolationBackupRunId -and ($backup.SourceVmSavedForExport -ne $true -or $backup.SourceVmResumed -ne $true)) { throw 'The current-state isolation backup is not verified.' }
    if ($null -eq $script:guestSession -or $script:guestSession.State -ne 'Opened') { throw 'No open PowerShell Direct session.' }
}
$credential=$null;$guestSession=$null;$guestInfo=$null
$timer=[Diagnostics.Stopwatch]::StartNew()
try {
    Import-Module Hyper-V -ErrorAction Stop
    $null=Get-ExpectedVm
    Write-State 'Running' 'WaitingForGuestCredential' $null $null
    $credential=Get-Credential -UserName '.\user' -Message 'Enter the password for user INSIDE the confirmed Windows 11 test VM. Do not enter a password in chat.'
    if ($null -eq $credential) { throw 'Guest credential entry was canceled.' }
    $null=Get-ExpectedVm
    Write-State 'Running' 'ConnectingOnce' $null $null
    $guestSession=New-PSSession -VMId $targetId -Credential $credential -ErrorAction Stop
    $guestInfo=Get-GuestInfo $guestSession
    if ($guestInfo.Caption -notmatch 'Windows 11') { throw 'The guest did not identify itself as Windows 11.' }
    Write-State 'Ready' 'Connected' $guestInfo $null
    $continue=$true
    while($continue -and $timer.Elapsed.TotalMinutes -lt 60) {
        $requests=@(Get-ChildItem -LiteralPath $sessionDir -File -Filter 'request-*.json' | Sort-Object Name)
        foreach($requestFile in $requests) {
            if ($requestFile.Name -notmatch '^request-([a-f0-9]{32})\.json$') { continue }
            $requestId=$Matches[1]
            $resultPath=Join-Path $sessionDir ('result-' + $requestId + '.json')
            if (Test-Path -LiteralPath $resultPath) { continue }
            $result=$null
            try {
                $request=Get-Content -LiteralPath $requestFile.FullName -Encoding UTF8 -Raw | ConvertFrom-Json -ErrorAction Stop
                if ($request.RequestId -ne $requestId) { throw 'Request ID did not match the filename.' }
                $null=Get-ExpectedVm
                switch ($request.Action) {
                    'Status' { $data=Get-GuestInfo $guestSession }
                    'Reconnect' {
                        if ($null -ne $guestSession) { Remove-PSSession -Session $guestSession -ErrorAction SilentlyContinue; $guestSession=$null }
                        $guestSession=New-PSSession -VMId $targetId -Credential $credential -ErrorAction Stop
                        $data=Get-GuestInfo $guestSession
                    }
                    'CreateRecoveryMarker' {
                        if ($request.RecoveryRunId -notmatch '^[a-f0-9]{32}$') { throw 'Invalid recovery run ID.' }
                        $backupPath='C:\android\globalnet\artifacts\vm-win11-backup-verified.json'
                        $backup=Get-Content -LiteralPath $backupPath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
                        if ($backup.Status -ne 'Success' -or $backup.AuthorizedVmId -ne $targetId.ToString() -or -not (Test-Path -LiteralPath $backup.BackupDirectory -PathType Container)) { throw 'The Windows 11 backup has not been verified.' }
                        $checkpointId=[Guid]$request.CheckpointId
                        $expectedName='SNC-Win11-Recovery-' + $request.RecoveryRunId
                        $candidate=Get-ExpectedVm
                        $matching=@(Get-VMSnapshot -VM $candidate -ErrorAction Stop | Where-Object { $_.Id -eq $checkpointId -and $_.VMId -eq $targetId -and $_.Name -eq $expectedName -and -not $_.IsAutomaticCheckpoint })
                        if ($matching.Count -ne 1) { throw 'The exact recovery checkpoint was not confirmed.' }
                        if ($null -eq $guestSession -or $guestSession.State -ne 'Opened') { throw 'No open PowerShell Direct session.' }
                        $data=Invoke-Command -Session $guestSession -ErrorAction Stop -ArgumentList $request.RecoveryRunId -ScriptBlock {
                            param($Id)
                            $parent=[Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
                            if ([string]::IsNullOrWhiteSpace($parent) -or -not (Test-Path -LiteralPath $parent -PathType Container)) { throw 'ProgramData is not available.' }
                            $path=Join-Path $parent ('SNC-win11-recovery-' + $Id + '.marker')
                            $content='SNC Windows 11 checkpoint marker ' + $Id
                            $file=[IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
                            try { $bytes=[Text.Encoding]::UTF8.GetBytes($content);$file.Write($bytes,0,$bytes.Length) } finally { $file.Dispose() }
                            if ([IO.File]::ReadAllText($path) -ne $content) { throw 'The marker could not be read back.' }
                            [pscustomobject]@{MarkerPath=$path;WrittenAndRead=$true}
                        }
                    }
                    'ReadRecoveryMarker' {
                        if ($request.RecoveryRunId -notmatch '^[a-f0-9]{32}$') { throw 'Invalid recovery run ID.' }
                        if ($null -eq $guestSession -or $guestSession.State -ne 'Opened') { throw 'No open PowerShell Direct session.' }
                        $data=Invoke-Command -Session $guestSession -ErrorAction Stop -ArgumentList $request.RecoveryRunId -ScriptBlock {
                            param($Id)
                            $parent=[Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
                            if ([string]::IsNullOrWhiteSpace($parent) -or -not (Test-Path -LiteralPath $parent -PathType Container)) { throw 'ProgramData is not available.' }
                            $path=Join-Path $parent ('SNC-win11-recovery-' + $Id + '.marker')
                            [pscustomobject]@{MarkerPath=$path;MarkerExists=(Test-Path -LiteralPath $path -PathType Leaf -ErrorAction Stop)}
                        }
                    }
                    'GuestScript' {
                        if ($request.FileName -notmatch '^[a-z0-9-]+\.ps1$' -or $request.Sha256 -notmatch '^[A-Fa-f0-9]{64}$') { throw 'Invalid guest script identity.' }
                        Assert-GuestOperationGate
                        $guestScript=Join-Path (Join-Path $PSScriptRoot 'guest') $request.FileName
                        $file=Get-Item -LiteralPath $guestScript -Force -ErrorAction Stop
                        if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Guest script is not a normal file.' }
                        if ((Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256 -ErrorAction Stop).Hash -ne $request.Sha256) { throw 'Guest script hash mismatch.' }
                        if ($null -eq $guestSession -or $guestSession.State -ne 'Opened') { throw 'No open PowerShell Direct session.' }
                        $data=@(Invoke-Command -Session $guestSession -FilePath $file.FullName -ErrorAction Stop)
                    }
                    {$_ -in @('CopyArpProbe','CopyNpcapInstaller','CopyUplinkProbe','CopyHysteriaProbe','CopyHysteriaProbeV2','CopyHysteriaProbeV3','CopyHysteriaProbeV4','CopyHysteriaProbeV5','CopyHysteriaProbeV6','CopyRoutingProbe','CopyEtwObserver','CopyTunEtwProbe','CopySg2LiveProbe','CopySg2IsolationProbe','CopySg2EgressObserver','CopySg2MarkerObserver','CopySg2DnsProbe','CopySg2DnsObserver','CopySg2DnsRuleProbe','CopySg2DnsHijackProbe','CopySg2DnsRestrictProbe','CopySg2DnsAllowProbe','CopySg2DnsIdentityProbe','CopySg2DnsCaseProbe','CopySg2DnsTelemetryObserver','CopySg2ActiveClient')} {
                        if ($request.Action -eq 'CopyArpProbe') {
                            $expectedHash='4945C6E83F0C71AADD9141CAE4B66B5E0F80A177160B4A3C26626C8D9E61781E'
                            $source='C:\android\globalnet\artifacts\feasibility-compile\arp-probe\compile-only-arp-probe.exe'
                            $guestName='arp-probe.exe'
                        } elseif ($request.Action -eq 'CopyNpcapInstaller') {
                            $expectedHash='682B57E1C05EF375931975C9D6DED40888F4BFDF9F4B11571E654F962F1199B6'
                            $source='C:\android\globalnet\artifacts\isolation-stage\npcap-1.90.exe'
                            $guestName='npcap-1.90.exe'
                        } elseif ($request.Action -eq 'CopyUplinkProbe') {
                            $expectedHash='044480B6BD798AE4CAE7143F8B33BEAB5EBFBA60DD083F65095D08A4ABB3CF8B'
                            $source='C:\android\globalnet\artifacts\feasibility-compile\uplink-probe\compile-only-uplink.exe'
                            $guestName='uplink-probe.exe'
                        } elseif ($request.Action -eq 'CopyHysteriaProbe') {
                            $expectedHash='CF2D3639FD8BBCD052D372A3F953CA73F16368D81F1729B32C2377375C7C7EC9'
                            $source='C:\android\globalnet\artifacts\feasibility-compile\hysteria-probe\compile-only-hysteria.exe'
                            $guestName='hysteria-probe.exe'
                        } elseif ($request.Action -eq 'CopyHysteriaProbeV2') {
                            $expectedHash='13764A808B48AB8ED37781CBFE048EBA31695530B21AFF36B0394F8E2E1DBC00'
                            $source='C:\android\globalnet\artifacts\feasibility-compile\hysteria-probe-v2\compile-only-hysteria-v2.exe'
                            $guestName='hysteria-probe-v2.exe'
                        } elseif ($request.Action -eq 'CopyHysteriaProbeV3') {
                            $expectedHash='CBA00B514B851F46EBE14B29CF5491BE77D99002CBB8DDD47C2C2FDFAD093A8C'
                            $source='C:\android\globalnet\artifacts\feasibility-compile\hysteria-probe-v3\compile-only-hysteria-v3.exe'
                            $guestName='hysteria-probe-v3.exe'
                        } elseif ($request.Action -eq 'CopyHysteriaProbeV4') {
                            $expectedHash='71B21B0A83FD2DC6C968E01490F9ADF205A16E8A4B8C07C38FD26A9D31298624'
                            $source='C:\android\globalnet\artifacts\feasibility-compile\hysteria-probe-v4\compile-only-hysteria-v4.exe'
                            $guestName='hysteria-probe-v4.exe'
                        } elseif ($request.Action -eq 'CopyHysteriaProbeV5') {
                            $expectedHash='758242E0E07C26F53582B1692294237B6F5D23AFD673190489DB40CC43BBB595'
                            $source='C:\android\globalnet\artifacts\feasibility-compile\hysteria-probe-v5\compile-only-hysteria-v5.exe'
                            $guestName='hysteria-probe-v5.exe'
                        } elseif ($request.Action -eq 'CopyHysteriaProbeV6') {
                            $expectedHash='1C2D7CCBAB58787F6304962340F532D37A45876D5A82187929930D9D3D0D2181'
                            $source='C:\android\globalnet\artifacts\feasibility-compile\hysteria-probe-v6\compile-only-hysteria-v6.exe'
                            $guestName='hysteria-probe-v6.exe'
                        } elseif ($request.Action -eq 'CopyEtwObserver') {
                            $expectedHash='2C86D1A3A927C7F49817798F0E9ACA3EAEAA1E4833AC9277489C467711A707E2'
                            $source='C:\android\globalnet\artifacts\feasibility-compile\etw-realtime-probe\compile-only-etw-realtime.exe'
                            $guestName='etw-realtime-probe.exe'
                        } elseif ($request.Action -eq 'CopyTunEtwProbe') {
                            $expectedHash='4289374B476FD63F39D84A4E75EE2CEB1D32412A685956721584B754666BAC9A'
                            $source='C:\android\globalnet\artifacts\feasibility-compile\tun-etw-pcap-probe\compile-only-tun-etw.exe'
                            $guestName='tun-etw-probe.exe'
                        } elseif ($request.Action -eq 'CopySg2LiveProbe') {
                            $expectedHash='E751A320C287FEAF8E6860A53D437BD6B5B7632EE851FC0C98301AB84EE95A09'
                            $source='C:\android\globalnet\artifacts\feasibility-compile\sg2-live-probe\compile-only-sg2-live.exe'
                            $guestName='sg2-live-probe.exe'
                        } elseif ($request.Action -eq 'CopySg2IsolationProbe') {
                            $expectedHash='2864F17FDB4418DEC5DCF955DE27F5DD4BEAC82FED683BF004368A3219930328'
                            $source='C:\android\globalnet\artifacts\feasibility-compile\sg2-isolation-probe\compile-only-sg2-isolation.exe'
                            $guestName='sg2-isolation-probe.exe'
                        } elseif ($request.Action -eq 'CopySg2EgressObserver') {
                            $expectedHash='935406E4F1FA280353DF40F0EEA5232041C476C139043ACE4F2A6AD68DE72C67'
                            $source='C:\android\globalnet\artifacts\feasibility-compile\sg2-egress-observer\compile-only-sg2-egress.exe'
                            $guestName='sg2-egress-observer.exe'
                        } elseif ($request.Action -eq 'CopySg2MarkerObserver') {
                            $expectedHash='1F47143C549561DBE8C5AA0EFB174440764D4338E463026A18D9935088DE7C8E'
                            $source='C:\android\globalnet\artifacts\feasibility-compile\sg2-egress-observer\compile-only-sg2-marker.exe'
                            $guestName='sg2-marker-observer.exe'
                        } elseif ($request.Action -eq 'CopySg2DnsProbe') {
                            $expectedHash='2D6419ED4206D6EE5DDEEE9EAF21EC16154403823985AE48383A3645D6D55EEB'
                            $source='C:\android\globalnet\artifacts\feasibility-compile\sg2-dns-probe\compile-only-sg2-dns.exe'
                            $guestName='sg2-dns-probe.exe'
                        } elseif ($request.Action -eq 'CopySg2DnsObserver') {
                            $expectedHash='28184AE25A330383A7EAFF1A5399F8151AA0D42E691F32018FFEB43FC1458111'
                            $source='C:\android\globalnet\artifacts\feasibility-compile\sg2-dns-observer\compile-only-sg2-dns-observer.exe'
                            $guestName='sg2-dns-observer.exe'
                        } elseif ($request.Action -eq 'CopySg2DnsRuleProbe') {
                            $expectedHash='C8565F419D6E25CF338FFC752D6329CF50B490AF3CCE1BC179FC7DBD2E0BF5B5'
                            $source='C:\android\globalnet\artifacts\feasibility-compile\sg2-dns-rule-probe\compile-only-sg2-dns-rule.exe'
                            $guestName='sg2-dns-rule-probe.exe'
                        } elseif ($request.Action -eq 'CopySg2DnsHijackProbe') {
                            $expectedHash='12242B87E588F3E75540DC7D895D18716CB2CB6DFB5889AF9B2AD733A90B620C'
                            $source='C:\android\globalnet\artifacts\feasibility-compile\sg2-dns-hijack-probe\compile-only-sg2-dns-hijack.exe'
                            $guestName='sg2-dns-hijack-probe.exe'
                        } elseif ($request.Action -eq 'CopySg2DnsRestrictProbe') {
                            $expectedHash='22AF977FEEA3A0C763967C8A3E2B86D44470C5388E692F6EDD6533A470FDB01B'
                            $source='C:\android\globalnet\artifacts\feasibility-compile\sg2-dns-restrict-probe\compile-only-sg2-dns-restrict.exe'
                            $guestName='sg2-dns-restrict-probe.exe'
                        } elseif ($request.Action -eq 'CopySg2DnsAllowProbe') {
                            $expectedHash='53D69CA9A24D85B268BDA16244C0E97BD7B5113E0BEDCDE04982D974F66F886D'
                            $source='C:\android\globalnet\artifacts\feasibility-compile\sg2-dns-allow-probe\compile-only-sg2-dns-allow.exe'
                            $guestName='sg2-dns-allow-probe.exe'
                        } elseif ($request.Action -eq 'CopySg2DnsIdentityProbe') {
                            $expectedHash='89F8EC54549617C81AC9D09B8F8E983F830DCBE2395C3157E506CF5630C1C99A'
                            $source='C:\android\globalnet\artifacts\feasibility-compile\sg2-dns-identity-probe\compile-only-sg2-dns-identity.exe'
                            $guestName='sg2-dns-identity-probe.exe'
                        } elseif ($request.Action -eq 'CopySg2DnsCaseProbe') {
                            $expectedHash='825EE2A330164E0F1657DFFC53FC5AE68CE34B50A80235F7F5D65264E06882FC'
                            $source='C:\android\globalnet\artifacts\feasibility-compile\sg2-dns-case-probe\compile-only-sg2-dns-case.exe'
                            $guestName='sg2-dns-case-probe.exe'
                        } elseif ($request.Action -eq 'CopySg2DnsTelemetryObserver') {
                            $expectedHash='7FBFBADFF05C32B7C080915ACC7D193F41DEA2EEF14C41B78B610B6BCE522177'
                            $source='C:\android\globalnet\artifacts\feasibility-compile\sg2-dns-telemetry-observer\compile-only-sg2-dns-telemetry.exe'
                            $guestName='sg2-dns-telemetry-observer.exe'
                        } elseif ($request.Action -eq 'CopySg2ActiveClient') {
                            $expectedHash='8D874BA1075652D9142A487ECD6E50910D1C9B00C6EB53BF758C892C8F3D250E'
                            $source='C:\android\globalnet\artifacts\feasibility-compile\sg2-active-client\compile-only-sg2-active.exe'
                            $guestName='sg2-active-client.exe'
                        } else {
                            $expectedHash='7FAEEE2A5B0C4E130EBA585799E924F94F6EB319141B7AD3C477E55708C0342D'
                            $source='C:\android\globalnet\artifacts\feasibility-compile\integration-probe\compile-only-integration.exe'
                            $guestName='integration-probe.exe'
                        }
                        if (-not $IsolationRecoveryRunId -or $request.Sha256 -ne $expectedHash) { throw 'The approved artifact identity or isolation gate was not supplied.' }
                        Assert-GuestOperationGate
                        $file=Get-Item -LiteralPath $source -Force -ErrorAction Stop
                        if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or (Get-FileHash -LiteralPath $source -Algorithm SHA256 -ErrorAction Stop).Hash -ne $request.Sha256) { throw 'The approved source artifact was not verified.' }
                        if ($request.Action -eq 'CopyNpcapInstaller') {
                            $signature=Get-AuthenticodeSignature -LiteralPath $source -ErrorAction Stop
                            if ($signature.Status -ne 'Valid' -or $null -eq $signature.SignerCertificate -or $signature.SignerCertificate.Subject -notmatch 'CN=Nmap Software LLC') { throw 'The official Npcap signature was not validated.' }
                        }
                        $guestDir='C:\ProgramData\SNC-Isolation-Lab-ddfa9ff5706241d988fe46c0ac1eb0b6'
                        $guestFile=Join-Path $guestDir $guestName
                        $precheck=Invoke-Command -Session $guestSession -ArgumentList $guestDir,$guestFile -ScriptBlock {
                            param($Dir,$File)
                            $item=Get-Item -LiteralPath $Dir -Force -ErrorAction Stop
                            if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or (Test-Path -LiteralPath $File)) { throw 'Unexpected guest staging directory or destination.' }
                            $true
                        } -ErrorAction Stop
                        if ($precheck -ne $true) { throw 'Guest staging precheck failed.' }
                        Copy-Item -LiteralPath $source -Destination $guestFile -ToSession $guestSession -ErrorAction Stop
                        $data=Invoke-Command -Session $guestSession -ArgumentList $guestFile,$request.Sha256 -ScriptBlock {
                            param($File,$Expected)
                            $hash=(Get-FileHash -LiteralPath $File -Algorithm SHA256 -ErrorAction Stop).Hash
                            if ($hash -ne $Expected) { throw 'The guest copy hash did not match.' }
                            [pscustomobject]@{Path=$File;Sha256=$hash;Bytes=(Get-Item -LiteralPath $File).Length}
                        } -ErrorAction Stop
                    }
                    'Close' { $data=$null; $continue=$false }
                    default { throw 'Unsupported request action.' }
                }
                $result=[pscustomobject]@{Status='Success';RequestId=$requestId;AuthorizedVmId=$targetId.ToString();Action=$request.Action;Data=$data;Error=$null}
            } catch { $result=[pscustomobject]@{Status='Error';RequestId=$requestId;AuthorizedVmId=$targetId.ToString();Data=$null;Error=$_.Exception.Message} }
            $output=[IO.File]::Open($resultPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
            try { $bytes=$utf8.GetBytes(($result | ConvertTo-Json -Depth 8));$output.Write($bytes,0,$bytes.Length) } finally { $output.Dispose() }
        }
        if ($continue) { Start-Sleep -Milliseconds 500 }
    }
    Write-State 'Closed' 'SessionEnded' $guestInfo $null
} catch {
    Write-State 'Error' 'StoppedOnError' $guestInfo $_.Exception.Message
} finally {
    if ($null -ne $guestSession) { Remove-PSSession -Session $guestSession -ErrorAction SilentlyContinue }
    $credential=$null
}
