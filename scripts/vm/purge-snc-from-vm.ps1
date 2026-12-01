#requires -Version 5.1
<#
.SYNOPSIS
  Полностью и безвозвратно удаляет из авторизованной Windows 11 VM (129430c7-1424-4c24-8407-55a5ca29acac)
  все старые тестовые процессы, службы, драйверы, WFP-фильтры, маршруты, автозапуск и папки SNC / Zapret.
  НЕ откатывает VM назад, НЕ запускает никаких тестов и НЕ копирует установщик.
.DESCRIPTION
  Запускать в Windows PowerShell от имени Администратора на хосте.
  Не изменяет хост, не трогает ResultV.
  При необходимости зафиксировать очищенное состояние в новую контрольную точку добавьте -SaveCleanCheckpoint.
#>
[CmdletBinding()]
param(
    [switch]$FromClipboard,
    [switch]$SaveCleanCheckpoint
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$pr = [Security.Principal.WindowsPrincipal]::new($id)
if (-not $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Запустите этот скрипт в PowerShell от имени Администратора (требуются права Hyper-V и PowerShell Direct).'
}

. (Join-Path $PSScriptRoot 'common-vm-credential.ps1')

$vmId         = [Guid]'129430c7-1424-4c24-8407-55a5ca29acac'
$repoRoot     = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$svcExePath   = Join-Path $repoRoot 'artifacts\snc-client\snc-service.exe'
if (-not (Test-Path -LiteralPath $svcExePath -PathType Leaf)) {
    $svcExePath = Join-Path $repoRoot 'artifacts\snc-build\snc-service.exe'
}

Import-Module Hyper-V -ErrorAction Stop

Write-Host '[1/4] Проверка авторизованной VM...'
$vm = Get-VM -Id $vmId -ErrorAction Stop
if ($null -eq $vm -or $vm.Id -ne $vmId) {
    throw "Авторизованная VM $vmId не найдена."
}
if ([string]$vm.State -ne 'Running') {
    Write-Host '    VM выключена — запускаю и жду Heartbeat...'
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

Write-Host '[2/4] Подключение к VM по PowerShell Direct...'
$cred = Get-SncVmCredential -FromClipboard:$FromClipboard
$session = $null
try {
    $connWait = [Diagnostics.Stopwatch]::StartNew()
    while ($connWait.Elapsed.TotalSeconds -lt 60) {
        try {
            $session = New-PSSession -VMId $vmId -Credential $cred -ErrorAction Stop
            break
        } catch {
            Start-Sleep -Seconds 2
        }
    }
    if ($null -eq $session) {
        throw "Не удалось подключиться по PowerShell Direct к VM $vmId. Локально ничего не выполнялось."
    }

    $caption = Invoke-Command -Session $session -ScriptBlock {
        (Get-CimInstance Win32_OperatingSystem).Caption
    } -ErrorAction Stop
    if ($caption -notmatch 'Windows 11') {
        throw ("Гостевая ОС не подтверждена как Windows 11: " + $caption)
    }

    # Временно копируем snc-service.exe только ради снятия boot-time/persistent WFP-фильтров SNC, затем сразу удаляем
    $tmpCleaner = 'C:\Windows\Temp\snc-wfp-cleaner.exe'
    if (Test-Path -LiteralPath $svcExePath -PathType Leaf) {
        Copy-Item -LiteralPath $svcExePath -Destination $tmpCleaner -ToSession $session -Force -ErrorAction Stop
    }

    Write-Host '[3/4] Полная зачистка процессов, служб, драйверов, WFP-фильтров, маршрутов и файлов SNC внутри VM...'
    $result = Invoke-Command -Session $session -ArgumentList $tmpCleaner -ScriptBlock {
        param($CleanerExe)
        $ErrorActionPreference = 'Continue'

        $foundProcs = @(Get-Process -ErrorAction SilentlyContinue |
            Where-Object { $_.ProcessName -match '^(SNC-Client|snc-service|snc-singbox|sing-box|xray|winws|SNC-TestStand|snc-probe|snc-probe-x86|snc-inject-x64|snc-inject-x86|SNC-Nexus-Setup|Uninstall-SNC-Nexus)$' } |
            ForEach-Object { "$($_.ProcessName)($($_.Id))" })
        $foundSvcs = @(Get-Service -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -match '^(SNC|WinDivert|sing-box)' } |
            ForEach-Object { "$($_.Name):$($_.Status)" })
        $foundDrivers = @(Get-CimInstance Win32_SystemDriver -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -match '(WinDivert|wintun|snc)' -or $_.PathName -match '(SNC|WinDivert|wintun)' } |
            ForEach-Object { "$($_.Name):$($_.State)" })
        $foundRoutes = @(Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object { $_.DestinationPrefix -in @('0.0.0.0/1', '128.0.0.0/1') -or $_.InterfaceAlias -like 'SNC-*' -or $_.DestinationPrefix -like '10.240.*' } |
            ForEach-Object { "$($_.DestinationPrefix)->$($_.InterfaceAlias)" })
        $wfpBefore = ''
        if (Test-Path -LiteralPath $CleanerExe -PathType Leaf) {
            $wfpBefore = (& $CleanerExe --mode=verify-barrier 2>&1 | Out-String).Trim()
        }

        # 1. Снять WFP-барьеры и службу через штатный режим деинсталляции
        if (Test-Path -LiteralPath $CleanerExe -PathType Leaf) {
            & $CleanerExe --mode=uninstall --remove-barrier 2>&1 | Out-Null
            & $CleanerExe --mode=clear-barrier 2>&1 | Out-Null
        }

        # 2. Остановить и удалить все службы SNC / WinDivert / Wintun
        foreach ($sn in @('SNCNetworkController', 'WinDivert', 'WinDivert1.4')) {
            & sc.exe stop $sn 2>&1 | Out-Null
            & sc.exe delete $sn 2>&1 | Out-Null
        }
        foreach ($s in @(Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(SNC|WinDivert|sing-box)' })) {
            Stop-Service -Name $s.Name -Force -ErrorAction SilentlyContinue
            & sc.exe delete $s.Name 2>&1 | Out-Null
        }
        foreach ($d in @(Get-CimInstance Win32_SystemDriver -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(WinDivert|SNC)' })) {
            & sc.exe stop $d.Name 2>&1 | Out-Null
            & sc.exe delete $d.Name 2>&1 | Out-Null
        }

        # 3. Завершить все процессы SNC / движков / winws и остановить ETW-сессию
        foreach ($pn in @('SNC-Client', 'snc-service', 'snc-singbox', 'sing-box', 'xray', 'winws', 'SNC-TestStand', 'snc-probe', 'snc-probe-x86', 'snc-inject-x64', 'snc-inject-x86', 'SNC-Nexus-Setup', 'Uninstall-SNC-Nexus')) {
            Get-Process -Name $pn -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        }
        & logman.exe stop SNC-ProcessStart-ETW -ets 2>&1 | Out-Null
        Start-Sleep -Milliseconds 600

        # Повторная очистка WFP после завершения всех процессов
        $wfpAfter = ''
        if (Test-Path -LiteralPath $CleanerExe -PathType Leaf) {
            & $CleanerExe --mode=clear-barrier 2>&1 | Out-Null
            $wfpAfter = (& $CleanerExe --mode=verify-barrier 2>&1 | Out-String).Trim()
        }

        # 4. Удалить висящие маршруты и правила Windows Firewall от SNC
        Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object { $_.DestinationPrefix -in @('0.0.0.0/1', '128.0.0.0/1') -or $_.InterfaceAlias -like 'SNC-*' -or $_.DestinationPrefix -like '10.240.*' } |
            ForEach-Object { Remove-NetRoute -InputObject $_ -Confirm:$false -ErrorAction SilentlyContinue }
        Get-NetFirewallRule -ErrorAction SilentlyContinue |
            Where-Object { $_.DisplayName -match 'SNC|Zapret|winws' } |
            Remove-NetFirewallRule -ErrorAction SilentlyContinue

        # 5. Удалить автозапуск, задачи планировщика и запись Uninstall
        foreach ($runPath in @(
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
            'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
            'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
        )) {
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
        Get-ScheduledTask -ErrorAction SilentlyContinue |
            Where-Object { $_.TaskName -match 'SNC|Zapret|winws' } |
            ForEach-Object { Unregister-ScheduledTask -TaskName $_.TaskName -Confirm:$false -ErrorAction SilentlyContinue }
        Remove-Item -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\SNC-Nexus' -Recurse -Force -ErrorAction SilentlyContinue

        # 6. Удалить все папки старых версий, тестовых стендов и временного чистильщика
        $dirs = @(
            'C:\Program Files\SNC Nexus',
            'C:\Program Files\SNC-Nexus',
            'C:\ProgramData\SNC-Client',
            'C:\ProgramData\SNC-Client-Lab',
            'C:\ProgramData\SNC-Lab',
            'C:\ProgramData\SNC-D27-Lab',
            'C:\ProgramData\SNC-D28-Lab',
            'C:\ProgramData\SNC-Zapret-Lab',
            'C:\SNC-TestStand',
            'C:\Tools\SNC-Nexus',
            'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\SNC Nexus',
            "$env:LOCALAPPDATA\SNC-Client",
            "$env:APPDATA\SNC-Client"
        )
        foreach ($dir in $dirs) {
            if (Test-Path -LiteralPath $dir) {
                Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
        foreach ($f in @(
            'C:\Users\Public\Desktop\SNC Nexus.lnk',
            'C:\Users\user\Desktop\SNC Nexus.lnk',
            'C:\Users\user\Desktop\SNC-Client.lnk',
            $CleanerExe
        )) {
            if (Test-Path -LiteralPath $f) {
                Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue
            }
        }

        # 7. Обновить DHCP и проверить сеть (ya.ru)
        & ipconfig.exe /renew 2>&1 | Out-Null
        Start-Sleep -Seconds 1
        $curlOut = (& curl.exe -4 -sS -L -o NUL -w '%{http_code}|%{time_total}' --connect-timeout 6 --max-time 8 'https://ya.ru/' 2>&1 | Out-String).Trim()
        $curlCode = $LASTEXITCODE

        $remProcs = @(Get-Process -ErrorAction SilentlyContinue |
            Where-Object { $_.ProcessName -match '^(SNC-Client|snc-service|snc-singbox|sing-box|xray|winws|SNC-TestStand)$' } |
            ForEach-Object { $_.ProcessName })
        $remSvcs = @(Get-Service -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -match '^(SNC|WinDivert)' } |
            ForEach-Object { "$($_.Name):$($_.Status)" })
        $mps = Get-Service -Name 'MpsSvc' -ErrorAction SilentlyContinue

        [pscustomobject]@{
            FoundProcesses   = ($foundProcs -join ', ')
            FoundServices    = ($foundSvcs -join ', ')
            FoundDrivers     = ($foundDrivers -join ', ')
            FoundRoutes      = ($foundRoutes -join ', ')
            WfpBefore        = $wfpBefore
            WfpAfter         = $wfpAfter
            RemainingProcs   = ($remProcs -join ', ')
            RemainingSvcs    = ($remSvcs -join ', ')
            MpsSvc           = if ($mps) { [string]$mps.Status } else { 'Missing' }
            NetworkProbeExit = $curlCode
            NetworkProbeOut  = $curlOut
        }
    } -ErrorAction Stop

    Write-Host '[4/4] Отчёт очистки VM:'
    Write-Host ("    Было найдено процессов : " + $(if ($result.FoundProcesses) { $result.FoundProcesses } else { 'нет' }))
    Write-Host ("    Было найдено служб     : " + $(if ($result.FoundServices)  { $result.FoundServices }  else { 'нет' }))
    Write-Host ("    Было найдено драйверов : " + $(if ($result.FoundDrivers)   { $result.FoundDrivers }   else { 'нет' }))
    Write-Host ("    Было найдено маршрутов : " + $(if ($result.FoundRoutes)    { $result.FoundRoutes }    else { 'нет' }))
    Write-Host ("    WFP ДО очистки         : " + $result.WfpBefore)
    Write-Host ("    WFP ПОСЛЕ очистки      : " + $result.WfpAfter)
    Write-Host ("    Осталось процессов     : " + $(if ($result.RemainingProcs) { $result.RemainingProcs } else { '0 (чисто)' }))
    Write-Host ("    Осталось служб         : " + $(if ($result.RemainingSvcs)  { $result.RemainingSvcs }  else { '0 (чисто)' }))
    Write-Host ("    MpsSvc (Firewall)      : " + $result.MpsSvc)
    Write-Host ("    Проверка сети (ya.ru)  : exit=" + $result.NetworkProbeExit + ' | ' + $result.NetworkProbeOut)

    if ($SaveCleanCheckpoint) {
        $snapName = 'SNC-Win11-Purged-Clean-' + (Get-Date -Format 'yyyyMMdd-HHmmss')
        $snap = Checkpoint-VM -VM $vm -SnapshotName $snapName -Passthru -Confirm:$false -ErrorAction Stop
        Write-Host ("    Создана новая чистая контрольная точка: {0} (ID={1})" -f $snap.Name, $snap.Id)
    }
} finally {
    if ($null -ne $session) {
        Remove-PSSession -Session $session -ErrorAction SilentlyContinue
    }
    $cred = $null
}
