#requires -Version 5.1
<#
.SYNOPSIS
  Откатывает авторизованную Windows 11 VM (129430c7-1424-4c24-8407-55a5ca29acac) к проверенной
  контрольной точке ae365d7d..., полностью очищает гостевую ОС от любых следов прежних версий
  SNC / SNC Nexus / SNC-Client, создаёт свежую чистую контрольную точку для установки с нуля
  и (по умолчанию) копирует новый SNC-Nexus-Setup.exe на Рабочий стол внутри VM.
.DESCRIPTION
  Запускать в Windows PowerShell от имени Администратора на хосте.
  Не изменяет сеть хоста, не удаляет прежнюю резервную контрольную точку ae365d7d...
  и никогда не выполняет гостевые команды локально при ошибке PowerShell Direct.
#>
[CmdletBinding()]
param(
    [switch]$FromClipboard,
    [switch]$SkipCopyInstaller,
    [switch]$SkipNewCheckpoint
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$pr = [Security.Principal.WindowsPrincipal]::new($id)
if (-not $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Запустите этот скрипт в PowerShell от имени Администратора (требуются права Hyper-V и PowerShell Direct).'
}

. (Join-Path $PSScriptRoot 'common-vm-credential.ps1')

$vmId           = [Guid]'129430c7-1424-4c24-8407-55a5ca29acac'
$baseSnapId     = [Guid]'ae365d7d-28c9-4603-adc0-60fcf0b0deff'
$baseSnapName   = 'SNC-Win11-Recovery-f04890e80b7747d48f6a3c27114665c7'
$repoRoot       = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$setupExePath   = Join-Path $repoRoot 'artifacts\SNC-Nexus-Setup.exe'
$svcExeHostPath = Join-Path $repoRoot 'artifacts\snc-client\snc-service.exe'
if (-not (Test-Path -LiteralPath $svcExeHostPath -PathType Leaf)) {
    $svcExeHostPath = Join-Path $repoRoot 'artifacts\snc-build\snc-service.exe'
}

Import-Module Hyper-V -ErrorAction Stop

Write-Host '[1/6] Проверка авторизованной VM и базовой контрольной точки...'
$vm = Get-VM -Id $vmId -ErrorAction Stop
if ($null -eq $vm -or $vm.Id -ne $vmId) {
    throw "Авторизованная VM $vmId не найдена."
}
$snap = @(Get-VMSnapshot -VM $vm -ErrorAction Stop | Where-Object { $_.Id -eq $baseSnapId -and $_.Name -eq $baseSnapName })
if ($snap.Count -ne 1) {
    throw "Базовая контрольная точка $baseSnapName ($baseSnapId) не найдена."
}

Write-Host '[2/6] Откат VM к базовой контрольной точке и ожидание запуска...'
Restore-VMSnapshot -VMSnapshot $snap[0] -Confirm:$false -ErrorAction Stop
$vm = Get-VM -Id $vmId -ErrorAction Stop
if ($vm.State -ne 'Running') {
    Start-VM -VM $vm -ErrorAction Stop
}
$hbWait = [Diagnostics.Stopwatch]::StartNew()
while ($hbWait.Elapsed.TotalSeconds -lt 120) {
    $hb = Get-VMIntegrationService -VM $vm -ErrorAction SilentlyContinue |
        Where-Object { $_.Id -like '*84EAAE65-2F2E-45F5-9BB5-0E857DC8EB47*' } |
        Select-Object -First 1
    if ($hb -and $hb.PrimaryOperationalStatus -eq 'Ok') {
        break
    }
    Start-Sleep -Seconds 2
}

Write-Host '[3/6] Подключение по PowerShell Direct строго к GUID VM...'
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
        throw "Не удалось открыть PowerShell Direct к VM $vmId. Гостевые команды не выполнялись."
    }

    $guestCheck = Invoke-Command -Session $session -ScriptBlock {
        [pscustomobject]@{
            Caption      = (Get-CimInstance Win32_OperatingSystem).Caption
            ComputerName = $env:COMPUTERNAME
            UserName     = $env:USERNAME
        }
    } -ErrorAction Stop
    if ($guestCheck.Caption -notmatch 'Windows 11') {
        throw ("Гостевая ОС не подтверждена как Windows 11: " + $guestCheck.Caption)
    }
    Write-Host ("    Подключено: {0} ({1}, пользователь {2})" -f $guestCheck.ComputerName, $guestCheck.Caption, $guestCheck.UserName)

    Write-Host '[4/6] Полная очистка прежних версий SNC / SNC Nexus внутри VM...'
    # Временно скопируем snc-service.exe, чтобы гарантированно снять любые старые WFP-фильтры SNC (если были)
    $tmpCleaner = 'C:\Windows\Temp\snc-clean-svc.exe'
    if (Test-Path -LiteralPath $svcExeHostPath -PathType Leaf) {
        Copy-Item -LiteralPath $svcExeHostPath -Destination $tmpCleaner -ToSession $session -Force -ErrorAction Stop
    }

    $cleanReport = Invoke-Command -Session $session -ArgumentList $tmpCleaner -ScriptBlock {
        param($CleanerExe)
        $ErrorActionPreference = 'Continue'

        # 1. Снять службу, драйверы WinDivert/SNC и любые WFP-фильтры провайдера SNC (включая boot-time/persistent)
        if (Test-Path -LiteralPath $CleanerExe -PathType Leaf) {
            & $CleanerExe --mode=uninstall --remove-barrier 2>&1 | Out-Null
            & $CleanerExe --mode=clear-barrier 2>&1 | Out-Null
        }

        foreach ($svcName in @('SNCNetworkController', 'WinDivert', 'WinDivert1.4')) {
            & sc.exe stop $svcName 2>&1 | Out-Null
            & sc.exe delete $svcName 2>&1 | Out-Null
        }
        foreach ($s in @(Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'SNC*' -or $_.Name -like 'WinDivert*' })) {
            if ($s.Status -ne 'Stopped') {
                Stop-Service -Name $s.Name -Force -ErrorAction SilentlyContinue
            }
            & sc.exe delete $s.Name 2>&1 | Out-Null
        }

        # 2. Завершить возможные старые процессы клиента / движков / winws и ETW-сессию
        foreach ($procName in @('SNC-Client', 'snc-service', 'snc-singbox', 'xray', 'winws', 'SNC-TestStand', 'Uninstall-SNC-Nexus', 'SNC-Nexus-Setup')) {
            Get-Process -Name $procName -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        }
        & logman.exe stop SNC-ProcessStart-ETW -ets 2>&1 | Out-Null
        Start-Sleep -Milliseconds 600

        if (Test-Path -LiteralPath $CleanerExe -PathType Leaf) {
            & $CleanerExe --mode=clear-barrier 2>&1 | Out-Null
        }

        # 2b. Удалить висящие split-маршруты, автозапуск и задачи планировщика
        Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object { $_.DestinationPrefix -in @('0.0.0.0/1', '128.0.0.0/1') -or $_.InterfaceAlias -like 'SNC-*' } |
            ForEach-Object { Remove-NetRoute -InputObject $_ -Confirm:$false -ErrorAction SilentlyContinue }
        foreach ($runPath in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run')) {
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
        Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -match 'SNC|Zapret|winws' } |
            ForEach-Object { Unregister-ScheduledTask -TaskName $_.TaskName -Confirm:$false -ErrorAction SilentlyContinue }

        # 3. Удалить каталоги прежних версий и тестовых стендов
        $dirsToRemove = @(
            'C:\Program Files\SNC Nexus',
            'C:\Program Files\SNC-Nexus',
            'C:\ProgramData\SNC-Client',
            'C:\ProgramData\SNC-Client-Lab',
            'C:\ProgramData\SNC-Lab',
            'C:\ProgramData\SNC-D28-Lab',
            'C:\ProgramData\SNC-D27-Lab',
            'C:\ProgramData\SNC-Zapret-Lab',
            'C:\SNC-TestStand',
            'C:\Tools\SNC-Nexus',
            'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\SNC Nexus',
            "$env:LOCALAPPDATA\SNC-Client",
            "$env:APPDATA\SNC-Client"
        )
        foreach ($d in $dirsToRemove) {
            if (Test-Path -LiteralPath $d) {
                Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue
            }
        }

        # 4. Удалить старые ярлыки и установщики на Рабочем столе
        $filesToRemove = @(
            'C:\Users\Public\Desktop\SNC Nexus.lnk',
            'C:\Users\user\Desktop\SNC Nexus.lnk',
            'C:\Users\user\Desktop\SNC-Client.lnk',
            'C:\Users\user\Desktop\SNC-Nexus-Setup.exe',
            'C:\Users\user\Desktop\snc-client.zip',
            $CleanerExe
        )
        foreach ($f in $filesToRemove) {
            if (Test-Path -LiteralPath $f) {
                Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue
            }
        }

        # 5. Удалить запись из «Установка и удаление программ»
        $uninstKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\SNC-Nexus'
        if (Test-Path -LiteralPath $uninstKey) {
            Remove-Item -LiteralPath $uninstKey -Recurse -Force -ErrorAction SilentlyContinue
        }

        $svcAfter = Get-Service -Name 'SNCNetworkController' -ErrorAction SilentlyContinue
        $mps = Get-Service -Name 'MpsSvc' -ErrorAction SilentlyContinue
        [pscustomobject]@{
            ServiceAbsent        = ($null -eq $svcAfter)
            ProgramFilesAbsent   = (-not (Test-Path -LiteralPath 'C:\Program Files\SNC Nexus'))
            ProgramDataAbsent    = (-not (Test-Path -LiteralPath 'C:\ProgramData\SNC-Client'))
            UninstallKeyAbsent   = (-not (Test-Path -LiteralPath $uninstKey))
            MpsSvcStatus         = if ($mps) { [string]$mps.Status } else { 'Missing' }
        }
    } -ErrorAction Stop

    Write-Host ("    Результат очистки: ServiceAbsent={0}, ProgramFilesAbsent={1}, ProgramDataAbsent={2}, UninstallKeyAbsent={3}, MpsSvc={4}" -f `
        $cleanReport.ServiceAbsent, $cleanReport.ProgramFilesAbsent, $cleanReport.ProgramDataAbsent, $cleanReport.UninstallKeyAbsent, $cleanReport.MpsSvcStatus)

    if (-not ($cleanReport.ServiceAbsent -and $cleanReport.ProgramFilesAbsent -and $cleanReport.ProgramDataAbsent -and $cleanReport.UninstallKeyAbsent)) {
        throw 'Проверка чистоты внутри VM выявила оставшиеся следы прежней версии.'
    }

    if (-not $SkipNewCheckpoint) {
        Write-Host '[5/6] Создание новой чистой контрольной точки (до установки SNC Nexus)...'
        $newSnapName = 'SNC-Win11-Clean-PreInstall-' + (Get-Date -Format 'yyyyMMdd-HHmmss')
        $newSnap = Checkpoint-VM -VM $vm -SnapshotName $newSnapName -Passthru -Confirm:$false -ErrorAction Stop
        Write-Host ("    Создана чистая контрольная точка: {0} (ID={1})" -f $newSnap.Name, $newSnap.Id)
    } else {
        Write-Host '[5/6] Создание новой контрольной точки пропущено (-SkipNewCheckpoint).'
    }

    if (-not $SkipCopyInstaller) {
        if (-not (Test-Path -LiteralPath $setupExePath -PathType Leaf)) {
            throw "Установщик не найден на хосте: $setupExePath"
        }
        Write-Host '[6/6] Копирование нового SNC-Nexus-Setup.exe на Рабочий стол внутри VM...'
        Copy-Item -LiteralPath $setupExePath -Destination 'C:\Users\user\Desktop\SNC-Nexus-Setup.exe' -ToSession $session -Force -ErrorAction Stop
        $remoteItem = Invoke-Command -Session $session -ScriptBlock {
            $p = 'C:\Users\user\Desktop\SNC-Nexus-Setup.exe'
            if (Test-Path -LiteralPath $p) {
                $i = Get-Item -LiteralPath $p
                $h = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant()
                [pscustomobject]@{ Path = $p; Size = $i.Length; SHA256 = $h }
            }
        } -ErrorAction Stop
        Write-Host ("    Готово: {0} ({1} байт, SHA-256={2})" -f $remoteItem.Path, $remoteItem.Size, $remoteItem.SHA256)
    } else {
        Write-Host '[6/6] Копирование установщика пропущено (-SkipCopyInstaller).'
    }

    Write-Host ''
    Write-Host 'VM полностью очищена от прежних версий и готова к установке SNC Nexus с нуля.'
} finally {
    if ($null -ne $session) {
        Remove-PSSession -Session $session -ErrorAction SilentlyContinue
    }
    $cred = $null
}
