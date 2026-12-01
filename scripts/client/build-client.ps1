#requires -Version 5.1
<#
.SYNOPSIS
  Сборка дистрибутива SNC Nexus (SNC-Client.exe + все движки Xray/sing-box/WFP/env-guard)
  в artifacts\snc-client и архив artifacts\snc-client.zip (только упаковка, без запуска сети).
#>
[CmdletBinding()]
param(
    [switch]$RebuildBinaries
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$srcRoot = Join-Path $repoRoot 'src'
$buildDir = Join-Path $repoRoot 'artifacts\snc-build'
$xrayDir = Join-Path $repoRoot 'artifacts\xray-core'
$bundleDir = Join-Path $repoRoot 'artifacts\snc-client'
$zipPath = Join-Path $repoRoot 'artifacts\snc-client.zip'

if ($RebuildBinaries) {
    Write-Host '[1/4] Сборка React-интерфейса...'
    Push-Location (Join-Path $srcRoot 'client\frontend')
    try {
        npm run build
        if ($LASTEXITCODE -ne 0) { throw "npm run build failed: $LASTEXITCODE" }
    } finally {
        Pop-Location
    }

    Write-Host '[2/4] Сборка Go-бинарников (snc-service, snc-singbox, SNC-Client)...'
    Push-Location $srcRoot
    try {
        go build -ldflags '-s -w' -o (Join-Path $buildDir 'snc-service.exe') ./service
        if ($LASTEXITCODE -ne 0) { throw "build snc-service failed: $LASTEXITCODE" }
    } finally {
        Pop-Location
    }

    Push-Location (Join-Path $srcRoot 'singbox-worker')
    try {
        go build -tags 'with_gvisor,with_utls,with_quic,with_wireguard,with_clash_api,with_purego' -ldflags '-s -w' -o (Join-Path $buildDir 'snc-singbox.exe') .
        if ($LASTEXITCODE -ne 0) { throw "build snc-singbox failed: $LASTEXITCODE" }
    } finally {
        Pop-Location
    }

    Push-Location (Join-Path $srcRoot 'client')
    try {
        go build -tags 'desktop,production' -ldflags '-H=windowsgui -s -w' -o (Join-Path $buildDir 'SNC-Client.exe') .
        if ($LASTEXITCODE -ne 0) { throw "build SNC-Client failed: $LASTEXITCODE" }
    } finally {
        Pop-Location
    }
}

Write-Host '[3/4] Подготовка комплекта artifacts\snc-client...'
$sources = @(
    @{ Path = (Join-Path $buildDir 'SNC-Client.exe'); Name = 'SNC-Client.exe' },
    @{ Path = (Join-Path $buildDir 'snc-service.exe'); Name = 'snc-service.exe' },
    @{ Path = (Join-Path $buildDir 'snc-singbox.exe'); Name = 'snc-singbox.exe' },
    @{ Path = (Join-Path $buildDir 'snc-probe.exe'); Name = 'snc-probe.exe' },
    @{ Path = (Join-Path $buildDir 'snc-probe-x86.exe'); Name = 'snc-probe-x86.exe' },
    @{ Path = (Join-Path $buildDir 'snc-env-guard.dll'); Name = 'snc-env-guard.dll' },
    @{ Path = (Join-Path $buildDir 'snc-env-guard-x64.dll'); Name = 'snc-env-guard-x64.dll' },
    @{ Path = (Join-Path $buildDir 'snc-env-guard-x86.dll'); Name = 'snc-env-guard-x86.dll' },
    @{ Path = (Join-Path $buildDir 'snc-inject-x64.exe'); Name = 'snc-inject-x64.exe' },
    @{ Path = (Join-Path $buildDir 'snc-inject-x86.exe'); Name = 'snc-inject-x86.exe' },
    @{ Path = (Join-Path $xrayDir 'xray.exe'); Name = 'xray.exe' },
    @{ Path = (Join-Path $xrayDir 'wintun.dll'); Name = 'wintun.dll' }
)

foreach ($item in $sources) {
    if (-not (Test-Path -LiteralPath $item.Path -PathType Leaf)) {
        throw ("Отсутствует обязательный бинарный файл: " + $item.Path)
    }
}

if (Test-Path -LiteralPath $bundleDir) {
    Remove-Item -LiteralPath $bundleDir -Recurse -Force
}
New-Item -ItemType Directory -Force -Path $bundleDir | Out-Null

foreach ($item in $sources) {
    Copy-Item -LiteralPath $item.Path -Destination (Join-Path $bundleDir $item.Name) -Force
}

$readmeText = @"
SNC Nexus - автономный клиент изолированных сетевых пулов для Windows 11
========================================================================

Состав комплекта:
- SNC-Client.exe       : настольный интерфейс (Wails v2 + React + системный трей)
- snc-service.exe      : системная служба маршрутизации, WFP fail-closed барьеров и IPC
- xray.exe             : транспортное ядро для VLESS (XHTTP/TCP/WS/gRPC/HTTPUpgrade/TLS/Reality), VMess, Trojan, Shadowsocks, SOCKS5, HTTP
- snc-singbox.exe      : транспортное ядро для WireGuard, AmneziaWG 1.0/2.0, Hysteria2, TUIC
- wintun.dll           : драйвер виртуальных TUN-адаптеров (до 4 независимых пулов SNC-Pool1..4-TUN)
- snc-env-guard*.dll   : изоляция видимости адаптеров/сокетов для приложений пула
- snc-inject-*.exe     : вспомогательный модуль автопривязки запущенных процессов

Запуск:
1. Распакуйте все файлы в одну папку (например, C:\Program Files\SNC-Nexus или в рабочую папку внутри тестовой VM).
2. Запускайте SNC-Client.exe от имени администратора для установки службы SNCNetworkController и применения WFP-правил.
3. Все учётные данные серверов шифруются локально через Windows DPAPI в %ProgramData%\SNC-Client\vault.json.
"@
$utf8NoBom = [Text.UTF8Encoding]::new($false)
[IO.File]::WriteAllText((Join-Path $bundleDir 'README_CLIENT.txt'), $readmeText, $utf8NoBom)

$hashes = Get-ChildItem -LiteralPath $bundleDir -File | Sort-Object Name | ForEach-Object {
    $h = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    "$h *$($_.Name)"
}
[IO.File]::WriteAllLines((Join-Path $bundleDir 'MANIFEST_SHA256.txt'), $hashes, $utf8NoBom)

Write-Host '[4/4] Создание архива artifacts\snc-client.zip...'
if (Test-Path -LiteralPath $zipPath) {
    Remove-Item -LiteralPath $zipPath -Force
}
Compress-Archive -Path (Join-Path $bundleDir '*') -DestinationPath $zipPath -CompressionLevel Optimal -Force

Write-Host ('Готово: ' + $bundleDir)
Write-Host ('Архив:  ' + $zipPath + ' (' + (Get-Item $zipPath).Length + ' байт)')
