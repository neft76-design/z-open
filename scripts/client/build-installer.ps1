#requires -Version 5.1
<#
.SYNOPSIS
  Собирает автономный установщик/деинсталлятор Windows SNC-Nexus-Setup.exe
  с вшитым комплектом snc-client.zip (только сборка и unit-тесты, без запуска на хосте).
#>
[CmdletBinding()]
param(
    [switch]$RebuildBinaries
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot    = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$zipSrc      = Join-Path $repoRoot 'artifacts\snc-client.zip'
$installerDir = Join-Path $repoRoot 'src\installer'
$payloadDir  = Join-Path $installerDir 'payload'
$payloadZip  = Join-Path $payloadDir 'snc-client.zip'
$outExe      = Join-Path $repoRoot 'artifacts\SNC-Nexus-Setup.exe'

Write-Host '[1/4] Обновление клиентского комплекта snc-client.zip...'
& (Join-Path $PSScriptRoot 'build-client.ps1') -RebuildBinaries:$RebuildBinaries

Write-Host '[2/4] Подготовка встроенного payload для установщика...'
New-Item -ItemType Directory -Force -Path $payloadDir | Out-Null
Copy-Item -LiteralPath $zipSrc -Destination $payloadZip -Force

Write-Host '[3/4] Проверка модульных тестов src\installer...'
Push-Location $installerDir
try {
    $env:CGO_ENABLED = '0'
    go mod tidy
    if ($LASTEXITCODE -ne 0) { throw "go mod tidy failed: $LASTEXITCODE" }
    go vet ./...
    if ($LASTEXITCODE -ne 0) { throw "go vet failed: $LASTEXITCODE" }
    go test -count=1 ./...
    if ($LASTEXITCODE -ne 0) { throw "go test failed: $LASTEXITCODE" }

    Write-Host '[4/4] Компиляция SNC-Nexus-Setup.exe...'
    go build -ldflags '-H=windowsgui -s -w' -o $outExe .
    if ($LASTEXITCODE -ne 0) { throw "go build failed: $LASTEXITCODE" }
} finally {
    Pop-Location
}

$item = Get-Item -LiteralPath $outExe
$sha = (Get-FileHash -LiteralPath $outExe -Algorithm SHA256).Hash.ToLowerInvariant()
Write-Host ("Установщик готов: {0} ({1} байт)" -f $item.FullName, $item.Length)
Write-Host ("SHA-256: {0}" -f $sha)
