#requires -Version 5.1
<# Read-only version and protocol capabilities of the Windows-provided curl. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$curl=Join-Path $env:SystemRoot 'System32\curl.exe'
if(-not (Test-Path -LiteralPath $curl -PathType Leaf)){throw 'Windows curl.exe was not found.'}
$lines=@(& $curl --version 2>&1)
if($LASTEXITCODE -ne 0){throw "curl version failed with exit code $LASTEXITCODE."}
[pscustomobject]@{Executable=$curl;VersionOutput=@($lines | ForEach-Object {[string]$_});ChangesMade=$false}
