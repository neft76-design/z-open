#requires -Version 5.1
<# Read-only runtime inventory for a possible ETW observer. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$framework=[Runtime.InteropServices.RuntimeEnvironment]::GetRuntimeDirectory()
$csc=Join-Path $framework 'csc.exe'
$dotnet=Get-Command dotnet.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
$msbuild=Get-Command MSBuild.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
$frameworkRelease=(Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -Name Release -ErrorAction SilentlyContinue).Release
[pscustomobject]@{Phase='ReadOnlyEtwRuntimeInventory';FrameworkVersion=[Environment]::Version.ToString();FrameworkCSharpCompilerPresent=(Test-Path -LiteralPath $csc -PathType Leaf);DotNetApplicationPresent=($null -ne $dotnet);MSBuildApplicationPresent=($null -ne $msbuild);FrameworkRelease=if($frameworkRelease){[int]$frameworkRelease}else{$null};ChangesMade=$false}
