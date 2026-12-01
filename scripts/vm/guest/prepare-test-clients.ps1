#requires -Version 5.1
<# Create three distinct paths from the signed Windows PowerShell test client. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root='C:\ProgramData\SNC-Lab-7d9acfe97bf34e608a60948a556df0bd'
$clients=Join-Path $root 'test-clients'
if(-not (Test-Path -LiteralPath $root -PathType Container)){throw 'The guest laboratory directory is absent.'}
if(Test-Path -LiteralPath $clients){throw 'The test clients directory already exists.'}
$source=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
if(-not (Test-Path -LiteralPath $source -PathType Leaf)){throw 'The Windows PowerShell executable was not found.'}
$sourceSignature=Get-AuthenticodeSignature -LiteralPath $source -ErrorAction Stop
if([string]$sourceSignature.Status -ne 'Valid'){throw 'The Windows PowerShell test client signature is not valid.'}
$sourceHash=(Get-FileHash -LiteralPath $source -Algorithm SHA256 -ErrorAction Stop).Hash
$directory=New-Item -ItemType Directory -Path $clients -ErrorAction Stop
if($directory.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Unexpected test clients directory.'}
$output=@(foreach($route in @('vpn','direct','block')){
    $destination=Join-Path $clients ('snc-'+$route+'-test.exe')
    [IO.File]::Copy($source,$destination,$false)
    $copyHash=(Get-FileHash -LiteralPath $destination -Algorithm SHA256 -ErrorAction Stop).Hash
    $signature=Get-AuthenticodeSignature -LiteralPath $destination -ErrorAction Stop
    if($copyHash -ne $sourceHash -or [string]$signature.Status -ne 'Valid'){throw "The $route test client copy is not verified."}
    $version=@(& $destination -NoLogo -NoProfile -NonInteractive -Command '[Console]::WriteLine($PSVersionTable.PSVersion.ToString())' 2>&1)
    $exitCode=$LASTEXITCODE
    [pscustomobject]@{Route=$route;Path=$destination;Sha256=$copyHash;Signature=[string]$signature.Status;ExitCode=$exitCode;VersionOutput=@($version | ForEach-Object {[string]$_})}
})
[pscustomobject]@{Status=if(@($output | Where-Object {$_.ExitCode -ne 0}).Count -eq 0){'Success'}else{'Error'};Source=$source;Clients=$output;NetworkChanged=$false}
