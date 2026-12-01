#requires -Version 5.1
<# Download the official Desktop installer into the guest lab and verify it. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root='C:\ProgramData\SNC-Lab-7d9acfe97bf34e608a60948a556df0bd'
$path=Join-Path $root 'SFW-1.14.4-x64.exe'
if(-not (Test-Path -LiteralPath $root -PathType Container)){throw 'The restricted guest lab directory is unavailable.'}
if(Test-Path -LiteralPath $path){throw 'Desktop installer already exists; not overwriting it.'}
$timer=[Diagnostics.Stopwatch]::StartNew();$client=[Net.WebClient]::new();$client.Headers['User-Agent']='SNC-Lab-Inspection'
try{$client.DownloadFile('https://github.com/SagerNet/sing-box/releases/download/v1.14.4/SFW-1.14.4-x64.exe',$path)}finally{$client.Dispose()}
$hash=(Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
$expected='9720433083bb00cacbc439cad79b89d337814fe8af31a8ff6f8dc5b807782446'
if($hash -ne $expected){throw 'Downloaded Desktop installer does not match the official release digest.'}
$signature=Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop
[pscustomobject]@{Phase='DesktopCandidatePrepared';Path=$path;Bytes=(Get-Item -LiteralPath $path).Length;Sha256=$hash;SignatureStatus=[string]$signature.Status;Signer=if($signature.SignerCertificate){$signature.SignerCertificate.Subject}else{$null};InstallerStarted=$false;Seconds=[Math]::Round($timer.Elapsed.TotalSeconds,2)}
