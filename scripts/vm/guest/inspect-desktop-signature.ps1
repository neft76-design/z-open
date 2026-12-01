#requires -Version 5.1
<# Inspect the verified Desktop release's Authenticode result without running it. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$path='C:\ProgramData\SNC-Lab-7d9acfe97bf34e608a60948a556df0bd\SFW-1.14.4-x64.exe'
$sig=Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop
$chain=[Security.Cryptography.X509Certificates.X509Chain]::new()
$chain.ChainPolicy.RevocationMode=[Security.Cryptography.X509Certificates.X509RevocationMode]::Online
$chainOk=$false;$issues=@()
if($null -ne $sig.SignerCertificate){$chainOk=$chain.Build($sig.SignerCertificate);$issues=@($chain.ChainStatus | ForEach-Object {[pscustomobject]@{Status=[string]$_.Status;Information=[string]$_.StatusInformation}})}
[pscustomobject]@{Phase='DesktopSignature';Status=[string]$sig.Status;StatusMessage=[string]$sig.StatusMessage;Signer=if($sig.SignerCertificate){$sig.SignerCertificate.Subject}else{$null};Issuer=if($sig.SignerCertificate){$sig.SignerCertificate.Issuer}else{$null};NotBefore=if($sig.SignerCertificate){$sig.SignerCertificate.NotBefore.ToString('o')}else{$null};NotAfter=if($sig.SignerCertificate){$sig.SignerCertificate.NotAfter.ToString('o')}else{$null};TimestampPresent=($null -ne $sig.TimeStamperCertificate);ChainValid=$chainOk;ChainIssues=$issues}
