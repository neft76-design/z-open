#requires -Version 5.1
<# Read-only inspection of existing lab executables and observer. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root='C:\ProgramData\SNC-Lab-7d9acfe97bf34e608a60948a556df0bd'
$observer=Join-Path $root 'probe-external-observer-v2.ps1'
$clients=Join-Path $root 'test-clients'
$observerItem=Get-Item -LiteralPath $observer -Force -ErrorAction Stop
if($observerItem.PSIsContainer -or ($observerItem.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Observer is not a normal file.'}
$observerBody=[IO.File]::ReadAllText($observer)
$observerAddresses=[regex]::Matches($observerBody,"(?i)\[Net\.IPAddress\]::Parse\('(?<ip>[0-9.]+)'\)")
$addressValid=@(foreach($match in $observerAddresses){$address=[Net.IPAddress]::None;([Net.IPAddress]::TryParse($match.Groups['ip'].Value,[ref]$address) -and $address.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork)})
$arp='C:\ProgramData\SNC-Isolation-Lab-ddfa9ff5706241d988fe46c0ac1eb0b6\arp-probe.exe'
$identities=@(foreach($label in @('vpn','direct','block')){
    $path=Join-Path $clients ('snc-'+$label+'-test.exe')
    $file=Get-Item -LiteralPath $path -Force -ErrorAction Stop
    if($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Client is not a normal file.'}
    $signature=Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop
    [pscustomobject]@{Label=$label;Sha256=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash;Signature=[string]$signature.Status;Signer=if($signature.SignerCertificate){$signature.SignerCertificate.Subject}else{$null}}
})
[pscustomobject]@{Phase='ReadOnlyRoutingPreconditions';ObserverSha256=(Get-FileHash -LiteralPath $observer -Algorithm SHA256).Hash;ObserverHasTwoLiteralIpv4=($observerAddresses.Count -eq 2 -and $addressValid.Count -eq 2 -and @($addressValid | Where-Object {-not $_}).Count -eq 0);ArpProbeSha256=(Get-FileHash -LiteralPath $arp -Algorithm SHA256 -ErrorAction Stop).Hash;Clients=$identities;OriginalServiceStatus=[string](Get-Service -Name 'sing-box-daemon' -ErrorAction Stop).Status;OriginalTunPresent=($null -ne (Get-NetAdapter -Name 'SNC-Lab-TUN' -IncludeHidden -ErrorAction SilentlyContinue));ExperimentalTunPresent=($null -ne (Get-NetAdapter -Name 'SNC-Isolation-TUN' -IncludeHidden -ErrorAction SilentlyContinue));ChangesMade=$false}
