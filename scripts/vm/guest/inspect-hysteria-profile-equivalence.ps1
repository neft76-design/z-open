#requires -Version 5.1
<# Compare guest VPN profiles in memory. Never return credentials or endpoints. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$source='C:\ProgramData\SNC-Lab-7d9acfe97bf34e608a60948a556df0bd\hysteria-outbound.json'
$desktop='C:\ProgramData\sing-box\profiles\26d3ee3b-d339-4922-935e-8a3d78ef0cb4.json'
$a=$null;$b=$null
try {
    $a=Get-Content -Raw -Encoding UTF8 -LiteralPath $source -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    $config=Get-Content -Raw -Encoding UTF8 -LiteralPath $desktop -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    $matches=@($config.outbounds | Where-Object {$_.type -eq 'hysteria2' -and $_.tag -eq 'vpn'})
    if($matches.Count -ne 1){throw 'Outbound not unique.'}
    $b=$matches[0]
    $address=[Net.IPAddress]::None
    $literal=[Net.IPAddress]::TryParse([string]$b.server,[ref]$address) -and $address.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork
    [pscustomobject]@{Phase='HysteriaProfileEquivalence';CredentialsMatch=([string]$a.password -ceq [string]$b.password);PortMatch=([int]$a.server_port -eq [int]$b.server_port);TlsNameMatch=([string]$a.tls.server_name -ceq [string]$b.tls.server_name);TlsVerificationEnabled=([bool]$a.tls.enabled -and -not [bool]$a.tls.insecure -and [bool]$b.tls.enabled -and -not [bool]$b.tls.insecure);ObfuscationMatches=([string]$a.obfs.type -ceq [string]$b.obfs.type -and [string]$a.obfs.password -ceq [string]$b.obfs.password);DesktopEndpointIsIpv4Literal=$literal;SecretsReturned=$false;ChangesMade=$false}
}catch{throw 'Could not compare existing VPN profiles safely.'}finally{$a=$null;$b=$null;$config=$null}
