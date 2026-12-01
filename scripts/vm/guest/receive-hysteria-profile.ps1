#requires -Version 5.1
<#
.SYNOPSIS
  Receive an existing Hysteria 2 URI through a local protected prompt.
.DESCRIPTION
  The URI is never returned, logged or placed in a command line. The resulting
  runtime outbound JSON necessarily contains secrets and is written only inside
  the guest's restricted lab directory, outside Git and documentation.
#>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root='C:\ProgramData\SNC-Lab-7d9acfe97bf34e608a60948a556df0bd'
$path=Join-Path $root 'hysteria-outbound.json'
if(-not (Test-Path -LiteralPath $root -PathType Container)){throw 'The guest laboratory directory is absent.'}
if(Test-Path -LiteralPath $path){throw 'A Hysteria profile already exists in the guest lab; it was not overwritten.'}
$received=Get-Credential -UserName 'Hysteria2Profile' -Message 'Paste the complete Hysteria 2 URI into the PASSWORD field. It will be kept out of chat and logs.'
if($null -eq $received){throw 'Hysteria profile entry was canceled.'}
$bstr=[IntPtr]::Zero;$plain=$null;$uri=$null;$outbound=$null
try{
    $bstr=[Runtime.InteropServices.Marshal]::SecureStringToBSTR($received.Password)
    $plain=[Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
    try{
        $uri=[Uri]::new($plain)
        if($uri.Scheme -notin @('hy2','hysteria2') -or [string]::IsNullOrWhiteSpace($uri.Host) -or [string]::IsNullOrWhiteSpace($uri.UserInfo)){throw 'invalid'}
        Add-Type -AssemblyName System.Web
        $query=[System.Web.HttpUtility]::ParseQueryString($uri.Query)
        $serverPort=if($uri.Port -gt 0){$uri.Port}else{443}
        if($serverPort -lt 1 -or $serverPort -gt 65535){throw 'invalid'}
        $password=[Uri]::UnescapeDataString($uri.UserInfo)
        $sni=if(-not [string]::IsNullOrWhiteSpace($query['sni'])){$query['sni']}else{$uri.Host}
        if([string]::IsNullOrWhiteSpace($password) -or [string]::IsNullOrWhiteSpace($sni)){throw 'invalid'}
        if($query['insecure'] -in @('1','true','yes')){throw 'invalid'}
        $outbound=[ordered]@{type='hysteria2';tag='vpn';server=$uri.Host;server_port=$serverPort;password=$password;tls=[ordered]@{enabled=$true;server_name=$sni;insecure=$false}}
        if(-not [string]::IsNullOrWhiteSpace($query['obfs'])){
            if($query['obfs'] -ne 'salamander' -or [string]::IsNullOrWhiteSpace($query['obfs-password'])){throw 'invalid'}
            $outbound.obfs=[ordered]@{type='salamander';password=$query['obfs-password']}
        }
    }catch{throw 'The supplied profile is not a supported secure Hysteria 2 URI.'}
    $bytes=[Text.UTF8Encoding]::new($false).GetBytes(($outbound | ConvertTo-Json -Depth 8))
    $file=[IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try{$file.Write($bytes,0,$bytes.Length)}finally{$file.Dispose()}
    $acl=Get-Acl -LiteralPath $path -ErrorAction Stop
    $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
    $allowed=@($identity.User.Value,'S-1-5-18','S-1-5-32-544')
    $unexpected=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object {$_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $allowed})
    if($unexpected.Count -gt 0){throw 'The profile file ACL was not restricted as expected.'}
    [pscustomobject]@{Status='Success';ProfileStoredInsideGuest=$true;ProfilePath=$path;Port=$serverPort;TlsVerificationEnabled=$true;Obfuscation=if($outbound.Contains('obfs')){'salamander'}else{'none'};SecretsReturned=$false}
}finally{
    if($bstr -ne [IntPtr]::Zero){[Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)}
    $received=$null;$plain=$null;$uri=$null;$outbound=$null
}
