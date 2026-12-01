#requires -Version 5.1
<# Inspect only guest profile presence and ACL metadata, never its contents. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$path='C:\ProgramData\SNC-Lab-7d9acfe97bf34e608a60948a556df0bd\hysteria-outbound.json'
$file=Get-Item -LiteralPath $path -Force -ErrorAction Stop
if($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $file.Length -le 0 -or $file.Length -gt 65536){throw 'The expected profile file is absent or invalid.'}
$acl=Get-Acl -LiteralPath $path -ErrorAction Stop
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$allowed=@($identity.User.Value,'S-1-5-18','S-1-5-32-544')
$unexpected=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object {$_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $allowed})
[pscustomobject]@{Phase='HysteriaProfileMetadata';ProfilePresent=$true;RestrictedAcl=($unexpected.Count -eq 0);NormalFile=$true;SecretContentRead=$false;ChangesMade=$false}
