#requires -Version 5.1
<# Verify the exact rule created during the earlier SG2 test and the TUN are gone. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$name='SNC-SG2-63d732b90fea48049839b71725f6b3b8'
$persistent=Get-NetFirewallRule -PolicyStore PersistentStore -Name $name -ErrorAction SilentlyContinue
$active=Get-NetFirewallRule -PolicyStore ActiveStore -Name $name -ErrorAction SilentlyContinue
$adapter=Get-NetAdapter -Name 'SNC-Lab-TUN' -IncludeHidden -ErrorAction SilentlyContinue
$root='C:\ProgramData\SNC-Lab-7d9acfe97bf34e608a60948a556df0bd'
$expectedExe=Join-Path $root 'sing-box.exe'
$engines=@(Get-Process -Name 'sing-box' -ErrorAction SilentlyContinue | Where-Object {$_.Path -eq $expectedExe})
$temporaryConfigs=@(Get-ChildItem -LiteralPath $root -File -ErrorAction Stop | Where-Object {$_.Name -match '^(hysteria-routing-|hysteria-diag-|sg2-|readiness-).*\.json$'})
$profile=Join-Path $root 'hysteria-outbound.json'
$profileExists=Test-Path -LiteralPath $profile -PathType Leaf
$profileRestricted=$false
if($profileExists){
    $acl=Get-Acl -LiteralPath $profile -ErrorAction Stop
    $id=[Security.Principal.WindowsIdentity]::GetCurrent()
    $allowed=@($id.User.Value,'S-1-5-18','S-1-5-32-544')
    $unexpected=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object {$_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $allowed})
    $profileRestricted=($unexpected.Count -eq 0)
}
[pscustomobject]@{Phase='VerifySg2Cleanup';RuleAbsentFromPersistentStore=($null -eq $persistent);RuleAbsentFromActiveStore=($null -eq $active);TestTunAdapterAbsent=($null -eq $adapter);LabEnginesRunning=$engines.Count;TemporaryConfigCount=$temporaryConfigs.Count;GuestProfilePresent=$profileExists;GuestProfileAclRestricted=$profileRestricted}
