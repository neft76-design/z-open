#requires -Version 5.1
<# Tests use isolated copies and mocked Hyper-V functions; no real ACE is changed. #>
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$testRoot = Join-Path 'C:\android\globalnet\artifacts' ('mock-connect-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $testRoot -ErrorAction Stop | Out-Null
$source = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'manage-vmconnect-access.ps1') -Encoding UTF8 -Raw
$source = $source.Replace("'C:\android\globalnet\artifacts'", "'$testRoot'")
$copyPath = Join-Path $testRoot 'manage-vmconnect-access-mock.ps1'
[IO.File]::WriteAllText($copyPath,$source,[Text.UTF8Encoding]::new($false))
$preview = [pscustomobject]@{
    Status='Success'; AuthorizedVmId='0e19dbae-20a0-442a-8b22-3cc56a191a88'
    HostAccount=[Security.Principal.WindowsIdentity]::GetCurrent().Name
    ExistingDirectGrants=0; ChangesMade=$false
}
[IO.File]::WriteAllText((Join-Path $testRoot 'vm-connect-whatif-830a6780e5634f86b5961704ac27ff70.json'),($preview | ConvertTo-Json),[Text.UTF8Encoding]::new($false))
function global:Import-Module { param($Name) }
function global:Get-VM { param($Id) [pscustomobject]@{Id=[Guid]'0e19dbae-20a0-442a-8b22-3cc56a191a88'} }
function global:Get-VMConnectAccess { param($VMId,$UserName) if ($global:mockAce) { [pscustomobject]@{UserName=$UserName} } }
function global:Grant-VMConnectAccess { [CmdletBinding(SupportsShouldProcess=$true)] param($VMId,$UserName) $global:mockAce=$true; $global:mockGrantCalls++ }
function global:Revoke-VMConnectAccess { [CmdletBinding(SupportsShouldProcess=$true)] param($VMId,$UserName) $global:mockAce=$false; $global:mockRevokeCalls++ }
$global:mockAce=$false; $global:mockGrantCalls=0; $global:mockRevokeCalls=0
$id1=[Guid]::NewGuid().ToString('N'); $id2=[Guid]::NewGuid().ToString('N'); $id3=[Guid]::NewGuid().ToString('N')
& $copyPath -Mode Grant -RunId $id1
$grant=Get-Content -LiteralPath (Join-Path $testRoot "vm-connect-grant-$id1.json") -Raw -Encoding UTF8 | ConvertFrom-Json
if ($grant.Status -ne 'Success' -or $grant.CountBefore -ne 0 -or $grant.CountAfter -ne 1 -or $global:mockGrantCalls -ne 1) { throw 'Mock grant failed.' }
& $copyPath -Mode Revoke -RunId $id1
$revoke=Get-Content -LiteralPath (Join-Path $testRoot "vm-connect-revoke-$id1.json") -Raw -Encoding UTF8 | ConvertFrom-Json
if ($revoke.Status -ne 'Success' -or $revoke.CountBefore -ne 1 -or $revoke.CountAfter -ne 0 -or $global:mockRevokeCalls -ne 1) { throw 'Mock revoke failed.' }
$global:mockAce=$true
& $copyPath -Mode Grant -RunId $id2
$preexisting=Get-Content -LiteralPath (Join-Path $testRoot "vm-connect-grant-$id2.json") -Raw -Encoding UTF8 | ConvertFrom-Json
if ($preexisting.Status -ne 'Error' -or $preexisting.ActionAttempted -or $global:mockGrantCalls -ne 1) { throw 'Existing ACE guard failed.' }
& $copyPath -Mode Revoke -RunId $id3
$noReceipt=Get-Content -LiteralPath (Join-Path $testRoot "vm-connect-revoke-$id3.json") -Raw -Encoding UTF8 | ConvertFrom-Json
if ($noReceipt.Status -ne 'Error' -or $noReceipt.ActionAttempted -or $global:mockRevokeCalls -ne 1) { throw 'Missing receipt guard failed.' }
[pscustomobject]@{Status='Success';Cases=@('grant','revoke','existing grant rejected','missing receipt rejected');RealHyperVChanged=$false;TestDirectory=$testRoot} | ConvertTo-Json -Compress
