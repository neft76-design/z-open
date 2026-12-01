#requires -Version 5.1
<#
.SYNOPSIS
  Grant or revoke only a previously absent, individually scoped VMConnect ACE.
.DESCRIPTION
  Requires explicit authorization for a host-side Hyper-V permission exception.
  Never changes group membership, accounts, Hyper-V switches or host networking.
  Revoke requires a successful receipt from this exact grant and rechecks the
  same account and VM. Ambiguous outcomes stop without automatic retries.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [ValidateSet('Grant','Revoke')] [string]$Mode,
    [Parameter(Mandatory = $true)] [ValidatePattern('^[a-f0-9]{32}$')] [string]$RunId
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$targetId = [Guid]'0e19dbae-20a0-442a-8b22-3cc56a191a88'
$root = 'C:\android\globalnet\artifacts'
$previewPath = Join-Path $root 'vm-connect-whatif-830a6780e5634f86b5961704ac27ff70.json'
$grantPath = Join-Path $root ('vm-connect-grant-' + $RunId + '.json')
$resultPath = if ($Mode -eq 'Grant') { $grantPath } else { Join-Path $root ('vm-connect-revoke-' + $RunId + '.json') }
$utf8 = [Text.UTF8Encoding]::new($false)
$stream = [IO.File]::Open($resultPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
try { $bytes=$utf8.GetBytes('{"Status":"Running"}'); $stream.Write($bytes,0,$bytes.Length) } finally { $stream.Dispose() }
$attempted = $false
$returned = $false
try {
    Import-Module Hyper-V -ErrorAction Stop
    $vm = Get-VM -Id $targetId -ErrorAction Stop
    if ($null -eq $vm -or $vm.Id -ne $targetId) { throw 'Target VM identity mismatch.' }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $account = $identity.Name
    $accountSid = $identity.User.Value
    $preview = Get-Content -LiteralPath $previewPath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
    if ($preview.Status -ne 'Success' -or $preview.AuthorizedVmId -ne $targetId.ToString() -or
        $preview.HostAccount -ne $account -or $preview.ExistingDirectGrants -ne 0 -or $preview.ChangesMade -ne $false) {
        throw 'The read-only preview did not match this VM and current host account.'
    }
    $existing = @(Get-VMConnectAccess -VMId $targetId -UserName $account -ErrorAction Stop)
    if ($Mode -eq 'Grant') {
        if ($existing.Count -ne 0) { throw 'The account already has an individual VMConnect grant.' }
        $attempted = $true
        Grant-VMConnectAccess -VMId $targetId -UserName $account -Confirm:$false -ErrorAction Stop
        $returned = $true
        $after = @(Get-VMConnectAccess -VMId $targetId -UserName $account -ErrorAction Stop)
        if ($after.Count -ne 1) { throw 'Grant returned but one matching access entry was not verified.' }
    } else {
        $grant = Get-Content -LiteralPath $grantPath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
        if ($grant.Status -ne 'Success' -or $grant.Mode -ne 'Grant' -or $grant.AuthorizedVmId -ne $targetId.ToString() -or
            $grant.HostAccount -ne $account -or $grant.HostAccountSid -ne $accountSid -or $grant.CountBefore -ne 0 -or $grant.CountAfter -ne 1) {
            throw 'No matching successful grant receipt was found.'
        }
        if ($existing.Count -ne 1) { throw 'The account access list is not the expected single grant.' }
        $attempted = $true
        Revoke-VMConnectAccess -VMId $targetId -UserName $account -Confirm:$false -ErrorAction Stop
        $returned = $true
        $after = @(Get-VMConnectAccess -VMId $targetId -UserName $account -ErrorAction Stop)
        if ($after.Count -ne 0) { throw 'Revoke returned but an access entry remains.' }
    }
    $result = [pscustomobject]@{
        Status='Success';Mode=$Mode;AuthorizedVmId=$targetId.ToString();HostAccount=$account;HostAccountSid=$accountSid
        CountBefore=$existing.Count;CountAfter=$after.Count;ActionAttempted=$attempted;ActionReturned=$returned;Error=$null
    }
} catch {
    $result = [pscustomobject]@{
        Status='Error';Mode=$Mode;AuthorizedVmId=$targetId.ToString();ActionAttempted=$attempted;ActionReturned=$returned;Error=$_.Exception.Message
    }
}
[IO.File]::WriteAllText($resultPath,($result | ConvertTo-Json -Depth 4),$utf8)
