#requires -Version 5.1
<#
.SYNOPSIS
  Read-only PowerShell Direct probe for the authorized running VM.
.DESCRIPTION
  The VM must already be running and accessible through Hyper-V. The script
  prompts locally for guest credentials and does not save them. No local
  fallback is used if the PowerShell Direct session fails.
#>
[CmdletBinding()]
param(
    [System.Management.Automation.PSCredential]$Credential
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$targetId = [Guid]'0e19dbae-20a0-442a-8b22-3cc56a191a88'
Import-Module Hyper-V -ErrorAction Stop

try {
    $vm = Get-VM -Id $targetId -ErrorAction Stop
} catch {
    throw "Cannot read the authorized VM $targetId. No guest command was run. $($_.Exception.Message)"
}
if ($null -eq $vm -or $vm.Id -ne $targetId) {
    throw 'The returned VM identity does not match the authorized GUID. No guest command was run.'
}
if ([string]$vm.State -ne 'Running') {
    throw "The authorized VM is $($vm.State), not Running. It will not be started by this script."
}
if ($null -eq $Credential) {
    $Credential = Get-Credential -Message "Enter guest credentials for VM $targetId; do not send them in chat."
}
if ($null -eq $Credential) {
    throw 'Guest credentials were not supplied. No guest command was run.'
}

$session = $null
try {
    $session = New-PSSession -VMId $targetId -Credential $Credential -ErrorAction Stop
    if ($null -eq $session -or $session.State -ne 'Opened') {
        throw 'PowerShell Direct did not create an open session. No guest command was run.'
    }
    $guest = Invoke-Command -Session $session -ErrorAction Stop -ScriptBlock {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        [pscustomobject]@{
            ComputerName = $env:COMPUTERNAME
            Caption = $os.Caption
            Version = $os.Version
            BuildNumber = $os.BuildNumber
            OSArchitecture = $os.OSArchitecture
        }
    }
    [pscustomobject]@{
        CapturedUtc = [DateTime]::UtcNow.ToString('o')
        AuthorizedVmId = $targetId.ToString()
        PowerShellDirect = 'Connected'
        Guest = $guest | Select-Object ComputerName, Caption, Version, BuildNumber, OSArchitecture
        ChangesMade = $false
    } | ConvertTo-Json -Depth 5
} finally {
    if ($null -ne $session) {
        Remove-PSSession -Session $session -ErrorAction SilentlyContinue
    }
    $Credential = $null
}
