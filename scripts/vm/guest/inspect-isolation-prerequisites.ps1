#requires -Version 5.1
<# Read-only inventory for the physical-isolation feasibility experiment. #>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$adapters = @(Get-NetAdapter -IncludeHidden -ErrorAction Stop | ForEach-Object {
    [pscustomobject]@{
        Name = $_.Name
        InterfaceGuid = $_.InterfaceGuid.ToString()
        InterfaceDescription = $_.InterfaceDescription
        InterfaceIndex = [int]$_.ifIndex
        Status = [string]$_.Status
        HardwareInterface = [bool]$_.HardwareInterface
    }
})
$bindings = @(foreach ($adapter in $adapters) {
    $items = @(Get-NetAdapterBinding -Name $adapter.Name -IncludeHidden -ErrorAction SilentlyContinue |
        Where-Object { $_.ComponentID -in @('ms_tcpip', 'ms_tcpip6', 'nmap_npcap') })
    foreach ($item in $items) {
        [pscustomobject]@{
            AdapterName = $adapter.Name
            InterfaceGuid = $adapter.InterfaceGuid
            ComponentId = $item.ComponentID
            Enabled = [bool]$item.Enabled
        }
    }
})
$npcap = Get-Service -Name 'npcap' -ErrorAction SilentlyContinue
$daemon = Get-Service -Name 'sing-box-daemon' -ErrorAction SilentlyContinue
$npcapDll = Join-Path $env:SystemRoot 'System32\Npcap\wpcap.dll'
[pscustomobject]@{
    Phase = 'IsolationPrerequisitesInventory'
    Adapters = $adapters
    Bindings = $bindings
    NpcapServicePresent = ($null -ne $npcap)
    NpcapServiceStatus = if ($npcap) { [string]$npcap.Status } else { $null }
    NpcapDllPresent = (Test-Path -LiteralPath $npcapDll -PathType Leaf)
    SingBoxServiceStatus = if ($daemon) { [string]$daemon.Status } else { $null }
    ChangesMade = $false
}
