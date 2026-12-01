#requires -Version 5.1
<# Read-only TUN, route and signed test-application inventory. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$tun=@(Get-NetAdapter -Name 'SNC-Lab-TUN' -IncludeHidden -ErrorAction SilentlyContinue)
$tunReady=($tun.Count -eq 1 -and [string]$tun[0].Status -eq 'Up')
$addresses=@();$npcap=$null;$routeUsesTun=$false
if($tunReady){
    $addresses=@(Get-NetIPAddress -InterfaceIndex $tun[0].ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue)
    $binding=@(Get-NetAdapterBinding -Name $tun[0].Name -ComponentID 'nmap_npcap' -IncludeHidden -ErrorAction SilentlyContinue)
    if($binding.Count -eq 1){$npcap=[bool]$binding[0].Enabled}
    $route=@(Find-NetRoute -RemoteIPAddress '1.1.1.1' -ErrorAction SilentlyContinue | Where-Object {$_.PSObject.Properties.Name -contains 'NextHop'} | Select-Object -First 1)
    $routeUsesTun=($route.Count -eq 1 -and [int]$route[0].InterfaceIndex -eq [int]$tun[0].ifIndex)
}
$clientRoot='C:\ProgramData\SNC-Lab-7d9acfe97bf34e608a60948a556df0bd\test-clients'
$clients=@(foreach($label in @('vpn','direct','block')){
    $path=Join-Path $clientRoot ('snc-'+$label+'-test.exe')
    $present=Test-Path -LiteralPath $path -PathType Leaf
    $valid=$false;if($present){$valid=((Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop).Status -eq 'Valid' -and (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -eq '3247BCFD60F6DD25F34CB74B5889AB10EF1B3EC72B4D4B3D95B5B25B534560B8')}
    [pscustomobject]@{Label=$label;Present=$present;SignatureAndHashValid=$valid}
})
[pscustomobject]@{Phase='ReadOnlyTunObserverInventory';TunReady=$tunReady;Ipv4AddressCount=$addresses.Count;NpcapBinding=$npcap;TestRouteUsesTun=$routeUsesTun;SingBoxService=[string](Get-Service -Name 'sing-box-daemon' -ErrorAction Stop).Status;NpcapService=[string](Get-Service -Name 'npcap' -ErrorAction Stop).Status;Clients=$clients;ChangesMade=$false}
