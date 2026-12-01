#requires -Version 5.1
<# Inspect the guest Desktop installation without starting a profile. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$installDir=Join-Path $env:ProgramFiles 'sing-box';$gui=Join-Path $installDir 'sing-box.exe'
$service=Get-CimInstance -ClassName Win32_Service -Filter "Name='sing-box-daemon'" -ErrorAction SilentlyContinue
$signature=if(Test-Path -LiteralPath $gui -PathType Leaf){Get-AuthenticodeSignature -LiteralPath $gui}else{$null}
$processes=@(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop | Where-Object {$_.ExecutablePath -and $_.ExecutablePath.StartsWith($installDir,[StringComparison]::OrdinalIgnoreCase)} | ForEach-Object {[pscustomobject]@{Name=$_.Name;ProcessId=$_.ProcessId;SessionId=$_.SessionId}})
$adapter=Get-NetAdapter -Name 'SNC-Lab-TUN' -IncludeHidden -ErrorAction SilentlyContinue
$computer=Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
$product=Get-CimInstance -ClassName Win32_ComputerSystemProduct -ErrorAction Stop
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
[pscustomobject]@{Phase='DesktopInstallInventory';GuiExists=(Test-Path -LiteralPath $gui -PathType Leaf);GuiPath=$gui;GuiSignature=if($signature){[string]$signature.Status}else{$null};GuiSigner=if($signature -and $signature.SignerCertificate){$signature.SignerCertificate.Subject}else{$null};ServiceName=if($service){[string]$service.Name}else{$null};ServiceState=if($service){[string]$service.State}else{$null};ServiceStartMode=if($service){[string]$service.StartMode}else{$null};Processes=$processes;TestTunPresent=($null -ne $adapter);GuestManufacturer=[string]$computer.Manufacturer;GuestModel=[string]$computer.Model;GuestFirmwareUuid=[string]$product.UUID;GuestIdentity=$identity.Name}
