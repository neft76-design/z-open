#requires -Version 5.1
<# Read-only driver, DLL, and signature inventory in the approved guest VM. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$service=Get-CimInstance -ClassName Win32_SystemDriver -Filter "Name='npcap'" -ErrorAction Stop
$driver=Join-Path $env:SystemRoot 'System32\drivers\npcap.sys'
$dll=Join-Path $env:SystemRoot 'System32\Npcap\wpcap.dll'
if($null -eq $service -or -not (Test-Path -LiteralPath $driver -PathType Leaf) -or -not (Test-Path -LiteralPath $dll -PathType Leaf)){throw 'Npcap driver, service or DLL is missing.'}
$driverSig=Get-AuthenticodeSignature -LiteralPath $driver -ErrorAction Stop
$dllSig=Get-AuthenticodeSignature -LiteralPath $dll -ErrorAction Stop
$nic=@(Get-NetAdapter -IncludeHidden | Where-Object {[Guid]$_.InterfaceGuid -eq [Guid]'B4A6E992-7AA9-46F5-9A1D-3136153713DE'})
if($nic.Count -ne 1 -or $nic[0].Name -ne 'Ethernet 2'){throw 'The target adapter could not be confirmed.'}
$binding=@(Get-NetAdapterBinding -Name $nic[0].Name -ComponentID 'nmap_npcap' -IncludeHidden -ErrorAction Stop)
[pscustomobject]@{
    Phase='NpcapInstalledInventory'
    ServiceState=[string]$service.State
    DriverPath=$driver
    DriverVersion=(Get-Item -LiteralPath $driver).VersionInfo.FileVersion
    DriverSha256=(Get-FileHash -LiteralPath $driver -Algorithm SHA256).Hash
    DriverSignatureStatus=[string]$driverSig.Status
    DriverSigner=if($driverSig.SignerCertificate){$driverSig.SignerCertificate.Subject}else{$null}
    DllPath=$dll
    DllVersion=(Get-Item -LiteralPath $dll).VersionInfo.FileVersion
    DllSignatureStatus=[string]$dllSig.Status
    DllSigner=if($dllSig.SignerCertificate){$dllSig.SignerCertificate.Subject}else{$null}
    TargetAdapterGuid=$nic[0].InterfaceGuid.ToString()
    NpcapBound=($binding.Count -eq 1 -and [bool]$binding[0].Enabled)
    ChangesMade=$false
}
