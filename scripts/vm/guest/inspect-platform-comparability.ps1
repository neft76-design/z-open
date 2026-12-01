#requires -Version 5.1
<# Read-only comparison of guest OS, virtual network adapter, and security state. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$os=Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
$version=Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
$adapters=@(Get-NetAdapter -Physical -IncludeHidden -ErrorAction Stop | ForEach-Object {
    [pscustomobject]@{Name=$_.Name;Description=$_.InterfaceDescription;Status=[string]$_.Status;HardwareInterface=[bool]$_.HardwareInterface;DriverVersion=[string]$_.DriverVersion;DriverDate=[string]$_.DriverDate}
})
$secureBoot=try{[string](Confirm-SecureBootUEFI -ErrorAction Stop)}catch{'Unavailable'}
$secureBootRegistry=try{[int](Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' -Name UEFISecureBootEnabled -ErrorAction Stop).UEFISecureBootEnabled}catch{$null}
$tpm=try{$t=Get-Tpm -ErrorAction Stop;[pscustomobject]@{Present=$t.TpmPresent;Ready=$t.TpmReady}}catch{$null}
$guard=try{$d=Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard -ErrorAction Stop;[pscustomobject]@{VirtualizationBasedSecurityStatus=$d.VirtualizationBasedSecurityStatus;SecurityServicesConfigured=@($d.SecurityServicesConfigured);SecurityServicesRunning=@($d.SecurityServicesRunning)}}catch{$null}
[pscustomobject]@{Phase='ReadOnlyGuestPlatformComparison';Caption=$os.Caption;Version=$os.Version;BuildNumber=$os.BuildNumber;Architecture=$os.OSArchitecture;Edition=$version.EditionID;DisplayVersion=$version.DisplayVersion;UpdateBuildRevision=$version.UBR;Adapters=$adapters;SecureBoot=$secureBoot;SecureBootRegistry=$secureBootRegistry;Tpm=$tpm;DeviceGuard=$guard;ChangesMade=$false}
