#requires -Version 5.1
<# Read-only metadata for the authorized guest SG2 experiment. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root='C:\ProgramData\SNC-Isolation-Lab-ddfa9ff5706241d988fe46c0ac1eb0b6'
$arp=Join-Path $root 'arp-probe.exe'
$engine=Join-Path $root 'sg2-isolation-probe.exe'
$capture=Join-Path $root 'sg2-egress-observer.exe'
$driver='C:\Windows\System32\drivers\npcap.sys'
$arpVerified=(Test-Path -LiteralPath $arp -PathType Leaf) -and (Get-FileHash -LiteralPath $arp -Algorithm SHA256).Hash -eq '4945C6E83F0C71AADD9141CAE4B66B5E0F80A177160B4A3C26626C8D9E61781E'
$driverVerified=(Test-Path -LiteralPath $driver -PathType Leaf) -and (Get-FileHash -LiteralPath $driver -Algorithm SHA256).Hash -eq 'FC31A31243FF0DC2427EBE6B429ADE2AED33A336CD767D6F403D2ED96738A07B' -and (Get-AuthenticodeSignature -LiteralPath $driver).Status -eq 'Valid'
$provider=Get-WinEvent -ListProvider 'Microsoft-Windows-Kernel-Network' -ErrorAction Stop
[pscustomobject]@{ArpProbeVerified=$arpVerified;NpcapDriverVerified=$driverVerified;EngineDestinationEmpty=(-not (Test-Path -LiteralPath $engine));CaptureDestinationEmpty=(-not (Test-Path -LiteralPath $capture));ProviderVerified=($provider.Id -eq [Guid]'7dd42a49-5329-4832-8dfd-43d979153a88');ChangesMade=$false}
