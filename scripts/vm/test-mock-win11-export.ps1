#requires -Version 5.1
<# Isolated mock cases; no actual Hyper-V export or VM mutation. #>
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$base=Join-Path 'C:\android\globalnet\artifacts' ('mock-win11-export-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $base -ErrorAction Stop | Out-Null
$targetId=[Guid]'129430c7-1424-4c24-8407-55a5ca29acac'
$snapshotId=[Guid]'c99610bc-804f-4f8c-800f-c6346bb3bda8'
$sourceText=Get-Content -LiteralPath (Join-Path $PSScriptRoot 'export-win11-lab.ps1') -Raw -Encoding UTF8
function global:Import-Module { param($Name) }
function global:Get-VM { param($Id) $actualId=if($global:mockWrongId){[Guid]::NewGuid()}else{$targetId};[pscustomobject]@{Id=$actualId;State='Running';CheckpointType='Standard';MemoryAssigned=1024} }
function global:Get-VMSecurity { param($VM) [pscustomobject]@{TpmEnabled=$false} }
function global:Get-VMDvdDrive { param($VM) }
function global:Get-VMHardDiskDrive { param($VM) [pscustomobject]@{Path=$global:mockSourceDisk} }
function global:Get-VMSnapshot { param($VM) [pscustomobject]@{Id=$snapshotId} }
function global:Get-VHD { param($Path)
    $parent=if($global:mockOutsideParent -and $Path -ne $global:mockSourceDisk){'C:\outside-backup.vhdx'}else{''}
    [pscustomobject]@{ParentPath=$parent;Size=1048576;VhdType='Dynamic'}
}
function global:Export-VM { [CmdletBinding(SupportsShouldProcess=$true)] param($VM,$Path,$CaptureLiveState)
    $global:mockExportCalls++
    $vmDir=Join-Path $Path 'Virtual Machines';$diskDir=Join-Path $Path 'Virtual Hard Disks'
    New-Item -ItemType Directory -Path $vmDir -ErrorAction Stop | Out-Null
    New-Item -ItemType Directory -Path $diskDir -ErrorAction Stop | Out-Null
    [IO.File]::WriteAllText((Join-Path $vmDir ($targetId.ToString()+'.vmcx')),'mock config')
    [IO.File]::WriteAllText((Join-Path $diskDir 'disk.vhdx'),'mock disk')
}
function global:Compare-VM { [CmdletBinding(SupportsShouldProcess=$true)] param($Path,[switch]$Copy,[switch]$GenerateNewId,$VhdDestinationPath,$VirtualMachinePath) [pscustomobject]@{Incompatibilities=@()} }
function Invoke-MockCase([string]$caseName,[bool]$wrongId,[bool]$outsideParent){
    $testRoot=Join-Path $base $caseName
    New-Item -ItemType Directory -Path $testRoot -ErrorAction Stop | Out-Null
    $runId=[Guid]::NewGuid().ToString('N')
    $global:mockSourceDisk=Join-Path $testRoot 'source.vhdx'
    [IO.File]::WriteAllText($global:mockSourceDisk,'mock source')
    $global:mockWrongId=$wrongId;$global:mockOutsideParent=$outsideParent;$global:mockExportCalls=0
    $destination=Join-Path $testRoot ('SNC-VM-Backup-Win11-'+$runId)
    $preflight=[pscustomobject]@{Status='Success';AuthorizedVmId=$targetId.ToString();VmState='Running';SpaceSufficient=$true;BackupDirectory=$destination;DiskChain=@([pscustomobject]@{Path=$global:mockSourceDisk;ParentPath='';VirtualSizeBytes=1048576});Checkpoints=@([pscustomobject]@{Id=$snapshotId.ToString()})}
    [IO.File]::WriteAllText((Join-Path $testRoot ('vm-win11-backup-preflight-'+$runId+'.json')),($preflight | ConvertTo-Json -Depth 5),[Text.UTF8Encoding]::new($false))
    $copy=$sourceText.Replace("'C:\android\globalnet\artifacts'","'$testRoot'").Replace("'C:\Users\vital'","'$testRoot'")
    $copyPath=Join-Path $testRoot 'export-mock.ps1'
    [IO.File]::WriteAllText($copyPath,$copy,[Text.UTF8Encoding]::new($false))
    & $copyPath -RunId $runId
    $result=Get-Content -LiteralPath (Join-Path $testRoot ('vm-win11-backup-'+$runId+'.json')) -Raw -Encoding UTF8 | ConvertFrom-Json
    if($caseName -eq 'success' -and ($result.Status -ne 'Success' -or $global:mockExportCalls -ne 1)){throw "Mock success case failed: $($result.Error)"}
    if($caseName -eq 'wrong-id' -and ($result.Status -ne 'Error' -or $result.ExportInvoked -or $global:mockExportCalls -ne 0)){throw 'Wrong-VM guard failed.'}
    if($caseName -eq 'external-parent' -and ($result.Status -ne 'Error' -or -not $result.ExportReturned -or (Test-Path -LiteralPath (Join-Path $testRoot 'vm-win11-backup-verified.json')))){throw 'External-parent guard failed.'}
}
Invoke-MockCase 'success' $false $false
Invoke-MockCase 'wrong-id' $true $false
Invoke-MockCase 'external-parent' $false $true
[pscustomobject]@{Status='Success';Cases=@('successful export','wrong VM rejected before export','external parent rejected');RealHyperVChanged=$false;TestDirectory=$base} | ConvertTo-Json -Compress
