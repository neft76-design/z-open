#requires -Version 5.1
<# Safety checks with mocked Hyper-V commands. No real VM is changed. #>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$base = Join-Path 'C:\android\globalnet\artifacts' ('mock-saved-export-' + [Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($base)
$targetId = [Guid]'129430c7-1424-4c24-8407-55a5ca29acac'
$snapshotId = [Guid]'c99610bc-804f-4f8c-800f-c6346bb3bda8'
$sourceText = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'export-saved-lab.ps1') -Raw -Encoding UTF8

function global:Import-Module { param($Name) }
function global:Get-VM { param($Id) $vmId=if($global:mockWrongId){[Guid]::NewGuid()}else{$targetId}; [pscustomobject]@{Id=$vmId;State=$global:mockState;CheckpointType='Standard';MemoryAssigned=1024} }
function global:Get-VMSecurity { param($VM) [pscustomobject]@{TpmEnabled=$false} }
function global:Get-VMDvdDrive { param($VM) }
function global:Get-VMHardDiskDrive { param($VM) [pscustomobject]@{Path=$global:mockSourceDisk} }
function global:Get-VMSnapshot { param($VM) [pscustomobject]@{Id=$snapshotId} }
function global:Get-VHD { param($Path)
    $parent=if($global:mockOutsideParent -and $Path -ne $global:mockSourceDisk){'C:\outside-backup.vhdx'}else{''}
    [pscustomobject]@{ParentPath=$parent;Size=1048576;VhdType='Dynamic'}
}
function global:Save-VM { [CmdletBinding(SupportsShouldProcess=$true)] param($VM)
    $global:mockSaveCalls++
    $global:mockState='Saved'
    if ($global:mockSaveFailure) { throw 'Mock save failure after state changed.' }
}
function global:Start-VM { [CmdletBinding(SupportsShouldProcess=$true)] param($VM)
    $global:mockStartCalls++
    $global:mockState='Running'
}
function global:Export-VM { [CmdletBinding(SupportsShouldProcess=$true)] param($VM,$Path)
    $global:mockExportCalls++
    if ($global:mockState -ne 'Saved') { throw 'Export attempted while VM was not saved.' }
    if ($global:mockExportFailure) { throw 'Mock export failure.' }
    $vmDir=Join-Path $Path 'Virtual Machines'
    $diskDir=Join-Path $Path 'Virtual Hard Disks'
    [void][IO.Directory]::CreateDirectory($vmDir)
    [void][IO.Directory]::CreateDirectory($diskDir)
    [IO.File]::WriteAllText((Join-Path $vmDir ($targetId.ToString()+'.vmcx')),'mock config')
    [IO.File]::WriteAllText((Join-Path $vmDir ($targetId.ToString()+'.vmrs')),'mock memory')
    [IO.File]::WriteAllText((Join-Path $diskDir 'disk.vhdx'),'mock disk')
}
function global:Compare-VM { [CmdletBinding(SupportsShouldProcess=$true)] param($Path,[switch]$Copy,[switch]$GenerateNewId,$VhdDestinationPath,$VirtualMachinePath) [pscustomobject]@{Incompatibilities=@()} }

function Invoke-Case([string]$CaseName,[bool]$WrongId,[bool]$SaveFailure,[bool]$ExportFailure,[bool]$OutsideParent) {
    $testRoot=Join-Path $base $CaseName
    [void][IO.Directory]::CreateDirectory($testRoot)
    $runId=[Guid]::NewGuid().ToString('N')
    $global:mockSourceDisk=Join-Path $testRoot 'source.vhdx'
    [IO.File]::WriteAllText($global:mockSourceDisk,'mock source')
    $global:mockWrongId=$WrongId
    $global:mockSaveFailure=$SaveFailure
    $global:mockExportFailure=$ExportFailure
    $global:mockOutsideParent=$OutsideParent
    $global:mockState='Running'
    $global:mockSaveCalls=0
    $global:mockStartCalls=0
    $global:mockExportCalls=0
    $destination=Join-Path $testRoot ('SNC-VM-Backup-Win11-'+$runId)
    $preflight=[pscustomobject]@{Status='Success';AuthorizedVmId=$targetId.ToString();VmState='Running';BackupDirectory=$destination;DiskChain=@([pscustomobject]@{Path=$global:mockSourceDisk;ParentPath='';VirtualSizeBytes=1048576});Checkpoints=@([pscustomobject]@{Id=$snapshotId.ToString()})}
    [IO.File]::WriteAllText((Join-Path $testRoot ('vm-win11-backup-preflight-'+$runId+'.json')),($preflight | ConvertTo-Json -Depth 5),[Text.UTF8Encoding]::new($false))
    $copy=$sourceText.Replace("'C:\android\globalnet\artifacts'","'$testRoot'").Replace("'C:\Users\vital'","'$testRoot'")
    $copyPath=Join-Path $testRoot 'export-mock.ps1'
    [IO.File]::WriteAllText($copyPath,$copy,[Text.UTF8Encoding]::new($false))
    & $copyPath -RunId $runId
    $result=Get-Content -LiteralPath (Join-Path $testRoot ('vm-win11-saved-export-'+$runId+'.json')) -Raw -Encoding UTF8 | ConvertFrom-Json
    $verified=Test-Path -LiteralPath (Join-Path $testRoot ('vm-win11-isolation-backup-verified-'+$runId+'.json'))
    if ($CaseName -eq 'success' -and ($result.Status -ne 'Success' -or -not $verified -or $global:mockExportCalls -ne 1 -or $global:mockStartCalls -ne 1 -or $global:mockState -ne 'Running')) { throw "Mock success failed: $($result.Error) / $($result.ResumeError)" }
    if ($CaseName -eq 'wrong-id' -and ($result.Status -ne 'Error' -or $global:mockSaveCalls -ne 0 -or $global:mockExportCalls -ne 0 -or $verified)) { throw 'Wrong VM guard failed.' }
    if ($CaseName -in @('save-failure','export-failure') -and ($result.Status -ne 'Error' -or $global:mockStartCalls -ne 1 -or $global:mockState -ne 'Running' -or $verified)) { throw "Resume after $CaseName failed." }
    if ($CaseName -eq 'outside-parent' -and ($result.Status -ne 'Error' -or $global:mockState -ne 'Running' -or $verified)) { throw 'Outside parent guard failed.' }
}

Invoke-Case 'success' $false $false $false $false
Invoke-Case 'wrong-id' $true $false $false $false
Invoke-Case 'save-failure' $false $true $false $false
Invoke-Case 'export-failure' $false $false $true $false
Invoke-Case 'outside-parent' $false $false $false $true
[pscustomobject]@{Status='Success';Cases=5;RealHyperVChanged=$false;TestDirectory=$base} | ConvertTo-Json -Compress
