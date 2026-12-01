#requires -Version 5.1
<# Isolated mock Hyper-V recovery checks: no actual checkpoints are changed. #>
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root=Join-Path 'C:\android\globalnet\artifacts' ('mock-win11-recovery-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root -ErrorAction Stop | Out-Null
$targetId=[Guid]'129430c7-1424-4c24-8407-55a5ca29acac'
$source=Get-Content -LiteralPath (Join-Path $PSScriptRoot 'manage-win11-recovery.ps1') -Raw -Encoding UTF8
$copy=$source.Replace("'C:\android\globalnet\artifacts'","'$root'")
$script=Join-Path $root 'recovery-mock.ps1'
[IO.File]::WriteAllText($script,$copy,[Text.UTF8Encoding]::new($false))
$sessionDir=Join-Path $root 'win11-direct-session-f8d9eec0725e4d54b1e03261cba75cee'
New-Item -ItemType Directory -Path $sessionDir -ErrorAction Stop | Out-Null
$backup=[pscustomobject]@{Status='Success';AuthorizedVmId=$targetId.ToString();AllResolvedDiskParentsInsideBackup=$true;BackupDirectory=$root}
[IO.File]::WriteAllText((Join-Path $root 'vm-win11-backup-verified.json'),($backup | ConvertTo-Json),[Text.UTF8Encoding]::new($false))
function global:Import-Module {param($Name)}
function global:Get-VM {param($Id) [pscustomobject]@{Id=$targetId;State='Running';CheckpointType='Standard'}}
function global:Get-VMSnapshot {param($VM) $global:mockSnapshots}
function global:Checkpoint-VM {[CmdletBinding(SupportsShouldProcess=$true)] param($VM,$SnapshotName,[switch]$Passthru)
    $snapshot=[pscustomobject]@{Id=[Guid]::NewGuid();VMId=$targetId;Name=$SnapshotName;State='Saved';IsAutomaticCheckpoint=$false}
    $global:mockSnapshots+= $snapshot;return $snapshot
}
function global:Restore-VMSnapshot {[CmdletBinding(SupportsShouldProcess=$true)] param($VMSnapshot) $global:mockRestoreCalls++}
$global:mockSnapshots=@([pscustomobject]@{Id=[Guid]::NewGuid();VMId=$targetId;Name='existing';State='Off';IsAutomaticCheckpoint=$true})
$global:mockRestoreCalls=0
function Prepare-MockRecovery([string]$id,[string]$requestId,[bool]$validMarker){
    & $script -Mode Create -RunId $id
    $created=Get-Content -LiteralPath (Join-Path $root ('vm-win11-checkpoint-'+$id+'.json')) -Raw -Encoding UTF8 | ConvertFrom-Json
    if($created.Status -ne 'Success'){throw "Mock checkpoint creation failed: $($created.Error)"}
    $req=[pscustomobject]@{RequestId=$requestId;Action='CreateRecoveryMarker';RecoveryRunId=$id;CheckpointId=$created.CheckpointId}
    $res=[pscustomobject]@{Status='Success';RequestId=$requestId;AuthorizedVmId=$targetId.ToString();Action='CreateRecoveryMarker';Data=[pscustomobject]@{WrittenAndRead=$validMarker;MarkerPath=('C:\ProgramData\SNC-win11-recovery-'+$id+'.marker')}}
    [IO.File]::WriteAllText((Join-Path $sessionDir ('request-'+$requestId+'.json')),($req | ConvertTo-Json -Depth 4),[Text.UTF8Encoding]::new($false))
    [IO.File]::WriteAllText((Join-Path $sessionDir ('result-'+$requestId+'.json')),($res | ConvertTo-Json -Depth 4),[Text.UTF8Encoding]::new($false))
}
$id1=[Guid]::NewGuid().ToString('N');$req1=[Guid]::NewGuid().ToString('N')
Prepare-MockRecovery $id1 $req1 $true
& $script -Mode Restore -RunId $id1 -MarkerRequestId $req1
$result=Get-Content -LiteralPath (Join-Path $root ('vm-win11-restore-'+$id1+'.json')) -Raw -Encoding UTF8 | ConvertFrom-Json
if($result.Status -ne 'Success' -or $global:mockRestoreCalls -ne 1){throw "Mock restore failed: $($result.Error)"}
$id2=[Guid]::NewGuid().ToString('N');$req2=[Guid]::NewGuid().ToString('N')
Prepare-MockRecovery $id2 $req2 $false
& $script -Mode Restore -RunId $id2 -MarkerRequestId $req2
$result=Get-Content -LiteralPath (Join-Path $root ('vm-win11-restore-'+$id2+'.json')) -Raw -Encoding UTF8 | ConvertFrom-Json
if($result.Status -ne 'Error' -or $result.RestoreInvoked -or $global:mockRestoreCalls -ne 1){throw 'Missing marker guard failed.'}
$id3=[Guid]::NewGuid().ToString('N');$req3=[Guid]::NewGuid().ToString('N')
Prepare-MockRecovery $id3 $req3 $true
$global:mockSnapshots+= [pscustomobject]@{Id=[Guid]::NewGuid();VMId=$targetId;Name='unexpected';State='Saved';IsAutomaticCheckpoint=$false}
& $script -Mode Restore -RunId $id3 -MarkerRequestId $req3
$result=Get-Content -LiteralPath (Join-Path $root ('vm-win11-restore-'+$id3+'.json')) -Raw -Encoding UTF8 | ConvertFrom-Json
if($result.Status -ne 'Error' -or $result.RestoreInvoked -or $global:mockRestoreCalls -ne 1){throw 'Changed snapshot inventory guard failed.'}
[pscustomobject]@{Status='Success';Cases=@('checkpoint and restore','marker required','inventory must match');RealHyperVChanged=$false;TestDirectory=$root} | ConvertTo-Json -Compress
