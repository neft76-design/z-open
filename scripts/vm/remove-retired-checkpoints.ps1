#requires -Version 5.1
<# Remove only the inventoried intermediate lab checkpoints, one at a time. #>
[CmdletBinding()]
param([Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{32}$')][string]$RunId)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root='C:\android\globalnet\artifacts'
$path=Join-Path $root ('win11-checkpoint-prune-batch-'+$RunId+'.json')
$stream=[IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
try{$bytes=[Text.Encoding]::UTF8.GetBytes('{"Status":"Running"}');$stream.Write($bytes,0,$bytes.Length)}finally{$stream.Dispose()}
$targets=@(
    '7d8c6b6a-6c67-423f-9250-db8c940b5fbd','a65c831b-2fd3-4aab-a253-534610cc337a',
    '27d399dd-3fb5-4857-85e0-a4a1fa19d1cb','1958b143-2f74-4dd4-805e-a9b654277cc4',
    'af610775-be2a-456a-8d2f-2e91fe1b23cd','c20c6b5e-0f75-4585-959f-8b16d6c8b9e5',
    '22147e13-371f-477c-8e5d-73627cbd1d26','e702ca69-76ed-4e69-9d92-9f6ff3bfb940',
    '51bfbc33-a60f-47f3-a0f7-d314368381a4','9b8068f5-e3ad-45ad-aa69-bad6dea00b3a',
    'cca98165-1754-4e9b-aa51-37507dda2568','90e14f2f-093a-41b9-be17-cc1987fc564d',
    'e613195d-d1d5-4033-a0b7-341608a76db6','f0c93d10-a784-4a1b-98d9-742ad41dbc6f'
)
$report=[ordered]@{Status='Running';AuthorizedVmId='129430c7-1424-4c24-8407-55a5ca29acac';InitialCount=23;ExpectedCount=23;CurrentCheckpoint=$null;Completed=@();Failed=$null;Error=$null}
function Save-Report {[IO.File]::WriteAllText($path,($report | ConvertTo-Json -Depth 7),[Text.UTF8Encoding]::new($false))}
try{
    foreach($target in $targets){
        $operation=[Guid]::NewGuid().ToString('N');$report.CurrentCheckpoint=$target;Save-Report
        & (Join-Path $PSScriptRoot 'remove-retired-checkpoint.ps1') -RunId $operation -CheckpointId $target -ExpectedCount $report.ExpectedCount
        $receipt=Get-Content -LiteralPath (Join-Path $root ('win11-checkpoint-removal-'+$operation+'.json')) -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
        if($receipt.Status -ne 'Success' -or -not $receipt.MergeConfirmed -or $receipt.CheckpointId -ne $target -or $receipt.AfterCount -ne ($report.ExpectedCount-1)){$report.Failed=[pscustomobject]@{CheckpointId=$target;OperationRunId=$operation;Status=$receipt.Status;Error=$receipt.Error};throw 'A removal or merge was not confirmed; batch stopped.'}
        $report.Completed += [pscustomobject]@{CheckpointId=$target;OperationRunId=$operation;FreeAfterBytes=$receipt.FreeAfterBytes;DurationSeconds=$receipt.DurationSeconds}
        $report.ExpectedCount--;$report.CurrentCheckpoint=$null;Save-Report
    }
    $report.Status='Success';Save-Report
}catch{$report.Status='Error';$report.Error=$_.Exception.Message;Save-Report}
