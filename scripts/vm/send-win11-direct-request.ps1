#requires -Version 5.1
<# Send one restricted request to the existing password-in-memory Direct session. #>
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][ValidateSet('Status','Reconnect','CreateRecoveryMarker','ReadRecoveryMarker','GuestScript','CopyArpProbe','CopyNpcapInstaller','CopyUplinkProbe','CopyHysteriaProbe','CopyHysteriaProbeV2','CopyHysteriaProbeV3','CopyHysteriaProbeV4','CopyHysteriaProbeV5','CopyHysteriaProbeV6','CopyRoutingProbe','CopyEtwObserver','CopyTunEtwProbe','CopySg2LiveProbe','CopySg2IsolationProbe','CopySg2EgressObserver','CopySg2MarkerObserver','CopySg2DnsProbe','CopySg2DnsObserver','CopySg2DnsRuleProbe','CopySg2DnsHijackProbe','CopySg2DnsRestrictProbe','CopySg2DnsAllowProbe','CopySg2DnsIdentityProbe','CopySg2DnsCaseProbe','CopySg2DnsTelemetryObserver','CopySg2ActiveClient','Close')][string]$Action,
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{32}$')][string]$RequestId,
    [ValidatePattern('^$|^[a-f0-9]{32}$')][string]$RecoveryRunId='',
    [string]$CheckpointId='',
    [string]$FileName='',
    [string]$Sha256='',
    [ValidateRange(1,300)][int]$TimeoutSeconds=30,
    [ValidatePattern('^[a-f0-9]{32}$')][string]$SessionRunId='f8d9eec0725e4d54b1e03261cba75cee'
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$dir=Join-Path 'C:\android\globalnet\artifacts' ('win11-direct-session-' + $SessionRunId)
$state=Get-Content -LiteralPath (Join-Path $dir 'state.json') -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
if($state.AuthorizedVmId -ne '129430c7-1424-4c24-8407-55a5ca29acac' -or $state.Status -ne 'Ready'){throw 'The expected live Direct session is not ready.'}
$request=[ordered]@{RequestId=$RequestId;Action=$Action}
if($Action -in @('CreateRecoveryMarker','ReadRecoveryMarker')){
    if($RecoveryRunId -notmatch '^[a-f0-9]{32}$'){throw 'A recovery run ID is required.'}
    $request.RecoveryRunId=$RecoveryRunId
}
if($Action -eq 'CreateRecoveryMarker'){
    $validId=[Guid]::Empty
    if(-not [Guid]::TryParse($CheckpointId,[ref]$validId) -or $validId -eq [Guid]::Empty){throw 'A valid checkpoint ID is required.'}
    $request.CheckpointId=$validId.ToString()
}
if($Action -eq 'GuestScript'){
    if($FileName -notmatch '^[a-z0-9-]+\.ps1$' -or $Sha256 -notmatch '^[A-Fa-f0-9]{64}$'){throw 'A safe guest filename and SHA-256 are required.'}
    $request.FileName=$FileName;$request.Sha256=$Sha256
}
if($Action -in @('CopyArpProbe','CopyNpcapInstaller','CopyUplinkProbe','CopyHysteriaProbe','CopyHysteriaProbeV2','CopyHysteriaProbeV3','CopyHysteriaProbeV4','CopyHysteriaProbeV5','CopyHysteriaProbeV6','CopyRoutingProbe','CopyEtwObserver','CopyTunEtwProbe','CopySg2LiveProbe','CopySg2IsolationProbe','CopySg2EgressObserver','CopySg2MarkerObserver','CopySg2DnsProbe','CopySg2DnsObserver','CopySg2DnsRuleProbe','CopySg2DnsHijackProbe','CopySg2DnsRestrictProbe','CopySg2DnsAllowProbe','CopySg2DnsIdentityProbe','CopySg2DnsCaseProbe','CopySg2DnsTelemetryObserver','CopySg2ActiveClient')){
    if($Sha256 -notmatch '^[A-Fa-f0-9]{64}$'){throw 'The approved artifact SHA-256 is required.'}
    $request.Sha256=$Sha256.ToUpperInvariant()
}
$temp=Join-Path $dir ('pending-'+$RequestId+'.tmp')
$path=Join-Path $dir ('request-'+$RequestId+'.json')
$resultPath=Join-Path $dir ('result-'+$RequestId+'.json')
if((Test-Path -LiteralPath $path) -or (Test-Path -LiteralPath $resultPath)){throw 'A request with this ID already exists.'}
$stream=[IO.File]::Open($temp,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
try{$bytes=[Text.UTF8Encoding]::new($false).GetBytes(($request | ConvertTo-Json -Compress));$stream.Write($bytes,0,$bytes.Length)}finally{$stream.Dispose()}
[IO.File]::Move($temp,$path)
Add-Type -AssemblyName System.Web.Extensions
$serializer=[Web.Script.Serialization.JavaScriptSerializer]::new()
$serializer.MaxJsonLength=[int]::MaxValue
$serializer.RecursionLimit=100
$timer=[Diagnostics.Stopwatch]::StartNew()
while($timer.Elapsed.TotalSeconds -lt $TimeoutSeconds){
    if(Test-Path -LiteralPath $resultPath){
        $result=$null;$json=$null
        try { $json=Get-Content -LiteralPath $resultPath -Raw -Encoding UTF8; $result=$serializer.DeserializeObject($json) } catch { $result=$null }
        if($null -ne $result){
            if($result['RequestId'] -ne $RequestId -or $result['AuthorizedVmId'] -ne $state.AuthorizedVmId){throw 'The Direct session result identity did not match.'}
            $json
            return
        }
    }
    Start-Sleep -Milliseconds 250
}
throw "The request timed out. Inspect its existing result before retrying: $resultPath"
