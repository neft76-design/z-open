#requires -Version 5.1
<# Read-only diagnosis of the public authoritative DNS probe, with IPs masked. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Continue'
$nslookup=Join-Path $env:SystemRoot 'System32\nslookup.exe'
$cases=@(
    @{Name='whoami-no-recurse';Arguments=@('-timeout=5','-retry=1','-norecurse','-type=TXT','whoami.cloudflare.net','162.159.0.33')}
)
$results=@(foreach($testCase in $cases){
    $lines=@(& $nslookup @($testCase.Arguments) 2>&1);$code=$LASTEXITCODE
    $masked=@($lines | ForEach-Object {([string]$_) -replace '(?<![0-9])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9])','[IPv4]'})
    [pscustomobject]@{Name=$testCase.Name;ExitCode=$code;Output=$masked}
})
[pscustomobject]@{Results=$results;RawPublicIpsReturned=$false;ChangesMade=$false}
