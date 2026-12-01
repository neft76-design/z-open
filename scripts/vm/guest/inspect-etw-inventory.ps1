# Read-only ETW diagnostics. Run only through the verified PowerShell Direct session.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$info=[Diagnostics.ProcessStartInfo]::new()
$info.FileName=Join-Path $env:SystemRoot 'System32\logman.exe'
$info.Arguments='query -ets'
$info.UseShellExecute=$false
$info.CreateNoWindow=$true
$info.RedirectStandardOutput=$true
$info.RedirectStandardError=$true
$process=[Diagnostics.Process]::Start($info)
$stdout=$process.StandardOutput.ReadToEndAsync()
$stderr=$process.StandardError.ReadToEndAsync()
$finished=$process.WaitForExit(15000)
if(-not $finished){try{$process.Kill();[void]$process.WaitForExit(3000)}catch{}}
$outText=if($stdout.Wait(3000)){$stdout.Result}else{''}
$errText=if($stderr.Wait(3000)){$stderr.Result}else{''}
$specific=@(foreach($entry in @(
    [pscustomobject]@{Label='known';Arguments='query "Circular Kernel Context Logger" -ets'},
    [pscustomobject]@{Label='missing';Arguments=('query SNC-ETW-Inventory-'+[Guid]::NewGuid().ToString('N')+' -ets')}
)){
    $child=[Diagnostics.ProcessStartInfo]::new();$child.FileName=Join-Path $env:SystemRoot 'System32\logman.exe';$child.Arguments=$entry.Arguments;$child.UseShellExecute=$false;$child.CreateNoWindow=$true;$child.RedirectStandardOutput=$true;$child.RedirectStandardError=$true
    $p=[Diagnostics.Process]::Start($child);$out=$p.StandardOutput.ReadToEndAsync();$err=$p.StandardError.ReadToEndAsync();$done=$p.WaitForExit(15000)
    if(-not $done){try{$p.Kill();[void]$p.WaitForExit(3000)}catch{}}
    $o=if($out.Wait(3000)){$out.Result}else{''};$e=if($err.Wait(3000)){$err.Result}else{''}
    [pscustomobject]@{Label=$entry.Label;Finished=$done;ExitCode=if($done){$p.ExitCode}else{$null};Stdout=$o.Substring(0,[Math]::Min(1000,$o.Length));Stderr=$e.Substring(0,[Math]::Min(1000,$e.Length))}
})
$services=@(foreach($name in @('Winmgmt','EventLog','pla','npcap','sing-box')){$service=Get-Service -Name $name -ErrorAction SilentlyContinue;if($service){[pscustomobject]@{Name=$name;Status=[string]$service.Status}}})
$defender=Get-MpComputerStatus -ErrorAction Stop
[pscustomobject]@{
    Phase='ReadOnlyEtwInventory'
    Finished=$finished
    ExitCode=if($finished){$process.ExitCode}else{$null}
    Stdout=$outText.Substring(0,[Math]::Min(6000,$outText.Length))
    Stderr=$errText.Substring(0,[Math]::Min(2000,$errText.Length))
    SpecificQueries=$specific
    Services=$services
    DefenderRealtimeEnabled=[bool]$defender.RealTimeProtectionEnabled
    TamperProtected=[bool]$defender.IsTamperProtected
    ChangesMade=$false
}
