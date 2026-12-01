#requires -Version 5.1
<# Start the prepared profile through the official Desktop IPC, then validate it. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root='C:\ProgramData\SNC-Lab-7d9acfe97bf34e608a60948a556df0bd';$gui=Join-Path $env:ProgramFiles 'sing-box\sing-box.exe';$clients=Join-Path $root 'test-clients';$external=Join-Path $root 'probe-external-observer-v2.ps1';$dnsProbe=Join-Path $root 'probe-network.ps1'
$id='26d3ee3b-d339-4922-935e-8a3d78ef0cb4';$profilePath=Join-Path 'C:\ProgramData\sing-box\profiles' ($id+'.json');$taskName='SNC-Desktop-Debug-'+[Guid]::NewGuid().ToString('N')
$stage='Prerequisites';$failed=$null;$failureLine=$null;$failureMessage=$null;$probeError=$null;$probeResponse=$null;$pageCount=0;$cleanup=$null;$taskCreated=$false;$startIssued=$false;$profileStarted=$false;$port=$null;$debugClosed=$null;$guiTerminated=$false;$target=$null;$network=@();$dns=@();$tunReady=$false;$guiApiState=$null;$timer=[Diagnostics.Stopwatch]::StartNew()
function Invoke-Cdp([string]$Url,[string]$Expression){
    $socket=[Net.WebSockets.ClientWebSocket]::new();$socket.Options.Proxy=$null;$cancel=[Threading.CancellationTokenSource]::new([TimeSpan]::FromSeconds(20))
    try{
        $null=$socket.ConnectAsync([Uri]$Url,$cancel.Token).GetAwaiter().GetResult()
        $command=@{id=1;method='Runtime.evaluate';params=@{expression=$Expression;awaitPromise=$true;returnByValue=$true}} | ConvertTo-Json -Depth 8 -Compress
        $payload=[Text.Encoding]::UTF8.GetBytes($command);$segment=[ArraySegment[byte]]::new($payload)
        $null=$socket.SendAsync($segment,[Net.WebSockets.WebSocketMessageType]::Text,$true,$cancel.Token).GetAwaiter().GetResult()
        $buffer=[byte[]]::new(8192);$memory=[IO.MemoryStream]::new()
        try{
            while($true){$part=$socket.ReceiveAsync([ArraySegment[byte]]::new($buffer),$cancel.Token).GetAwaiter().GetResult();if($part.MessageType -eq [Net.WebSockets.WebSocketMessageType]::Close){throw 'DevTools closed before reply.'};$memory.Write($buffer,0,$part.Count);if($part.EndOfMessage){$text=[Text.Encoding]::UTF8.GetString($memory.ToArray());$memory.SetLength(0);$message=$text | ConvertFrom-Json -ErrorAction Stop;if($message.PSObject.Properties['id'] -and $message.id -eq 1){if($message.PSObject.Properties['error']){throw 'DevTools returned an error.'};if($message.result.PSObject.Properties['exceptionDetails']){throw 'The GUI API expression failed.'};return $message.result.result.value}}}
        }finally{$memory.Dispose()}
    }finally{$socket.Dispose();$cancel.Dispose()}
}
function Invoke-ClientProbe([string]$Probe,[string]$Route){
    $script=[IO.File]::ReadAllText($Probe);$encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($script));$path=Join-Path $clients ('snc-'+$Route+'-test.exe');$lines=@(& $path -NoLogo -NoProfile -NonInteractive -EncodedCommand $encoded 2>&1);if($LASTEXITCODE -ne 0){return $null};try{return (($lines | Out-String) | ConvertFrom-Json -ErrorAction Stop)}catch{return $null}
}
function Get-TunRouteState {
    $adapterNow=Get-NetAdapter -Name 'SNC-Lab-TUN' -IncludeHidden -ErrorAction SilentlyContinue
    $states=@(foreach($destination in @('1.1.1.1','208.67.222.222')){$r=@(Find-NetRoute -RemoteIPAddress $destination -ErrorAction SilentlyContinue | Where-Object {$_.PSObject.Properties.Name -contains 'NextHop'} | Select-Object -First 1);($null -ne $adapterNow -and $r.Count -eq 1 -and [int]$r[0].InterfaceIndex -eq [int]$adapterNow.ifIndex)})
    [pscustomobject]@{TunPresent=($null -ne $adapterNow);TunUp=($null -ne $adapterNow -and [string]$adapterNow.Status -eq 'Up');BothIpv4HalvesUseTun=($states.Count -eq 2 -and $states[0] -and $states[1])}
}
try{
    foreach($p in @($gui,$profilePath,$external,$dnsProbe)){if(-not (Test-Path -LiteralPath $p -PathType Leaf)){throw 'A prerequisite is missing.'}}
    if($null -ne (Get-NetAdapter -Name 'SNC-Lab-TUN' -IncludeHidden -ErrorAction SilentlyContinue)){throw 'A TUN adapter already exists.'}
    foreach($route in @('vpn','block')){$name='SNC-Lab-GUI-'+$id.Replace('-','')+'-'+$route;$rule=Get-NetFirewallRule -PolicyStore ActiveStore -Name $name -ErrorAction Stop;$app=$rule | Get-NetFirewallApplicationFilter;$iface=$rule | Get-NetFirewallInterfaceFilter;if([string]$rule.Action -ne 'Block' -or [string]$app.Program -ne (Join-Path $clients ('snc-'+$route+'-test.exe')) -or [string]$iface.InterfaceAlias -ne 'Ethernet 2'){throw 'A scoped lab rule is missing.'}}
    $stage='RestartGuiWithLocalDebugging'
    $existing=@(Get-CimInstance Win32_Process -ErrorAction Stop | Where-Object {$_.ExecutablePath -and $_.ExecutablePath -ieq $gui -and $_.SessionId -ne 0})
    foreach($p in $existing){$current=Get-Process -Id $p.ProcessId -ErrorAction SilentlyContinue;if($current -and $current.Path -ieq $gui){Stop-Process -Id $p.ProcessId -ErrorAction SilentlyContinue}}
    Start-Sleep -Seconds 2
    $listener=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0);$listener.Start();$port=([Net.IPEndPoint]$listener.LocalEndpoint).Port;$listener.Stop()
    $action=New-ScheduledTaskAction -Execute $gui -Argument ('--remote-debugging-port='+$port+' --remote-debugging-address=127.0.0.1')
    $account=[Security.Principal.WindowsIdentity]::GetCurrent().Name;$principal=New-ScheduledTaskPrincipal -UserId $account -LogonType Interactive -RunLevel Highest;$settings=New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    $null=Register-ScheduledTask -TaskName $taskName -Action $action -Principal $principal -Settings $settings -ErrorAction Stop;$taskCreated=$true;Start-ScheduledTask -TaskName $taskName -ErrorAction Stop
    $base='http://127.0.0.1:'+$port;$wait=[Diagnostics.Stopwatch]::StartNew();$pages=@()
    while($wait.Elapsed.TotalSeconds -lt 30){try{$response=Invoke-RestMethod -Uri ($base+'/json/list') -TimeoutSec 2 -ErrorAction Stop;$pages=@(foreach($entry in $response){if($entry.type -eq 'page' -and $entry.webSocketDebuggerUrl){$entry}});if($pages.Count){break}}catch{};Start-Sleep -Milliseconds 500}
    if(-not $pages.Count){throw 'The local Desktop control endpoint did not appear.'}
    $pageCount=$pages.Count
    foreach($page in $pages){try{$found=Invoke-Cdp ([string]$page.webSocketDebuggerUrl) '(typeof window.desktop === "object" && typeof window.desktop.profiles === "object")';if($found -eq $true){$target=[string]$page.webSocketDebuggerUrl;break}}catch{
        $probeError=$_.Exception.ToString();if($probeError.Length -gt 1600){$probeError=$probeError.Substring(0,1600)}
        $exception=$_.Exception;while($exception -and $exception -isnot [Net.WebException]){$exception=$exception.InnerException}
        if($exception -and $exception.Response){try{$reader=[IO.StreamReader]::new($exception.Response.GetResponseStream());$probeResponse=$reader.ReadToEnd();$reader.Dispose();if($probeResponse.Length -gt 400){$probeResponse=$probeResponse.Substring(0,400)}}catch{}}
    }}
    if(-not $target){throw 'No Desktop renderer with the profile API was found.'}
    $stage='CheckGuiProfile'
    $stateExpression='(async()=>{const d=window.desktop;const p=await d.profiles.list();const s=await d.daemon.getState();return {selected:p.selectedId,phase:s.phase,error:s.errorMessage||null};})()'
    $wait.Restart();do{$guiApiState=Invoke-Cdp $target $stateExpression;if($guiApiState.phase -eq 'connected'){break};Start-Sleep -Milliseconds 500}while($wait.Elapsed.TotalSeconds -lt 20)
    if($guiApiState.selected -ne $id -or $guiApiState.phase -ne 'connected'){throw 'The intended selected profile or daemon connection was not ready.'}
    $stage='StartSelectedProfile'
    $startExpression='(async()=>{try{await window.desktop.profiles.startService();return {ok:true};}catch(e){return {ok:false};}})()'
    $started=Invoke-Cdp $target $startExpression;if(-not $started.ok){throw 'Desktop could not start the selected profile.'};$startIssued=$true;$profileStarted=$true
    $wait.Restart()
    while($wait.Elapsed.TotalSeconds -lt 30){$adapter=Get-NetAdapter -Name 'SNC-Lab-TUN' -IncludeHidden -ErrorAction SilentlyContinue;if($adapter -and [string]$adapter.Status -eq 'Up'){$route=@(Find-NetRoute -RemoteIPAddress '1.1.1.1' -ErrorAction SilentlyContinue | Where-Object {$_.PSObject.Properties.Name -contains 'NextHop'} | Select-Object -First 1);if($route.Count -eq 1 -and [int]$route[0].InterfaceIndex -eq [int]$adapter.ifIndex){$tunReady=$true;break}};Start-Sleep -Milliseconds 500}
    if(-not $tunReady){throw 'Desktop TUN route did not become ready.'};Start-Sleep -Seconds 2
    $stage='DesktopTraffic'
    foreach($route in @('direct','vpn','block')){$before=Get-TunRouteState;$value=Invoke-ClientProbe $external $route;$after=Get-TunRouteState;$network += [pscustomobject]@{Route=$route;Parsed=($null -ne $value);TcpSuccess=if($value){[bool]$value.Tcp.Success}else{$false};TcpIpHash=if($value){$value.Tcp.IpHash}else{$null};UdpSuccess=if($value){[bool]$value.Udp.Success}else{$false};UdpIpHash=if($value){$value.Udp.IpHash}else{$null};Before=$before;After=$after}}
    foreach($route in @('direct','vpn')){$before=Get-TunRouteState;$value=Invoke-ClientProbe $dnsProbe $route;$after=Get-TunRouteState;$dns += [pscustomobject]@{Route=$route;Parsed=($null -ne $value);ValidDnsResponse=if($value){[bool]$value.Udp.ValidDnsResponse}else{$false};HttpStatus=if($value){$value.Tcp.HttpStatus}else{$null};Before=$before;After=$after}}
    $v=@($network | Where-Object {$_.Route -eq 'vpn'})[0];$d=@($network | Where-Object {$_.Route -eq 'direct'})[0];$b=@($network | Where-Object {$_.Route -eq 'block'})[0]
    if(-not ($v.TcpSuccess -and $v.UdpSuccess -and $d.TcpSuccess -and $d.UdpSuccess -and -not $b.TcpSuccess -and -not $b.UdpSuccess -and $v.TcpIpHash -ne $d.TcpIpHash -and $v.UdpIpHash -ne $d.UdpIpHash -and @($dns | Where-Object {-not $_.ValidDnsResponse}).Count -eq 0)){throw 'Desktop traffic did not meet the expected functional controls.'}
    $stage='Completed'
}catch{$failed=$stage;$failureLine=$_.InvocationInfo.ScriptLineNumber;$failureMessage=$_.Exception.Message}finally{
    if($failed -and $profileStarted){
        try{$stop=Invoke-Cdp $target '(async()=>{try{return await window.desktop.daemon.unary("daemon.ManagedService","StopService",[],new Uint8Array());}catch(e){return {ok:false};}})()';if(-not $stop.ok){throw 'Stop failed.'};$profileStarted=$false}catch{try{Stop-Service -Name 'sing-box-daemon' -Force -ErrorAction Stop;Start-Sleep -Seconds 2;Start-Service -Name 'sing-box-daemon' -ErrorAction Stop;$profileStarted=$false}catch{$cleanup='Could not stop the unsuccessful Desktop profile.'}}
    }
    if($taskCreated){try{Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction Stop}catch{$cleanup='Could not remove the temporary GUI task.'}}
    if($taskCreated){try{$debugProcesses=@(Get-CimInstance Win32_Process -ErrorAction Stop | Where-Object {$_.ExecutablePath -and $_.ExecutablePath -ieq $gui -and $_.SessionId -ne 0});foreach($p in $debugProcesses){$process=Get-Process -Id $p.ProcessId -ErrorAction SilentlyContinue;if($process -and $process.Path -ieq $gui){Stop-Process -Id $p.ProcessId -ErrorAction SilentlyContinue}};Start-Sleep -Seconds 2;$guiTerminated=(@(Get-CimInstance Win32_Process -ErrorAction Stop | Where-Object {$_.ExecutablePath -and $_.ExecutablePath -ieq $gui -and $_.SessionId -ne 0}).Count -eq 0)}catch{$cleanup='Could not close the debug GUI.'}}
    if($port){$tcp=[Net.Sockets.TcpClient]::new();try{$connect=$tcp.BeginConnect([Net.IPAddress]::Loopback,$port,$null,$null);$debugClosed=if($connect.AsyncWaitHandle.WaitOne(1000)){try{$tcp.EndConnect($connect);$false}catch{$true}}else{$true}}finally{$tcp.Dispose()};if(-not $debugClosed){$cleanup='The temporary local debug port is still open.'}}
}
$adapter=Get-NetAdapter -Name 'SNC-Lab-TUN' -IncludeHidden -ErrorAction SilentlyContinue
[pscustomobject]@{Status=if($failed -or $cleanup){'Error'}else{'Completed'};Phase='DesktopProfileExercise';FailedStage=$failed;FailedLine=$failureLine;FailureMessage=$failureMessage;DebugProbeError=$probeError;DebugProbeResponse=$probeResponse;DebugPageCount=$pageCount;SelectedProfileMatched=($null -ne $guiApiState -and $guiApiState.selected -eq $id);DaemonConnection=if($guiApiState){$guiApiState.phase}else{$null};DaemonError=if($guiApiState){$guiApiState.error}else{$null};StartIssuedThroughDesktopApi=$startIssued;TunRoutesReady=$tunReady;Network=$network;Dns=$dns;DebugGuiClosed=$guiTerminated;DebugPortClosed=$debugClosed;ProfileStillRunning=($profileStarted -and $null -ne $adapter);CleanupError=$cleanup;Seconds=[Math]::Round($timer.Elapsed.TotalSeconds,2)}
