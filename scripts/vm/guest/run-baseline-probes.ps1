#requires -Version 5.1
<# Measure TCP and UDP reachability using three distinct, signed test executables. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root='C:\ProgramData\SNC-Lab-7d9acfe97bf34e608a60948a556df0bd'
$clientDir=Join-Path $root 'test-clients'
$probePath=Join-Path $root 'probe-network.ps1'
if(-not (Test-Path -LiteralPath $clientDir -PathType Container)){throw 'The guest test clients are absent.'}
if(Test-Path -LiteralPath $probePath){throw 'The baseline probe file already exists.'}
$probe=@'
Set-StrictMode -Version Latest
$tcpResult=[ordered]@{Connected=$false;HttpStatus=$null;Error=$null}
$udpResult=[ordered]@{Received=$false;ValidDnsResponse=$false;ResponseBytes=0;Error=$null}
$tcp=$null;$udp=$null
try {
    $tcp=[Net.Sockets.TcpClient]::new([Net.Sockets.AddressFamily]::InterNetwork)
    $async=$tcp.BeginConnect([Net.IPAddress]::Parse('1.1.1.1'),80,$null,$null)
    if(-not $async.AsyncWaitHandle.WaitOne(5000)){throw 'TCP connect timeout.'}
    $tcp.EndConnect($async);$tcpResult.Connected=$true
    $tcp.ReceiveTimeout=5000;$tcp.SendTimeout=5000
    $stream=$tcp.GetStream()
    $request=[Text.Encoding]::ASCII.GetBytes("HEAD / HTTP/1.1`r`nHost: one.one.one.one`r`nConnection: close`r`n`r`n")
    $stream.Write($request,0,$request.Length)
    $buffer=[byte[]]::new(1024);$length=$stream.Read($buffer,0,$buffer.Length)
    if($length -gt 0){$first=([Text.Encoding]::ASCII.GetString($buffer,0,$length) -split "`r`n")[0];if($first -match '^HTTP/\S+\s+([0-9]{3})'){$tcpResult.HttpStatus=[int]$Matches[1]}}
}catch{$tcpResult.Error=$_.Exception.Message}finally{if($null -ne $tcp){$tcp.Dispose()}}
try {
    $rng=[Security.Cryptography.RandomNumberGenerator]::Create();$id=[byte[]]::new(2)
    try{$rng.GetBytes($id)}finally{$rng.Dispose()}
    [byte[]]$query=@($id[0],$id[1],1,0,0,1,0,0,0,0,0,0,7,101,120,97,109,112,108,101,3,99,111,109,0,0,1,0,1)
    $udp=[Net.Sockets.UdpClient]::new([Net.Sockets.AddressFamily]::InterNetwork)
    $udp.Client.ReceiveTimeout=5000
    $udp.Connect([Net.IPAddress]::Parse('1.1.1.1'),53)
    $null=$udp.Send($query,$query.Length)
    $remote=[Net.IPEndPoint]::new([Net.IPAddress]::Any,0)
    $reply=$udp.Receive([ref]$remote)
    $udpResult.Received=$true;$udpResult.ResponseBytes=$reply.Length
    $udpResult.ValidDnsResponse=($reply.Length -ge 12 -and $reply[0] -eq $id[0] -and $reply[1] -eq $id[1] -and ($reply[2] -band 128) -ne 0 -and ($reply[3] -band 15) -eq 0)
}catch{$udpResult.Error=$_.Exception.Message}finally{if($null -ne $udp){$udp.Dispose()}}
[pscustomobject]@{Tcp=[pscustomobject]$tcpResult;Udp=[pscustomobject]$udpResult} | ConvertTo-Json -Depth 5 -Compress
'@
$stream=[IO.File]::Open($probePath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
try{$bytes=[Text.UTF8Encoding]::new($false).GetBytes($probe);$stream.Write($bytes,0,$bytes.Length)}finally{$stream.Dispose()}
$encodedProbe=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($probe))
$results=@(foreach($route in @('vpn','direct','block')){
    $exe=Join-Path $clientDir ('snc-'+$route+'-test.exe')
    if(-not (Test-Path -LiteralPath $exe -PathType Leaf)){throw "Missing $route test executable."}
    $lines=@(& $exe -NoLogo -NoProfile -NonInteractive -EncodedCommand $encodedProbe 2>&1)
    $exitCode=$LASTEXITCODE
    if($exitCode -ne 0){[pscustomobject]@{Route=$route;Path=$exe;ExitCode=$exitCode;Probe=$null;Error=($lines | Out-String).Trim()};continue}
    try{$data=($lines | Out-String) | ConvertFrom-Json -ErrorAction Stop;$err=$null}catch{$data=$null;$err='The test client did not return valid JSON.'}
    [pscustomobject]@{Route=$route;Path=$exe;ExitCode=$exitCode;Probe=$data;Error=$err}
})
[pscustomobject]@{Phase='BaselineBeforeTun';TcpEndpoint='1.1.1.1:80';UdpEndpoint='1.1.1.1:53';Results=$results;TunEnabled=$false}
