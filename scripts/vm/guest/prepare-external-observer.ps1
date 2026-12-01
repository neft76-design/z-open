#requires -Version 5.1
<# Prepare HTTP and STUN probes that compare egress IPs without returning them. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root='C:\ProgramData\SNC-Lab-7d9acfe97bf34e608a60948a556df0bd'
$probePath=Join-Path $root 'probe-external-observer-v2.ps1'
if(Test-Path -LiteralPath $probePath){throw 'The external observer probe already exists.'}
$tcpAddress=@([Net.Dns]::GetHostAddresses('api.ipify.org') | Where-Object {$_.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork} | Select-Object -First 1)
$udpAddress=@([Net.Dns]::GetHostAddresses('stun.l.google.com') | Where-Object {$_.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork} | Select-Object -First 1)
if($tcpAddress.Count -ne 1 -or $udpAddress.Count -ne 1){throw 'An external observer IPv4 address could not be resolved.'}
$probe=@'
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
function Hash-Ip([string]$Value){$sha=[Security.Cryptography.SHA256]::Create();try{return [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Value))).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()}}
$result=[ordered]@{Tcp=[ordered]@{Success=$false;IpHash=$null;Error=$null};Udp=[ordered]@{Success=$false;IpHash=$null;Error=$null}}
$tcp=$null;$ssl=$null;$udp=$null
try{
    $tcp=[Net.Sockets.TcpClient]::new([Net.Sockets.AddressFamily]::InterNetwork)
    $pending=$tcp.BeginConnect([Net.IPAddress]::Parse('__TCP_IP__'),80,$null,$null)
    if(-not $pending.AsyncWaitHandle.WaitOne(7000)){throw 'HTTP connect timeout.'}
    $tcp.EndConnect($pending);$tcp.ReceiveTimeout=8000;$tcp.SendTimeout=8000
    $transport=$tcp.GetStream()
    $request=[Text.Encoding]::ASCII.GetBytes("GET /?format=json HTTP/1.1`r`nHost: api.ipify.org`r`nConnection: close`r`n`r`n")
    $transport.Write($request,0,$request.Length);$transport.Flush()
    $memory=[IO.MemoryStream]::new();$buffer=[byte[]]::new(2048)
    try{while($memory.Length -lt 32768){$n=$transport.Read($buffer,0,$buffer.Length);if($n -le 0){break};$memory.Write($buffer,0,$n)};$response=[Text.Encoding]::UTF8.GetString($memory.ToArray())}finally{$memory.Dispose()}
    if($response -notmatch '^HTTP/\S+\s+200\b'){throw 'The HTTP observer did not return status 200.'}
    $matched=[regex]::Match($response,'"ip"\s*:\s*"((?:[0-9]{1,3}\.){3}[0-9]{1,3})"')
    if(-not $matched.Success){throw 'The HTTP observer did not return an IPv4 address.'}
    $ip=$null;if(-not [Net.IPAddress]::TryParse($matched.Groups[1].Value,[ref]$ip)){throw 'The HTTP observer address was invalid.'}
    $result.Tcp.IpHash=Hash-Ip $ip.ToString();$result.Tcp.Success=$true
}catch{$result.Tcp.Error=$_.Exception.Message}finally{if($null -ne $ssl){$ssl.Dispose()};if($null -ne $tcp){$tcp.Dispose()}}
try{
    $id=[byte[]]::new(12);$rng=[Security.Cryptography.RandomNumberGenerator]::Create();try{$rng.GetBytes($id)}finally{$rng.Dispose()}
    $request=[byte[]]::new(20);$request[1]=1;$request[4]=0x21;$request[5]=0x12;$request[6]=0xA4;$request[7]=0x42
    [Array]::Copy($id,0,$request,8,12)
    $udp=[Net.Sockets.UdpClient]::new([Net.Sockets.AddressFamily]::InterNetwork);$udp.Client.ReceiveTimeout=8000
    $udp.Connect([Net.IPAddress]::Parse('__UDP_IP__'),19302);$null=$udp.Send($request,$request.Length)
    $remote=[Net.IPEndPoint]::new([Net.IPAddress]::Any,0);$reply=$udp.Receive([ref]$remote)
    if($reply.Length -lt 20 -or $reply[0] -ne 1 -or $reply[1] -ne 1 -or $reply[4] -ne 0x21 -or $reply[5] -ne 0x12 -or $reply[6] -ne 0xA4 -or $reply[7] -ne 0x42){throw 'Invalid STUN response header.'}
    for($i=0;$i -lt 12;$i++){if($reply[8+$i] -ne $id[$i]){throw 'STUN transaction ID mismatch.'}}
    $position=20;$observed=$null
    while($position+4 -le $reply.Length){
        $kind=([int]$reply[$position] -shl 8) -bor [int]$reply[$position+1]
        $length=([int]$reply[$position+2] -shl 8) -bor [int]$reply[$position+3]
        $position+=4;if($position+$length -gt $reply.Length){throw 'Truncated STUN attribute.'}
        if($kind -in @(1,32) -and $length -ge 8 -and $reply[$position+1] -eq 1){
            [byte[]]$address=@($reply[$position+4],$reply[$position+5],$reply[$position+6],$reply[$position+7])
            if($kind -eq 32){[byte[]]$cookie=@(0x21,0x12,0xA4,0x42);for($i=0;$i -lt 4;$i++){$address[$i]=$address[$i] -bxor $cookie[$i]}}
            $observed=([Net.IPAddress]::new($address)).ToString();break
        }
        $position+=([int][Math]::Ceiling($length / 4.0) * 4)
    }
    if([string]::IsNullOrWhiteSpace($observed)){throw 'No IPv4 mapped address in STUN response.'}
    $result.Udp.IpHash=Hash-Ip $observed;$result.Udp.Success=$true
}catch{$result.Udp.Error=$_.Exception.Message}finally{if($null -ne $udp){$udp.Dispose()}}
[pscustomobject]$result | ConvertTo-Json -Depth 5 -Compress
'@
$probe=$probe.Replace('__TCP_IP__',$tcpAddress[0].ToString()).Replace('__UDP_IP__',$udpAddress[0].ToString())
$stream=[IO.File]::Open($probePath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
try{$bytes=[Text.UTF8Encoding]::new($false).GetBytes($probe);$stream.Write($bytes,0,$bytes.Length)}finally{$stream.Dispose()}
$encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($probe))
$results=@(foreach($route in @('vpn','direct','block')){
    $client=Join-Path (Join-Path $root 'test-clients') ('snc-'+$route+'-test.exe')
    $lines=@(& $client -NoLogo -NoProfile -NonInteractive -EncodedCommand $encoded 2>&1)
    if($LASTEXITCODE -ne 0){[pscustomobject]@{Route=$route;Probe=$null;Error='Probe process failed.'};continue}
    try{$data=($lines | Out-String) | ConvertFrom-Json -ErrorAction Stop;$errorText=$null}catch{$data=$null;$errorText='Probe response could not be parsed.'}
    [pscustomobject]@{Route=$route;Probe=$data;Error=$errorText}
})
[pscustomobject]@{Phase='ExternalObserverBaseline';TcpEndpoint='api.ipify.org:80 (HTTP)';UdpEndpoint='stun.l.google.com:19302';Results=$results;RawPublicIpsReturned=$false}
