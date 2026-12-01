#requires -Version 5.1
<# Prepare a shared TCP/UDP external-address probe and test it before TUN. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root='C:\ProgramData\SNC-Lab-7d9acfe97bf34e608a60948a556df0bd'
$probePath=Join-Path $root 'probe-egress-v2.ps1'
if(Test-Path -LiteralPath $probePath){throw 'The egress probe already exists.'}
$server=@([Net.Dns]::GetHostAddresses('ns3.cloudflare.com') | Where-Object {$_.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork} | Select-Object -First 1)
if($server.Count -ne 1){throw 'No IPv4 address for the authoritative test server was found.'}
$serverIp=$server[0].ToString()
$probe=@'
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
function Skip-DnsName([byte[]]$Data,[int]$Position){
    for($step=0;$step -lt 128;$step++){
        if($Position -ge $Data.Length){throw 'Truncated DNS name.'}
        $size=[int]$Data[$Position]
        if(($size -band 192) -eq 192){if($Position+1 -ge $Data.Length){throw 'Truncated DNS pointer.'};return ($Position+2)}
        if(($size -band 192) -ne 0){throw 'Invalid DNS label.'}
        $Position++
        if($size -eq 0){return $Position}
        $Position+=$size
    }
    throw 'DNS name too long.'
}
function Get-ResponseIp([byte[]]$Data,[byte[]]$Id){
    if($Data.Length -lt 12 -or $Data[0] -ne $Id[0] -or $Data[1] -ne $Id[1] -or ($Data[2] -band 128) -eq 0 -or ($Data[3] -band 15) -ne 0){throw 'Invalid DNS response.'}
    $questions=([int]$Data[4] -shl 8) -bor [int]$Data[5]
    $answers=([int]$Data[6] -shl 8) -bor [int]$Data[7]
    $pos=12
    for($i=0;$i -lt $questions;$i++){$pos=Skip-DnsName $Data $pos;$pos+=4;if($pos -gt $Data.Length){throw 'Truncated DNS question.'}}
    for($i=0;$i -lt $answers;$i++){
        $pos=Skip-DnsName $Data $pos
        if($pos+10 -gt $Data.Length){throw 'Truncated DNS answer.'}
        $type=([int]$Data[$pos] -shl 8) -bor [int]$Data[$pos+1]
        $length=([int]$Data[$pos+8] -shl 8) -bor [int]$Data[$pos+9]
        $pos+=10;$end=$pos+$length
        if($end -gt $Data.Length){throw 'Truncated DNS record.'}
        if($type -eq 16){
            while($pos -lt $end){
                $partLength=[int]$Data[$pos];$pos++
                if($pos+$partLength -gt $end){throw 'Truncated TXT record.'}
                $text=[Text.Encoding]::ASCII.GetString($Data,$pos,$partLength);$pos+=$partLength
                if($text -match '(?i)^remote_ip\s*:'){
                    foreach($match in [regex]::Matches($text,'(?<![0-9])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9])')){
                        $ip=$null;if([Net.IPAddress]::TryParse($match.Value,[ref]$ip) -and $ip.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork){return $ip.ToString()}
                    }
                }
            }
        }
        $pos=$end
    }
    throw 'The DNS response did not contain an IPv4 address.'
}
$id=[byte[]]::new(2);$rng=[Security.Cryptography.RandomNumberGenerator]::Create()
try{$rng.GetBytes($id)}finally{$rng.Dispose()}
$q=[Collections.Generic.List[byte]]::new()
foreach($v in @($id[0],$id[1],1,0,0,1,0,0,0,0,0,0)){$q.Add([byte]$v)}
foreach($label in @('whoami','cloudflare','net')){$q.Add([byte]$label.Length);foreach($v in [Text.Encoding]::ASCII.GetBytes($label)){$q.Add($v)}}
foreach($v in @(0,0,16,0,1)){$q.Add([byte]$v)}
$query=$q.ToArray();$target=[Net.IPAddress]::Parse('__DNS_IP__')
$result=[ordered]@{Tcp=[ordered]@{Success=$false;ObservedIp=$null;Error=$null};Udp=[ordered]@{Success=$false;ObservedIp=$null;Error=$null}}
$tcp=$null;$udp=$null
try{
    $tcp=[Net.Sockets.TcpClient]::new([Net.Sockets.AddressFamily]::InterNetwork)
    $pending=$tcp.BeginConnect($target,53,$null,$null);if(-not $pending.AsyncWaitHandle.WaitOne(7000)){throw 'TCP connect timeout.'};$tcp.EndConnect($pending)
    $tcp.ReceiveTimeout=7000;$tcp.SendTimeout=7000;$stream=$tcp.GetStream()
    [byte[]]$prefix=@(($query.Length -shr 8),($query.Length -band 255));$stream.Write($prefix,0,2);$stream.Write($query,0,$query.Length)
    $header=[byte[]]::new(2);$offset=0;while($offset -lt 2){$n=$stream.Read($header,$offset,2-$offset);if($n -le 0){throw 'TCP DNS header ended early.'};$offset+=$n}
    $size=([int]$header[0] -shl 8) -bor [int]$header[1];if($size -lt 12 -or $size -gt 65535){throw 'Invalid TCP DNS response size.'}
    $reply=[byte[]]::new($size);$offset=0;while($offset -lt $size){$n=$stream.Read($reply,$offset,$size-$offset);if($n -le 0){throw 'TCP DNS response ended early.'};$offset+=$n}
    $result.Tcp.ObservedIp=Get-ResponseIp $reply $id;$result.Tcp.Success=$true
}catch{$result.Tcp.Error=$_.Exception.Message}finally{if($null -ne $tcp){$tcp.Dispose()}}
try{
    $udp=[Net.Sockets.UdpClient]::new([Net.Sockets.AddressFamily]::InterNetwork);$udp.Client.ReceiveTimeout=7000;$udp.Connect($target,53)
    $null=$udp.Send($query,$query.Length);$remote=[Net.IPEndPoint]::new([Net.IPAddress]::Any,0);$reply=$udp.Receive([ref]$remote)
    $result.Udp.ObservedIp=Get-ResponseIp $reply $id;$result.Udp.Success=$true
}catch{$result.Udp.Error=$_.Exception.Message}finally{if($null -ne $udp){$udp.Dispose()}}
[pscustomobject]$result | ConvertTo-Json -Depth 5 -Compress
'@
$probe=$probe.Replace('__DNS_IP__',$serverIp)
$stream=[IO.File]::Open($probePath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
try{$bytes=[Text.UTF8Encoding]::new($false).GetBytes($probe);$stream.Write($bytes,0,$bytes.Length)}finally{$stream.Dispose()}
$encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($probe))
function Get-Hash([string]$Value){if([string]::IsNullOrWhiteSpace($Value)){return $null};$sha=[Security.Cryptography.SHA256]::Create();try{return [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Value))).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()}}
$results=@(foreach($route in @('vpn','direct','block')){
    $client=Join-Path (Join-Path $root 'test-clients') ('snc-'+$route+'-test.exe')
    $lines=@(& $client -NoLogo -NoProfile -NonInteractive -EncodedCommand $encoded 2>&1)
    if($LASTEXITCODE -ne 0){[pscustomobject]@{Route=$route;Tcp=$false;Udp=$false;TcpIpHash=$null;UdpIpHash=$null;Error='Probe process failed.'};continue}
    try{
        $data=($lines | Out-String) | ConvertFrom-Json -ErrorAction Stop
        [pscustomobject]@{Route=$route;Tcp=$data.Tcp.Success;Udp=$data.Udp.Success;TcpIpHash=Get-Hash $data.Tcp.ObservedIp;UdpIpHash=Get-Hash $data.Udp.ObservedIp;TcpError=$data.Tcp.Error;UdpError=$data.Udp.Error}
    }catch{[pscustomobject]@{Route=$route;Tcp=$false;Udp=$false;TcpIpHash=$null;UdpIpHash=$null;Error='Probe response could not be parsed.'}}
})
[pscustomobject]@{Phase='ExternalEgressBaseline';ServerAddress=$serverIp;Port=53;Results=$results;RawPublicIpsReturned=$false}
