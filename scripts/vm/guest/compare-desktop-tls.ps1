#requires -Version 5.1
<# Read-only control using the existing lab TUN and signed test clients. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root='C:\ProgramData\SNC-Lab-7d9acfe97bf34e608a60948a556df0bd\test-clients'
$profile='C:\ProgramData\sing-box\profiles\26d3ee3b-d339-4922-935e-8a3d78ef0cb4.json'
$hash='3247BCFD60F6DD25F34CB74B5889AB10EF1B3EC72B4D4B3D95B5B25B534560B8'
$tun=Get-NetAdapter -Name 'SNC-Lab-TUN' -IncludeHidden -ErrorAction Stop
$route=@(Find-NetRoute -RemoteIPAddress '1.1.1.1' -ErrorAction Stop | Where-Object {$_.PSObject.Properties.Name -contains 'NextHop'} | Select-Object -First 1)
if([string]$tun.Status -ne 'Up' -or $route.Count -ne 1 -or [int]$route[0].InterfaceIndex -ne [int]$tun.ifIndex){throw 'Existing TUN route is not confirmed.'}
$config=$null
try{
    $config=Get-Content -LiteralPath $profile -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    foreach($label in @('vpn','direct')){
        $client=Join-Path $root ('snc-'+$label+'-test.exe')
        if((Get-FileHash -LiteralPath $client -Algorithm SHA256).Hash -ne $hash -or (Get-AuthenticodeSignature -LiteralPath $client).Status -ne 'Valid'){throw 'Signed client is unavailable.'}
        $rules=@($config.route.rules | Where-Object {$_.PSObject.Properties.Name -contains 'process_path' -and @($_.process_path) -contains $client -and $_.PSObject.Properties.Name -contains 'outbound' -and $_.outbound -eq $label})
        if($rules.Count -ne 1){throw 'The expected process rule is not unique.'}
    }
}catch{throw 'The existing test profile or clients could not be confirmed.'}finally{$config=$null}
$body=@'
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$mode='__MODE__';$tcp=$null;$ssl=$null;$stage='Tcp';$result=[ordered]@{Mode=$mode;Available=$true;TlsVerified=$false;HttpResponse=$false;Stage=$null;ErrorType=$null;ErrorDetail=$null}
try{
    if($mode -eq 'tls13' -and [Enum]::GetNames([Security.Authentication.SslProtocols]) -notcontains 'Tls13'){$result.Available=$false;throw 'TLS 1.3 is not exposed by this .NET runtime.'}
    $tcp=[Net.Sockets.TcpClient]::new();$task=$tcp.ConnectAsync('1.1.1.1',443);if(-not $task.Wait(8000)){throw 'TCP timed out.'}
    $stage='Tls';$ssl=[Net.Security.SslStream]::new($tcp.GetStream(),$false);$ssl.ReadTimeout=8000;$ssl.WriteTimeout=8000
    switch($mode){'default'{$ssl.AuthenticateAsClient('cloudflare-dns.com')} 'tls12'{$ssl.AuthenticateAsClient('cloudflare-dns.com',$null,[Security.Authentication.SslProtocols]::Tls12,$false)} 'tls13'{$ssl.AuthenticateAsClient('cloudflare-dns.com',$null,[Security.Authentication.SslProtocols]::Tls13,$false)} default{throw 'Unsupported mode.'}}
    $result.TlsVerified=$true;$stage='Http';$request=[Text.Encoding]::ASCII.GetBytes("HEAD / HTTP/1.1`r`nHost: cloudflare-dns.com`r`nConnection: close`r`n`r`n");$ssl.Write($request,0,$request.Length);$ssl.Flush()
    $reader=[IO.StreamReader]::new($ssl,[Text.Encoding]::ASCII,$false,1024,$true);$line=$reader.ReadLine();$reader.Dispose();$result.HttpResponse=($line -match '^HTTP/\d(?:\.\d)? \d{3}')
}catch{$base=$_.Exception.GetBaseException();$result.ErrorType=$base.GetType().Name;$result.ErrorDetail=$base.Message}finally{$result.Stage=$stage;if($ssl){$ssl.Dispose()};if($tcp){$tcp.Dispose()}}
[pscustomobject]$result | ConvertTo-Json -Compress
'@
$children=@();$results=@();$cleanup=@()
try{
    foreach($label in @('vpn','direct')){foreach($mode in @('default','tls12','tls13')){
        $encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($body.Replace('__MODE__',$mode)))
        $info=[Diagnostics.ProcessStartInfo]::new();$info.FileName=Join-Path $root ('snc-'+$label+'-test.exe');$info.Arguments='-NoLogo -NoProfile -NonInteractive -EncodedCommand '+$encoded;$info.UseShellExecute=$false;$info.CreateNoWindow=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
        $p=[Diagnostics.Process]::Start($info);$children += [pscustomobject]@{Label=$label;Mode=$mode;Process=$p;Read=$p.StandardOutput.ReadToEndAsync();Errors=$p.StandardError.ReadToEndAsync()}
    }}
    $timer=[Diagnostics.Stopwatch]::StartNew();while($timer.Elapsed.TotalSeconds -lt 25 -and @($children | Where-Object {-not $_.Process.HasExited}).Count -gt 0){Start-Sleep -Milliseconds 100}
    foreach($child in $children){
        if(-not $child.Process.HasExited){$child.Process.Kill();[void]$child.Process.WaitForExit(3000);$results += [pscustomobject]@{Label=$child.Label;Mode=$child.Mode;Completed=$false};continue}
        if($child.Process.ExitCode -ne 0 -or -not $child.Read.Wait(1000)){$results += [pscustomobject]@{Label=$child.Label;Mode=$child.Mode;Completed=$false};continue}
        try{$v=$child.Read.Result | ConvertFrom-Json -ErrorAction Stop;$results += [pscustomobject]@{Label=$child.Label;Mode=$child.Mode;Completed=$true;Available=[bool]$v.Available;TlsVerified=[bool]$v.TlsVerified;HttpResponse=[bool]$v.HttpResponse;Stage=[string]$v.Stage;ErrorType=[string]$v.ErrorType;ErrorDetail=[string]$v.ErrorDetail}}catch{$results += [pscustomobject]@{Label=$child.Label;Mode=$child.Mode;Completed=$false}}
    }
}finally{foreach($child in $children){try{if(-not $child.Process.HasExited){$child.Process.Kill();[void]$child.Process.WaitForExit(3000)}}catch{$cleanup+='test client'}}}
$after=@(Find-NetRoute -RemoteIPAddress '1.1.1.1' -ErrorAction Stop | Where-Object {$_.PSObject.Properties.Name -contains 'NextHop'} | Select-Object -First 1)
[pscustomobject]@{Phase='ExistingDesktopTlsComparison';ProcessRulesConfirmed=$true;TunRouteBefore=$true;TunRouteAfter=($after.Count -eq 1 -and [int]$after[0].InterfaceIndex -eq [int]$tun.ifIndex);CertificateValidationEnabled=$true;Results=$results;CleanupFailures=$cleanup;GuestConfigurationChanged=$false}
