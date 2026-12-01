#requires -Version 5.1
<# Temporary guest-only positive control for the already-running lab profile.
   Reads profile rules in memory without returning its credentials. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root='C:\ProgramData\SNC-Lab-7d9acfe97bf34e608a60948a556df0bd'
$client=Join-Path $root 'test-clients\snc-vpn-test.exe'
$profile='C:\ProgramData\sing-box\profiles\26d3ee3b-d339-4922-935e-8a3d78ef0cb4.json'
if(-not (Test-Path -LiteralPath $client -PathType Leaf) -or -not (Test-Path -LiteralPath $profile -PathType Leaf)){throw 'Existing laboratory client or profile is missing.'}
if((Get-AuthenticodeSignature -LiteralPath $client -ErrorAction Stop).Status -ne 'Valid'){throw 'Test client signature is not valid.'}
$adapter=Get-NetAdapter -Name 'SNC-Lab-TUN' -IncludeHidden -ErrorAction Stop
$route=@(Find-NetRoute -RemoteIPAddress '1.1.1.1' -ErrorAction Stop | Where-Object {$_.PSObject.Properties.Name -contains 'NextHop'} | Select-Object -First 1)
if([string]$adapter.Status -ne 'Up' -or $route.Count -ne 1 -or [int]$route[0].InterfaceIndex -ne [int]$adapter.ifIndex){throw 'TUN route is not confirmed; no control request sent.'}
$config=$null
try {
    $config=Get-Content -LiteralPath $profile -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    $vpnRules=@($config.route.rules | Where-Object {$_.PSObject.Properties.Name -contains 'process_path' -and @($_.process_path) -contains $client -and $_.PSObject.Properties.Name -contains 'outbound' -and $_.outbound -eq 'vpn'})
    if($vpnRules.Count -ne 1){throw 'Expected process rule is not unique.'}
}catch{throw 'Existing VPN process policy could not be confirmed.'}finally{$config=$null}
$body=@'
$ErrorActionPreference='Stop'
$tcp=$null;$ssl=$null;$stage='tcp';$failure=$null;$line=$null;$tls=$false
try {
    $tcp=[Net.Sockets.TcpClient]::new();$task=$tcp.ConnectAsync('1.1.1.1',443)
    if(-not $task.Wait(8000)){throw 'timeout'}
    $stage='tls';$ssl=[Net.Security.SslStream]::new($tcp.GetStream(),$false);$ssl.ReadTimeout=10000;$ssl.WriteTimeout=10000
    $ssl.AuthenticateAsClient('cloudflare-dns.com',$null,[Security.Authentication.SslProtocols]::Tls12,$false);$tls=$true
    $stage='request';$request=[Text.Encoding]::ASCII.GetBytes("HEAD / HTTP/1.1`r`nHost: cloudflare-dns.com`r`nConnection: close`r`n`r`n");$ssl.Write($request,0,$request.Length);$ssl.Flush()
    $stage='response';$reader=[IO.StreamReader]::new($ssl,[Text.Encoding]::ASCII,$false,1024,$true);$line=$reader.ReadLine();$reader.Dispose()
    if(-not $line -or $line -notmatch '^HTTP/\d(?:\.\d)? \d{3}'){throw 'no valid HTTP status'}
    $stage='complete'
}catch{$classes=@();$exception=$_.Exception;while($exception){$classes += $exception.GetType().Name;$exception=$exception.InnerException};$failure=$classes -join ' > '}finally{if($ssl){$ssl.Dispose()};if($tcp){$tcp.Dispose()}}
[pscustomobject]@{TlsVerified=$tls;HttpResponse=($stage -eq 'complete');Stage=$stage;FailureClass=$failure} | ConvertTo-Json -Compress
'@
$encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($body))
$psi=[Diagnostics.ProcessStartInfo]::new();$psi.FileName=$client;$psi.Arguments='-NoLogo -NoProfile -NonInteractive -EncodedCommand '+$encoded;$psi.UseShellExecute=$false;$psi.CreateNoWindow=$true;$psi.RedirectStandardOutput=$true;$psi.RedirectStandardError=$true
$proc=[Diagnostics.Process]::Start($psi)
if(-not $proc.WaitForExit(30000)){$proc.Kill();[void]$proc.WaitForExit(3000);throw 'The baseline probe timed out.'}
$stdout=$proc.StandardOutput.ReadToEnd();$stderr=$proc.StandardError.ReadToEnd()
if($proc.ExitCode -ne 0){throw 'The baseline probe process failed.'}
try{$result=$stdout | ConvertFrom-Json -ErrorAction Stop}catch{throw 'The baseline probe returned invalid status.'}
$after=@(Find-NetRoute -RemoteIPAddress '1.1.1.1' -ErrorAction Stop | Where-Object {$_.PSObject.Properties.Name -contains 'NextHop'} | Select-Object -First 1)
[pscustomobject]@{Phase='ExistingDesktopVpnHttpsControl';ProcessRuleConfirmed=$true;TunRouteBefore=$true;TunRouteAfter=($after.Count -eq 1 -and [int]$after[0].InterfaceIndex -eq [int]$adapter.ifIndex);TlsVerified=[bool]$result.TlsVerified;HttpResponse=[bool]$result.HttpResponse;Stage=[string]$result.Stage;FailureClass=[string]$result.FailureClass;ChangesMade=$false}
