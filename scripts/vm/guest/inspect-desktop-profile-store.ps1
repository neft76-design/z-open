#requires -Version 5.1
<# Read only the installed client's layout and local tooling. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$key=Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\SagerNet\sing-box' -ErrorAction SilentlyContinue
$dataPath=$null;$daemonPath=$null;$version=$null
if($key){if($key.PSObject.Properties['ApplicationDataDirectory']){$dataPath=[string]$key.ApplicationDataDirectory};if($key.PSObject.Properties['DaemonDataDirectory']){$daemonPath=[string]$key.DaemonDataDirectory};if($key.PSObject.Properties['LayoutVersion']){$version=$key.LayoutVersion}}
if([string]::IsNullOrWhiteSpace($dataPath)){$dataPath=Join-Path $env:APPDATA 'sing-box'}
$db=Join-Path $dataPath 'settings.db';$profiles=Join-Path $dataPath 'profiles'
$names=@('python.exe','py.exe','sqlite3.exe','node.exe');$commands=@(foreach($name in $names){$c=Get-Command $name -ErrorAction SilentlyContinue | Select-Object -First 1;if($c){[pscustomobject]@{Name=$name;Path=[string]$c.Source}}})
$profileCount=if(Test-Path -LiteralPath $profiles -PathType Container){@(Get-ChildItem -LiteralPath $profiles -File -Filter '*.json' -ErrorAction Stop).Count}else{0}
[pscustomobject]@{Phase='DesktopProfileStore';LayoutVersion=$version;DataDirectory=$dataPath;DaemonDataDirectory=$daemonPath;DatabaseExists=(Test-Path -LiteralPath $db -PathType Leaf);ProfilesDirectoryExists=(Test-Path -LiteralPath $profiles -PathType Container);ProfileFileCount=$profileCount;AvailableTools=$commands;WindowsSqlitePresent=(Test-Path -LiteralPath (Join-Path $env:SystemRoot 'System32\winsqlite3.dll') -PathType Leaf)}
