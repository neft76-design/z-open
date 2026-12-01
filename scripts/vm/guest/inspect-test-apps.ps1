#requires -Version 5.1
<# Read-only inspection inside the verified Windows 11 lab PSSession. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$candidates=@(
    (Join-Path $env:SystemRoot 'System32\curl.exe'),
    (Join-Path $env:SystemRoot 'System32\nslookup.exe'),
    (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'),
    (Join-Path ${env:ProgramFiles} 'Google\Chrome\Application\chrome.exe'),
    (Join-Path ${env:ProgramFiles(x86)} 'Google\Chrome\Application\chrome.exe'),
    (Join-Path ${env:ProgramFiles(x86)} 'Microsoft\Edge\Application\msedge.exe'),
    (Join-Path ${env:ProgramFiles} 'Mozilla Firefox\firefox.exe')
)
$apps=@(foreach($path in $candidates){
    if(-not [string]::IsNullOrWhiteSpace($path) -and (Test-Path -LiteralPath $path -PathType Leaf)){
        $item=Get-Item -LiteralPath $path -ErrorAction Stop
        [pscustomobject]@{Name=$item.Name;Path=$item.FullName;Version=$item.VersionInfo.FileVersion}
    }
})
$adapters=@(Get-NetAdapter -IncludeHidden -ErrorAction Stop | Select-Object Name,InterfaceDescription,Status)
$drive=Get-PSDrive -Name C -ErrorAction Stop
[pscustomobject]@{Applications=$apps;NetworkAdapters=$adapters;SystemDriveFreeBytes=$drive.Free;ChangesMade=$false}
