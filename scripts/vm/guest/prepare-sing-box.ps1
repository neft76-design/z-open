#requires -Version 5.1
<#
.SYNOPSIS
  Download and verify official sing-box and Wintun assets inside the test VM.
.DESCRIPTION
  Creates one new restricted lab directory. Verifies both official archive hashes
  before extracting selected entries, checks the Wintun DLL's Authenticode
  status and runs only `sing-box version`. No TUN adapter or network route is
  created by this script; it never changes host networking.
#>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$runId='7d9acfe97bf34e608a60948a556df0bd'
$root=Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)) ('SNC-Lab-' + $runId)
if(Test-Path -LiteralPath $root){throw 'The guest laboratory directory already exists.'}
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$principal=[Security.Principal.WindowsPrincipal]::new($identity)
if(-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'The guest Direct session is not elevated.'}
$acl=[Security.AccessControl.DirectorySecurity]::new();$acl.SetAccessRuleProtection($true,$false)
$inherit=[Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit
$principals=@($identity.User,[Security.Principal.SecurityIdentifier]::new('S-1-5-18'),[Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
foreach($sid in $principals){$rule=[Security.AccessControl.FileSystemAccessRule]::new($sid,[Security.AccessControl.FileSystemRights]::FullControl,$inherit,[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow);$acl.AddAccessRule($rule)}
$directory=[IO.Directory]::CreateDirectory($root,$acl)
if(($directory.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $directory.FullName -ne $root){throw 'The guest laboratory directory is unexpected.'}
$applied=Get-Acl -LiteralPath $root -ErrorAction Stop
$allowed=@($principals | ForEach-Object {$_.Value})
$unexpected=@($applied.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object {$_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $allowed})
if(-not $applied.AreAccessRulesProtected -or $unexpected.Count -gt 0){throw 'The guest lab directory ACL is not restricted as expected.'}
$client=[Net.WebClient]::new();$client.Headers['User-Agent']='SNC-Lab-Inspection'
$singZip=Join-Path $root 'sing-box-1.14.4-windows-amd64.zip'
$tunZip=Join-Path $root 'wintun-0.14.1.zip'
try{
    $client.DownloadFile('https://github.com/SagerNet/sing-box/releases/download/v1.14.4/sing-box-1.14.4-windows-amd64.zip',$singZip)
    $client.DownloadFile('https://www.wintun.net/builds/wintun-0.14.1.zip',$tunZip)
}finally{$client.Dispose()}
$singHash=(Get-FileHash -LiteralPath $singZip -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
$tunHash=(Get-FileHash -LiteralPath $tunZip -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
if($singHash -ne '99185d75d314a07dbba4a130c8ad986cbeb629a07927975636b341ca61f991df'){throw 'The sing-box archive does not match the official SHA-256.'}
if($tunHash -ne '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51'){throw 'The Wintun archive does not match the official SHA-256.'}
Add-Type -AssemblyName System.IO.Compression.FileSystem
function Export-ExactEntry([string]$ArchivePath,[string]$EntryName,[string]$Destination){
    $archive=[IO.Compression.ZipFile]::OpenRead($ArchivePath)
    try{
        $entries=@($archive.Entries | Where-Object {$_.FullName -ceq $EntryName})
        if($entries.Count -ne 1){throw "The expected archive entry was not unique: $EntryName"}
        [IO.Compression.ZipFileExtensions]::ExtractToFile($entries[0],$Destination,$false)
    }finally{$archive.Dispose()}
}
$exe=Join-Path $root 'sing-box.exe'
$cronet=Join-Path $root 'libcronet.dll'
$license=Join-Path $root 'sing-box-LICENSE'
$tunDll=Join-Path $root 'wintun-verified.dll'
Export-ExactEntry $singZip 'sing-box-1.14.4-windows-amd64/sing-box.exe' $exe
Export-ExactEntry $singZip 'sing-box-1.14.4-windows-amd64/libcronet.dll' $cronet
Export-ExactEntry $singZip 'sing-box-1.14.4-windows-amd64/LICENSE' $license
Export-ExactEntry $tunZip 'wintun/bin/amd64/wintun.dll' $tunDll
$dllHash=(Get-FileHash -LiteralPath $tunDll -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
if($dllHash -ne 'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce'){throw 'The Wintun DLL does not match the DLL verified within the official sing-box executable.'}
$signature=Get-AuthenticodeSignature -LiteralPath $tunDll -ErrorAction Stop
$exeSignature=Get-AuthenticodeSignature -LiteralPath $exe -ErrorAction Stop
$output=@(& $exe version 2>&1)
$exitCode=$LASTEXITCODE
if($exitCode -ne 0){throw "sing-box version failed with exit code $exitCode."}
[pscustomobject]@{
    Status='Success';GuestDirectory=$root;SingBoxPath=$exe;SingBoxZipSha256=$singHash;WintunZipSha256=$tunHash;WintunDllSha256=$dllHash
    WintunDllSignatureStatus=[string]$signature.Status;WintunDllSigner=if($signature.SignerCertificate){$signature.SignerCertificate.Subject}else{$null}
    SingBoxExeSignatureStatus=[string]$exeSignature.Status;SingBoxVersionOutput=($output | ForEach-Object {[string]$_});TunStarted=$false;RoutesModified=$false
}
