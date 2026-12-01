#requires -Version 5.1
<# Download and verify the official Npcap installer inside the approved VM. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$expected='682B57E1C05EF375931975C9D6DED40888F4BFDF9F4B11571E654F962F1199B6'
$root='C:\ProgramData\SNC-Isolation-Lab-ddfa9ff5706241d988fe46c0ac1eb0b6'
$installer=Join-Path $root 'npcap-1.90.exe'
if (Get-Service -Name 'npcap' -ErrorAction SilentlyContinue) { throw 'An existing Npcap service was found; stop.' }
if (Test-Path -LiteralPath (Join-Path $env:SystemRoot 'System32\Npcap\wpcap.dll')) { throw 'An existing Npcap DLL was found; stop.' }
if (Test-Path -LiteralPath $root) { throw 'The guest staging directory already exists; stop.' }
$acl=[Security.AccessControl.DirectorySecurity]::new()
$acl.SetAccessRuleProtection($true,$false)
$inherit=[Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit
$principals=@([Security.Principal.WindowsIdentity]::GetCurrent().User,[Security.Principal.SecurityIdentifier]::new('S-1-5-18'),[Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
foreach($sid in $principals){$rule=[Security.AccessControl.FileSystemAccessRule]::new($sid,[Security.AccessControl.FileSystemRights]::FullControl,$inherit,[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow);$acl.AddAccessRule($rule)}
$created=[IO.Directory]::CreateDirectory($root,$acl)
if (($created.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $created.FullName -ne $root) { throw 'Unexpected staging directory.' }
$applied=Get-Acl -LiteralPath $root -ErrorAction Stop
$allowed=@($principals | ForEach-Object {$_.Value})
$unexpected=@($applied.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object {$_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $allowed})
if(-not $applied.AreAccessRulesProtected -or $unexpected.Count -gt 0){throw 'Guest staging ACL is not sufficiently restricted.'}
Invoke-WebRequest -Uri 'https://npcap.com/dist/npcap-1.90.exe' -OutFile $installer -UseBasicParsing -ErrorAction Stop
$hash=(Get-FileHash -LiteralPath $installer -Algorithm SHA256 -ErrorAction Stop).Hash
$signature=Get-AuthenticodeSignature -LiteralPath $installer -ErrorAction Stop
if ($hash -ne $expected) { throw 'The downloaded installer hash differs from the verified official copy.' }
if ($signature.Status -ne 'Valid' -or $null -eq $signature.SignerCertificate -or $signature.SignerCertificate.Subject -notmatch 'CN=Nmap Software LLC') { throw 'The installer signature could not be validated as Nmap Software LLC.' }
[pscustomobject]@{Phase='PrepareNpcapLab';InstallerPath=$installer;Bytes=(Get-Item -LiteralPath $installer).Length;Sha256=$hash;SignatureStatus=[string]$signature.Status;Signer=$signature.SignerCertificate.Subject;InstallerStarted=$false}
