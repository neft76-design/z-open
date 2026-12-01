#requires -Version 5.1
<#
.SYNOPSIS
  Shared helper to retrieve the .\user PSCredential for the authorized Windows 11 VM
  from either CurrentUser DPAPI (%LOCALAPPDATA%\SNC-Lab\vm-cred.dpapi) or clipboard,
  keeping the secret strictly in process SecureString memory.
#>

function Get-SncVmCredential {
    [CmdletBinding()]
    param(
        [switch]$FromClipboard
    )

    Add-Type -AssemblyName System.Security, System.Windows.Forms
    $sec = New-Object System.Security.SecureString

    if ($FromClipboard) {
        $clip = Get-Clipboard -Raw
        try { [System.Windows.Forms.Clipboard]::Clear() } catch {}
        try { Set-Clipboard -Value $null } catch {}
        if ($null -eq $clip) { $clip = '' }
        $clip = $clip -replace "[\r\n]+$", ""
        if ($clip.Length -eq 0) {
            throw 'Clipboard is empty; guest password not found.'
        }
        foreach ($ch in $clip.ToCharArray()) { $sec.AppendChar($ch) }
        $clip = $null
    } else {
        $dpapiPath = Join-Path (Join-Path $env:LOCALAPPDATA 'SNC-Lab') 'vm-cred.dpapi'
        if (-not (Test-Path -LiteralPath $dpapiPath -PathType Leaf)) {
            throw ("Sealed VM credential not found at " + $dpapiPath + ". Run with -FromClipboard once after copying VM password.")
        }
        $enc = [IO.File]::ReadAllBytes($dpapiPath)
        $plain = $null
        try {
            $plain = [System.Security.Cryptography.ProtectedData]::Unprotect($enc, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
            $str = [Text.Encoding]::UTF8.GetString($plain)
            foreach ($ch in $str.ToCharArray()) { $sec.AppendChar($ch) }
            $str = $null
        } finally {
            if ($null -ne $plain) {
                [Array]::Clear($plain, 0, $plain.Length)
            }
        }
    }

    $sec.MakeReadOnly()
    return [System.Management.Automation.PSCredential]::new('.\user', $sec)
}
