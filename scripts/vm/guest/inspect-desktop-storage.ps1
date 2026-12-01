#requires -Version 5.1
<# Inspect the fresh GUI profile store and ACL with Windows' own SQLite library. #>
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$directory='C:\ProgramData\sing-box';$dbPath=Join-Path $directory 'settings.db'
if(-not (Test-Path -LiteralPath $dbPath -PathType Leaf)){throw 'The Desktop settings database is absent.'}
$acl=Get-Acl -LiteralPath $directory -ErrorAction Stop;$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$allow=@($identity.User.Value,'S-1-5-18','S-1-5-32-544')
$unexpected=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object {$_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $allow} | ForEach-Object {$_.IdentityReference.Value})
if(-not ('SncSqliteInspect' -as [type])){Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class SncSqliteInspect {
    [DllImport("winsqlite3.dll", CallingConvention=CallingConvention.Cdecl)] public static extern int sqlite3_open_v2(byte[] path, out IntPtr db, int flags, IntPtr vfs);
    [DllImport("winsqlite3.dll", CallingConvention=CallingConvention.Cdecl)] public static extern int sqlite3_prepare_v2(IntPtr db, byte[] sql, int bytes, out IntPtr statement, IntPtr tail);
    [DllImport("winsqlite3.dll", CallingConvention=CallingConvention.Cdecl)] public static extern int sqlite3_step(IntPtr statement);
    [DllImport("winsqlite3.dll", CallingConvention=CallingConvention.Cdecl)] public static extern int sqlite3_column_int(IntPtr statement, int column);
    [DllImport("winsqlite3.dll", CallingConvention=CallingConvention.Cdecl)] public static extern int sqlite3_finalize(IntPtr statement);
    [DllImport("winsqlite3.dll", CallingConvention=CallingConvention.Cdecl)] public static extern int sqlite3_close(IntPtr db);
    public static byte[] Utf8(string s) { return Encoding.UTF8.GetBytes(s+"\0"); }
    public static int Count(IntPtr db, string sql) { IntPtr stmt; int code=sqlite3_prepare_v2(db,Utf8(sql),-1,out stmt,IntPtr.Zero); if(code!=0)throw new Exception("SQLite prepare code " + code); try { code=sqlite3_step(stmt); if(code!=100)throw new Exception("SQLite step code " + code); return sqlite3_column_int(stmt,0); } finally { sqlite3_finalize(stmt); } }
}
'@}
$db=[IntPtr]::Zero;$open=[SncSqliteInspect]::sqlite3_open_v2([SncSqliteInspect]::Utf8($dbPath),[ref]$db,1,[IntPtr]::Zero)
if($open -ne 0){if($db -ne [IntPtr]::Zero){$null=[SncSqliteInspect]::sqlite3_close($db)};throw 'The Desktop database could not be opened read-only.'}
try{
    $count=[SncSqliteInspect]::Count($db,'SELECT COUNT(*) FROM profiles')
    $columns=[SncSqliteInspect]::Count($db,"SELECT COUNT(*) FROM pragma_table_info('profiles') WHERE name IN ('id','name','type','remote_url','auto_update','auto_update_interval_minutes','last_updated','item_order')")
    $selected=[SncSqliteInspect]::Count($db,"SELECT COUNT(*) FROM preferences WHERE name='selected_profile_id'")
}finally{$null=[SncSqliteInspect]::sqlite3_close($db)}
[pscustomobject]@{Phase='DesktopStorageInspection';Directory=$directory;AclProtected=$acl.AreAccessRulesProtected;UnexpectedAllowSidCount=$unexpected.Count;ProfileCount=$count;MatchingProfileColumns=$columns;SelectedProfilePreferenceCount=$selected;GuiProfileDirectoryExists=(Test-Path -LiteralPath (Join-Path $directory 'profiles') -PathType Container)}
