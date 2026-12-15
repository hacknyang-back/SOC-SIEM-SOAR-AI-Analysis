# HackNyang SOC Sentinel - Scenario 03 test events on a Windows agent (elevated PowerShell). Lab use only.
#   .\windows-scenario03.ps1 [-AllowSmbFrom 192.168.111.155,192.168.111.156]   generate events
#   .\windows-scenario03.ps1 -Cleanup                                           remove what this script left
# Generates: 8 failed logons (4625, unknown account), then a temporary local account (4720),
# adds it to the built-in Administrators group (4732), removes it (4733) and deletes it (4726).
# The account password is random and is never shown. Nothing is left behind except, with -AllowSmbFrom,
# one inbound firewall rule (TCP 445 from the listed addresses only) used for the block/unblock test.
param(
  [string[]]$AllowSmbFrom = @(),
  [switch]$Cleanup
)
$ErrorActionPreference = 'Stop'
$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this in an elevated (Administrator) PowerShell.' }
$rule = 'HNSOC Scenario 03 - SMB from SOC (temporary)'
$user = 'hn-s03-test'
$admins = 'S-1-5-32-544'
Get-NetFirewallRule -DisplayName $rule -ErrorAction SilentlyContinue | Remove-NetFirewallRule
if ($Cleanup) {
  if (Get-LocalUser -Name $user -ErrorAction SilentlyContinue) { Remove-LocalUser -Name $user }
  Write-Host 'OK: firewall rule and test account removed.' -ForegroundColor Green
  return
}
if ($AllowSmbFrom.Count -gt 0) {
  New-NetFirewallRule -DisplayName $rule -Direction Inbound -Protocol TCP -LocalPort 445 -RemoteAddress $AllowSmbFrom -Action Allow | Out-Null
  Write-Host "Firewall: TCP 445 allowed from $($AllowSmbFrom -join ', ') only (rule '$rule')."
}
if (-not ('HN.Logon' -as [type])) {
  Add-Type -Namespace HN -Name Logon -MemberDefinition '[DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] public static extern bool LogonUser(string user, string domain, string password, int type, int provider, out IntPtr token);'
}
$tok = [IntPtr]::Zero
1..8 | ForEach-Object { [void][HN.Logon]::LogonUser('hn-s03-nouser', '.', "wrong-$_", 3, 0, [ref]$tok); Start-Sleep -Milliseconds 300 }
Write-Host '4625 x8 sent (failed logons for unknown account hn-s03-nouser).'
$pw = ConvertTo-SecureString ("Aa1!" + [guid]::NewGuid().ToString('N')) -AsPlainText -Force
try {
  New-LocalUser -Name $user -Password $pw -Description 'HNSOC Scenario 03 test (auto-removed)' | Out-Null
  Add-LocalGroupMember -SID $admins -Member $user
  Start-Sleep -Seconds 3
  Remove-LocalGroupMember -SID $admins -Member $user
} finally {
  if (Get-LocalUser -Name $user -ErrorAction SilentlyContinue) { Remove-LocalUser -Name $user }
}
$fw = (Get-NetFirewallProfile | ForEach-Object { "$($_.Name)=$($_.Enabled)" }) -join ' '
Write-Host "OK: 4720/4732/4733/4726 generated, account $user removed. Firewall profiles: $fw" -ForegroundColor Green
