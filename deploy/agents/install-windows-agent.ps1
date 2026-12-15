# HackNyang SOC Sentinel - Windows agent install + enrollment (elevated PowerShell, Windows 10/11, Server 2016+)
#   .\install-windows-agent.ps1 -Manager <SOC VM IP> [-Version 4.14.11-1]
# The enrollment password is asked with hidden input. It is never a command argument, so it does not
# end up in the PowerShell history or the process list. authd.pass is readable by SYSTEM and
# Administrators only while it exists and is deleted after enrollment.
# Paste form (no file needed): see docs/DATA_SOURCES.md section 2.
# Comments and messages are ASCII on purpose: the file must survive any console code page.
param(
  [Parameter(Mandatory=$true)][string]$Manager,
  [string]$Version = '4.14.11-1'
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this in an elevated (Administrator) PowerShell.' }
if ($Manager -notmatch '^[A-Za-z0-9.-]+$' -or $Version -notmatch '^[0-9.-]+$') { throw 'Bad -Manager or -Version value.' }
$pf = ${env:ProgramFiles(x86)}
if (-not $pf) { $pf = $env:ProgramFiles }
$dir = Join-Path $pf 'ossec-agent'
$keys = Join-Path $dir 'client.keys'
$pass = Join-Path $dir 'authd.pass'
$log = Join-Path $dir 'ossec.log'
function Test-Enrolled { (Test-Path $keys) -and ((Get-Item $keys).Length -gt 0) }
# Only SYSTEM and Administrators may touch the path; inherited permissions are dropped.
function Protect-Path([string]$path, [string]$rights) {
  icacls.exe $path /inheritance:r /grant:r "*S-1-5-18:$rights" "*S-1-5-32-544:$rights" | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "Could not restrict permissions on $path" }
}
Remove-Item $pass -Force -ErrorAction SilentlyContinue
foreach ($port in 1514, 1515) {
  $c = New-Object Net.Sockets.TcpClient
  try { $c.Connect($Manager, $port) } catch { throw "Cannot reach ${Manager}:$port from this machine." } finally { $c.Close() }
}
$sec = $null
if (-not (Test-Enrolled)) {
  # A pasted block can leave newlines in the input buffer; without the flush they would answer the prompt.
  Start-Sleep -Milliseconds 500
  try { $Host.UI.RawUI.FlushInputBuffer() } catch { }
  do { $sec = Read-Host -AsSecureString 'Enrollment password (input is hidden; right-click to paste, then Enter)' } while ($sec.Length -eq 0)
}
if (-not (Get-Service WazuhSvc -ErrorAction SilentlyContinue)) {
  [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
  # The MSI is checked and installed from a new folder that other users cannot write to,
  # so it cannot be swapped between the signature check and msiexec.
  $tmp = Join-Path $env:SystemRoot ('Temp\hnsoc-' + [guid]::NewGuid().ToString('N'))
  New-Item -ItemType Directory -Path $tmp | Out-Null
  try {
    Protect-Path $tmp '(OI)(CI)F'
    if (Get-ChildItem $tmp -Force) { throw 'Download folder is not empty.' }
    $msi = Join-Path $tmp "wazuh-agent-$Version.msi"
    Write-Host "Downloading wazuh-agent $Version (about 6 MB) ..."
    Invoke-WebRequest -UseBasicParsing -Uri "https://packages.wazuh.com/4.x/windows/wazuh-agent-$Version.msi" -OutFile $msi
    $sig = Get-AuthenticodeSignature $msi
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'Wazuh') { throw "MSI signature check failed: $($sig.Status)" }
    Write-Host 'Installing ...'
    $p = Start-Process msiexec.exe -Wait -PassThru -ArgumentList "/i `"$msi`" /qn WAZUH_MANAGER=$Manager"
    if ($p.ExitCode -ne 0) { throw "msiexec failed with exit code $($p.ExitCode)" }
  } finally {
    Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
  }
}
if (-not (Test-Enrolled)) {
  $b = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
  try {
    [IO.File]::WriteAllText($pass, '')
    Protect-Path $pass 'F'
    [IO.File]::WriteAllText($pass, [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b))
    Restart-Service WazuhSvc
    $until = (Get-Date).AddSeconds(90)
    while (-not (Test-Enrolled) -and (Get-Date) -lt $until) { Start-Sleep -Seconds 2 }
  } finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b)
    Remove-Item $pass -Force -ErrorAction SilentlyContinue
  }
  if (-not (Test-Enrolled)) {
    Select-String -Path $log -Pattern 'ERROR' | Select-Object -Last 5 | ForEach-Object { $_.Line }
    throw 'Enrollment failed. Wrong password? Run the block again to retry.'
  }
} else {
  Start-Service WazuhSvc
}
# Audit policy by GUID (names are localized): Logon success+failure (4624/4625),
# User Account Management (4720/4726) and Security Group Management (4732/4733) success.
# The previous policy is saved once; restore with: auditpol /restore /file:<that file>
$bak = Join-Path $env:ProgramData 'hnsoc-auditpol-before.csv'
if (-not (Test-Path $bak)) { auditpol.exe /backup "/file:$bak" | Out-Null }
auditpol.exe /set '/subcategory:{0CCE9215-69AE-11D9-BED3-505054503030}' /success:enable /failure:enable | Out-Null
if ($LASTEXITCODE -ne 0) { Write-Warning 'auditpol: could not enable Logon auditing (4625 may be missing).' }
foreach ($g in '{0CCE9235-69AE-11D9-BED3-505054503030}', '{0CCE9237-69AE-11D9-BED3-505054503030}') {
  auditpol.exe /set "/subcategory:$g" /success:enable | Out-Null
  if ($LASTEXITCODE -ne 0) { Write-Warning "auditpol: could not enable $g" }
}
$ok = $false
$until = (Get-Date).AddSeconds(60)
while (-not $ok -and (Get-Date) -lt $until) {
  $ok = [bool](Select-String -Path $log -Pattern 'Connected to the server' -Quiet)
  if (-not $ok) { Start-Sleep -Seconds 2 }
}
if (-not $ok) {
  Select-String -Path $log -Pattern 'ERROR|WARNING' | Select-Object -Last 5 | ForEach-Object { $_.Line }
  throw 'Agent is enrolled but not connected yet. See the lines above.'
}
Write-Host "OK: $env:COMPUTERNAME is connected to $Manager. authd.pass removed: $(-not (Test-Path $pass))" -ForegroundColor Green
