# Sysmon install-burden measurement (Sysmon is an OPTIONAL component of the HackNyang SOC Windows collection).
# Run in an elevated PowerShell on the Windows host. It installs Sysmon with its default configuration,
# waits -Minutes, prints one line of numbers, and removes Sysmon again unless -Keep is given.
# Nothing is sent anywhere. Read the printed "SYSMON ..." line back to the SOC operator.
param([int]$Minutes = 3, [switch]$Keep)
$ErrorActionPreference = 'Stop'
$admin = [Security.Principal.WindowsBuiltInRole]::Administrator
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole($admin)) {
  throw 'Run this in an elevated (Administrator) PowerShell.'
}
if ($Minutes -lt 1 -or $Minutes -gt 30) { throw 'Minutes must be 1..30.' }
if (Get-Service Sysmon64 -ErrorAction SilentlyContinue) { throw 'Sysmon64 is already installed. Not touching it.' }
$channel = 'Microsoft-Windows-Sysmon/Operational'
# Download into a new folder only Administrators and SYSTEM can write, so the file cannot be swapped before it runs.
$dir = Join-Path $env:windir ('Temp\hnsoc-sysmon-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $dir | Out-Null
icacls.exe $dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Could not restrict the download folder.' }
$exe = Join-Path $dir 'Sysmon64.exe'
try {
  $zip = Join-Path $dir 'Sysmon.zip'
  [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
  $watch = [Diagnostics.Stopwatch]::StartNew()
  Invoke-WebRequest -UseBasicParsing -Uri 'https://download.sysinternals.com/files/Sysmon.zip' -OutFile $zip
  $zipBytes = (Get-Item $zip).Length
  Expand-Archive -Path $zip -DestinationPath $dir
  $sig = Get-AuthenticodeSignature $exe
  if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') {
    throw "Sysmon64.exe signature check failed: $($sig.Status)"
  }
  $p = Start-Process -FilePath $exe -ArgumentList '-accepteula', '-i' -Wait -PassThru -WindowStyle Hidden
  if ($p.ExitCode -ne 0) { throw "Sysmon install failed: exit $($p.ExitCode)" }
  $installSec = [math]::Round($watch.Elapsed.TotalSeconds, 1)
  Write-Host "Sysmon installed in $installSec s. Measuring for $Minutes minute(s). Leave this window open."
  Start-Sleep -Seconds ($Minutes * 60)
  $proc = Get-Process Sysmon64
  $events = @(Get-WinEvent -LogName $channel -ErrorAction SilentlyContinue)
  $top = ($events | Group-Object Id | Sort-Object Count -Descending | Select-Object -First 5 | ForEach-Object { "$($_.Name):$($_.Count)" }) -join ','
  $logBytes = (Get-WinEvent -ListLog $channel).FileSize
  $cpu = if ($null -ne $proc.CPU) { [math]::Round($proc.CPU, 1) } else { 'n/a' }
  $line = "SYSMON zip_bytes=$zipBytes install_seconds=$installSec minutes=$Minutes events=$($events.Count)" +
    " events_per_min=$([math]::Round($events.Count / $Minutes, 1)) log_bytes=$logBytes" +
    " working_set_mb=$([math]::Round($proc.WorkingSet64 / 1MB, 1)) private_mb=$([math]::Round($proc.PrivateMemorySize64 / 1MB, 1))" +
    " cpu_seconds=$cpu top_event_ids=$top kept=$([bool]$Keep)"
  Write-Host $line -ForegroundColor Green
} finally {
  if (-not $Keep -and (Get-Service Sysmon64 -ErrorAction SilentlyContinue)) {
    Start-Process -FilePath $exe -ArgumentList '-u' -Wait -WindowStyle Hidden
    Write-Host 'Sysmon removed.'
  }
  Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue
}
