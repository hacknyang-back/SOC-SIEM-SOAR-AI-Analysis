# HackNyang SOC Nexus — Windows 에이전트 설치·등록 (관리자 PowerShell)
#   .\install-windows-agent.ps1 -Manager <SOC VM IP> -Password <등록 비밀번호> [-Group default] [-Version 4.14.11-1]
# 상태: NOT TESTED — 이번 단계에서 Windows VM이 제공되지 않아 실제 실행으로 검증하지 못했다.
# 수집 대상: Security 채널(4625 로그인 실패, 4720 계정 생성, 4732 그룹 추가)은 에이전트 기본 설정에 포함된다.
param(
  [Parameter(Mandatory=$true)][string]$Manager,
  [Parameter(Mandatory=$true)][string]$Password,
  [string]$Group = "default",
  [string]$Version = "4.14.11-1"
)
$ErrorActionPreference = "Stop"
$msi = Join-Path $env:TEMP "wazuh-agent-$Version.msi"
Invoke-WebRequest -Uri "https://packages.wazuh.com/4.x/windows/wazuh-agent-$Version.msi" -OutFile $msi
Start-Process msiexec.exe -Wait -ArgumentList "/i `"$msi`" /q WAZUH_MANAGER=`"$Manager`" WAZUH_REGISTRATION_PASSWORD=`"$Password`" WAZUH_AGENT_GROUP=`"$Group`""
Start-Service -Name WazuhSvc
Start-Sleep -Seconds 8
Get-Service -Name WazuhSvc
Select-String -Path "C:\Program Files (x86)\ossec-agent\ossec.log" -Pattern "Connected to the server|ERROR" | Select-Object -Last 5
