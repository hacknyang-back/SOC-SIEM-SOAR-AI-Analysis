# STEP 03 보고 — 수집 범위 확장과 새 설치 검증 (2026-12-11 ~ 12-14)

**상태(12-14): 네 항목을 실물로 확인했고 Sysmon 부담도 쟀다(6절). 남은 것은 winuser 정리(부록 E)뿐이다.**
아래에서 "확인"은 실제 장비에서 실행해 결과를 본 것만 뜻한다. 증거는 `evidence/step03/`에 있다.

## 1. 결과

| 항목 | 확인한 것 | 확인하지 못한 것 |
|---|---|---|
| 1 Windows (Scenario 03) | winuser(DESKTOP-EV2DGOM, agent 002)에 블록 ①로 에이전트 설치·등록. 4625·4720·4732 등이 한 줄 문장으로 보임(2절). 사건 자동 생성 → 분석가 요청 → 승인자 승인 → **Windows 방화벽 실제 차단 → 180초 뒤 자동 해제** → 억제 → 종결 → 보고서까지 화면에서 실행(85건 확인 중 84 통과, 1건은 고친 뒤 따로 재확인) | Sysmon 이벤트를 SOC로 받는 것(선택 사양이라 켜지 않았다). Windows 방화벽이 꺼진 경우의 동작. 영어 Windows의 그룹 추가·제거 문장 |
| 2 Syslog·JSON (Scenario 02) | db2가 보낸 실제 Syslog 29줄(UDP 21, TCP 8)과 db-03이 보낸 7줄을 Manager가 받아 파싱·탐지: sshd → 5710·5712, UFW → 100200·100201, 해석기 없는 줄은 이벤트로 보관. JSON 파일(EVE) 3줄 → 86601. 출발지 주소·본문 검색, 사건 #29 자동 생성과 증거 32건 연결 | 실제 방화벽·Suricata 센서(장비가 없어 `logger`와 손으로 만든 EVE 줄을 썼다). Syslog 수신 큐의 부하 한계 |
| 3 새 설치 | db-03(Ubuntu 22.04.5, 2 vCPU, 3.8 GiB)에서 저장소만으로 README 1~3단계를 그대로 실행: 모두 종료 코드 0, `verify_install.sh` 13항목 PASS, 실제 로그 한 줄 반입 3.1초, 원본 = DB, 첫 로그인 → 비밀번호 강제 변경 화면. 시작부터 약 5분 | 최소 설치 이미지(db-03은 Golden Image 복제본이라 git·python3·curl이 이미 있었다). 오프라인 설치 |
| 4 3노드 실측 | SOC + db-02 + winuser 5분: 가용 메모리 최저 1,823 MiB, OOM 0, 반입 지연 p95 1.3초(4절) | 3노드에서의 부하(EPS) 한계. STEP 01의 300 EPS는 2노드 값 그대로다 |

## 2. Windows — 화면에 보이는 문장 (실데이터, `evidence/step03/screens/step03-screens.txt`)

| 이벤트 | Wazuh 규칙 | 화면의 한 줄 |
|---|---|---|
| 4625 | 60122 | 192.168.111.156에서 DESKTOP-EV2DGOM에 계정(hnsoc-s3-nouser)으로 Windows 로그온하려다 실패했습니다 |
| 4625 반복 | 60204 | DESKTOP-EV2DGOM에서 Windows 로그온 실패가 반복됐습니다 |
| 4720·4722 | 60109 | DESKTOP-EV2DGOM에 Windows 사용자 계정(hn-s03-test)이 만들어지거나 활성화됐습니다 |
| 4732 | 60154 (레벨 12) | DESKTOP-EV2DGOM의 Administrators 그룹에 구성원이 추가됐습니다 |
| 4733 | 60154 | DESKTOP-EV2DGOM의 Administrators 그룹에서 구성원이 제거됐습니다 |
| 4738 / 4726 | 60110 / 60111 | …계정(hn-s03-test)의 정보가 변경됐습니다 / …비활성화되거나 삭제됐습니다 |
| 대응 | 657 | DESKTOP-EV2DGOM에서 출발지 192.168.111.156 차단이 적용됐습니다 / 해제됐습니다 (Active Response) |

- 사건: #26(반복 인증 실패, 로컬 시도라 출발지 없음 → 자산+계정으로 묶임), #27(Administrators 그룹 변경, 고위험 단일 경보), #28(한 자산의 다중 신호), #30(192.168.111.156에서 SMB 로그온 실패 8회).
- 대응(#30, 실행 60, `evidence/step03/ops-win/`): 10:07:21 요청 → 승인 → 10:07:28 에이전트가 `netsh.exe` 실행 → .156에서 445 연결 불가, 관리 주소 .155는 계속 연결 → 10:10:28 자동 해제 → .156 다시 연결. 검증은 winuser가 보낸 규칙 657 경보(add·delete)로 했다. 권한 없는 분석가의 직접 승인은 403.
- 실패 1건과 수정: 증거 상세 서랍에 Windows 증거의 출발지·사용자·본문이 비어 있었다. 증거 스냅샷에서 값을 다시 뽑는 곳(증거 상세, 사건 엔터티·위험 점수, AI 입력)이 Linux 필드 이름만 보고 있었다. 반입 때 쓰는 매핑을 `normalize.fields()` 하나로 모아 네 곳이 같이 쓰게 고쳤고, 화면에서 다시 확인했다.
- 방화벽이 켜진 Windows에서는 에이전트 로그에 "효과 없음" 경고가 없었다. 꺼진 경우의 문구는 여전히 확인하지 못했다(`soar.py`의 `shortcut:`).
- 블록 ①·②(PowerShell)는 여기서 문법 검사를 못 했지만 winuser에서 오류 없이 실행됐다.

## 3. Syslog·JSON과 새 설치에서 고친 것

- **Syslog 장비의 자산 이름**: Wazuh는 Syslog로 받은 줄을 agent 000(Manager)으로 적는다. 그대로 두면 "Manager에 로그인 실패"라는 틀린 문장이 된다. 자산 이름을 **보낸 주소**로 바꿨다. Syslog 헤더의 호스트 이름은 보내는 쪽이 마음대로 적는 값이라 쓰지 않는다(커밋 뒤 보안 점검 지적: 등록된 자산 이름을 사칭할 수 있음 → 수정). 수정 뒤 db-03에서 보낸 7줄로 확인했다. 수정 전에 들어온 db2의 29줄은 저장된 이름이 `dev-linux-01` 그대로다(다시 쓰지 않았다).
- Syslog 장비는 에이전트가 없어 차단 플레이북 대상이 아니다. 권장 대응 문구를 "그 장비의 방화벽에서 직접 막습니다"로 바꿨다.
- UFW 차단 줄은 Wazuh 기본 규칙이 디코딩만 하고 경보로 만들지 않아 규칙 100200(차단), 100201(60초에 12회, 포트 스캔 의심)을 추가했다.
- 새 설치에서 막힌 곳은 없었다. README에 반영한 것: 저장소를 받는 줄, 초기 비밀번호 파일의 형식(`admin <비밀번호>`), 확인 범위. 12-11에 찾은 개발 서버 절차 누락(`var/dev.yaml`·인증서)은 이미 고쳤다.
- 화면 점검 스크립트 `scripts/capture/ops.js`가 대상을 인자로 받는다(`win`이면 agent 002, SMB 445). SMB 로그온 실패는 `scripts/capture/smb_fail.py`가 만든다.

## 4. 3노드 실측과 4 GiB 운영 범위

둘 다 5분, 자연 로그만, 개발 도구(Claude Code·데스크톱)가 함께 떠 있는 상태. 원본: `evidence/step03/measure-N2-*`, `measure-N3-*`.

| 항목 | 2노드 (12-11) | 3노드 (12-14) |
|---|---|---|
| 가용 메모리 최저 (전체 3,868 MiB) | 1,930 MiB | 1,823 MiB |
| swap 사용 최대 | 898 MiB | 1,038 MiB |
| RSS 최대: Wazuh / 콘솔 / 반입기 | 569 / 55 / 19 MiB | 568 / 90 / 23 MiB |
| 전체 CPU (2 vCPU 대비) 평균 / p95 / 최대 | 13.1 / 18.9 / 29.9% | 13.8 / 19.7 / 35.8% |
| Wazuh CPU (코어 하나 대비) 평균 / p95 / 최대 | 4.2 / 8.2 / 9.3% | 6.3 / 10.1 / 17.9% |
| 5분 동안 들어온 이벤트 | 15 | 129 |
| 반입 지연 p95 (중앙 / 최악) | 0.8 / 0.9초 | 1.2 / 1.3초 |
| load1 최대 | 0.83 | 1.95 |
| OOM | 0 | 0 |

- **Windows 에이전트 한 대를 더 붙여도 Manager 메모리는 달라지지 않았고**(568 MiB), Wazuh CPU가 코어 하나의 약 2% 늘었다. 가용 메모리 차이 107 MiB는 대부분 콘솔(화면 점검 직후라 +35 MiB)과 swap 이동이다.
- **갱신한 4 GiB 운영 범위**: 3노드(Linux 2 + Windows 1) 평상시 운영에서 가용 메모리 약 1.8 GiB, OOM 0. 부하 한계는 STEP 01의 값(300 EPS까지 유실 0, 먼저 닿는 한계는 CPU와 Wazuh 수집 큐)을 그대로 쓴다. 3노드 부하 측정은 하지 않았다.
- 조건의 한계: 3노드 측정 1분 전에 Manager를 재시작했다(Syslog 허용 목록 복원). load1 최대 1.95는 그 영향일 수 있다. 재시작 직후라 Manager 메모리가 오래 켜 둔 때보다 낮게 나왔을 수 있다(2노드 측정도 재시작한 날의 값이다). Windows 에이전트가 처음 붙을 때 설정 점검(SCA) 결과 약 1,000건이 한 번에 들어온다(한 번뿐).

## 5. 남은 일과 알아 둘 것

1. (끝) Sysmon 부담 측정: 6절.
2. **winuser 정리(사용자 작업, 시험이 끝난 뒤)**: 부록 E. 445 허용 규칙과 시험 계정을 지운다. 감사 정책은 `auditpol /restore /file:C:\ProgramData\hnsoc-auditpol-before.csv`로 되돌릴 수 있다(되돌리면 4625 등이 다시 안 남는다).
3. 열려 있는 것: Manager의 514/udp·tcp(db2 주소만). 끄려면 `sudo HNSOC_SYSLOG_FROM= bash deploy/wazuh/apply-lab-config.sh`. db-02의 `/var/log/hnsoc-s02/eve.json` 감시 설정(SOC VM의 `agent.conf`).
4. db-03에는 Wazuh Manager와 SOC가 설치된 채 켜져 있다(관리자 비밀번호는 초기값 그대로, 변경 강제 상태). 더 쓰지 않으면 VM을 지우거나 끈다. SOC VM의 `~/.ssh/hnsoc_step03` 키와 db-03의 `/etc/sudoers.d/90-hnsoc-step03`도 그때 지운다. **(12-14 갱신: SOC VM의 SSH 키와 known_hosts 항목은 지웠다. db-03은 사용자가 VM째 지우기로 했다.)**
5. 시험으로 생긴 사건 #26~#29는 열린 채로 두었다(실제 화면 확인용). #30은 종결했다.
6. 이번 범위 밖이라 그대로 둔 것: Linux 에이전트 설치 스크립트가 등록 비밀번호를 명령 인자로 받는다.

## 6. Sysmon 부담 (선택 사양)

사용자가 winuser에서 블록 ③을 실행한 결과다(`evidence/step03/sysmon-winuser-20261214.txt`). 측정 뒤 Sysmon은 제거했다.

| 항목 | 값 (winuser, 기본 설정, 쉬는 데스크톱 3분) |
|---|---|
| 내려받기 | 3.65 MB |
| 내려받기 + 서명 확인 + 설치 | 40.8초 |
| 메모리 | 작업 집합 11.4 MB, 전용 3.3 MB |
| CPU | 3분 동안 0.1초 |
| 이벤트 | 11건(분당 3.7건): 프로세스 종료 5, 프로세스 생성 4, 설정 변경 1, 서비스 상태 1 |
| 이벤트 로그 파일 | 68 KiB |

- **설치 부담은 작다.** 다만 아무도 쓰지 않는 데스크톱의 값이다. 프로그램을 실행할 때마다 이벤트가 생기므로 실제 사용 중에는 더 많다.
- 기본 설정은 네트워크 연결을 기록하지 않는다. 그것을 켜는 설정 파일을 쓰면 이벤트가 크게 늘 수 있다(재지 않았다).
- SOC 쪽 부담은 재지 않았다. 분당 3.7건은 초당 0.06건이라 STEP 01의 한계(300 EPS)와 견주면 무시할 수준이라고 추정한다.
- **결정: 기본은 설치하지 않는다.** 프로세스 실행 기록이 필요한 자산에만 켠다(방법: `docs/DATA_SOURCES.md` 2절). Sysmon 이벤트의 한 줄 문장 틀은 만들지 않았다(켜면 Wazuh 규칙 설명이 그대로 보인다).

## 부록 A. winuser 관리자 PowerShell

블록 ① (설치·등록. 등록 비밀번호는 SOC VM에서 `sudo less /var/ossec/etc/authd.pass`):

```powershell
& {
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
  Start-Sleep -Milliseconds 500
  try { $Host.UI.RawUI.FlushInputBuffer() } catch { }
  do { $sec = Read-Host -AsSecureString 'Enrollment password (input is hidden; right-click to paste, then Enter)' } while ($sec.Length -eq 0)
}
if (-not (Get-Service WazuhSvc -ErrorAction SilentlyContinue)) {
  [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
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
} -Manager 192.168.111.155
```

블록 ② (시험 이벤트):

```powershell
& {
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
} -AllowSmbFrom 192.168.111.155,192.168.111.156
```

## 부록 B. db2 터미널 (블록 ④)

```bash
{
sudo -v || exit 1
SOC=192.168.111.155; ATT=203.0.113.77; ME=$(hostname -I | awk '{print $1}')
sudo install -d -m 755 /var/log/hnsoc-s02 && sudo touch /var/log/hnsoc-s02/eve.json
for i in $(seq 1 20); do logger -n $SOC -P 514 -d --rfc3164 -t kernel "[86400.$((100000+i))] [UFW BLOCK] IN=ens33 OUT= MAC=00:0c:29:68:76:68:00:50:56:e1:27:04:08:00 SRC=$ATT DST=$ME LEN=60 TOS=0x00 PREC=0x00 TTL=52 ID=$((4000+i)) DF PROTO=TCP SPT=$((51000+i)) DPT=$((20+i)) WINDOW=64240 RES=0x00 SYN URGP=0"; sleep 0.2; done
for i in $(seq 1 8); do logger -n $SOC -P 514 -T --rfc3164 -t sshd --id=4242 "Failed password for invalid user admin$i from $ATT port $((52000+i)) ssh2"; sleep 0.5; done
logger -n $SOC -P 514 -d --rfc3164 -t hn-appliance "action=deny src=$ATT dst=$ME dport=3389 policy=inbound-default marker=HNSOC-S02-UNKNOWN"
echo "syslog 29줄 보냄. JSON 파일 감시가 붙을 때까지 70초 기다립니다..."; sleep 70
for i in 1 2 3; do printf '{"timestamp":"%s","flow_id":%s,"in_iface":"ens33","event_type":"alert","src_ip":"%s","src_port":%s,"dest_ip":"%s","dest_port":22,"proto":"TCP","alert":{"action":"allowed","gid":1,"signature_id":2001219,"rev":20,"signature":"ET SCAN Potential SSH Scan","category":"Attempted Information Leak","severity":2}}\n' "$(date +%Y-%m-%dT%H:%M:%S.%6N%z)" "$RANDOM$RANDOM" "$ATT" "$((53000+i))" "$ME" | sudo tee -a /var/log/hnsoc-s02/eve.json >/dev/null; sleep 1; done
echo "끝: syslog 29줄(UDP 21, TCP 8), EVE JSON 3줄"
}
```

203.0.113.77은 문서용 대역의 가상 주소다. 로그 내용은 샘플이고 전송·수집 경로가 실제다.

## 부록 C. 새 VM

```bash
mkdir -p ~/.ssh && chmod 700 ~/.ssh && echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBHqTClh2sz40XYomMItuji1FPcSag8w9JKnFNqZDTes hnsoc-step03' >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys
echo "$USER ALL=(ALL) NOPASSWD:ALL" | sudo tee /etc/sudoers.d/90-hnsoc-step03
```

## 부록 D. winuser 관리자 PowerShell — 블록 ③ (Sysmon 부담 측정, 12-14 winuser에서 실행됨)

`deploy/agents/windows-sysmon-measure.ps1`을 감싼 것이다. 3분 걸린다. 끝에 `-Keep`을 붙이면 Sysmon을 남긴다.

```powershell
& {
param([int]$Minutes = 3, [switch]$Keep)
$ErrorActionPreference = 'Stop'
$admin = [Security.Principal.WindowsBuiltInRole]::Administrator
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole($admin)) {
  throw 'Run this in an elevated (Administrator) PowerShell.'
}
if ($Minutes -lt 1 -or $Minutes -gt 30) { throw 'Minutes must be 1..30.' }
if (Get-Service Sysmon64 -ErrorAction SilentlyContinue) { throw 'Sysmon64 is already installed. Not touching it.' }
$channel = 'Microsoft-Windows-Sysmon/Operational'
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
} -Minutes 3
```

## 부록 E. winuser 관리자 PowerShell — 정리 블록

```powershell
& {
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
} -Cleanup
```
