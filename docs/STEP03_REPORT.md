# STEP 03 중간 보고 — 수집 범위 확장과 새 설치 검증 (2026-12-11)

**상태(12-14 갱신): 준비까지 끝났고, 실증은 사용자 작업(붙여 넣기 3건, 새 VM)을 기다린다.** 12-11 커밋의 보안 점검 지적 3건은 12-14에 고쳤고 부록 A의 블록 ①은 고친 뒤의 것이다. 아래에서 "확인"은 이 VM에서 실제로 실행해 본 것만 뜻한다.

## 1. 한 것과 못 한 것

| 항목 | 확인한 것 | 아직 못 한 것 |
|---|---|---|
| 1 Windows (Scenario 03) | Manager에 Windows용 Active Response(`netsh180`) 정의, 차단 플레이북의 Windows 경로와 스텁 테스트 | winuser에 에이전트 설치, 4625·4720·4732의 한 줄 문장, 사건·차단·자동 해제, Sysmon 부담 측정. **PowerShell 스크립트 두 개는 문법 검사도 실행도 못 했다**(검사용 PowerShell 내려받기가 권한 정책에 막힘) |
| 2 Syslog·JSON (Scenario 02) | Manager가 514/udp·tcp를 192.168.111.30에서만 받도록 적용(리스닝·허용 주소 로그 확인), 재실행해도 설정 유지. 샘플 줄을 `wazuh-logtest`로 확인: sshd → 5710, UFW 차단 → 디코딩 + 새 규칙 100200, EVE alert → 86601. db-02의 JSON 파일 소스를 중앙 설정으로 등록(동기화 확인) | 실제 전송(db2 → SOC), SOC 화면의 파싱·탐지·검색, 사건 연결 |
| 3 새 설치 | 저장소를 새로 복제 → 가상환경 → 의존성 설치 → 테스트 통과. README의 개발 서버 명령이 새 복제본에서 실패(`var/dev.yaml`·인증서가 저장소에 없음) → README에 만드는 절차를 넣고 복제본에서 로그인 화면 200 확인 | 깨끗한 VM에서 README 설치 절차 전체(Wazuh 설치부터) |
| 4 3노드 실측 | 측정기에 CPU 사용률 추가(전체, Wazuh·콘솔·반입기별). 2노드 기준선 5분 | winuser가 붙은 3노드 측정 |

## 2. 바꾼 것

- `deploy/agents/install-windows-agent.ps1`: 비밀번호를 인자로 받지 않고 숨김 입력으로 받는다. MSI는 관리자·SYSTEM만 쓸 수 있는 새 폴더에 받아 서명을 확인하고 거기서 설치한다. `authd.pass`는 권한을 관리자·SYSTEM으로 좁힌 뒤에 쓰고 등록 뒤 지운다. 감사 정책 3종(GUID로 지정해 한글 Windows에서도 동작하게).
- `deploy/agents/windows-scenario03.ps1`(새 파일): 시험 이벤트 생성과 정리.
- `deploy/wazuh/apply-lab-config.sh`: `HNSOC_SYSLOG_FROM`으로 Syslog 수신을 켠다(기본은 꺼짐). Windows용 `netsh` Active Response 정의.
- `deploy/wazuh/hacknyang_rules.xml`: UFW 차단 100200, 반복 차단 100201. Wazuh 기본 규칙은 `[UFW BLOCK]`을 디코딩만 하고 경보로 만들지 않는다.
- `soc/soar.py`: 대상이 Windows 에이전트면 `netsh180`을 요청한다. 검증은 요청한 프로그램의 규칙만 받는다(firewall-drop은 651/652, netsh는 657). 경보 원문 JSON을 풀어 프로그램·명령·출발지가 모두 같아야 하고, 에이전트가 "방화벽이 꺼져 효과가 없을 수 있다"는 경고를 남기면 실패로 본다(경고 문구는 실제 Windows 로그로 확인 전).
- `scripts/measure`: `cpu_pct`(전체 코어 대비)와 프로세스군별 CPU(코어 하나 대비) 열과 요약.
- `README.md`, `docs/DATA_SOURCES.md`: 위 절차 반영.

## 3. 2노드 기준선 (5분, CPU 포함)

17:52~17:57, 노드 2대(Manager 자신 + db-02), 자연 로그만(5분 동안 이벤트 15건). 개발 도구(Claude Code 약 250 MiB, 데스크톱)가 함께 떠 있는 상태다. 원본: `evidence/step03/measure-N2-20261211-175200.{csv,json}`.

| 항목 | 값 |
|---|---|
| 가용 메모리 최저 | 1,930 MiB (전체 3,868) |
| swap 사용 | 898 MiB (측정 중 변화 없음) |
| RSS 최대 | Wazuh 569 MiB, 콘솔 55 MiB, 반입기 19 MiB |
| 전체 CPU 사용률 (2 vCPU 전체 대비) | 평균 13.1%, p95 18.9%, 최대 29.9% |
| Wazuh CPU (코어 하나 대비) | 평균 4.2%, p95 8.2%, 최대 9.3% |
| 콘솔 / 반입기 CPU (코어 하나 대비) | 평균 0.5% / 0.1% |
| load1 최대 | 0.83 |
| 반입 지연 p95 (중앙 / 최악) | 0.8 / 0.9초 |
| OOM | 0 |

전체 CPU 13% 가운데 제품(Wazuh + 콘솔 + 반입기)은 코어 하나의 약 5%, 곧 전체의 약 2.4%다. 나머지는 개발 도구와 데스크톱이다.
이 값은 2노드 기준선일 뿐이고, **4 GiB 운영 범위는 3노드 측정 전이라 갱신하지 않았다.**

## 4. 사용자에게 요청한 것

1. **winuser**: 부록 A의 블록 ① → 초록색 `OK:`가 나오면 블록 ②.
2. **db2**: 부록 B의 블록 ④.
3. **새 VM**: Ubuntu 22.04, 4 GiB·2 vCPU, 실습망 + 인터넷. 부록 C의 두 줄을 실행하고 IP와 계정 이름을 알려 준다.

## 5. 알아 둘 것

- Manager의 514/udp·tcp가 db2 주소에만 열려 있다. 끄려면 `sudo HNSOC_SYSLOG_FROM= bash deploy/wazuh/apply-lab-config.sh`.
- db-02 에이전트에 `/var/log/hnsoc-s02/eve.json`을 읽으라는 중앙 설정을 보냈다(db2의 수집 설정 한 줄, 되돌리려면 SOC VM의 `agent.conf`에서 지운다).
- 이 VM에 새 VM 접속용 SSH 키 `~/.ssh/hnsoc_step03`을 만들었다.
- Linux 에이전트 설치 스크립트는 여전히 등록 비밀번호를 명령 인자로 받고 `authd.pass`를 남긴다(이번 범위 밖, 고치지 않았다).
- Syslog로 받은 이벤트는 자산이 Manager로 찍힐 것으로 예상한다. 실제 데이터를 본 뒤 문장과 권장 대응 문구를 고칠지 정한다.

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
