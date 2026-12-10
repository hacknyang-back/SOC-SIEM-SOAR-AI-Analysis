# 데이터 소스 연결 — HackNyang SOC Nexus

Nexus는 로그를 직접 받지 않는다. 모든 로그는 **Wazuh Manager**가 받아 디코딩하고, Nexus는 Manager가 쓴
`alerts.json`(경보)과 `archives.json`(전체 이벤트)을 읽는다. 따라서 소스를 붙이는 일은 전부 Wazuh 설정이다.

> 상태: 아래 설정 예시는 Wazuh 4.14 문서 기준으로 작성했고 **아직 실제 장비로 확인하지 않았다(NOT TESTED)**.
> 확인되는 대로 이 문서와 `docs/FEATURE_INVENTORY.md`의 라벨을 바꾼다.

| 소스 | 방법 | 화면에서 보이는 곳 |
|---|---|---|
| Linux 서버 | Wazuh Agent (`deploy/agents/install-linux-agent.sh`) | 자산·에이전트, 데이터 소스(자산×location) |
| Windows | Wazuh Agent (`deploy/agents/install-windows-agent.ps1`) | 같음. `data.win.system.eventID`로 검색 |
| 에이전트를 못 넣는 장비 | Manager의 syslog 수신 | 데이터 소스에 `location`이 장비 IP로 표시 |
| JSON 로그 파일 (Suricata EVE 등) | 에이전트 또는 Manager의 `localfile` | 데이터 소스에 파일 경로로 표시 |

## 1. Linux 에이전트

대상 VM에서 실행한다. 등록 비밀번호는 SOC VM의 `/var/ossec/etc/authd.pass`에 있다(root만 읽을 수 있음).

```bash
sudo bash install-linux-agent.sh 192.168.111.155 '<등록 비밀번호>'
```

기본 수집: `/var/log/auth.log`·`syslog`(또는 journald), dpkg, 명령 출력, FIM(`/etc`, `/usr/bin` 등), SCA, syscollector.
journald만 쓰는 배포판(Ubuntu 24.04 최소 설치 등)은 에이전트 `ossec.conf`에 다음을 넣는다.

```xml
<localfile>
  <log_format>journald</log_format>
  <location>journald</location>
</localfile>
```

SOC VM 방화벽은 실습망에서 1514/tcp(이벤트), 1515/tcp(등록)만 허용한다. 55000(API)은 열지 않는다.

## 2. Windows 에이전트

관리자 PowerShell에서 실행한다. Security·System·Application 채널은 기본 수집 대상이다.

```powershell
.\install-windows-agent.ps1 -Manager 192.168.111.155 -Password '<등록 비밀번호>'
```

Sysmon을 설치했다면 에이전트 `ossec.conf`(`C:\Program Files (x86)\ossec-agent\ossec.conf`)에 채널을 추가하고 서비스를 재시작한다.

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

실습 Scenario 03에서 보는 이벤트: 4625(로그온 실패), 4720(계정 생성), 4732(로컬 그룹에 구성원 추가).

## 3. Syslog (방화벽·스위치·보안 장비)

Manager `ossec.conf`에 수신 블록을 추가한다. **`allowed-ips`를 반드시 실습망으로 좁힌다.**

```xml
<remote>
  <connection>syslog</connection>
  <port>514</port>
  <protocol>udp</protocol>
  <allowed-ips>192.168.111.0/24</allowed-ips>
  <local_ip>192.168.111.155</local_ip>
</remote>
```

적용: `sudo /var/ossec/bin/wazuh-analysisd -t && sudo systemctl restart wazuh-manager`, 방화벽에서 같은 대역의 514/udp 허용.
Wazuh에 디코더가 없는 형식은 경보가 되지 않고 `archives.json`에만 남는다. 로그 탐색에서 종류를 "이벤트"로 두고 전문 검색하면 보인다.
경보로 만들려면 `deploy/wazuh/hacknyang_rules.xml`과 같은 방식으로 사용자 디코더·규칙(ID 100000~120000)을 추가하고, **탐지 규칙 → 로그 테스트** 화면에서 샘플 한 줄로 먼저 확인한다.

## 4. JSON 로그 파일

한 줄에 JSON 객체 하나인 파일은 그대로 필드가 된다(`data.*`).

```xml
<localfile>
  <log_format>json</log_format>
  <location>/var/log/suricata/eve.json</location>
  <label key="source">suricata</label>
</localfile>
```

## 5. 다른 HackNyang 제품 (선택)

FAC Aegis 등은 없어도 Nexus가 동작한다. 연결할 때의 수집 경로는 위 3·4번과 같고(방화벽 로그는 syslog, EVE는 JSON),
대응 연동은 `docs/CONNECTOR_CONTRACT.md`의 계약을 따른다. 현재 상태는 NOT CONNECTED다.

## 들어왔는지 확인

1. **데이터 소스** 화면: 자산×location 줄이 생기고 "마지막 수신"이 갱신되는지.
2. **로그 탐색**: 자산이나 location으로 필터.
3. 아무것도 없으면 **엔진 상태**에서 반입 지연·오류를 보고, Manager의 `/var/ossec/logs/ossec.log`에서 `wazuh-remoted`·`wazuh-logcollector` 줄을 확인한다.
