# HackNyang SOC Nexus (넥서스)

![HackNyang SOC Nexus — SIEM, SOAR, AI Analysis, 통합 오케스트레이션](assets/SOC-Nexus.png)

실제 **Wazuh Manager** 위에서 동작하는 가벼운 통합 보안 관제 콘솔입니다. RAM 4 GiB VM 한 대에서
여러 노드의 로그를 모으고, 탐지하고, 사건으로 묶어 조사하고, 승인 뒤 대응하고, AI의 분석을 근거와 함께 받아 볼 수 있게 하는 것이 목표입니다.
다른 HackNyang 제품(FAC Aegis 등) 없이 단독으로 동작하며, 그 제품들은 선택 연동 대상입니다.

| 축 | 하는 일 |
|---|---|
| **SIEM** | Wazuh의 경보(`alerts.json`)와 전체 이벤트(`archives.json`)를 SQLite+FTS5에 반입해 검색·집계·상관분석 |
| **SOAR** | YAML 플레이북, 사람의 승인, Wazuh Active Response 실행, 독립 관측으로 결과 검증 |
| **AI Analysis** | 사건 증거를 마스킹해 보내고, 근거 증거 ID가 달린 구조화 분석을 받아 서버가 검증. AI는 아무것도 실행하지 못함 |
| **통합 오케스트레이션** | 경보 → 사건 → 증거 → 대응 → 보고서를 한 화면 흐름으로, 선택 Connector 계약 |

## 현재 상태 (2026-12-14)

실제 **Wazuh Manager 4.14.11**과 노드 3대(Manager 자신 + Linux 에이전트 1대 + Windows 에이전트 1대)로 핵심 흐름을 확인했습니다. STEP 01의 결과는 [최종 보고서](docs/FINAL_REPORT_STEP01.md)에, 화면 전수·버튼 동작 점검과 db2 실동작 결과(STEP 02)는 [STEP 02 보고](docs/STEP02_REPORT.md)에, Windows·Syslog·JSON 수집과 새 VM 설치(STEP 03)는 [STEP 03 보고](docs/STEP03_REPORT.md)에, 기능 목록 기반 실검증과 수정(STEP 04)은 [STEP 04 보고](docs/STEP04_REPORT.md)에 있습니다.

- **확인한 것**: Manager 단독 설치와 API 보안, 로그 반입과 원본 대조, 강제 종료·자정 회전 뒤 유실·중복 없음, 에이전트·반입기 정지와 복귀가 화면에 그대로 나타남, 반복 인증 실패 관제(Scenario 01A), 별도 에이전트에서의 실제 차단·자동 해제(Scenario 01B), AI 실분석(근거 ID 검증), 역할 권한, 백업·복구·재설치, Windows 보안 이벤트 수집과 Windows 방화벽 차단·자동 해제(Scenario 03), Syslog·JSON 파일 소스의 실제 수신·탐지·검색, 새 VM에서 README대로 한 초기 설치.
- **4 GiB에서의 범위**: 65분 연속 측정에서 가용 메모리 최저 1.8 GiB, OOM 0. 300 EPS까지 유실 0, 500 EPS에서 0.49% 유실. 먼저 닿는 한계는 메모리가 아니라 CPU(2 vCPU)와 Wazuh 수집 큐입니다. 3노드(Linux 2 + Windows 1) 평상시 5분 측정에서도 가용 메모리 최저 1.8 GiB, OOM 0이었고 Windows 에이전트를 더해도 Manager 메모리는 늘지 않았습니다(부하 한계는 2노드 측정값).
- **아직 확인하지 않은 것**: 실제 외부 센서(Suricata·방화벽 장비. Syslog·JSON은 `logger`와 샘플 줄로 확인), Sysmon 이벤트 수집(선택 사양, 설치 부담만 측정), 외부 제품 연동, 8시간 연속 실행, 실제 자정의 로그 회전, 최소 설치 이미지·오프라인 설치, 3노드 부하 한계.
- 기능별 상태는 [docs/FEATURE_INVENTORY.md](docs/FEATURE_INVENTORY.md)에 `VERIFIED / IMPLEMENTED / …` 라벨로(67행 중 56행 VERIFIED, 나머지 11행의 이유는 STEP 04 보고 4절), 보안 검사 176항목의 결과는 [docs/SECURITY_CHECKS.md](docs/SECURITY_CHECKS.md)에(콘솔의 **검증 상태** 화면이 두 문서를 그대로 보여 줌, 찾은 결함 7건과 수정은 [STEP 05 보고](docs/STEP05_REPORT.md)), 시험 결과는 [docs/TEST_REPORT.md](docs/TEST_REPORT.md), 진행 상황은 [PROJECT_STATUS.md](PROJECT_STATUS.md)에 있습니다.

## 구성

```
Wazuh Agent ─1514/tcp─▶ Wazuh Manager ──▶ alerts.json / archives.json
                              │                      │ (읽기 전용 ACL)
                    Server API (127.0.0.1)     hnsoc-ingest ──▶ events.db
                              ▲                                    │ (읽기 전용 ATTACH)
                              └────────── hnsoc-web ◀──────────────┘
                                 웹 콘솔 · 상관분석 · SOAR · AI      └▶ soc.db (사건·증거·감사)
```

- **Lab Edition**: Wazuh Manager만 설치합니다. Indexer·Dashboard·Filebeat는 설치하지 않으며, 그에 의존하는 기능(취약점 탐지 등)은 지원하지 않는다고 표시합니다.
- 프로세스 두 개(`hnsoc-ingest`, `hnsoc-web`), 서비스 계정 `hnsoc`(로그인 불가, root 아님).
- Python 3.10+, FastAPI, Jinja2, SQLite. 프런트엔드는 번들러·CDN 없이 서버 렌더링 + 순수 JS/CSS라 오프라인 실습망에서 그대로 동작합니다.

## 설치 (Ubuntu 22.04, RAM 4 GiB 이상 권장)

> 아래 절차는 Ubuntu 22.04.5에서 실제로 실행해 확인했습니다(`evidence/M01`). 2026-12-14에는 제품이 없는 새 VM에서 저장소만 가지고 그대로 실행해 약 5분 만에 점검까지 통과했습니다(`evidence/step03/fresh-install`). 그 VM은 git·python3·curl이 이미 있는 이미지였습니다. 최소 설치 이미지에서는 확인하지 않았습니다.
> 저장소를 받은 폴더에서 실행합니다(`git clone <저장소> && cd security-operations-center`).

```bash
# 1) Wazuh Manager 4.14.x (공식 저장소, Manager만)
sudo apt-get install -y gnupg apt-transport-https curl
curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | sudo gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import
sudo chmod 644 /usr/share/keyrings/wazuh.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" | sudo tee /etc/apt/sources.list.d/wazuh.list
sudo apt-get update && sudo apt-get install -y wazuh-manager=4.14.11-1 && sudo apt-mark hold wazuh-manager
sudo systemctl enable --now wazuh-manager

# 2) Lab Edition 설정, API 보안 계정
sudo bash deploy/wazuh/apply-lab-config.sh
sudo bash scripts/install.sh --no-start        # 계정·디렉터리·설정 파일
sudo bash deploy/wazuh/setup-api.sh            # 기본 비밀번호 변경, RBAC 계정, 인증서 고정

# 3) 서비스 시작과 점검
sudo soc-ctl start
sudo bash scripts/verify_install.sh
sudo cat /var/lib/hacknyang-soc/initial-admin-password   # "admin <비밀번호>" 한 줄. 첫 로그인 때 변경을 요구함
```

에이전트 추가: 대상 VM에서 `deploy/agents/install-linux-agent.sh <SOC IP> <등록 비밀번호>` (Ubuntu 22.04에서 확인). Windows는 관리자 PowerShell에서 `install-windows-agent.ps1 -Manager <SOC IP>`(등록 비밀번호는 보이지 않게 묻는다. 아직 실제 Windows에서 실행해 보지 못했다). Syslog·JSON 파일 소스는 [docs/DATA_SOURCES.md](docs/DATA_SOURCES.md).

호스트 방화벽(선택, 제품은 건드리지 않음): 규칙을 먼저 넣고 켠다. 주소는 환경에 맞게 바꾼다.

```bash
sudo ufw default deny incoming && sudo ufw default allow outgoing
for p in 22 8443 1514 1515; do sudo ufw allow from 192.168.111.0/24 to any port $p proto tcp; done   # SSH, 콘솔, 에이전트
sudo ufw allow from 192.168.111.30 to any port 514    # Syslog를 받을 때만, 보내는 장비 주소로
sudo ufw enable
```

## 운영

| 명령 | 설명 |
|---|---|
| `soc-ctl status` | 서비스·포트·메모리·디스크 |
| `sudo soc-ctl passwd <아이디>` | 콘솔 계정의 비밀번호를 서버에서 다시 정함(관리자 비밀번호를 잃었을 때). 값은 화면에 보이지 않고 감사 기록에 남음 |
| `soc-ctl backup [--with-events]` / `soc-ctl restore <파일>` | SQLite 온라인 백업과 복구(복구 전 상태는 보관) |
| `scripts/verify_slice.sh` | 실제 로그 한 줄이 이벤트·경보로 들어오는지 확인 |
| `sudo python3 scripts/verify_counts.py` | Wazuh가 쓴 줄 수(회전·압축본 포함)와 DB 건수 대조 |
| `scripts/loadgen.py --eps 50 --seconds 900 --verify` | 실제 수집 경로로 부하를 흘리고 유실·중복 확인 |
| `scripts/measure --label S1 --seconds 900` | RAM·swap·프로세스 RSS·반입 지연·OOM 측정(CSV+요약) |
| `scripts/bench.py --events 100000` | 저장·검색 한계 벤치(별도 DB, 합성 데이터) |

## 개발

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt pytest
.venv/bin/python -m pytest tests -q                       # Fixture 기반 테스트(실연동 증거 아님)

# 개발 서버(https://127.0.0.1:8443). var/는 저장소에 없으므로 인증서와 설정을 먼저 만든다
bash scripts/gen-tls.sh var/tls
printf 'web: {tls_cert: %s/var/tls/server.crt, tls_key: %s/var/tls/server.key}\n' "$PWD" "$PWD" > var/dev.yaml
HNSOC_CONFIG=$PWD/var/dev.yaml .venv/bin/python -m soc.web  # 첫 실행 때 var/initial-admin-password가 생긴다
```

## 문서

- [ARCHITECTURE](docs/ARCHITECTURE.md) · [DATA_MODEL](docs/DATA_MODEL.md) · [PLAYBOOKS](docs/PLAYBOOKS.md) · [CONNECTOR_CONTRACT](docs/CONNECTOR_CONTRACT.md)
- [FEATURE_INVENTORY](docs/FEATURE_INVENTORY.md) · [DECISIONS](docs/DECISIONS.md) · [ENVIRONMENT](docs/ENVIRONMENT.md) · [REFERENCE_ARCHITECTURE](docs/REFERENCE_ARCHITECTURE.md)
- 개발 지시서: [docs/HackNyang_SOC_Core_Product_Build_Spec_v1.3.md](docs/HackNyang_SOC_Core_Product_Build_Spec_v1.3.md)

## 보안 원칙

- 웹과 Wazuh API를 `0.0.0.0`에 열어 두지 않습니다. API는 127.0.0.1, 웹은 실습망 주소에만 바인딩합니다.
- SOC 설정에는 Wazuh 관리자 계정을 넣지 않습니다. 조회 계정과 대응 계정을 나누고, 대응 계정은 Manager 자신(agent 000)에 대한 Active Response가 거부됩니다.
- 화면·보고서·AI 전송에는 마스킹 사본을 씁니다. 원본 보기는 분석가 이상만 가능하고 감사 로그에 남습니다.
- 대응은 등록된 Action만, 상태를 바꾸는 Action은 승인 뒤에만 실행합니다. 범용 원격 셸은 없습니다.
