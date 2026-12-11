# PROJECT_STATUS — HackNyang SOC Nexus STEP 01

**세션 재시작 시 이 파일을 먼저 읽는다.** 명세: `docs/HackNyang_SOC_Core_Product_Build_Spec_v1.3.md`

## STEP 03 — 수집 범위 확장과 새 설치 검증 (2026-12-11 17시 시작, **18시 사용자 지시로 중단. 네 항목 모두 실증 전**)
사용자 지시: 8시간 연속 실행 안 함, 서브에이전트는 꼭 필요할 때만, push 안 함, 토큰·비밀번호 값 출력 금지, 측정은 5분 단위.

**12-11 18:00 마감 시점 요약** (상세와 붙여 넣기 블록은 `docs/STEP03_REPORT.md`)
- **완료**: Windows 설치·시험 스크립트 작성, 차단 플레이북의 Windows 경로(netsh180, 규칙 657 검증)와 테스트, Manager의 Syslog 수신(db2 주소만)·netsh 대응 정의·UFW 규칙 적용, db-02 JSON 파일 소스 중앙 등록, 측정기에 CPU 사용률 추가, 2노드 기준선 5분 측정(`evidence/step03/`), 새 복제본에서 의존성 설치·테스트·개발 서버 확인과 README 수정. 자동 테스트 50건 통과. 설치 경로(`/opt`)에 배포됨.
- **미완료(실증 0건)**: 1 Windows 수집·문장·사건·대응·Sysmon, 2 Syslog·JSON 실제 전송과 화면 확인, 3 깨끗한 VM 설치, 4 3노드 실측과 4 GiB 운영 범위 갱신. 모두 사용자 작업(아래 표)이 먼저다.
- **Windows 차단 작업이 안 된 원인**: 실패한 것이 아니라 **한 번도 실행하지 못했다.** winuser에 에이전트가 아직 없다(블록 ①을 사용자가 붙여 넣기 전). 그래서 netsh 차단은 스텁 테스트로만 확인했고 실제 Windows에서의 동작(방화벽이 꺼져 있으면 효과 없음, 657 경보의 실제 모양)은 모른다. 함께 막힌 것 하나: PowerShell 스크립트의 문법을 미리 검사하려고 PowerShell을 내려받아 실행하려 했으나 권한 정책(자동 모드 분류기)이 거부했다 → 우회하지 않았고, 두 스크립트는 **문법 검사 없이** 사용자에게 전달된 상태다. 첫 실행에서 구문 오류가 날 수 있다.
- **다음 첫 작업**: 아래 보안 점검 지적 3건을 고치고 블록 ①을 다시 만든다. 그다음 `sudo /var/ossec/bin/agent_control -l`로 winuser 연결 여부를 본다. 없으면 사용자에게 블록 ①·②·④와 새 VM을 다시 요청한다(보고서 부록 A·B·C).
- **커밋 `c19405d` 보안 점검 지적 3건 (12-11 18시, 아직 고치지 않음 — 다음 세션의 첫 작업. 고치기 전에는 블록 ①을 winuser에 붙여 넣지 않는다)**
  1. `soc/soar.py` `_ar_alert`: firewall-drop을 요청했는데도 규칙 657을 근거로 받아들이고, 원문을 LIKE로만 맞춘다. → 요청한 명령을 응답에 기록해 firewall-drop이면 651/652만, netsh면 657만 받고, 657은 원문 JSON을 풀어 program이 netsh인지·command·srcip가 일치하는지 확인한다. Windows 방화벽 프로필이 꺼져 있다고 보고되면 검증 실패로 처리한다.
  2. `install-windows-agent.ps1`: `authd.pass`를 쓰기 전에 권한을 SYSTEM·Administrators로 좁히지 않는다(설치 폴더의 상속 권한에 기대고 있고, 그 권한을 확인한 적이 없다). → 빈 파일 생성 → `icacls /inheritance:r /grant:r` → 성공 확인 → 기록. 시작할 때 남은 `authd.pass`도 지운다.
  3. `install-windows-agent.ps1`: MSI를 `%TEMP%`에 받아 서명 확인과 설치 사이에 바뀔 수 있다. → 관리자·SYSTEM만 쓸 수 있는 새 폴더에 받아 거기서 확인·설치한다.
  고친 뒤 붙여 넣기 블록(보고서 부록 A)을 다시 만든다.
- 측정 중 실수 기록: 처음 시작한 10분 측정은 대기에 걸린 테스트 프로세스가 CPU를 쓰는 중이어서 3분 만에 버렸고(파일 삭제), 테스트 실패 1건(영어 사전 누락)이 있는 코드를 한 번 배포했다가 2분 뒤 고쳐 다시 배포했다.

| 항목 | 상태 | 비고 |
|---|---|---|
| 1 Windows(Scenario 03) | **사용자 대기** — winuser에 블록 ①(설치)·②(시험 이벤트)를 붙여 넣어야 함 | 준비 끝: `install-windows-agent.ps1`(비밀번호는 숨김 입력, authd.pass 삭제, 감사 정책), `windows-scenario03.ps1`, `pb-block-ip`의 Windows 경로(netsh180, 규칙 657로 검증), Manager에 netsh Active Response 정의. **PowerShell 두 스크립트는 문법 검사도 실행도 못 했다** |
| 2 Syslog·JSON(Scenario 02) | **사용자 대기** — db2에 블록 ④를 붙여 넣어야 함 | 준비 끝: Manager 514/udp·tcp(192.168.111.30만 허용, .155에 바인딩), db-02의 `/var/log/hnsoc-s02/eve.json`을 중앙 설정(agent.conf)으로 등록, UFW 차단 규칙 100200·100201. logtest로만 확인 |
| 3 새 설치 검증 | **사용자 대기** — 새 VM(Ubuntu 22.04)과 SSH 키 등록 요청함 | 이 VM에서 한 것: 저장소를 새로 복제해 의존성 설치·테스트 통과. README 개발 서버 절차가 새 복제본에서 실패하던 것 수정 |
| 4 3노드 실측 | winuser 연결 뒤 | `scripts/measure`에 CPU 사용률(전체·프로세스군별) 추가. 2노드 기준선 5분: `evidence/step03/` |

- **다음 세션이 먼저 볼 것**: `sudo /var/ossec/bin/agent_control -l`(winuser가 붙었는지), db2 이벤트가 왔는지(`location`이 192.168.111.30 또는 `hnsoc-s02`), 사용자가 새 VM의 IP·계정을 알려 줬는지.
- 붙여 넣기 블록은 저장소에서 다시 만든다: `docs/DATA_SOURCES.md` 2절(①), `windows-scenario03.ps1`을 같은 방식으로 감싸고 끝에 `-AllowSmbFrom 192.168.111.155,192.168.111.156`(②), db2 블록(④)은 `docs/STEP03_REPORT.md` 부록.
- Syslog로 들어온 이벤트는 자산이 Manager(000)로 찍힐 것으로 예상한다 → 실제 데이터를 본 뒤 문장의 자산 이름과 권장 대응 문구를 고칠지 결정(아직 손대지 않음).
- winuser가 붙은 뒤 할 일: 문장 틀(60122 등) 실데이터 확인 → .156에서 SMB 로그온 실패(파이썬 `smbprotocol`을 스크래치 venv에 설치) → 사건 → 승인 → netsh 차단 확인 → 자동 해제 → Sysmon 부담 측정(선택 항목) → 정리 블록(`-Cleanup`).
- 새로 만든 것: SSH 키 `~/.ssh/hnsoc_step03`(새 VM 접속용, STEP 03이 끝나면 삭제).
- 열어 둔 것: Manager 514/udp·tcp(db2 주소만). 시험이 끝나고 계속 쓰지 않으면 `sudo HNSOC_SYSLOG_FROM= bash deploy/wazuh/apply-lab-config.sh`.

## STEP 02 — 실제 사용 제품 완성도 (2026-12-11 오후 시작)
사용자 지시: 새 기능보다 기존 기능이 화면에서 진짜 동작하는지가 우선. 8시간 연속 실행 안 함, push 안 함, 토큰·비밀번호 값 출력 금지.

| 단계 | 상태 | 비고 |
|---|---|---|
| S2-1 화면 전수 점검 도구와 기준선 | 완료 | `scripts/capture/check.js crawl`: 41개 화면 × 8 프로필(1366·1920, 라이트·다크, 한·영), 링크 529개, 폼 31종. 기준선 `evidence/step02/before/`(지적 498줄, 대부분 영어 화면의 한글) |
| S2-2 버튼·폼별 동작 점검(DB·감사 기록)과 db2 실동작 | 완료 | `actions.js ui`: 동작 100개·확인 207건 통과. `actions.js ops`: db2 실제 공격 → 사건 #23 → AI 분석 → 승인 → 차단(승인 뒤 6초)·자동 해제 → 억제 규칙 효과 → 종료·보고서, 확인 85건 통과 |
| S2-3 지적 수정과 재점검(목표 0) | 완료 | 화면 전수 점검 498건 → 0건(41개 화면 × 8 조합). 고친 목록은 `docs/STEP02_REPORT.md` 4절 |
| S2-4 관제 요원용 다듬기(단축키·정렬·필터·이동 흐름) | 완료 | 키보드 단축키, 표 정렬·찾기, 진행 중 화면 자동 갱신, 탐색·실시간 행의 문장, 개요 첫 화면, 메뉴의 "준비 중" 표시 (DECISIONS 24) |
| S2-5 전후 캡처·보고 | 완료 | `docs/STEP02_REPORT.md`, `evidence/step02/{before,after}` |

- 기준선에서 찾아 바로 고친 것: 흔한 단어 검색(`sshd`)이 7초 걸리던 것 → 0.13초(검색 API), 탐색 화면 7.7초 → 0.7초. 일치 11.8만 건의 대부분이 부하 시험 표식이라 기본 조건(test=0)에서 빠지는 경우였다. 흔한 단어는 scan 형태만 쓰고 probe 형태는 없앴다.
- **STEP 02 끝(12-11 저녁). 다음 지시 대기.** 결과와 미확인 항목은 `docs/STEP02_REPORT.md`.
- 다시 돌리는 법: `scripts/capture/run.sh actions.js ui <폴더>`(약 5분), `scripts/capture/run.sh actions.js ops <폴더>`(약 10분, db2에 실제 SSH 실패를 보내고 192.168.111.156을 잠시 붙였다 뗀다 — db-02 에이전트가 Active여야 함).
- 점검이 남긴 기록(삭제 기능 없음): 비활성 계정 `s2-check`, 종료된 "S2점검" 시험 사건들, 중지된 억제 규칙 2개, 실제 공격으로 만든 사건 #20·#23(정탐 종료). 사건 #3은 STEP 01의 01B 증거로 "차단됨" 상태 그대로.
- 백업 정리 끝(12-11, 사용자 확인): 쌓인 16개를 지우고 `…-145954`, `…-170030` 2개를 남겼다. `soc-ctl update`의 배포 직전 백업은 이제 `…-deploy.tar.gz`로 만들고 최근 5개만 남긴다(`HNSOC_DEPLOY_BACKUPS`로 변경). 직접 만든 백업은 자동으로 지우지 않는다.
- 점검 실행: `scripts/capture/run.sh check.js crawl <출력 폴더> [--shots]` (약 12분). 비밀번호와 인증서 고정값은 `run.sh`가 root로 읽어 환경변수로만 넘긴다.
- 12-11 15:05 점검 스크립트의 오류 출력에 검증 계정의 세션 쿠키가 한 번 찍혔다 → 그 계정의 세션을 모두 지웠고(33개), 오류는 첫 줄만 찍게 고쳤다.

## 현재 위치 (2026-12-11 오전 갱신)
- **12-11 14:46 갱신: 사용자가 AI 토큰을 새 값으로 교체. 옛 토큰 줄 삭제·새 줄에 키 이름 부여 뒤 AI 연결 테스트 통과(`evidence/M06`). 임시물 정리는 목록만 보고했고 사용자 확인 뒤에 지운다(아직 지우지 않음).**
- **12-11 14:12 갱신: D4 복귀 확인 끝(db-02 Active, 개요 2/2·수집 이상 없음, `evidence/M04`). Wazuh API 계정 hnsoc-ro·hnsoc-ar 비밀번호 교체 끝(새 값 로그인 성공, 옛 값 거부, 콘솔 연결 테스트 성공, `evidence/M01/05`). UI 전후 캡처는 `evidence/ui/before`(9)·`after`(20)에 커밋돼 있다. `docs/FINAL_REPORT_STEP01.md` 작성 끝. 남은 것: 임시물 정리(사용자 지시 대기), 미검증 목록은 최종 보고서 9절.**
- **주의: 12-11 14:10 비밀번호 교체 검증 스크립트의 버그로 AI 토큰 값이 작업 세션 출력에 한 번 찍혔다(저장소·커밋에는 없음, 증거 파일에서 삭제 확인). 사용자에게 토큰 재발급을 권고했다.** 14:08에 사용자가 secrets.env를 편집한 뒤 토큰 줄에 키 이름이 다시 없어 `CLAUDE_CODE_OAUTH_TOKEN=`을 붙였다.
- **12-11 오후: D3 자정 회전, S2 지연 원인, db2(db-02, agent 001) 연결, Scenario 01B, 1시간 연속 측정(S2~S4), 성능 수정 2건과 재측정, D7 실요청 확인까지 끝. 남은 것: D4 에이전트 중지 실험(사용자가 db2에서 에이전트 정지), AI 실분석(토큰), 최종 보고서.**
- **현재 마일스톤: M9(4 GiB 측정) 진행 중 중단.** M1·M2는 실증 끝, M4는 01A까지 실증, M9는 S1·S2·백업/복구·재설치까지.
- 실제 Wazuh Manager 4.14.11-1이 이 VM에 설치·고정(hold)되어 있고, 제품은 `/opt/hacknyang-soc`에 서비스(`hnsoc-ingest`, `hnsoc-web`)로 설치되어 https://192.168.111.155:8443 에서 **지금도 동작 중**이다(부팅 시 자동 시작). 멈추려면 `sudo soc-ctl stop`.
- **sudo는 설정 완료 상태**(`/etc/sudoers.d/90-hnsoc-dev`, NOPASSWD). 개발이 끝나면 `sudo rm /etc/sudoers.d/90-hnsoc-dev`.
- **Linux 에이전트 db2(192.168.111.30)는 12-11 10:50에 연결됨**: 이름 `db-02`, agent ID 001, Ubuntu 22.04, 에이전트 4.14.11. 사용자가 직접 설치했다.
- 개발 서버(127.0.0.1:8443)는 내렸다. 백그라운드 작업 없음.

## 오늘 실물에서 확인한 것 (VERIFIED, 증거 있음)
| 항목 | 결과 | 증거 |
|---|---|---|
| D1 Manager 단독·API 보안·RBAC | 기본 비밀번호 거부, 조회 계정은 대응 불가, 대응 계정의 Manager(000) 요청 거부, API는 127.0.0.1만 | `evidence/M01` |
| D2 반입·원본 대조 | logger 한 줄 → 이벤트·경보 1.1초, 원본 줄 수 = DB 건수 | `evidence/M02/01,02` |
| D3 중 kill -9 | 50 EPS 부하 3,000건 중 반입기 kill -9 두 번 → 유실 0·중복 0 | `evidence/M02/03` |
| D5 중 Scenario 01A | 실제 sshd 실패 8회 → 5710×7·5712 → 사건 → 플레이북 → 분석가 종료 → 보고서 | `evidence/scenario01` |
| D5 중 Scenario 01B (12-11) | db-02에 실제 SSH 실패 → 사건 #3 → 보호 대상(155·000) 요청 거부 → 승인 전 미실행·틀린 해시 거부 → 승인 5초 뒤 실제 차단(규칙 651) → 관리 주소 경로 유지 → 176초 뒤 자동 해제(규칙 652) → 실행 succeeded, 사건 contained | `evidence/scenario01/01B-run.txt` |
| D10 백업·복구·재설치 | `soc-ctl backup --with-events`/`restore`, 코드·venv 삭제 뒤 `install.sh`(설정·데이터 보존) | `evidence/M09` |
| D8 중 S1 유휴 15분 | MemAvailable 최저 1,935 MiB, Wazuh RSS 597 MiB, OOM 0, 기준 통과 | `evidence/M08/measure-S1-*` |
| D8 중 S2 자연 로그 15분 | MemAvailable 최저 1,866 MiB, OOM 0. **반입 지연 p95가 한 구간에서 15.7초로 기준(10초) 초과** — 원인 미확인 | `evidence/M08/measure-S2-*` |

## 미검증·미완료 (완료라고 쓰지 않는다)
- D3 자정 회전: **12-11 실증**(서비스가 12-10 17:52부터 멈춘 채 자정을 넘김 → 시작하자 gz가 된 어제 파일의 나머지와 오늘 파일을 반입, 원본=DB, 중복 0. `evidence/M02/04`). 반입기가 **켜진 채로** 자정을 넘기는 경우는 Fixture 테스트만 있다(오늘 밤 넘기면 내일 `verify_counts.py`로 확인).
- D4: **12-11 12:44 실증**(에이전트 정지 → disconnected·1/2·수집 장애, 반입기 정지 → failed/down → 재시작 ok. `evidence/M04`). **남은 것: db2 에이전트는 지금 정지 상태다 — 사용자가 `sudo systemctl start wazuh-agent` 한 뒤 active 복귀 확인.** Manager 정지 실험은 안 했다. **Scenario 02**(외부 센서)는 센서 미제공으로 미수행.
- D6 AI 실분석: **12-11 12:48 실증**(`evidence/M06`). 사용자가 넣은 토큰 줄에 키 이름이 없어(`CLAUDE_CODE_OAUTH_TOKEN=` 누락) 앞에 붙였다. Provider는 `claude_cli`, 모델은 CLI 기본값(claude-sonnet-5-5). 마스킹이 걸리는 실분석과 AI Monitoring 자동 예약은 미확인.
- D8: **12-11 실증**(65분 연속, 가용 메모리 최저 1,804 MiB, OOM 0, 300 EPS까지 유실 0, 수정 뒤 화면 p95 1초 미만. `docs/TEST_REPORT.md` 2.4절). **하지 않은 것**: 8시간 연속, 6 GiB 비교(메모리가 병목이 아니어서), 300~500 EPS 사이 한계, 에이전트 쪽 부하, 수정 뒤 100만 건 벤치. S4의 AI 요청은 Provider 미연결로 전부 400이라 AI 부하는 걸리지 않았다.
- S2의 반입 지연 15.7초: **원인 확인**(재설치 시험으로 반입기가 16초 꺼져 있던 사이의 로그를 따라잡은 첫 표본 하나, 제품 결함 아님. `evidence/M08/S2-delay-cause.txt`). 측정 스크립트가 반입기 시작 90초 뒤에 시작하도록 고쳤다. S2는 1시간 측정에서 다시 잰다.
- D7 역할 권한: **12-11 실증**(`evidence/M07/D7-rbac-live.txt`). 시험 계정 d7-viewer·d7-analyst는 비활성화해 두었다(삭제 기능 없음).
- **Scenario 03(Windows)**: VM 미제공. 스크립트만 있고 미실행.
- **화면**: 실데이터로 14개 화면만 캡처 확인. 오늘 고친 것(시각 표시, 사용자 규칙 목록, SCA 제외, 증거 중복 제외)은 자동 테스트만 통과했고 화면 재확인은 안 했다.
- 문서: README·TEST_REPORT·FEATURE_INVENTORY·DECISIONS(19·20번)는 12-11 실증 기준으로 갱신했다. **`docs/FINAL_REPORT_STEP01.md`는 아직 없다.**
- Markdown 사건 보고서에 따옴표가 `&#39;`로 나온다(표시 문제, 미수정).

## 막힌 것 (사용자 작업 대기)
1. (완료 12-11) db2 에이전트 설치. 남은 것: D4 실험 때 db2에서 에이전트 정지·재시작.
2. (완료 12-11) AI 토큰.
3. (완료 12-11) 01B. 보조 주소 192.168.111.156은 시험 뒤 제거했다.
4. Windows VM (나중).

## 다음 작업 순서
1. (완료) 자정 회전 뒤 원본 대조.
2. `sudo /var/ossec/bin/agent_control -l` — db2가 붙었으면 D4(에이전트 중지 실험) → 01B.
3. (완료 12-11) 1시간 측정과 재측정, README·TEST_REPORT·FEATURE_INVENTORY 갱신.
4. D4 마무리: 사용자가 db2에서 `sudo systemctl start wazuh-agent` → `agent_control -l`과 자산 화면이 active인지 확인해 `evidence/M04/D4-agent-stop.txt`에 덧붙인다.
5. (완료 12-11) D6, UI 개선 5항목("로그를 사람 말로 번역한다": 한 줄 문장, 위험 점수 구성, 권장 대응, 지금 처리할 일·수집 이상, CVE 화면, 디자인 토큰. `docs/UI_BEFORE_AFTER.md`). **최종 보고서는 사용자가 아직 쓰지 말라고 했다 — 지시를 기다린다.**
6. `docs/FINAL_REPORT_STEP01.md`(제목에 제품명과 `assets/SOC-Nexus.png`) → `soc-verify` 계정 삭제 → 임시물 정리.

## 정리해야 할 임시물 (12-11 사용자 결정 반영)
- **정리 끝(12-11)**: 시험 백업(12-11 13:10 것과 정리 뒤 새로 만든 것, 2개만 남김), 스크래치패드(비움. 캡처 도구는 `scripts/capture/`로 옮김), 사건 #2(오탐으로 종료).
- **다음 STEP 캡처에 쓰려고 남김(사용자 결정)**: 콘솔 계정 `soc-verify`(admin+responder, 비밀번호 `/etc/hacknyang-soc/verify-account.pass` root 전용), `~/.cache/ms-playwright`(헤드리스 Chromium). 다음 STEP이 끝나면 계정 비활성화 + 비밀번호 파일 삭제.
- **사용자가 마지막에 직접 지움**: `/etc/sudoers.d/90-hnsoc-dev`.
- 그대로 두는 것: `/usr/local/bin/claude`(서비스 계정의 AI 분석용 CLI 복사본, 지우면 AI 분석이 멈춘다), `/var/lib/hacknyang-soc/initial-admin-password`(`admin`으로 처음 로그인해 비밀번호를 바꾼 뒤 삭제), 비활성 계정 `d7-viewer`·`d7-analyst`(삭제 기능 없음).
- 캡처 도구는 `scripts/capture/`(`shot.js`, `web.py`)에 있다. 사용법은 `shot.js` 머리말. `node_modules`는 커밋하지 않으므로 새로 받은 저장소에서는 `npm ci`가 필요하다.
- 사건 #3은 contained 상태로 남아 있다(01B 증거). 사건 #1은 test로 종료.
- 코드를 고치면 `sudo soc-ctl update $PWD`로 배포한다(백업 → 코드 복사 → 재시작).

## 마일스톤
| M | 상태 | 비고 |
|---|---|---|
| M0 환경·저장소 | 완료 | `docs/ENVIRONMENT.md` |
| M1 Wazuh 4.14.11 Lab Edition | VERIFIED | `evidence/M01` |
| M2 수직 슬라이스 | VERIFIED (자정 회전 대조 제외) | `evidence/M02` |
| M3 SIEM Core | 실데이터로 동작 확인 / 규칙 로그 테스트 화면 등 일부 미확인 | 벤치는 합성 데이터(`evidence/M08/bench-*`) |
| M4 사건·상관분석 | 01A·01B VERIFIED | `evidence/scenario01` |
| M5 SOAR | VERIFIED: 증거 보강·차단·자동 해제(01B) | `evidence/scenario01` |
| M6 AI | 미검증 | 토큰 필요 |
| M7 Windows·일반 소스 | 스크립트만, 미실행 | Windows VM 나중에 제공 |
| M8 P1 화면·교육·i18n | 구현 / 실데이터 화면 일부 확인 | |
| M9 설치 검증·4GiB 측정·보고 | 측정·재설치·백업/복구 VERIFIED / 최종 보고서 남음 | `evidence/M08`, `evidence/M09`, `docs/TEST_REPORT.md` |

## 개발 메모
- 개발 서버(지금은 내려져 있음): `HNSOC_CONFIG=$PWD/var/dev.yaml .venv/bin/python -m soc.web` (https://127.0.0.1:8443, 개발 계정은 var/ DB에만 존재). 실제 서비스와 포트가 같으니 주소로 구분한다.
- `pkill -f soc.web`은 자기 셸까지 죽인다 → `pkill -f "python -m [s]oc\.w[e]b"`를 별도 호출로.
- 화면 캡처: `scripts/capture/shot.js`(playwright-core + chromium-headless-shell `~/.cache/ms-playwright`). 제품 의존성 아님, 설치 경로(`/opt`)에는 `node_modules`를 복사하지 않는다.
- 커밋 메시지 끝: `Co-Authored-By: Claude Fable 5.2 <noreply@anthropic.com>`
- 자동 테스트: `.venv/bin/python -m pytest tests -q` → 47건 통과(2026-12-11).
