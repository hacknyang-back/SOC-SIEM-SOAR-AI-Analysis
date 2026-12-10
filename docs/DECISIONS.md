# DECISIONS — 한 줄 결정 기록

| # | 결정 | 근거 |
|---|---|---|
| 1 | 개발은 `~/security-operations-center`에서, 배포 검증은 `install.sh`로 `/opt/hacknyang-soc` | 명세 §6.3 허용 |
| 2 | 백엔드 FastAPI(uvicorn 단일 워커) + Jinja2 서버 렌더링 + 순수 JS, 번들러 없음 | 런타임 Node 불필요, RAM 절약 |
| 3 | 경보·이벤트는 `events.db`의 단일 `events` 테이블에 `kind(alert\|event)` 유형으로 구분 저장 (카운트는 항상 kind별) | 명세 "서로 다른 테이블/유형" 중 유형 선택 — 검색 경로·FTS 하나로 단순화 |
| 4 | 경보의 분류 상태·담당자·억제 여부는 `soc.db`에 저장 (events.db는 Ingestor 단일 writer, 보존 삭제 대상) | 단일 writer 원칙, 보존 삭제와 운영 상태 분리 |
| 5 | Ingestor는 열린 fd로 회전 후 잔여분을 끝까지 읽고, 재시작 시에는 inode/첫 줄 해시로 회전 파일(.gz 포함)을 찾는다 | tail -F 방식이 가장 단순·견고 |
| 6 | 로그 읽기 권한은 `wazuh` 그룹이 아니라 `hnsoc` 사용자 ACL(읽기 전용, default ACL) | wazuh 그룹은 ossec.conf 쓰기 가능 → 금지 |
| 7 | 디스크가 39 GiB(여유 19 GiB)로 권장보다 작음 → 기본 보존: 이벤트 7일/경보 30일, 100만 건 벤치는 여유 확인 후 | 실제 환경 우선 |
| 8 | **4 GiB는 운영 최적화·검증 목표이지 개발 자원의 절대 제한이 아니다** (사용자 추가 지침 2026-12-10). 기능·탐지·UI·검증 품질을 메모리 때문에 줄이지 않고, 먼저 완성 → 측정 → 최적화. 필요 시 측정 근거와 함께 RAM 증설 요청, 최종 보고에 4 GiB vs 6 GiB 비교와 현실적 운영 사양 제시 | 사용자 지침 |
| 9 | 설정 파일은 `soc.toml` 대신 `soc.yaml` | Python 3.10에 tomllib 없음, 플레이북용 PyYAML을 재사용해 의존성 1개 절약 |
| 10 | 심각도 구간: rule.level 0~6 low, 7~11 medium, 12~14 high, 15 critical (level 숫자는 항상 함께 표시) | Wazuh는 구간을 정의하지 않음 → HackNyang 기본값 |
| 11 | FTS5는 external-content(`message`, `rule_desc`) + 트리거 동기화 | 삭제 시 원문이 행에 있어 동기화가 단순. 토크나이저는 벤치 후 확정 |

## 12. 제품 공식 이름: HackNyang SOC Nexus (넥서스) — 2026-12-10, 사용자 확정
- 화면 헤더·로그인·파비콘·보고서·README에 이 이름과 `assets/SOC-Nexus.png`를 쓴다. 웹용 파생 이미지는 `web/static/brand/`(마크 96px, 배너 880px)와 `web/static/favicon.png`.
- 제품 4축(SIEM, SOAR, AI Analysis, 통합 오케스트레이션)은 기존 설계 그대로다.
- 서비스·경로 식별자(`hnsoc-web`, `hnsoc-ingest`, `/opt/hacknyang-soc`, `/etc/hacknyang-soc`)는 지시서 값을 유지한다. 바뀐 것은 표시 이름뿐이다.

## 13. FTS5 토크나이저: unicode61 유지 — 2026-12-10, 실측
- 합성 10만 건(`scripts/bench.py`, 증거 `evidence/M08/bench-100k-*.json`)에서 trigram은 DB가 약 26% 크고 반입이 약 20% 느렸다. 검색 p95는 둘 다 기준(2초)보다 훨씬 낮다.
- trigram의 장점(부분 문자열 검색)은 `ingest.fts_tokenizer: trigram`으로 새 DB를 만들 때 선택할 수 있다. 기본값은 unicode61 + 접두 검색(`tok*`).
- 같이 넣은 인덱스: `ev_ts(ts, kind, test)`(필터 없는 최근 조회·히스토그램을 인덱스만으로), `ev_dst_ts`.

## 14. 부하 표식(HNSOC-LOADTEST)은 부하 시험 모드에서만 인정 — 2026-12-10, 보안 점검 반영
- 로그 내용은 공격자가 정할 수 있으므로 표식만으로 `test=1`이 되면 탐지·상관분석을 피해 갈 수 있다.
- 운영자가 `data_dir/loadtest.until`(만료 epoch 초)을 만든 동안에만 표식을 인정한다. `scripts/loadgen.py`가 시작할 때 만들고 끝날 때 지운다.

## 15. Wazuh 4.14.11 패키지 내용으로 미리 확인한 가정 — 2026-12-10, 패키지 파일 열람(설치 아님)
sudo를 기다리는 동안 공식 저장소의 `wazuh-manager_4.14.11-1_amd64.deb`를 내려받아 풀어서 읽었다. **설치·실행한 것이 아니므로 아래는 "코드·기본 설정으로 확인"이지 동작 증거가 아니다.** 실제 동작은 M1~M5에서 다시 확인한다.
- **Active Response 명령 이름**: API 명세가 "명령 이름 뒤에 timeout을 붙인 이름(예: `restart-wazuh0`)"이라고 밝힌다 → `firewall-drop180`이 맞다. 4.14.11은 timeout이 하나뿐이면 `firewall-drop`만 써도 풀어 준다.
- **Manager 자신(000)**: API 구현이 `id!=000`으로 대상을 거른다. 즉 엔진도 Manager에는 Active Response를 보내지 않는다. Nexus의 서버 측 차단과 RBAC 거부는 그 위의 이중 안전장치다.
- **RBAC 정책 순서**: 뒤에 적용되는 정책이 앞의 것을 지운다(`agent:id:*` 허용이 뒤에 오면 앞의 `agent:id:000` 거부가 사라진다). `setup-api.sh`의 순서를 "허용 → 거부"로 고쳤고, 스크립트가 대응 계정으로 로그인해 적용된 정책을 읽어 000이 거부인지 확인한 뒤에만 끝난다.
- **검증 규칙**: 651(firewall-drop add), 652(delete)이 기본 규칙집에 있다. Manager 기본 설정이 `active-responses.log`와 journald를 수집하므로 `logger` 한 줄(수직 슬라이스)과 부하 생성기가 그대로 수집 경로를 탄다.
- **기본 설정**: `logall_json`만 꺼져 있고(`jsonout_output`은 기본 yes), 취약점 탐지·Indexer 연결은 기본으로 켜져 있다. `apply-lab-config.sh`의 변환을 실제 기본 `ossec.conf`에 시험 적용해 7개 항목이 모두 바뀌고 두 번 실행해도 같은 결과임을 확인했다.
- **API 기본값**: 계정 `wazuh/wazuh`, `wazuh-wui/wazuh-wui`, 바인딩 `0.0.0.0`·`::`, 비밀번호 규칙(대·소문자·숫자·기호, 8자 이상), 기본 역할 `readonly` — 모두 `setup-api.sh`의 가정과 같다.
- **API 인증서**: 자체 서명이라 이름 검증을 쓸 수 없다. 스크립트는 `curl -k --pinnedpubkey`로 공개키를 고정한다(개발 서버로 틀린 고정값이면 연결이 끊기는 것을 확인).
- 아직 실물로만 알 수 있는 것: 자정 회전 때의 파일 형태, `archives.json` 항목의 `id` 유무, Indexer를 끈 뒤 남는 경고, 4 GiB에서의 실제 메모리.

## 16. 로그 내용으로 걸 수 있는 사용자 규칙을 없앰 — 2026-12-10, 문서화 중 발견
- 처음 설계에는 규칙 두 개가 더 있었다: "부하 표식이 있으면 level 0"(100110)과 "SOAR 전용, 정해진 문자열에 매칭"(100900).
- 둘 다 **로그에 정해진 문자열을 넣는 것만으로** 결과를 바꿀 수 있었다. 100110은 Wazuh 경보를 없애는 우회로(14번에서 Nexus 쪽은 막았지만 엔진 쪽에 남아 있었다), 100900은 문자열이 저장소에 공개된 상수라 누구든 맞출 수 있었다.
- 그래서 두 규칙을 지웠다. Active Response 정의는 여전히 `rules_id 100900`을 참조하지만 그 번호의 규칙이 없으므로 로그로는 실행되지 않고 API 요청으로만 실행된다. 부하 이벤트는 Wazuh에서 평소처럼 경보가 되고, Nexus가 부하 시험 모드일 때만 `test=1`로 구분해 상관분석에서 뺀다.
- 실물 확인 필요(M1): 없는 규칙 번호를 참조하는 `<active-response>`를 `wazuh-analysisd -t`가 받아들이고 `etc/shared/ar.conf`에 `firewall-drop180`이 생기는지. 받아들이지 않으면 설치마다 무작위로 만든 비밀 문자열에 매칭하는 규칙으로 바꾼다.

## 17. 경보의 고유 키는 Wazuh `id`만 사용 — 지시서 §4.5와 다른 점
- 지시서는 "Wazuh id + 파일 정체성"을 말하지만, 코드는 경보에 `a:<Wazuh id>`만 쓴다(`soc/normalize.py`). Wazuh의 경보 id는 `<초>.<alerts.log 안의 위치>`라서 한 Manager 안에서 겹치지 않고, 파일 정체성을 섞지 않아야 회전·압축된 사본을 다시 읽어도 같은 경보가 한 번만 들어간다(중복 0의 근거).
- 그래서 `alerts_log`를 반드시 켜 둔다(`apply-lab-config.sh`). id가 없는 줄(archives 등)은 `줄 해시 + 파일 정체성 + offset`을 쓴다.
- 한계: Manager를 지우고 다시 설치하면서 기존 `events.db`를 그대로 두면 이론상 겹칠 수 있다. 재설치 때는 DB를 새로 시작하거나 백업으로 분리한다.
