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
