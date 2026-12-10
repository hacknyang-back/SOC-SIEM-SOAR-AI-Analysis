# Changelog — HackNyang SOC Nexus

## 0.1.0 (개발 중, 2026-12-10)
- 제품 이름 확정: HackNyang SOC Nexus (넥서스). 헤더·로그인·파비콘·보고서에 반영.
- 반입기(`hnsoc-ingest`): alerts/archives tail, 체크포인트, 회전·재시작 복구, 손상 줄 보존, 보존 정책.
- 저장소: events.db(FTS5) / soc.db 분리. 인덱스 `ev_ts(ts,kind,test)`, `ev_dst_ts` 추가.
- 웹 콘솔 38개 화면: 관제, 탐지·검색, 조사, AI 분석, 대응, 학습·시스템. 라이트/다크.
- 상관분석 4종, 사건·증거 스냅샷·위험 점수, 억제 규칙, 워치리스트.
- SOAR: YAML 플레이북, 승인(해시 일치), 실행 상태 머신, 보호 대상, Wazuh Active Response Action.
- AI: Claude CLI / Anthropic API / OpenAI 호환 어댑터, 마스킹, 근거 ID 검증, 평가 기록.
- 보안 보강: 보고서 자동 이스케이프, 목록·API 마스킹, 부하 표식 악용 방지, AI 주소 허용 목록, 비밀 이름 패턴 통일.
- 수정: 플레이북 `on:` 키가 불리언으로 읽혀 자동 트리거가 동작하지 않던 문제, dict 입력의 자리표시자 미치환.
- 도구: `install.sh`, `soc-ctl`, `measure`, `loadgen.py`, `bench.py`, `verify_*.sh`, Wazuh 설정·API 스크립트, 에이전트 설치 스크립트.
- 영어 화면: 문자열 846개 사전, 로그인 화면 포함. 누락은 자동 테스트로 검사.
- 수정: 개행 없는 줄로 끝난 파일이 회전되면 반입이 멈추던 문제, 차단 검증의 IP 부분 문자열 일치, 형식이 틀린 플레이북 파일이 목록 전체를 깨던 문제, Wazuh 폴러 스레드 종료, Connector 주소 변경 뒤 남던 테스트 결과.
- 보안: 로그 문자열로 걸 수 있던 Wazuh 사용자 규칙 2개 제거, 대응 계정 RBAC 정책 순서 수정과 자체 확인, API 설정 스크립트가 비밀값을 명령 인자로 넘기지 않음, TLS 없이는 웹이 시작하지 않음.
- 문서: ARCHITECTURE, DATA_MODEL, PLAYBOOKS, CONNECTOR_CONTRACT, DATA_SOURCES, TEST_REPORT.
- 테스트 39건(SOAR 실행기·상관분석·AI 응답 검증·백업 추가).
- 성능: 100만 건에서 탐색 화면 3.0초 → 1.3초(상위 값 표본화, 흔한 단어 검색 형태 변경). 벤치에 화면 단위 측정 추가.
- 미완: 실제 Wazuh 연동 검증 전체(M1~), 4 GiB 측정.
