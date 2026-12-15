# Changelog — HackNyang SOC Sentinel

## 1.1.0 — Sentinel 화면 (2026-12-15, 태그 없음)

기능은 같다. 이름과 화면이 바뀌었다. 결정의 근거는 `docs/DECISIONS.md` 27번.

- 제품 이름: HackNyang SOC **Sentinel**(센티넬). 서비스 이름·경로·환경변수·명령은 그대로다(바꾸면 설치본이 깨진다).
- 공통 디자인 체계 HADS 1.0.0(LAC v1.1.0의 `packages/hacknyang-design-system`)을 `web/static/hn/`에 그대로 실었다. 틀(사이드바·상단·상태 줄), 버튼, 패널, 표, 게이지가 LAC와 같은 규칙을 쓴다.
- 브랜드: 분홍 포인트(`web/static/brand/sentinel.css`), 새 마스코트(고양이와 모니터), 파비콘·로그인·보고서.
- 글꼴: Pretendard Variable, JetBrains Mono를 제품에 실었다(OFL 1.1, `NOTICE`). 외부 주소에서 받지 않는다.
- 화면: 위험도 표식(막대 수 + 색 + 글자), 상태 배지, 아이콘 53종, 개요의 "지금 처리할 일" 카드·숫자 타일·눈금 있는 차트, 사건 상세의 위험 점수 게이지와 0~100 자·단계형 권장 대응, 실행 상세의 사실 띠, 검증 상태의 접는 묶음, 로그인.
- 고침: 사건 관리 패널의 선택 상자가 패널 밖으로 넘치던 것, 좁은 열에서 계정·동작 이름이 글자 단위로 끊기던 것.
- 검증 도구: 가로 넘침을 문서와 본문 스크롤 칸에서 함께 잰다. `tests/test_design_system.py` 추가(패키지 원본 대조, 불러오는 순서, 눈금 계산).
- 올릴 때: `sudo soc-ctl update <소스>`. 데이터·설정 변경 없음. 설치본과 묶음이 글꼴만큼(약 2.2 MB) 커진다.

## 1.0.0 — Stable Baseline (2026-12-14)

제품군 연동과 AI 에이전트 연동을 시작하기 전에 돌아올 수 있는 기준선. 0.1.0에서 기능은 더하지 않았고 설치·운영 쪽만 바꿨다.

- 의존성 고정: `requirements.in`(범위) → `requirements.txt`(33개 버전·sha256 해시). 설치는 `--require-hashes`.
- 무결성: 설치 때 놓인 파일의 sha256 목록을 `/etc/hacknyang-soc/MANIFEST.sha256`(root 소유)에 쓰고 `sudo soc-ctl verify`로 대조. `verify_install.sh`에 포함.
- 업그레이드: `soc-ctl update`가 직전 코드를 `/opt/hacknyang-soc.prev`에 보관하고, 코드를 비운 뒤 새로 놓는다(소스에서 없어진 파일이 설치본에 남지 않음).
- 롤백: `sudo soc-ctl rollback`이 보관한 직전 코드로 되돌린다. 설정·데이터는 그대로이며 DB는 배포 직전 백업으로 따로 복구한다.
- 라이선스: Apache-2.0(`LICENSE`, `NOTICE`). 릴리스 묶음에서 `evidence/`는 뺀다(`.gitattributes`).
- 문서: README(FAC Aegis·LAC 형식), `docs/DEVELOPMENT.md`, `docs/STEP06_REPORT.md`.
- 0.1.0에서 올릴 때: `sudo soc-ctl update <1.0.0 소스>`. 가상환경의 패키지 버전은 바뀌지 않는다(고정한 버전이 0.1.0 설치본과 같다).
  이 첫 update는 설치돼 있던 옛 `soc-ctl`이 실행하므로 직전 코드 보관본이 생기지 않고(되돌리려면 0.1.0 소스로 다시 update), 소스에서 없어진 옛 파일도 남는다. 같은 소스로 update를 한 번 더 하면 둘 다 정리된다.
- 알려진 제한: `update`는 코드를 비우고 새로 놓은 뒤 서비스를 재시작하므로 그 사이(수십 초) 콘솔이 오류를 낼 수 있다. 무결성 목록은 가상환경(`.venv`)의 패키지를 포함하지 않는다(패키지는 설치할 때 해시로 확인). root 권한을 가진 사람은 목록도 고칠 수 있다.

## 0.1.0 (2026-12-10 ~ 12-14)
- 공개(12-14): README를 FAC Aegis·LAC 형식으로 다시 씀, 화면 갤러리 10장(주소·호스트·계정을 문서용 값으로 바꿔 촬영, `scripts/capture/gallery.js`), `NOTICE` 추가. 자산·에이전트 화면과 실습 랩의 옛 Windows 문구 수정.
- 운영(12-11): `soc-ctl update`의 배포 직전 백업을 `…-deploy.tar.gz`로 구분하고 최근 5개만 남김(`HNSOC_DEPLOY_BACKUPS`). 직접 만든 백업은 지우지 않음.
- STEP 02(12-11) 화면 완성도: 버튼·폼 동작 점검 도구(`scripts/capture/actions.js`, `ops.js`), 진행 중 화면 자동 갱신, 키보드 단축키, 표 정렬·찾기, 탐색·실시간 행의 한 줄 문장, 영어 화면의 생성 문장 번역, 화면이 없는 기능은 메뉴에 "준비 중"으로 표시.
- 수정(12-11): 흔한 단어 검색 8~14초 → 0.7초, 자산별 로그 탐색 5~30초 → 0.4초(인덱스 `ev_agent_t`·`ev_rule_t`), 탐색·AI·연동 화면의 가로 넘침, 이름 없는 입력 12개, 사용자 아이디 입력의 잘못된 pattern, Markdown 보고서의 따옴표 엔티티, 비활성 담당자가 "없음"으로 보이던 문제, 사건 대응 탭의 실행 표가 칸보다 넓던 것, 대응 대상의 Python 표기, 영어 화면의 종료 상태 라벨.
- 화면 개선(12-11): 경보·사건 제목을 규칙 기반 한 줄 문장으로, 위험 점수를 구성 요소 5종으로 분해, 사건 권장 대응과 플레이북 연결, 개요의 "지금 처리할 일"·"수집 이상", 취약점 (CVE) 화면, 디자인 토큰(CSS 변수). 메뉴 "보안 대시보드" → "보안 개요". 사건 상세의 첫 탭이 "개요"로 바뀜(타임라인은 `?tab=timeline`).
- 수정(12-11): 데이터 소스 집계가 표 전체를 훑던 것(47만 건에서 2.5초 → 0.17초).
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
