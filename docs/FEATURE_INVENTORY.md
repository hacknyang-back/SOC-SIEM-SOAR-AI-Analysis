# 기능 목록과 검증 상태 — HackNyang SOC Nexus

이 문서는 화면 **검증 상태**(`/trust`)가 그대로 읽어 표시한다. 표의 세 번째 칸은 상태 라벨로 시작한다.

- **VERIFIED**: 실제 Wazuh 엔진과 실제 데이터로 확인했고 `evidence/`에 증거가 있다.
- **IMPLEMENTED**: 코드와 자동 테스트(Fixture)만 있다. 실제 엔진으로는 아직 확인하지 않았다.
- **PARTIAL** 일부만 동작 · **BLOCKED** 외부 조건 때문에 진행 불가 · **NOT TESTED** 만들었지만 실행해 보지 못함 · **PLANNED** 이번 단계 범위 밖 · **NOT CONNECTED** 연결 대상이 제공되지 않음

현재 기준일: 2026-12-10. Wazuh Manager 설치(M1)가 sudo 대기로 시작되지 않아, Wazuh에 의존하는 기능은 모두 IMPLEMENTED 이하다.
아래 "자동 테스트"는 `tests/`(39건), "화면 확인"은 개발용 Fixture 데이터로 브라우저에서 렌더링·동작을 본 것을 뜻하며 실연동 증거가 아니다.

## 기반 (엔진·수집·저장)
| 기능 | 우선 | 상태 | 근거·비고 |
|---|---|---|---|
| Wazuh Manager 4.14.x Lab Edition 설치·설정 | P0 | BLOCKED sudo 권한 대기 | 스크립트: `deploy/wazuh/apply-lab-config.sh` (미실행) |
| Wazuh API 보안(비밀번호 변경·RBAC 계정·127.0.0.1·인증서 고정) | P0 | NOT TESTED | `deploy/wazuh/setup-api.sh` 작성, 실제 API로 미실행. 패키지의 API 명세·RBAC 코드와는 대조함 |
| 반입기: alerts/archives tail, 체크포인트, 재시작 복구 | P0 | IMPLEMENTED | 자동 테스트 8건(부분 줄·재시작·손상 줄·회전·gz·개행 없는 꼬리). 실제 Wazuh 파일로는 미확인 |
| 저장: SQLite events.db / soc.db 분리, FTS5 | P0 | IMPLEMENTED | 합성 10만 건 벤치 `evidence/M08/bench-100k-*.json` (검색 p95 최악 94 ms) |
| 보존 정책(이벤트 7일·경보 30일, 화면에서 변경) | P0 | IMPLEMENTED | 자동 테스트(FTS 동기 포함) |
| 설치 스크립트·systemd 유닛·soc-ctl | P0 | NOT TESTED | `scripts/install.sh`, `scripts/soc-ctl` 작성, 미실행 |
| 백업·복구 | P0 | PARTIAL | 화면 백업(SQLite 온라인 백업)은 자동 테스트. `soc-ctl backup/restore`는 미실행 |
| 4 GiB 자원 측정(S1~S4, 1시간 연속) | P0 | BLOCKED Wazuh 설치 후 | 측정기 `scripts/measure`, 부하 생성기 `scripts/loadgen.py` 준비 |

## 관제
| 기능 | 우선 | 상태 | 근거·비고 |
|---|---|---|---|
| 보안 대시보드(KPI → drill-down) | P0 | IMPLEMENTED | 자동 테스트(전 화면 렌더링), 화면 확인 |
| 자산·에이전트(연결 상태, 마지막 수집, 인벤토리·FIM·SCA) | P0 | IMPLEMENTED | Server API 미연결 상태의 오류 표시만 확인 |
| 실시간 이벤트(주기 조회·필터·일시정지·지연 표시) | P1 | IMPLEMENTED | 화면 확인 |
| SOC 지표(MTTD·MTTA·MTTR, 분석가별) | P1 | IMPLEMENTED | 화면 확인 |
| 엔진 상태(데몬, 반입 지연·오류, RAM/swap/디스크, Indexer 의존 기능 구분) | P0 | IMPLEMENTED | Manager 없음 → "down"으로 정직하게 표시됨을 확인 |

## 탐지·검색
| 기능 | 우선 | 상태 | 근거·비고 |
|---|---|---|---|
| 로그 탐색(필터·FTS·집계·키셋 페이지·원본 JSON·경보/이벤트 구분) | P0 | IMPLEMENTED | 자동 테스트, 화면 확인, 벤치(100만 건에서 화면 전체 p95 1.9초). 상위 값은 최근 일치 2만 건 표본 |
| 데이터 소스(자산×location 상태·유입량·조용함/수집 장애) | P0 | IMPLEMENTED | 화면 확인 |
| Syslog·JSON 로그 수집 경로(Wazuh 설정) | P0 | NOT TESTED | 안내서 `docs/DATA_SOURCES.md` |
| 탐지 규칙 조회·탐지 이력 | P0 | IMPLEMENTED | 규칙 목록은 Server API 필요 → 미확인 |
| 규칙 로그 테스트(wazuh-logtest, API 경유) | P1 | NOT TESTED | 실제 엔진 필요 |
| 사용자 규칙(100000~120000) 배포 절차 | P1 | NOT TESTED | `deploy/wazuh/hacknyang_rules.xml` |
| 상관분석 4종(반복 인증 실패, 실패 뒤 성공, 고위험 단일, 한 자산 다중 신호) | P0 | IMPLEMENTED | 자동 테스트(사건 생성·증거·근거 기록), 화면 확인 |
| 위험 점수(근거 항목의 합) | P1 | IMPLEMENTED | 자동 테스트 |
| 위협 헌팅(저장된 검색, Pivot, 사건 승격) | P1 | IMPLEMENTED | 화면 확인 |
| 경보 튜닝·억제(사유·승인자·만료, 억제된 경보 보존) | P0 | IMPLEMENTED | 화면 확인, 권한 테스트 |
| MITRE ATT&CK(관측된 매핑만) | P1 | IMPLEMENTED | 화면 확인 |
| Sigma 규칙 변환 | P2 | PLANNED | 변환·검증하지 않았으므로 실행 가능하다고 표시하지 않음 |
| 취약점 탐지 | P2 | PLANNED | Indexer 필요(Extended Edition 범위) |

## 조사
| 기능 | 우선 | 상태 | 근거·비고 |
|---|---|---|---|
| 경보 센터(상태·담당자·묶음·사건 연결) | P0 | IMPLEMENTED | 자동 테스트, 화면 확인 |
| 사건 센터(생성·분류·담당·메모·종료 사유·재개) | P0 | IMPLEMENTED | 자동 테스트(종료 시 분류 필수) |
| 타임라인(관측 사실 vs 분석 의견) | P0 | IMPLEMENTED | 화면 확인 |
| 증거 스냅샷·SHA-256·내보내기 | P0 | IMPLEMENTED | 화면 확인(해시 일치 표시) |
| IOC | P1 | IMPLEMENTED | 화면 확인 |
| 엔터티 관계(동시 발생 ≠ 인과) | P1 | IMPLEMENTED | 화면 확인 |
| 워치리스트(오프라인 CSV 가져오기, 위험 점수 반영) | P1 | IMPLEMENTED | 화면 확인 |
| 외부 위협 인텔리전스 피드 자동 연동 | P2 | PLANNED | |
| 사건 보고서(HTML·Markdown, 마스킹) | P0 | IMPLEMENTED | 자동 테스트(이스케이프), 화면 확인 |

## AI 분석
| 기능 | 우선 | 상태 | 근거·비고 |
|---|---|---|---|
| AI Provider 설정·연결 테스트·사용량 | P0 | IMPLEMENTED | 화면 확인 |
| Provider: Claude Code CLI(구독 토큰, 도구 없음) | P0 | PARTIAL | 개발 계정으로 실제 호출 1회 확인(구조화 응답, 약 3초·150 MiB). 서비스 계정(hnsoc)+토큰으로는 미확인 |
| Provider: Anthropic API | P1 | NOT TESTED | API 키 미제공 |
| Provider: OpenAI 호환(외부 Ollama 등) | P2 | NOT TESTED | 허용 호스트 목록 필요 |
| 사건 분석(마스킹 → 신뢰할 수 없는 데이터 블록 → 구조화 응답 → 근거 ID 검증) | P0 | IMPLEMENTED | 자동 테스트(마스킹·구분 태그), 실제 사건 분석은 M6 |
| AI Monitoring(조건부 자동 분석 예약, 대응 없음) | P1 | IMPLEMENTED | |
| 분석 평가(채택·수정·거부, 사람 vs AI) | P1 | IMPLEMENTED | 화면 확인 |

## 대응 (SOAR)
| 기능 | 우선 | 상태 | 근거·비고 |
|---|---|---|---|
| 플레이북 정의(YAML)·검증·흐름 시각화 | P0 | IMPLEMENTED | 자동 테스트, 화면 확인 |
| 실행 상태 머신·단계 이력·취소·재시작 시 interrupted | P0 | IMPLEMENTED | 자동 테스트 8건(스텁 Wazuh): 승인 전 미실행, 관측 없으면 실패, 변조 거부 |
| 승인(responder 권한, 내용 해시 일치) | P0 | IMPLEMENTED | 자동 테스트(권한 없음 403, 해시 불일치 거부) |
| 보호 대상(Manager 000·관리 경로) 서버 측 차단 | P0 | IMPLEMENTED | 자동 테스트 |
| Wazuh Active Response 차단·자동 해제·독립 검증(규칙 651/652) | P0 | BLOCKED Wazuh·Linux 에이전트 필요 | Scenario 01B |
| 드래그 편집기 | P1 | PLANNED | YAML 편집 + 검증 저장으로 대체 |
| 외부 Connector 등록·연결 테스트(SSRF 허용 목록) | P0 | IMPLEMENTED | 연결 대상 없음 |
| FAC Aegis 연동(수집·정책 대응) | P1 | NOT CONNECTED | 연결 정보 미제공. 실제 API 검증 전에는 대응을 켜지 않음 |

## 학습·시스템
| 기능 | 우선 | 상태 | 근거·비고 |
|---|---|---|---|
| 로그인·세션·CSRF·역할(viewer/analyst/admin+responder) | P0 | IMPLEMENTED | 자동 테스트(D7: viewer는 변경 불가, 거부 감사 기록) |
| 마스킹(화면·보고서·AI 전송 기본, 원본 보기는 감사) | P0 | IMPLEMENTED | 자동 테스트 |
| 감사 로그(사람·AI·자동화·시스템 구분) | P0 | IMPLEMENTED | 화면 확인 |
| 학습 센터 | P1 | IMPLEMENTED | 화면 확인 |
| 실습 랩 Scenario 01A | P0 | BLOCKED Wazuh 설치 후 | 안내·전제 확인·진행 체크는 구현 |
| 실습 랩 Scenario 01B | P0 | BLOCKED Wazuh·Linux 에이전트 필요 | |
| 실습 랩 Scenario 02 | P1 | BLOCKED Wazuh 설치 후 | |
| 실습 랩 Scenario 03 (Windows 4625/4720/4732) | P0 | NOT TESTED | Windows VM 미제공. 설치 스크립트만 준비 |
| 한국어/영어 전환 | P1 | IMPLEMENTED | 화면 문자열 827개 영어 사전(자동 테스트로 누락 검사). 서버 알림 문구 일부는 한국어 |
| 라이트/다크 테마 | P1 | IMPLEMENTED | 화면 확인 |
