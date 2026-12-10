# PROJECT_STATUS — HackNyang SOC Nexus STEP 01

**세션 재시작 시 이 파일을 먼저 읽는다.** 명세: `docs/HackNyang_SOC_Core_Product_Build_Spec_v1.3.md`

## 현재 위치 (2026-12-10 저녁)
- **실제 Wazuh Manager 4.14.11-1이 이 VM에 설치·고정되어 동작 중**이고, 제품은 `/opt/hacknyang-soc`에 서비스(`hnsoc-ingest`, `hnsoc-web`)로 설치되어 https://192.168.111.155:8443 에서 응답한다.
- 실증 끝: API 보안·RBAC(M1), logger→이벤트·경보(M2), 원본 줄 수=DB 건수, 부하 중 kill -9 두 번에 유실 0·중복 0(D3), Scenario 01A(실제 sshd 실패→5712→사건→플레이북→종료→보고서).
- 검증 전용 콘솔 계정 `soc-verify`(비밀번호 `/etc/hacknyang-soc/verify-account.pass`, root 전용). **최종 보고 전에 삭제**한다. 초기 관리자 `admin`의 비밀번호는 `/var/lib/hacknyang-soc/initial-admin-password`.
- 코드를 고치면 `sudo soc-ctl update $PWD`로 배포한다(백업 → 코드 복사 → 재시작).
- 남은 것: db2(192.168.111.30) 에이전트 연결(사용자가 직접 설치) → D4 에이전트 중지 실험, Scenario 01B·02 / AI 실분석(사용자 토큰) / 4 GiB S1~S4·1시간 / 백업·복구·재설치 / 자정 회전 대조 / 최종 보고서.

## 마일스톤
| M | 상태 | 비고 |
|---|---|---|
| M0 환경·저장소 | 완료 | `docs/ENVIRONMENT.md` |
| M1 Wazuh 4.14.11 Lab Edition | VERIFIED | `evidence/M01` |
| M2 수직 슬라이스 | VERIFIED | `evidence/M02` (자정 회전 대조만 남음) |
| M3 SIEM Core | 코드 완료 / 실증 대기 | 벤치 10만·100만 건 완료(`evidence/M08`) |
| M4 사건·상관분석 | 01A VERIFIED | `evidence/scenario01` |
| M5 SOAR | 코드 완료 / 실증 대기 | 01B는 Linux 에이전트 필요 |
| M6 AI | 코드 완료 / 실증 대기 | 서비스 계정용 토큰 필요 |
| M7 Windows·일반 소스 | 스크립트만 | Windows VM 나중에 제공 |
| M8 P1 화면·교육·i18n | 화면·영어 사전 완료 / 실데이터 확인 대기 | |
| M9 설치 검증·4GiB 측정·보고 | 대기 | |

## 개발 메모
- 개발 서버: `HNSOC_CONFIG=$PWD/var/dev.yaml .venv/bin/python -m soc.web` (https://127.0.0.1:8443, 개발 계정은 var/ DB에만 존재).
- `pkill -f soc.web`은 자기 셸까지 죽인다 → `pkill -f "python -m [s]oc\.w[e]b"`를 별도 호출로.
- 화면 캡처: 스크래치패드의 playwright-core + chromium-headless-shell(`~/.cache/ms-playwright`). 제품 의존성 아님.
- 커밋 메시지 끝: `Co-Authored-By: Claude Fable 5.2 <noreply@anthropic.com>`

## 사용자 대기 항목
1. (완료) sudo — 끝나면 `sudo rm /etc/sudoers.d/90-hnsoc-dev`
2. db2(192.168.111.30)에서 `deploy/agents/install-linux-agent.sh 192.168.111.155 <등록 비밀번호>` 실행 (안내함, 대기 중)
3. `claude setup-token` → `/etc/hacknyang-soc/secrets.env` (M6에서 안내)
4. Windows VM (나중)
