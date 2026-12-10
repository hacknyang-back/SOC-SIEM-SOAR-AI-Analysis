# PROJECT_STATUS — HackNyang SOC Nexus STEP 01

**세션 재시작 시 이 파일을 먼저 읽는다.** 명세: `docs/HackNyang_SOC_Core_Product_Build_Spec_v1.3.md`

## 현재 위치 (2026-12-10)
- **M1 BLOCKED**: `sudo -n true` 실패(`/etc/sudoers.d/90-hnsoc-dev` 없음). Wazuh 설치부터의 실연동 검증 전체가 여기에 걸려 있다.
- sudo 없이 가능한 일은 끝냈다: 애플리케이션 전 계층, 38개 화면(한국어·영어), 자동 테스트 37건, 설치·운영·측정 스크립트, 합성 벤치(10만·100만 건), 문서 전체(`docs/TEST_REPORT.md`에 D1~D13 현황).
- Wazuh 4.14.11 패키지를 내려받아 읽는 것으로 가정 다수를 미리 확인했다(설치 아님, `docs/DECISIONS.md` 15번).
- 다음 순서(sudo 확보 즉시): Wazuh 4.14.11-1 설치 → `deploy/wazuh/apply-lab-config.sh` → `scripts/install.sh --no-start` → `deploy/wazuh/setup-api.sh` → `soc-ctl start` → `scripts/verify_slice.sh` → 증거 수집.
- 실제 Wazuh에서 확인할 미확정 사항: 회전 파일 형태(하드링크·날짜 파일·gz), archives 항목의 id, **없는 규칙 번호(100900)를 참조하는 active-response를 analysisd가 받아들이는지와 ar.conf에 `firewall-drop180`이 생기는지**(DECISIONS 16), `setup-api.sh`의 RBAC 자체 확인 통과 여부, Indexer를 끈 뒤 남는 경고.

## 마일스톤
| M | 상태 | 비고 |
|---|---|---|
| M0 환경·저장소 | 완료 | `docs/ENVIRONMENT.md` |
| M1 Wazuh 4.14.11 Lab Edition | BLOCKED (sudo) | 스크립트 준비됨, 미실행 |
| M2 수직 슬라이스 | 코드 완료 / 실증 대기 | `scripts/verify_slice.sh` |
| M3 SIEM Core | 코드 완료 / 실증 대기 | 벤치 10만·100만 건 완료(`evidence/M08`) |
| M4 사건·상관분석 | 코드 완료 / 실증 대기 | Fixture 테스트 통과 |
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
1. `/etc/sudoers.d/90-hnsoc-dev` 생성 (명령은 ENVIRONMENT.md)
2. Linux 에이전트 VM에서 `deploy/agents/install-linux-agent.sh` 실행 (M1 이후 안내)
3. `claude setup-token` → `/etc/hacknyang-soc/secrets.env` (M6에서 안내)
4. Windows VM (나중)
