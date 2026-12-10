# PROJECT_STATUS — HackNyang SOC STEP 01

**세션 재시작 시 이 파일을 먼저 읽는다.** 명세: `docs/HackNyang_SOC_Core_Product_Build_Spec_v1.3.md`

## 현재 위치
- 진행 중: **M0 → M1 대기(sudo)** / sudo 없이 가능한 M2 코드 선행 개발
- 차단: sudo NOPASSWD drop-in 미적용 상태(사용자가 터미널에서 실행 예정). `sudo -n true`로 재확인 후 M1 진행.

## 마일스톤
| M | 상태 | 비고 |
|---|---|---|
| M0 환경·저장소 | 완료 | `docs/ENVIRONMENT.md`, 사용자 확인 4건 |
| M1 Wazuh 4.14.11 Lab Edition | BLOCKED (sudo) | |
| M2 수직 슬라이스 | 진행 | |
| M3 SIEM Core | - | |
| M4 사건·상관분석 | - | |
| M5 SOAR | - | |
| M6 AI | - | Claude CLI 구독 토큰 방식 선택됨 |
| M7 Windows·일반 소스 | - | Windows VM 나중에 제공 |
| M8 P1 화면·교육·i18n | - | |
| M9 설치 검증·4GiB 측정·보고 | - | |

## 사용자 대기 항목
1. `/etc/sudoers.d/90-hnsoc-dev` 생성 (명령은 ENVIRONMENT.md)
2. Linux 에이전트 VM에서 `deploy/agents/install-linux-agent.sh` 실행 (M1 이후 안내)
3. `claude setup-token` → `/etc/hacknyang-soc/secrets.env` (M6에서 안내)
4. Windows VM (나중)
