# ENVIRONMENT — 실제 환경 사실 (2026-12-10 수집)

| 항목 | 값 |
|---|---|
| 호스트 | `dev-linux-01` (VMware, Golden Image `ubuntu2204-dev-golden` 복제본, **Desktop/graphical.target**) |
| OS / 커널 | Ubuntu 22.04.5 LTS / 6.8.0-149-generic |
| vCPU / RAM | 2 / 3.8 GiB(4 GiB VM) |
| swap | `/swapfile` 3.8 GiB, swappiness 60 (변경하지 않음) |
| 디스크 | `/` 39 GiB 중 19 GiB 여유 (명세 권장 50~80 GiB보다 작음 → 보존 정책·100만 건 벤치에서 고려) |
| Python / SQLite | 3.10.12 / 3.37.2, FTS5 OK, trigram 토크나이저 OK |
| 네트워크 | `ens32` 192.168.111.155/24, gw 192.168.111.2 (실습망 192.168.111.0/24) |
| 리스닝(설치 전) | 22/tcp(sshd), 631(cups, lo), 53(resolved, lo). 1514/1515/55000/8443 충돌 없음 |
| ufw | 설치 전에는 꺼져 있었다(서비스 유닛만 active). 2026-12-14에 켬: 들어오는 것은 기본 거부, 22·8443·1514·1515는 실습망, 514는 db2만 |
| 시간대 | Asia/Seoul, NTP 동기화됨. 저장 UTC / 표시 Asia/Seoul |
| Wazuh | 미설치. 공식 apt 저장소 최신 4.14 패치 = **4.14.11-1** (`packages.wazuh.com/4.x/apt` Packages 인덱스로 확인) |
| sudo | 비밀번호 필요 → 사용자가 개발 기간 임시 NOPASSWD drop-in(`/etc/sudoers.d/90-hnsoc-dev`) 제공하기로 함. 개발 종료 시 제거 |
| AI | Claude Code CLI 2.1.341 (claude.ai Max 구독 로그인), Codex CLI 0.174.0(미로그인), API 키 환경변수 없음 |
| 개발 도구 | git, Node 22(런타임 의존 아님), pip 22. Docker/LXD 없음 |
| 공통 플러그인 | ponytail, ui-ux-pro-max, frontend-design, playwright, security-guidance, pr-review-toolkit, RTK(출력 축약) |

## 사용자 확인 결과 (§0.3)
- sudo: 임시 NOPASSWD (사용자가 터미널에서 직접 설정)
- Linux 에이전트 노드: **있음** — 사용자가 `deploy/agents/install-linux-agent.sh`를 직접 실행
- Windows VM: 2026-12-14 제공(winuser, 에이전트 002) → Scenario 03 확인 끝(`docs/STEP03_REPORT.md`)
- AI Provider: Claude CLI 구독 토큰(`claude setup-token`) → `secrets.env`에 사용자가 직접 저장

## 개발 RAM 주의
개발 중에는 Desktop(gnome-shell ~280 MiB), Firefox(~480 MiB+), Claude Code(~240 MiB), Playwright MCP가 같은 VM에서 실행된다. 운영 측정(§6.5)은 이들을 제외하고 `hnsoc-measure`로 수행하며, 개발 도구 실행 여부를 측정 결과에 명시한다.

## 참조 문서 (설치 시점에 실제 사용한 URL·버전은 아래에 추가)
