# HackNyang SOC Nexus 사건 보고서 #1 — 반복 인증 실패 — 192.168.111.155

- 생성 시각: 2026-12-10 17:11:56 (Asia/Seoul) / HackNyang SOC Nexus (넥서스)
- 상태: closed (test) / 심각도: high / 위험 점수: 65
- 담당자: soc-verify / 출처: auth_bruteforce
- 관측 구간: 2026-12-10 17:10:16 ~ 2026-12-10 17:10:16
- 사건 생성: 2026-12-10 17:10:21 / 확인: 2026-12-10 17:11:46 / 종료: 2026-12-10 17:11:56
- 종료 사유: Scenario 01A 실습 — 시험 트래픽

> 이 보고서의 로그 내용은 마스킹 사본입니다. 원본 스냅샷은 SOC의 증거 저장소에 SHA-256과 함께 보존됩니다.

## 위험 점수 근거
- 최고 규칙 레벨: +40 — rule.level 최댓값 10 × 4
- 반복: +15 — 연결된 경보 8건 (5·log2, 상한 20)
- MITRE 전술: +10 — 관측된 전술: Credential Access, Lateral Movement

## 엔터티 (동시 발생, 인과 아님)
- host: dev-linux-01 (16건)
- ip: 192.168.111.155 (16건)
- rule: 5710 (14건)
- rule: 5712 (2건)
- user: hnsoc-lab-nouser (16건)

## 타임라인
- 2026-12-10 17:10:16 [관측] alert: [5710] sshd: Attempt to login using a non-existent user (E1)
- 2026-12-10 17:10:16 [관측] event: [5710] sshd: Attempt to login using a non-existent user (E11)
- 2026-12-10 17:10:16 [관측] alert: [5710] sshd: Attempt to login using a non-existent user (E2)
- 2026-12-10 17:10:16 [관측] alert: [5710] sshd: Attempt to login using a non-existent user (E3)
- 2026-12-10 17:10:16 [관측] alert: [5710] sshd: Attempt to login using a non-existent user (E4)
- 2026-12-10 17:10:16 [관측] alert: [5710] sshd: Attempt to login using a non-existent user (E5)
- 2026-12-10 17:10:16 [관측] alert: [5710] sshd: Attempt to login using a non-existent user (E6)
- 2026-12-10 17:10:16 [관측] alert: [5710] sshd: Attempt to login using a non-existent user (E7)
- 2026-12-10 17:10:16 [관측] alert: [5712] sshd: brute force trying to get access to the system. Non existent user. (E8)
- 2026-12-10 17:10:16 [관측] event: [5710] sshd: Attempt to login using a non-existent user (E9)
- 2026-12-10 17:10:16 [관측] event: [5710] sshd: Attempt to login using a non-existent user (E10)
- 2026-12-10 17:10:16 [관측] event: [5712] sshd: brute force trying to get access to the system. Non existent user. (E12)
- 2026-12-10 17:10:16 [관측] event: [5710] sshd: Attempt to login using a non-existent user (E13)
- 2026-12-10 17:10:16 [관측] event: [5710] sshd: Attempt to login using a non-existent user (E14)
- 2026-12-10 17:10:16 [관측] event: [5710] sshd: Attempt to login using a non-existent user (E15)
- 2026-12-10 17:10:16 [관측] event: [5710] sshd: Attempt to login using a non-existent user (E16)
- 2026-12-10 17:10:21 [기록] correlation: 사건 생성 (correlation)
- 2026-12-10 17:10:21 [의견] correlation: 상관 규칙 &#39;반복 인증 실패&#39; 충족: 같은 출발지 IP(없으면 자산+사용자)에서 10분 안에 인증 실패 경보 5건 이상 (관측 8건, 기준 5)
- 2026-12-10 17:10:21 [대응] automation: 플레이북 &#39;증거 보강 및 알림&#39; 실행 요청 (#1)
- 2026-12-10 17:10:21 [대응] automation: 자동 증거 보강 완료. 분석가 확인 필요 — 사건 #1 (반복 인증 실패 — 192.168.111.155)
- 2026-12-10 17:10:21 [대응] soar: 플레이북 실행 #1 종료: succeeded
- 2026-12-10 17:11:46 [기록] soc-verify: 담당자: 없음 → soc-verify
- 2026-12-10 17:11:46 [기록] soc-verify: new → investigating
- 2026-12-10 17:11:46 [의견] soc-verify: 같은 VM(192.168.111.155)에서 존재하지 않는 계정 hnsoc-lab-nouser로 8회 접속 시도. 실습용 시험 트래픽으로 판단.
- 2026-12-10 17:11:56 [기록] soc-verify: 담당자: soc-verify → soc-verify
- 2026-12-10 17:11:56 [의견] soc-verify: 같은 VM(192.168.111.155)에서 존재하지 않는 계정 hnsoc-lab-nouser로 8회 접속 시도. 실습용 시험 트래픽으로 판단.
- 2026-12-10 17:11:56 [기록] soc-verify: 종료: test — Scenario 01A 실습 — 시험 트래픽

## 증거 (16건)
| ID | 시각 | 유형 | 요약 | SHA-256 | 무결성 |
|---|---|---|---|---|---|
| E1 | 2026-12-10 17:10:16 | alert | [5710] sshd: Attempt to login using a non-existent user | `942b82e5a49d0a9e…` | 확인 |
| E11 | 2026-12-10 17:10:16 | event | [5710] sshd: Attempt to login using a non-existent user | `1cad1260763908d0…` | 확인 |
| E2 | 2026-12-10 17:10:16 | alert | [5710] sshd: Attempt to login using a non-existent user | `ea94f4d480b97f3e…` | 확인 |
| E3 | 2026-12-10 17:10:16 | alert | [5710] sshd: Attempt to login using a non-existent user | `820fc775ddc8ece4…` | 확인 |
| E4 | 2026-12-10 17:10:16 | alert | [5710] sshd: Attempt to login using a non-existent user | `88e7da9ffa22ffb1…` | 확인 |
| E5 | 2026-12-10 17:10:16 | alert | [5710] sshd: Attempt to login using a non-existent user | `66dfdff57223921f…` | 확인 |
| E6 | 2026-12-10 17:10:16 | alert | [5710] sshd: Attempt to login using a non-existent user | `1e54a6adcc6948f7…` | 확인 |
| E7 | 2026-12-10 17:10:16 | alert | [5710] sshd: Attempt to login using a non-existent user | `7c293c005f2f2775…` | 확인 |
| E8 | 2026-12-10 17:10:16 | alert | [5712] sshd: brute force trying to get access to the system. Non existent user. | `344cd30fdfd95d74…` | 확인 |
| E9 | 2026-12-10 17:10:16 | event | [5710] sshd: Attempt to login using a non-existent user | `104e27e7f7b73d86…` | 확인 |
| E10 | 2026-12-10 17:10:16 | event | [5710] sshd: Attempt to login using a non-existent user | `1c3a4c1d1de16dd6…` | 확인 |
| E12 | 2026-12-10 17:10:16 | event | [5712] sshd: brute force trying to get access to the system. Non existent user. | `344cd30fdfd95d74…` | 확인 |
| E13 | 2026-12-10 17:10:16 | event | [5710] sshd: Attempt to login using a non-existent user | `788e8d73a2c7ac9b…` | 확인 |
| E14 | 2026-12-10 17:10:16 | event | [5710] sshd: Attempt to login using a non-existent user | `7a11e3365198035e…` | 확인 |
| E15 | 2026-12-10 17:10:16 | event | [5710] sshd: Attempt to login using a non-existent user | `95a5e09cfdbd0f8a…` | 확인 |
| E16 | 2026-12-10 17:10:16 | event | [5710] sshd: Attempt to login using a non-existent user | `ffe52435153612dd…` | 확인 |

## IOC
- user: `hnsoc-lab-nouser` 01A 실습 계정명


## 대응 실행
- #1 pb-enrich-notify 대상 {} → **succeeded** (요청 automation, 승인 -, 2026-12-10 17:10:21 ~ 2026-12-10 17:10:21)
