# 화면 개선 전후 — "로그를 사람 말로 번역한다" (2026-12-11)

설치된 콘솔(https://192.168.111.155:8443)을 헤드리스 Chromium 1366×768로 캡처했다. 화면의 값은 모두 그 시점의 실제 데이터다
(Wazuh Manager 4.14.11, 에이전트 2대 중 db-02는 D4 실험으로 정지 상태). 가로 넘침 0, 콘솔 오류 0.

참고 화면(`docs/reference/1.pdf`)에서는 배치와 표현 방식만 가져왔다. 그 제품의 이름, ClickHouse, Aegis 의존 메뉴, 예시 수치는 쓰지 않았다.

## 1. 개요 — "지금 처리할 일"과 "수집 이상"

| 전 | 후 |
|---|---|
| ![](../evidence/ui/before/dashboard.png) | ![](../evidence/ui/after/dashboard.png) |

- 수집 이상: 끊긴 에이전트(마지막 연결 시각), 로그가 0건인 연결된 에이전트, 계속 들어오다 최근 1시간 끊긴 소스, 반입 지연(p95 10초 초과), 반입기·Manager 정지.
- 지금 처리할 일: 승인을 기다리는 대응, 담당자 없는 사건, 조사 중인 치명 사건. 숫자를 누르면 같은 조건의 목록으로 간다.
- 다크: `evidence/ui/after/dashboard_dark.png`

## 2. 경보 — 규칙 번호 대신 무슨 일인지 한 줄

| 전 (묶음 보기) | 후 |
|---|---|
| ![](../evidence/ui/before/alerts_status_all_range_24h.png) | ![](../evidence/ui/after/alerts_status_all_range_24h.png) |

| 전 (상세) | 후 — 원본은 "원본 로그 보기" 뒤에 |
|---|---|
| ![](../evidence/ui/before/alerts_status_all_range_24h_view_list_act.png) | ![](../evidence/ui/after/alerts_status_all_range_24h_view_list_act.png) |

- 문장은 `soc/humanize.py`의 규칙별 틀로 만든다(AI 없음). 틀이 없는 규칙은 Wazuh 규칙 설명 원문을 그대로 보여 준다.
- 규칙 번호와 원문 설명은 둘째 줄에 고정폭으로 남겼다.

## 3. 사건 — 위험 점수 구성과 권장 대응

| 전 (목록) | 후 |
|---|---|
| ![](../evidence/ui/before/incidents_status_all_test_1.png) | ![](../evidence/ui/after/incidents_status_all_test_1.png) |

| 전 (상세) | 후 (개요 탭) |
|---|---|
| ![](../evidence/ui/before/incidents_3.png) | ![](../evidence/ui/after/incidents_3.png) |

- 위험 점수는 룰 심각도·공격 단계·위협 정보·자산 중요도·취약점 다섯 요소의 가점으로 나눠 보여 준다. 합은 저장된 점수와 같다. 0점인 요소는 "해당 사실 없음"을 적는다.
- 권장 대응은 사건 유형별 번호 목록이다. 플레이북 단추를 누르면 대응 탭이 플레이북·대상이 채워진 채로 열린다(실행은 요청 → 승인 그대로): `evidence/ui/after/incidents_3_tab_response_playbook_pb_block_ip_agent_id_001_src_ip_192_168_111_156.png`
- 다크: `evidence/ui/after/incidents_3_dark.png`

## 4. CVE — 우리 경보·자산에서 나온 것만

![](../evidence/ui/after/cve.png)

- 새 화면이라 "전"이 없다. 실데이터의 CVE 4건은 모두 보안 설정 점검(SCA) 항목이 인용한 것이다.
- CVSS·KEV·EPSS는 외부 피드가 없어 표시하지 않는다(화면에 그렇게 적었다).

## 5. 디자인 토큰

`web/static/app.css` 맨 위에 색(중립 + 강조색 청록 하나 + 위험도 5단계), 간격, 모서리, 글자 크기를 CSS 변수로 정의했고 모든 화면이 이 값만 쓴다.
손대지 않은 화면도 같은 토큰을 따른다: `evidence/ui/after/health.png`, `agents.png`, `sources.png`, `playbooks.png`, `explorer.png`.
