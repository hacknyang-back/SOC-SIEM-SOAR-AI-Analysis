# REFERENCE_ARCHITECTURE — 참고 제품 조사와 HackNyang SOC 설계 결정

명세 §3에 따라 참고 제품 6종의 운영 흐름·기능 구조·UI/UX를 공식 문서 기준으로 요약하고, HackNyang SOC에 반영할 설계 결정만 정리한다.

**조사 방법과 한계 (접속일 2026-12-10)**

- 각 제품의 공식 문서 페이지를 직접 읽었다. 읽은 페이지는 제품별 "출처"에 적었다.
- 문서의 **본문 텍스트만** 확인했다. 스크린샷 이미지와 공개 데모 화면은 열어 보지 않았다. 따라서 "UI/UX 관찰"은 문서가 글로 설명한 범위에 한정되며, 색상·배치 중 문서에 없는 내용은 적지 않았다.
- 확인하지 못한 항목은 각 절에 "미확인"으로 표시했다. 추측으로 채우지 않았다.
- 설계 결정에는 ID(예: `SP-1`)를 붙였고, 문서 끝의 요약 표와 일치한다. 결정 안의 임계값·구간 수치는 참고 제품의 값이 아니라 HackNyang SOC가 정한 기본값이며 설정으로 바꿀 수 있다.
- 상용 소프트웨어는 설치하지 않았고, 브랜드·로고·비공개 자료는 사용하지 않았다.

---

## 1. Splunk Enterprise Security

조사 버전: ES 8.x 문서(8.1, 8.2, 8.5 페이지). 8.x는 `finding` / `intermediate finding` / `investigation` 용어를 쓴다.

### 운영 흐름
1. Detection이 원시 이벤트에서 finding을 만든다. 위험 기반 탐지는 intermediate finding을 `risk` 인덱스에 기록한다.
2. 두 번째 탐지가 엔터티별로 intermediate finding을 기간 단위로 집계하고, 임계값을 넘으면 finding을 만든다.
3. 분석가는 Mission Control의 analyst queue에서 최근 24시간 항목을 검토하고, finding을 열어 자신에게 할당하고 상태를 바꾼다.
4. "Start investigation"으로 investigation을 시작해 이벤트·메모·파일을 모으고, response plan(단계와 작업)을 붙이고, 액션·플레이북을 실행한다.
5. disposition(True positive / Benign positive / False positive / Undetermined)을 정하고 닫는다.

### 기능 아키텍처
- 위험 점수: 문서 정의는 "시간에 따른 엔터티의 상대적 위험을 보여 주는 단일 지표".
- 집계 위험 점수: intermediate findings timeline 문서의 정의는 "기여한 각 intermediate finding에 연결된 점수의 합".
- 점수는 기여 이벤트가 기간 창을 벗어나면 내려간다. 수동 조정(음수 ad-hoc 항목)도 같은 기간 창을 따른다.
- 엔터티 위험 점수(ERS)는 최근 7일 위험 이벤트가 있는 엔터티에 표시된다.
- 미확인: finding 생성 임계값의 구체적 숫자(8.5 페이지에 숫자 없음), risk factor(배수)의 상세, SPL 검색 화면 자체(analyst queue의 SPL 필터만 확인), "Incident Review" 명칭(읽은 8.x 페이지에는 없음).

### UI/UX 관찰
- analyst queue 위에 원형 차트 4개(Urgency, Status, Owner, Domain)와 타임라인을 토글로 표시한다.
- Status 값: New, In progress, Pending, Resolved, Closed. Urgency 값: Critical, High, Medium, Low, Informational, Unknown.
- finding 이름을 선택하면 측면 패널이 열린다(패널 내부 구성은 미확인).
- intermediate findings timeline: 위쪽은 x축 시간·y축 위험 점수 도표, 아래쪽은 표. 도표의 점을 선택하면 표의 해당 행이 강조된다. 툴팁에 점수·탐지·설명·시각·MITRE tactic/technique가 나온다.
- 표 행을 펼치면 엔터티, 탐지, 위험 점수, 설명, annotation, threat object가 보인다.
- ERS 색상 구간(8.5 문서): 0-25 노랑, 25-50 주황, 50-75 연한 빨강, 75 초과 진한 빨강.

### HackNyang SOC 설계 결정
- **SP-1 (Risk Analysis)** 엔터티(호스트·사용자·IP) 위험 점수는 근거 항목(`risk_evidence` 행)의 단순 합이다. 항목 유형은 규칙 레벨, 반복, 자산 중요도, MITRE 단계이며 모두 가산 행으로 저장한다. 화면의 총점은 표시된 행의 합과 항상 같아야 하고, 이를 자동 테스트로 검증한다.
- **SP-2 (Risk Analysis)** 점수 화면은 위에 시간-점수 도표, 아래에 근거 표를 둔다. 각 행은 원본 경보(Alert Center)와 원본 이벤트(Log Explorer)로 연결된다.
- **SP-3 (Risk Analysis, Watchlist)** 점수는 기간 창(기본 24시간, 7일 선택)으로 계산하고 숨은 감쇠 함수를 쓰지 않는다. 수동 조정은 작성자·사유가 있는 부호 있는 근거 행으로 남긴다. 자산 중요도는 Watchlist에서 가져와 별도 행으로 더한다.
- **SP-4 (Alert Center, SOC Metrics)** 경보의 상태와 판정(disposition)을 별도 필드로 둔다. 종료 시 판정은 필수다. 목록 위 요약(심각도·상태·담당자)은 클릭하면 필터가 된다. 상태 변경 시각은 MTTA/MTTR 계산에 쓴다.
- **SP-5 (Correlation Center)** 엔터티 점수 합이 임계값을 넘으면 사건 후보를 만든다. 후보에는 기여한 근거 행 목록을 붙인다.

### 출처 (접속일 2026-12-10)
- https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.5/risk-based-alerting/risk-scoring-in-splunk-enterprise-security
- https://help.splunk.com/en/splunk-enterprise-security-8/user-guide/8.5/mission-control/overview-of-mission-control-in-splunk-enterprise-security
- https://help.splunk.com/en/splunk-enterprise-security-8/user-guide/8.2/mission-control/analyze-risk-with-risk-based-alerting-in-splunk-enterprise-security
- https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.1/risk-based-alerting/access-the-intermediate-findings-timeline-to-review-findings-in-splunk-enterprise-security

---

## 2. Microsoft Sentinel

문서 공지: 2027-03-31 이후 Azure portal 지원이 끝나고 Defender portal에서만 제공된다. 아래는 두 포털 문서가 공통으로 설명하는 개념 위주다.

### 운영 흐름
1. Data connector로 수집한 데이터를 테이블에 저장하고, analytics rule이 주기적으로 조회해 alert를 만든다.
2. alert는 incident로 묶인다. incident는 alert의 엔터티·심각도·MITRE 정보를 물려받는다.
3. 분석가는 incident 큐에서 사건을 열고, 개요 → 엔터티 → 로그 순으로 내려가며 조사한다.
4. automation rule이 생성·갱신 시점에 담당자 지정·태그·작업 추가·playbook 실행을 처리한다.
5. 종료 시 종료 사유와 코멘트를 남긴다.

### 기능 아키텍처
- Incident: 문서 표현으로 "case file". alert, entity, comment, bookmark를 담는 컨테이너다. alert는 "단일 증거"로 구분한다.
- Entity: alert 안의 데이터 요소를 유형(Account, Host, IP, URL, File, Process 등)으로 분류한 것. 자산(계정·호스트)과 증거(IP·파일·프로세스·URL) 두 범주로 나뉜다.
- 식별자: 엔터티를 모호함 없이 식별하면 strong identifier, 조건부로만 식별하면 weak identifier. 같은 엔터티로 인식되면 하나로 병합한다. weak identifier 하나만 있으면 병합되지 않고 별개로 남는다.
- Automation rule = trigger(incident 생성 / incident 갱신 / alert 생성) + conditions + actions. 액션: 작업 추가, 상태 변경, 심각도 변경, 담당자 지정, 태그 추가, playbook 실행.
- 규칙은 order 번호 순으로, 규칙 안의 액션은 나열 순으로 순차 실행된다(병렬 없음). 뒤 규칙은 앞 규칙이 바꾼 상태를 기준으로 조건을 평가한다. 만료일을 둘 수 있다.
- Playbook은 Azure Logic Apps 워크플로이며 자동 또는 수동으로 실행한다.
- 커넥터 상태: `SentinelHealth` 테이블에 "Data fetch status change"(안정 상태면 1시간에 한 번, 상태가 바뀌면 즉시)와 "Failure summary"(시간당 집계)를 기록한다. 일시적일 수 있는 오류는 60분 넘게 이어질 때만 기록한다.

### UI/UX 관찰
- Data & connectors Overview 탭(preview): 커넥터 수(설치·연결·오류), 수집량과 추이, "주의가 필요한 커넥터"(오류 유형, 실패 횟수, 마지막 성공 수집), 테이블별 수집량 변동과 지연.
- 상태 모니터링 workbook: Overview(수집량, EPS, 마지막 로그 수신 시각), 수집 이상, 에이전트 정보(heartbeat 상태) 탭.
- Incident 상세: 왼쪽 패널이 탭과 무관하게 항상 보이고, 접힌 상태에서도 담당자·상태·심각도를 바꿀 수 있다.
- Overview 탭 위젯: Incident timeline, Similar incidents(최대 20건, 유사 사유 열), Entities, Top insights.
- Entities 탭: 목록에서 행을 고르면 오른쪽 측면 패널에 Info / Timeline / Insights 카드가 열린다. 엔터티 Timeline에는 이 사건 밖의 경보도 나오며, 구분 표시(회색 아이콘, 점선 심각도 띠)와 "+" 버튼으로 사건에 추가한다.
- 사건 화면을 떠나지 않고 Logs 패널을 열어 조회할 수 있고, 대부분의 insight에 원본 쿼리를 여는 링크가 있다.
- Activity log가 자동화 규칙의 조치와 코멘트를 함께 보여 준다.
- 미확인: 커넥터 목록 행의 상태 표기 문구, 심각도 값 목록(스크린샷에만 있고 읽은 본문에 없음).

### HackNyang SOC 설계 결정
- **MS-1 (Data Sources)** 소스별 행에 상태(정상·지연·중단·오류), 마지막 수신 시각, 기간 내 유입량, 오류 횟수와 마지막 오류, 마지막 성공 수집 시각을 표시한다. 화면 위에 "주의 필요" 목록을 둔다. 상태 기록은 변경 시 즉시, 안정 시 1시간에 한 번만 남겨 테이블 크기를 제한한다.
- **MS-2 (Incident Center)** 사건은 경보·엔터티·메모·작업·활동 기록의 컨테이너다. 상세 화면은 고정 왼쪽 패널(상태·심각도·담당자 즉시 변경)과 탭으로 구성한다. 개요에는 타임라인, 엔터티, 유사 사건(공통 엔터티·규칙을 사유로 표시)을 둔다.
- **MS-3 (Entity & Relationship)** 엔터티는 strong identifier(호스트는 `agent.id`, IP는 주소 값)로만 병합한다. 호스트 문맥이 없는 사용자명 같은 weak identifier는 병합하지 않고 별개로 표시한다. 엔터티 측면 패널의 타임라인에는 사건 밖 경보도 구분해 보여 주고 "사건에 추가" 버튼을 둔다.
- **MS-4 (Playbook Studio, Response Jobs)** 자동화 규칙을 trigger(사건 생성 / 사건 갱신 / 경보 생성) + 조건(규칙 ID·그룹, 심각도, 엔터티 속성) + 순서 있는 액션(상태·심각도·담당자·태그·작업 추가·플레이북 실행)으로 정의한다. 규칙은 order 순으로 순차 실행하고, 실행 결과는 사건 활동 기록에 남긴다.
- **MS-5 (Alert Tuning/Suppression)** 사건·경보 화면의 "억제 규칙 만들기"는 해당 규칙·엔터티로 조건을 미리 채우고 만료일을 기본으로 제안한다. 만료된 규칙은 자동으로 비활성화한다.

### 출처 (접속일 2026-12-10)
- https://learn.microsoft.com/en-us/azure/sentinel/overview
- https://learn.microsoft.com/en-us/azure/sentinel/automation/automation
- https://learn.microsoft.com/en-us/azure/sentinel/automate-incident-handling-with-automation-rules
- https://learn.microsoft.com/en-us/azure/sentinel/monitor-data-connector-health
- https://learn.microsoft.com/en-us/azure/sentinel/connect-data-sources
- https://learn.microsoft.com/en-us/azure/sentinel/investigate-incidents
- https://learn.microsoft.com/en-us/azure/sentinel/entities

---

## 3. Wazuh

조사 대상: `documentation.wazuh.com/current/`. 페이지에서 문서 버전 번호는 확인하지 않았다. HackNyang SOC는 Wazuh Manager만 사용하며 Indexer와 Dashboard는 쓰지 않는다.

### 운영 흐름
1. Agent가 엔드포인트에서 로그, 파일 변경, 설정 점검, 인벤토리 데이터를 수집해 Server로 보낸다. 통신은 암호화·압축되는 보안 채널이다.
2. Server의 analysis engine이 decoder로 로그 유형을 분류하고 필드를 추출한 뒤, rule로 패턴을 대조해 alert를 만든다.
3. alert는 기본적으로 `/var/ossec/logs/alerts/alerts.log`와 `alerts.json`에 기록된다.
4. rule ID·레벨·그룹 조건에 맞으면 Active Response가 엔드포인트에서 스크립트를 실행한다.

### 기능 아키텍처
- 중앙 구성 요소: Indexer(저장·검색), Server(분석·에이전트 관리), Dashboard(웹 UI). 엔드포인트에는 Agent.
- Server 구성: agent enrollment service, agent connection service, analysis engine, Server API, cluster daemon, Filebeat(Indexer로 전달).
- Agent 모듈: log collector, command execution, FIM, SCA, system inventory, malware detection, Active Response, container/cloud security.
- Rule 레벨: 0~15(16은 사용자 규칙용으로 예약). 0은 "Ignored", 15는 "Severe attack". 문서에 공식 구간 구분은 없다.
- `<log_alert_level>` 기본값 3: 레벨 3 이상만 alert 파일에 기록된다.
- Archives(`archives.json`): 규칙 일치 여부와 무관하게 모든 이벤트를 저장한다. 무기한 저장되므로 기본 비활성이며 `<logall_json>`으로 켠다. 로그는 매일 압축·서명된다.
- FIM: 기준 스캔에서 체크섬과 속성을 저장하고, 변경 시 기준과 비교해 불일치하면 alert. 실시간·예약 스캔, who-data 설정이 있다.
- Active Response: Server의 `ossec.conf`에 `<command>`(실행 파일, `timeout_allowed`)와 `<active-response>`(command, location, level, timeout) 블록을 둔다. location 값은 `local`, `server`, `defined-agent`, `all`. timeout이 있으면 일정 시간 뒤 되돌리는 stateful 응답이다. 결과는 엔드포인트의 `active-responses.log`에 남는다.
- 문서 경고: 잘못 설계한 응답은 엔드포인트를 약화시킬 수 있고, `all`은 주의해서 써야 한다.

### UI/UX 관찰
- Dashboard 화면은 조사하지 않았다(사용하지 않는 구성 요소). 문서에서 확인한 것은 "설정 관리와 상태 모니터링에도 쓰인다"는 역할 설명뿐이다.
- 심각도는 0~15 숫자 레벨로 표현된다. 사람이 읽을 구간 이름은 제품을 쓰는 쪽에서 정해야 한다.

### HackNyang SOC 설계 결정
- **WZ-1 (Log Explorer, Live Event Monitor)** 디코딩과 규칙 매칭은 Wazuh Manager가 수행하고 HackNyang SOC는 재구현하지 않는다. Ingestor는 `alerts.json`(경보)과 `archives.json`(이벤트)을 읽어 `kind`로 구분 저장한다.
- **WZ-2 (Detection Rules, Alert Center)** `rule.level`은 원본 숫자를 그대로 저장·표시하고, 5단계 심각도 이름을 함께 붙인다. 기본 구간: 0-3 정보, 4-6 낮음, 7-10 보통, 11-12 높음, 13-15 심각. 이 구간은 Wazuh 문서의 정의가 아니라 HackNyang SOC의 결정이다.
- **WZ-3 (Product Integrations, Response Jobs)** 기본 대응 경로는 Wazuh Active Response다. Response Job에 command, location, 대상 agent, timeout을 기록하고, `active-responses.log`로 실행 결과를 검증한다. timeout이 있는 응답은 자동 복구 시각을 표시한다. `all` location은 UI에서 제공하지 않는다. 수동 실행의 호출 경로(Server API)는 이번 조사에서 확인하지 않았으므로 구현 시 API 레퍼런스로 확인한다.
- **WZ-4 (Asset & Agent Center, Engine Health)** 에이전트 목록·연결 상태는 Server API에서 읽는다. Engine Health는 Manager 데몬 상태와 `log_alert_level`, `logall_json` 설정값을 표시한다.
- **WZ-5 (Data Sources, Engine Health)** Archives는 기본 비활성이고 무기한 쌓이므로, 활성 여부와 디스크 사용량을 표시하고 보존 삭제 대상에 포함한다. 비활성 상태면 "이벤트 미수집, 경보만 수집"으로 명시한다.
- **WZ-6 (Learning Center, Practice Lab)** FIM 파일 변경 탐지와 SSH brute-force 차단(Active Response)을 실습 시나리오로 둔다. 둘 다 Wazuh 문서가 다루는 사용 사례다.

### 출처 (접속일 2026-12-10)
- https://documentation.wazuh.com/current/getting-started/components/index.html
- https://documentation.wazuh.com/current/getting-started/components/wazuh-server.html
- https://documentation.wazuh.com/current/getting-started/components/wazuh-agent.html
- https://documentation.wazuh.com/current/user-manual/ruleset/rules/rules-classification.html
- https://documentation.wazuh.com/current/user-manual/manager/alert-management.html
- https://documentation.wazuh.com/current/user-manual/manager/event-logging.html
- https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/index.html
- https://documentation.wazuh.com/current/user-manual/capabilities/active-response/index.html
- https://documentation.wazuh.com/current/user-manual/capabilities/active-response/how-to-configure.html

---

## 4. Cortex XSOAR

조사 버전: XSOAR 8 SaaS 문서와 6.x Playbook Design Guide. 문서 도메인이 `docs-cortex.paloaltonetworks.com`에서 `cortex-docs.paloaltonetworks.com`으로 이동했다(301).

### 운영 흐름
1. Incident가 생성되면 Pending 상태가 된다. 조사가 시작되면 Active로 바뀌고 연결된 playbook이 실행된다.
2. 분석가는 incident의 Work Plan 탭에서 playbook 진행을 보고, 수동 작업을 완료하거나 실패한 작업을 처리한다.
3. War Room에서 명령을 실행하고, 결과 항목을 메모나 증거로 표시한다.
4. 증거는 Evidence Board에 모이고, Actions 메뉴에서 incident를 닫거나 다시 연다.

### 기능 아키텍처
- Playbook 작업 유형: standard(수동 또는 스크립트 기반 자동), conditional, data collection, section header.
- Conditional 작업 유형(6.x 문서): Built-in(playbook 안의 값으로 논리식 평가), Manual(사람이 결정), Ask(질문의 답으로 분기), Choose automation(스크립트 결과로 분기).
- 자동 작업은 스크립트나 integration 명령을 실행한다. 작업의 입력과 출력은 incident의 context data로 이어진다.
- War Room: 문서 표현으로 incident 안에서 일어난 "모든 자동·수동 조치의 감사 기록". incident마다 하나씩 있다.
- Incident 탭: Case Info, Investigation, War Room, Work Plan, Evidence Board, Canvas.
- 미확인: 분기 경로의 라벨 표기 방식, classification/mapping과 pre-processing 규칙의 상세, 개별 작업의 소요 시간 표시.

### UI/UX 관찰
- Work Plan은 실행 중인 playbook의 시각적 표현이다. Follow 체크박스가 기본으로 켜져 있어 작업이 완료될 때마다 화면이 따라간다.
- 작업 상태 표현: 미시작 회색, 실행 중 회색 사각형에 회전 원, 완료 녹색, 대기 주황(사유는 마우스 오버, 수동 완료 대기는 사용자 아이콘), 실패 빨간 경고 아이콘, 건너뜀 흐리게.
- 입력과 출력은 실행된 작업에서만 볼 수 있다.
- 수동 작업은 분석가가 완료할 때까지 Work Plan을 멈춘다. 앞 작업이 실패하면 뒤 작업은 실행되지 않는다.
- 작업에 담당자, 기한, 코멘트를 붙일 수 있다. Work Plan을 PNG로 내보낼 수 있다.
- War Room 필터: Chats, Notes, Files, Incident History, Commands and playbook tasks, Tags.
- War Room 항목 조치: Mark as Evidence(Evidence Board에 추가), Mark as note, 작업에 첨부, 태그 추가, 편집 이력.

### HackNyang SOC 설계 결정
- **XS-1 (Response Jobs, Playbook Studio)** 실행 화면은 플레이북 정의(JSON/YAML)와 같은 데이터에서 단계 그래프를 그린다. 단계 상태는 6가지로 고정한다: 대기(회색), 실행 중, 완료(녹색), 승인·입력 대기(주황), 실패(빨강), 건너뜀(흐리게). 대기와 실패의 사유는 색이 아니라 텍스트로 함께 표시한다. "따라가기" 옵션은 기본으로 켠다.
- **XS-2 (Response Jobs)** 실패한 단계는 그 경로의 뒤 단계를 막는다. 분석가가 재시도하거나 사유를 적고 건너뛰어야 진행된다. 오류 시 건너뛰기는 단계 정의에 명시한 경우에만 허용한다. 단계의 요청·응답은 실행된 단계에서만 표시한다.
- **XS-3 (Response History, IOC & Evidence)** 사건마다 추가 전용 작업 로그를 둔다. 자동 조치와 수동 조치를 모두 시간순으로 기록하고, 유형 필터(메모 / 명령·플레이북 단계 / 파일 / 이력)를 제공한다. 로그 항목은 "증거로 표시"하면 IOC & Evidence에 연결된다.
- **XS-4 (Playbook Studio, Product Integrations)** 단계 유형은 자동 Action, 수동(승인), 조건 분기, 구획 머리글 네 가지로 한다. 조건 분기는 context 값 비교와 사람의 결정 두 방식을 지원한다. 자동 Action은 Product Integrations에 등록된 Connector의 지원 Action만 호출한다.

### 출처 (접속일 2026-12-10)
- https://cortex-docs.paloaltonetworks.com/cortex-xsoar-8-saas/investigate-and-respond-to-threats/incidents-and-indicators-investigation/investigate-an-incident
- https://cortex-docs.paloaltonetworks.com/cortex-xsoar-8-saas/investigate-and-respond-to-threats/incidents-and-indicators-investigation/investigate-an-incident/use-the-work-plan-in-an-investigation
- https://cortex-docs.paloaltonetworks.com/cortex-xsoar-8-saas/investigate-and-respond-to-threats/incidents-and-indicators-investigation/investigate-an-incident/use-the-war-room-in-an-investigation
- https://cortex-docs.paloaltonetworks.com/r/Cortex-XSOAR/6.x/Cortex-XSOAR-Playbook-Design-Guide/Create-a-Conditional-Task
- https://xsoar.pan.dev/docs/playbooks/playbooks-overview

---

## 5. Elastic Security

문서 공지: AI Assistant for Security 페이지 상단에 deprecated 표시가 있다(Elastic Stack 9.6부터 deprecated, 9.0~9.5 GA, Serverless deprecated). Elastic은 Agent Builder로 전환을 안내한다. 아래 AI 관련 내용은 이 페이지가 설명하는 동작 기준이며, Agent Builder는 조사하지 않았다.

### 운영 흐름
1. Alerts 페이지에서 경보를 필터·그룹화해 분류한다. 상태는 Open → Acknowledged → Closed.
2. 경보 행의 "Investigate in timeline"으로 Timeline에 넣고, 관련 이벤트를 추가하며 조사한다.
3. 중요한 이벤트는 고정(pin)하고 메모를 단 뒤, Timeline을 저장해 case에 첨부한다.
4. 경보 상세에서 AI Assistant를 열어 해당 경보를 문맥으로 질문한다.

### 기능 아키텍처
- Timeline: 문서 표현으로 "조사와 위협 헌팅을 위한 작업 공간". 여러 인덱스의 경보를 한 화면에 모은다. 다른 페이지로 가기 전에 저장해야 변경이 유지된다.
- Timeline 쿼리: KQL 바와 query builder(가로로 인접한 필터는 AND, 세로는 OR). Correlation 탭은 EQL, ES|QL 탭은 파이프 쿼리.
- Entity risk scoring: 매시간 최근 30일의 Open·Acknowledged 경보를 엔터티(host, user, service)별로 집계한다. 엔터티당 최대 10,000건. 닫힌 경보는 기본적으로 제외된다.
- 위험 입력 범주: Alerts, Asset Criticality(가중 0.5 / 1 / 1.5 / 2), Watchlist. 점수 0~100의 단계: Unknown 20 미만, Low 20-40, Moderate 40-70, High 70-90, Critical 90 초과.
- AI Assistant 문맥: 문맥에 포함할 경보 수를 설정한다. Knowledge Base에 기억시킬 정보를 넣는다.
- Citations: 켜면 답변이 공유한 데이터, Knowledge Base 항목, Security Labs·제품 문서를 출처로 가리킨다.
- Anonymization: Allowed 필드만 전송되고, Anonymized로 지정한 필드는 값이 난독화되어 포함된다.
- 문서 경고: 응답 품질은 달라질 수 있으며 AI가 생성한 조언은 항상 교차 검증하라고 명시한다. 전송한 데이터는 연결한 제3자 LLM 제공자가 처리한다.
- 미확인: Timeline의 Notes·Pinned 탭 구성, 경보 상세 flyout의 구획, Alerts 페이지의 KPI 차트.

### UI/UX 관찰
- Alerts 페이지: KQL 검색, 기간 선택(기본 최근 24시간), 드롭다운 필터(Status, Severity, User, Host — 최대 4개, Status는 제거 불가), 최대 3개 필드로 중첩 그룹화.
- 표의 값 위에 마우스를 올리면 인라인 액션(포함 필터, 제외 필터, 상위 값 보기, Timeline에 추가, 복사)이 나온다.
- 종료 시 사유(duplicate, false positive, true positive, benign positive, other)를 붙일 수 있다.
- Event renderer는 이벤트 유형별 문맥 표시이며 기본으로 꺼져 있다.
- 엔터티 위험 요약은 기여 범주를 나눠 보여 주고, 점수 이력에서 과거 점수의 입력을 확인할 수 있다.

### HackNyang SOC 설계 결정
- **EL-1 (Timeline)** 타임라인은 사건에 속한 조사 작업 공간이다. Alert Center와 Log Explorer의 모든 행에 "타임라인에 추가"를 둔다. 이벤트 고정과 메모를 지원하고, 메모는 "관측 사실"과 "분석 의견"으로 구분한다. 서버 렌더링이므로 변경은 즉시 저장하고 "저장 안 됨" 상태를 만들지 않는다.
- **EL-2 (AI Analysis Center)** AI 답변의 각 주장에는 문맥으로 제공한 이벤트·경보 ID 인용이 붙어야 한다. 인용은 Log Explorer의 해당 원본으로 가는 링크다. 서버는 인용된 ID가 실제로 제공한 문맥에 있는지 검증하고, 없는 ID는 제거한 뒤 해당 문장을 "근거 없음"으로 표시한다.
- **EL-3 (AI Provider, Analysis Evaluation)** 외부 Provider로 보내기 전 필드별 전송 허용·익명화 설정을 두고, 분석 결과 화면에 실제 전송된 필드 목록을 보여 준다. 모든 AI 결과에 "검증 필요" 문구를 고정 표시하고, 분석가의 채택·수정·거부를 Analysis Evaluation에 기록한다.
- **EL-4 (Risk Analysis)** 위험 점수에는 열린 경보(신규·확인 중)만 반영한다. 오탐으로 종료한 경보의 근거 행은 합계에서 제외하되 표에는 "제외됨"으로 남긴다. 합계 옆에 단계 이름을 함께 표시한다.

### 출처 (접속일 2026-12-10)
- https://www.elastic.co/docs/solutions/security/investigate/timeline
- https://www.elastic.co/docs/solutions/security/detect-and-alert/manage-detection-alerts
- https://www.elastic.co/docs/solutions/security/advanced-entity-analytics/entity-risk-scoring
- https://www.elastic.co/docs/solutions/security/ai/ai-assistant

---

## 6. Security Onion

조사 버전: 2.4 문서.

### 운영 흐름
1. Alerts: 기본으로 `rule.name`과 `event.module`로 묶인 그룹 보기에서 시작한다. Drilldown으로 그룹의 개별 경보를 본다.
2. 값을 클릭해 Hunt로 넘어가 그 값으로 새 검색을 시작하거나, 쿼리 바의 hunt 버튼으로 현재 쿼리를 그대로 Hunt로 가져간다.
3. Escalate로 경보를 새 case 또는 기존 case에 넣는다. 값 단위로는 "Add to Case"로 observable을 추가한다.
4. Cases에서 코멘트, 첨부, observable, 이벤트, 이력을 관리하고, observable에서 다시 Hunt로 돌아간다.

### 기능 아키텍처
- SOC 내장 화면: Alerts, Dashboards, Hunt, Cases, Detections, PCAP. Kibana, CyberChef, ATT&CK Navigator는 외부 도구로 새 탭에서 열린다.
- Hunt는 Dashboards와 거의 같고, 기본 쿼리가 더 좁으며 여러 필드를 한 표로 집계한다는 점이 다르다.
- OQL: Lucene 구문 뒤에 파이프 구획(`groupby`, `sortby`, `table`)을 붙인다. `groupby`를 여러 번 쓰면 표가 여러 개 생긴다.
- Case 필드: Title, Description, Assignee, Status, Severity, Priority, TLP, PAP, Category, Tags.
- Case 탭: Comments(Markdown), Attachments(SHA256·SHA1·MD5 자동 계산), Observables, Events(승격된 이벤트), History(사용자별 변경 기록).
- 문서 주의: escalate는 "표시된 그대로의 행 데이터"를 승격한다. 상세가 필요하면 집계를 풀어 개별 항목을 승격해야 한다.
- 미확인: Status·Severity의 허용 값 목록, 경보 심각도의 색상 표현, Grid 화면의 내용.

### UI/UX 관찰
- Alerts 화면 구성: 위에 Options, 쿼리 바, 오른쪽 위 기간 선택(기본 24시간), 오른쪽 상세 패널, 나머지는 데이터 표.
- 행 아이콘(왼쪽부터): 펼치기 화살표, 확인 처리 종, 승격 아이콘, 상세 패널을 채우는 정보 아이콘.
- 값 클릭 메뉴: Include(AND), Exclude(AND NOT), Only(필터를 지우고 그 값만 검색), Group By, Drilldown, Tune Detection, 그리고 Actions(Hunt, Add to Case, Correlate, PCAP, Google, VirusTotal).
- Dashboards의 쿼리 구성 요소는 지울 수 있는 색 버블로 표시된다.
- Options의 Acknowledged·Escalated 토글로 이미 처리한 경보를 다시 볼 수 있다.
- Case의 observable과 이벤트 값마다 Hunt 아이콘이 있어 사건에서 검색으로 되돌아간다.

### HackNyang SOC 설계 결정
- **SO-1 (Alert Center)** 기본 보기는 규칙 기준 묶음(건수 표시)이고, 묶음을 열면 개별 경보가 나온다. 행 액션은 확인 처리, 사건으로 승격, 상세 패널 세 가지로 고정한다. "확인됨"과 "승격됨" 토글로 처리한 경보를 다시 조회한다.
- **SO-2 (Alert Center, Log Explorer, Threat Hunting)** 표의 모든 필드 값은 같은 메뉴를 가진다: 포함(AND), 제외(AND NOT), 이 값만, 그룹화, Threat Hunting에서 검색, 사건에 추가. 메뉴는 쿼리 문자열을 바꾸는 일반 링크로 구현해 URL만으로 같은 화면이 재현되게 한다.
- **SO-3 (Alert Center, Incident Center)** 승격은 "새 사건"과 "기존 사건에 추가"를 모두 지원한다. 묶음 행을 승격하면 포함될 경보 ID 목록을 확인 화면에 보여 준 뒤 개별 경보로 연결한다. 승격된 경보·이벤트는 사건의 이벤트 목록에 원본 스냅샷으로 남긴다.
- **SO-4 (Threat Hunting, IOC & Evidence)** Threat Hunting은 Log Explorer와 같은 검색 엔진을 쓰고 저장된 검색과 다중 필드 집계 기본값만 다르다. Alert Center의 "Hunt" 버튼은 현재 필터를 그대로 넘긴다. 사건의 IOC마다 "검색" 링크를 두어 사건에서 검색으로 돌아갈 수 있게 한다.

### 출처 (접속일 2026-12-10)
- https://docs.securityonion.net/en/2.4/soc.html
- https://docs.securityonion.net/en/2.4/alerts.html
- https://docs.securityonion.net/en/2.4/dashboards.html
- https://docs.securityonion.net/en/2.4/hunt.html
- https://docs.securityonion.net/en/2.4/cases.html

---

## 7. 참고 제품 → 적용 결정 → HackNyang SOC 기능

| ID | 참고 제품 | 적용 결정 | HackNyang SOC 기능 |
|---|---|---|---|
| SP-1 | Splunk ES | 위험 점수 = 근거 행의 단순 합, 총점과 행 합 일치를 테스트로 검증 | Risk Analysis |
| SP-2 | Splunk ES | 시간-점수 도표 + 근거 표, 행에서 원본 경보·이벤트로 연결 | Risk Analysis |
| SP-3 | Splunk ES | 기간 창 계산, 수동 조정과 자산 중요도는 부호 있는 근거 행 | Risk Analysis, Watchlist |
| SP-4 | Splunk ES | 상태와 판정 분리, 종료 시 판정 필수, 요약 차트는 필터 | Alert Center, SOC Metrics |
| SP-5 | Splunk ES | 점수 합이 임계값을 넘으면 근거 목록이 붙은 사건 후보 생성 | Correlation Center |
| MS-1 | Sentinel | 소스별 상태·마지막 수신·유입량·오류, "주의 필요" 목록 | Data Sources |
| MS-2 | Sentinel | 사건 = 경보·엔터티·메모·작업의 컨테이너, 고정 왼쪽 패널 + 탭 | Incident Center |
| MS-3 | Sentinel | strong identifier로만 병합, 엔터티 타임라인에서 사건에 추가 | Entity & Relationship |
| MS-4 | Sentinel | 자동화 규칙(trigger·조건·순서 있는 액션) → 플레이북, 순차 실행 | Playbook Studio, Response Jobs |
| MS-5 | Sentinel | 사건에서 조건이 채워진 만료일 있는 억제 규칙 생성 | Alert Tuning/Suppression |
| WZ-1 | Wazuh | 디코딩·규칙 매칭은 Manager, Ingestor는 alerts.json·archives.json 수집 | Log Explorer, Live Event Monitor |
| WZ-2 | Wazuh | rule.level 원본 유지 + 5단계 심각도 이름 | Detection Rules, Alert Center |
| WZ-3 | Wazuh | 기본 대응은 Active Response, 로그로 결과 검증, `all` 미제공 | Product Integrations, Response Jobs |
| WZ-4 | Wazuh | 에이전트 상태는 Server API, 데몬·설정값 표시 | Asset & Agent Center, Engine Health |
| WZ-5 | Wazuh | Archives 활성 여부·디스크 사용량 표시, 보존 삭제 포함 | Data Sources, Engine Health |
| WZ-6 | Wazuh | FIM, SSH brute-force 차단 실습 시나리오 | Learning Center, Practice Lab |
| XS-1 | Cortex XSOAR | 정의와 같은 데이터로 실행 그래프, 상태 6가지 고정, 따라가기 | Response Jobs, Playbook Studio |
| XS-2 | Cortex XSOAR | 실패 단계가 뒤 단계를 차단, 재시도·사유 있는 건너뛰기 | Response Jobs |
| XS-3 | Cortex XSOAR | 사건별 추가 전용 작업 로그, 유형 필터, 증거로 표시 | Response History, IOC & Evidence |
| XS-4 | Cortex XSOAR | 단계 유형 4가지, 조건 분기 2방식, 등록된 Action만 호출 | Playbook Studio, Product Integrations |
| EL-1 | Elastic Security | 사건 소속 타임라인, 고정·메모, 사실과 의견 구분, 즉시 저장 | Timeline |
| EL-2 | Elastic Security | AI 답변의 근거 이벤트 ID 인용, 서버에서 ID 실재 검증 | AI Analysis Center |
| EL-3 | Elastic Security | 필드별 전송·익명화 설정, 전송 필드 표시, 채택·수정·거부 기록 | AI Provider, Analysis Evaluation |
| EL-4 | Elastic Security | 열린 경보만 점수 반영, 제외된 근거는 표에 남김, 단계 이름 표시 | Risk Analysis |
| SO-1 | Security Onion | 규칙 묶음 보기 → 개별 경보, 행 액션 3가지 고정 | Alert Center |
| SO-2 | Security Onion | 모든 필드 값에 같은 Pivot 메뉴, URL로 재현되는 링크 | Alert Center, Log Explorer, Threat Hunting |
| SO-3 | Security Onion | 새 사건 또는 기존 사건으로 승격, 묶음은 경보 ID 확인 후 승격 | Alert Center, Incident Center |
| SO-4 | Security Onion | Hunt는 같은 검색 엔진, 필터 인계, IOC에서 검색으로 복귀 | Threat Hunting, IOC & Evidence |

## 8. 적용하지 않는 것

- 분산 인덱싱·클러스터(Wazuh Indexer, cluster daemon, Elastic 인덱스): 단일 VM의 SQLite + FTS5로 대체한다.
- 질의 언어 복제(SPL, KQL, EQL, ES|QL, OQL): 필터 + FTS 검색 + 고정 집계만 제공한다.
- 범용 워크플로 엔진과 외부 커넥터 갤러리(Logic Apps 수준): 플레이북은 등록된 Connector Action으로 한정한다.
- 기계 학습 기반 이상 탐지, UEBA, 유사 사건의 ML 계산: 유사 사건은 공통 엔터티·규칙 일치로만 판단한다.
- 위험 점수의 배수·베이지안 가중: 모든 요소를 가산 행으로 유지한다(SP-1).
- 외부 TI 자동 조회(VirusTotal 등 바로 가기): 명세상 P2이므로 이번 범위에 넣지 않는다. PCAP 화면은 명세에 없다.
- 자유 명령 CLI(War Room의 명령 실행): 작업 로그는 기록과 메모만 받는다.
- 브랜드·로고·화면 디자인·비공개 자료 복제, 상용 소프트웨어 설치: 하지 않는다.

## 9. 공통 UI 원칙

1. **큐 → 상세 → Pivot**: 모든 조사 화면은 목록(큐)에서 시작하고, 행을 고르면 측면 패널에 상세가 열리며, 상세의 모든 값에서 검색으로 넘어갈 수 있다.
2. **맥락 유지**: 상세는 페이지 이동이 아니라 측면 패널로 연다. 사건 화면 안에서 로그를 조회할 수 있어야 한다.
3. **근거 우선**: 점수, 사건 후보, AI 답변은 근거 행·원본 이벤트 링크 없이 표시하지 않는다.
4. **모든 KPI는 실제 쿼리로 내려간다**: 대시보드 숫자와 차트 조각을 클릭하면 같은 조건의 Log Explorer 또는 Alert Center 목록이 열린다.
5. **심각도 표현 일관성**: 5단계 이름과 색을 전 화면에서 동일하게 쓰고, 색만으로 구분하지 않고 텍스트를 함께 표시한다. 원본 `rule.level` 숫자도 항상 볼 수 있게 한다.
6. **상태와 판정 분리**: 진행 상태(신규·확인 중·종료)와 판정(정탐·정상 행위·오탐·미정)은 별도 필드다.
7. **필터 바 고정 위치**: 검색어, 기간 선택(기본 최근 24시간), 주요 필터를 목록 위 같은 위치에 둔다. 필터 상태는 URL에 담는다.
8. **묶음 우선, 개별은 Drilldown**: 경보는 규칙 기준 묶음으로 먼저 보여 주고 건수를 표시한다.
9. **자동 조치도 기록**: 자동화 규칙과 플레이북의 조치는 사람의 조치와 같은 활동 기록에 남긴다.
10. **미지원·미수집은 숨기지 않는다**: 비활성 기능과 수집되지 않는 데이터는 빈 화면이 아니라 사유와 함께 표시한다.
