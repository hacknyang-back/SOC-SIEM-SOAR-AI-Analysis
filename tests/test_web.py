"""웹 계층 테스트: 전 화면 렌더링, 역할 권한(D7), CSRF, 마스킹. Fixture 데이터는 코드 검증용이다."""
import json
import os
import re
import time
from datetime import datetime, timezone

import pytest

PW = "Correct-horse-9!"


def line(i, rule="5710", level=5, groups=("sshd", "authentication_failed"), log=None, **data):
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000+0000")
    return json.dumps({"timestamp": ts, "id": f"{time.time():.0f}.{i}", "agent": {"id": "000", "name": "soc"},
                       "rule": {"id": rule, "level": level, "description": "sshd: attempt to login using a non-existent user",
                                "groups": list(groups), "mitre": {"id": ["T1110"], "tactic": ["Credential Access"], "technique": ["Brute Force"]}},
                       "data": {"srcip": "203.0.113.7", "srcuser": "nouser", **data}, "location": "/var/log/auth.log",
                       "decoder": {"name": "sshd"}, "full_log": log or f"Failed password for invalid user nouser from 203.0.113.7 port {i}"}) + "\n"


@pytest.fixture(scope="module")
def site(tmp_path_factory):
    d = tmp_path_factory.mktemp("site")
    logs = d / "logs" / "alerts"
    logs.mkdir(parents=True)
    (d / "soc.yaml").write_text(f"data_dir: {d}\nwazuh: {{logs_dir: {d}/logs, api_url: 'https://127.0.0.1:1'}}\n")
    os.environ["HNSOC_CONFIG"] = str(d / "soc.yaml")
    from fastapi.testclient import TestClient
    from soc import auth, correlate, db, soar, web
    from soc.ingest import Tail
    from soc.webcore import cfg, get_db

    ev = db.init_events(cfg["events_db"])
    with TestClient(web.app, base_url="https://testserver") as admin:  # startup: 초기 관리자 생성
        c = get_db()
        correlate.run_once(c)  # 커서를 '지금'으로
        (logs / "alerts.json").write_text("".join(line(i) for i in range(8))
                                          + line(99, log="sudo: password=hunter2 api_key=sk-ant-REDACTME0123456789abcdef"))
        Tail(ev, str(logs / "alerts.json"), "alert", {"batch_lines": 100, "max_read_bytes": 1 << 20}).poll()
        correlate.run_once(c, on_incident=soar.on_incident_created)
        auth.set_password(c, 1, PW)
        auth.create_user(c, "viewer1", PW, "viewer")
        auth.create_user(c, "analyst1", PW, "analyst")

        def client(user):
            cl = TestClient(web.app, base_url="https://testserver", follow_redirects=False)
            r = cl.post("/login", data={"username": user, "password": PW})
            assert r.status_code == 303, r.text
            cl.csrf = c.execute("SELECT csrf FROM sessions ORDER BY rowid DESC LIMIT 1").fetchone()[0]
            return cl
        yield {"admin": client("admin"), "viewer": client("viewer1"), "analyst": client("analyst1"), "db": c,
               "anon": TestClient(web.app, base_url="https://testserver", follow_redirects=False)}


def test_correlation_created_incident(site):
    inc = site["db"].execute("SELECT * FROM incidents").fetchall()
    assert len(inc) == 1 and inc[0]["corr_rule"] == "auth_bruteforce"
    assert site["db"].execute("SELECT count(*) FROM evidence WHERE incident_id=?", (inc[0]["id"],)).fetchone()[0] >= 5


def test_every_page_renders(site):
    from soc.webcore import ROUTES
    uid = site["db"].execute("SELECT uid FROM ev.events LIMIT 1").fetchone()[0]
    paths = sorted(p for p in ROUTES if "{" not in p) + [
        "/incidents/1", "/incidents/1?tab=timeline", "/incidents/1?tab=evidence", "/incidents/1?tab=ai", "/incidents/1?tab=response",
        "/incidents/1/report.html", "/incidents/1/report.md", "/incidents/1/evidence.json", "/entities?incident=1",
        f"/api/events/{uid}", "/api/evidence/1", "/alerts?view=list&status=all", "/rules?view=logtest", "/rules?view=all",
        "/explorer?q=nouser&kind=alert", "/playbooks?id=pb-block-ip"]
    bad = []
    for p in paths:
        r = site["admin"].get(p)
        if r.status_code != 200:
            bad.append((p, r.status_code, r.text[-300:]))
    assert not bad, bad


def test_anonymous_is_rejected(site):
    assert site["anon"].get("/").headers["location"] == "/login"
    assert site["anon"].get("/api/search").status_code == 401


def test_viewer_cannot_change_anything(site):
    v = site["viewer"]
    h = {"x-csrf-token": v.csrf}
    for path, data in [("/runs", {"playbook": "pb-block-ip", "incident_id": "1", "agent_id": "001", "src_ip": "203.0.113.7"}),
                       ("/alerts/bulk", {"op": "closed"}), ("/incidents", {"title": "x"}),
                       ("/incidents/1/update", {"op": "note", "body": "x"}), ("/incidents/1/analyze", {}),
                       ("/suppressions", {"name": "x", "rule_id": "5710", "reason": "x"}), ("/settings/retention", {"event_days": "1"}),
                       ("/playbooks/save", {"source": "id: x"}), ("/ai/provider", {"provider": "none"})]:
        assert v.post(path, data=data, headers=h).status_code == 403, path
    assert v.get("/settings").status_code == 403 and v.get("/audit").status_code == 403
    assert v.get("/api/events/x?original=1").status_code in (403, 404)
    assert site["db"].execute("SELECT count(*) FROM audit WHERE action='denied' AND actor='viewer1'").fetchone()[0] >= 9
    assert site["db"].execute("SELECT count(*) FROM playbook_runs WHERE requested_by='viewer1'").fetchone()[0] == 0


def test_csrf_required(site):
    a = site["analyst"]
    assert a.post("/incidents", data={"title": "no token"}).status_code == 403
    assert a.post("/incidents", data={"title": "bad token", "_csrf": "x" * 43}).status_code == 403
    assert a.post("/incidents", data={"title": "ok", "_csrf": a.csrf}).status_code == 303


def test_block_needs_responder_and_protects_manager(site):
    a, c = site["analyst"], site["db"]
    h = {"x-csrf-token": a.csrf}
    # Manager 자신(agent 000)은 대상이 될 수 없다
    a.post("/runs", data={"playbook": "pb-block-ip", "incident_id": "1", "agent_id": "000", "src_ip": "203.0.113.7"}, headers=h)
    assert c.execute("SELECT count(*) FROM playbook_runs WHERE playbook='pb-block-ip'").fetchone()[0] == 0
    # 다른 에이전트: 요청은 되지만 승인 대기에서 멈추고, responder가 아닌 분석가는 승인할 수 없다
    a.post("/runs", data={"playbook": "pb-block-ip", "incident_id": "1", "agent_id": "001", "src_ip": "203.0.113.7"}, headers=h)
    run = c.execute("SELECT * FROM playbook_runs WHERE playbook='pb-block-ip'").fetchone()
    assert run is not None
    for _ in range(50):
        run = c.execute("SELECT * FROM playbook_runs WHERE id=?", (run["id"],)).fetchone()
        if run["status"] == "waiting_approval":
            break
        time.sleep(0.1)
    assert run["status"] == "waiting_approval"
    assert a.post(f"/runs/{run['id']}/approve", data={"hash": run["params_hash"]}, headers=h).status_code == 403
    # 해시가 다르면 responder(admin)도 승인되지 않는다
    ad = site["admin"]
    ad.post(f"/runs/{run['id']}/approve", data={"hash": "0" * 64}, headers={"x-csrf-token": ad.csrf})
    assert c.execute("SELECT status FROM playbook_runs WHERE id=?", (run["id"],)).fetchone()[0] == "waiting_approval"
    assert site["admin"].get(f"/runs/{run['id']}").status_code == 200
    ad.post(f"/runs/{run['id']}/reject", data={"hash": run["params_hash"], "reason": "test"}, headers={"x-csrf-token": ad.csrf})
    assert c.execute("SELECT status FROM playbook_runs WHERE id=?", (run["id"],)).fetchone()[0] == "cancelled"


def test_secrets_are_masked(site):
    c = site["db"]
    uid = c.execute("SELECT uid FROM ev.events WHERE message LIKE '%hunter2%'").fetchone()[0]
    r = site["viewer"].get(f"/api/events/{uid}")
    assert r.status_code == 200 and "hunter2" not in r.text and "REDACTME" not in r.text
    assert site["viewer"].get(f"/api/events/{uid}?original=1").status_code == 403
    r = site["analyst"].get(f"/api/events/{uid}?original=1")
    assert "hunter2" in r.text
    assert c.execute("SELECT count(*) FROM audit WHERE action LIKE '%original%' AND actor='analyst1'").fetchone()[0] == 1
    assert "hunter2" not in site["analyst"].get("/explorer?q=sudo").text


def test_close_requires_classification(site):
    a, c = site["analyst"], site["db"]
    a.post("/incidents/1/update", data={"op": "status", "status": "closed", "_csrf": a.csrf})
    assert c.execute("SELECT status FROM incidents WHERE id=1").fetchone()[0] != "closed"
    a.post("/incidents/1/update", data={"op": "status", "status": "closed", "classification": "true_positive", "reason": "lab", "_csrf": a.csrf})
    assert c.execute("SELECT status FROM incidents WHERE id=1").fetchone()[0] == "closed"


def test_report_escapes_log_content(site):
    """보고서(.j2)에서도 로그 내용이 HTML로 해석되지 않는다."""
    a, c = site["analyst"], site["db"]
    a.post("/incidents/1/update", data={"op": "note", "body": "<script>alert(1)</script>", "_csrf": a.csrf})
    for fmt in ("html", "md"):
        r = a.get(f"/incidents/1/report.{fmt}")
        assert r.status_code == 200 and "<script>alert(1)" not in r.text and "&lt;script&gt;" in r.text


def test_security_headers(site):
    h = site["admin"].get("/").headers
    assert "default-src 'self'" in h["content-security-policy"] and h["x-frame-options"] == "DENY"
    assert not re.search(r"<script(?![^>]*src=)", site["admin"].get("/").text)



def test_auto_playbook_ran_on_correlated_incident(site):
    """상관분석 사건 → 증거 보강 플레이북이 사람 개입 없이 끝까지 실행된다(조회·기록만 하는 Action)."""
    c = site["db"]
    for _ in range(50):
        run = c.execute("SELECT * FROM playbook_runs WHERE playbook='pb-enrich-notify'").fetchone()
        if run and run["status"] not in ("pending", "running", "verifying"):
            break
        time.sleep(0.1)
    assert run and run["status"] == "succeeded" and run["actor_type"] == "automation", dict(run) if run else None
    assert site["admin"].get(f"/runs/{run['id']}").status_code == 200
    note = c.execute("SELECT request FROM run_steps WHERE run_id=? AND step_id='notify'", (run["id"],)).fetchone()[0]
    assert "{{" not in note and "사건 #1" in note  # 자리표시자가 실제 값으로 치환됨


def test_english_dictionary_covers_every_ui_string(site):
    from soc import i18n
    missing = [k for k in i18n.keys() if k not in i18n.EN]
    assert not missing, missing[:10]
    site["admin"].cookies.set("lang", "en")
    try:
        assert "Security overview" in site["admin"].get("/").text
    finally:
        site["admin"].cookies.delete("lang")


def test_backup_is_a_consistent_copy(site):
    import glob
    import sqlite3
    from soc.webcore import cfg
    ad = site["admin"]
    assert site["viewer"].post("/settings/backup", headers={"x-csrf-token": site["viewer"].csrf}).status_code == 403
    assert ad.post("/settings/backup", data={"events": "1"}, headers={"x-csrf-token": ad.csrf}).status_code == 303
    made = {f.split("/")[-1].split("-")[0]: f for f in glob.glob(cfg["data_dir"] + "/backups/*.db")}
    assert set(made) == {"soc", "events"}
    for name, live in (("soc", cfg["soc_db"]), ("events", cfg["events_db"])):
        b, l = sqlite3.connect(made[name]), sqlite3.connect(f"file:{live}?mode=ro", uri=True)
        assert b.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        table = "incidents" if name == "soc" else "events"
        assert b.execute(f"SELECT count(*) FROM {table}").fetchone() == l.execute(f"SELECT count(*) FROM {table}").fetchone()


def test_common_word_search_paths_agree(site, monkeypatch):
    """흔한 단어용 scan 형태와 드문 단어용 기본 형태가 같은 결과를 낸다(목록·다음 쪽·히스토그램)."""
    from soc import store
    c, f = site["db"], {"q": "sshd", "range": "7d"}
    base, _ = store.search(c, f, 5)
    assert len(base) == 5
    counts = lambda: [(b["alert"], b["event"]) for b in store.histogram(c, f)["buckets"]]   # 시작 시각은 호출마다 ms 단위로 달라 건수만 비교
    hist = counts()
    monkeypatch.setattr(store, "COMMON_HITS", 2)             # 이 Fixture에서 sshd를 '흔한 단어'로 만든다
    assert counts() == hist and sum(a + e for a, e in hist) > 2
    forms, where = [], store.where
    monkeypatch.setattr(store, "where", lambda f, **kw: (forms.append(kw), where(f, **kw))[1])
    scanned, nxt = store.search(c, f, 5)
    page2, _ = store.search(c, f, 5, nxt)
    assert forms == [{"scan": True}] * 2
    monkeypatch.undo()
    assert [r["uid"] for r in scanned] == [r["uid"] for r in base]
    assert page2 and not {r["uid"] for r in page2} & {r["uid"] for r in scanned}
    tops, sampled = store.facets(c, f, ("agent_name", "rule_id"))
    assert tops["agent_name"] and not sampled
    with pytest.raises(store.QueryError):
        store.search(c, f, 5, "1,2,3")


# ---- 로그를 사람 말로: 문장 틀, 위험 점수 구성, 권장 대응, CVE ---------------
def test_alert_sentence_templates_and_fallback():
    from soc import humanize
    a = {"rule_id": "5710", "rule_desc": "sshd: Attempt to login using a non-existent user", "agent_name": "db-02",
         "rule_groups": ",sshd,authentication_failed,", "src_ip": "10.0.0.9", "user": "ghost", "message": ""}
    assert humanize.say(a) == "10.0.0.9에서 db-02에 없는 계정(ghost)으로 SSH 로그인을 시도했습니다"
    assert humanize.say(a, group=True) == "db-02에 없는 계정으로 SSH 로그인을 시도했습니다"  # 묶음에는 건마다 다른 값을 넣지 않는다
    # 틀이 없으면 그룹으로, 그것도 없으면 규칙 설명 원문 그대로(지어내지 않는다)
    assert "로그인하려다 실패" in humanize.say({**a, "rule_id": "99001"})
    assert humanize.say({"rule_id": "99002", "rule_desc": "Some vendor rule", "rule_groups": ",x,"}) == "Some vendor rule"
    # 설명조차 없는 Wazuh 내부 경보(규칙 11, 로그 통계)는 원문 첫 줄로. 묶음은 규칙 번호로(빈 링크가 되지 않게).
    stat = {"rule_id": "11", "rule_desc": None, "message": "The average number of logs is 34.\nmore"}
    assert humanize.say(stat) == "The average number of logs is 34." and humanize.say(stat, group=True) == "rule 11"
    assert humanize.say({"rule_id": "550", "rule_desc": "Integrity checksum changed.", "agent_name": "h",
                         "message": "File '/etc/passwd' modified\nMode: scheduled"}).endswith(": /etc/passwd")


def test_risk_cards_sum_to_score_and_show_zero_parts():
    from soc import humanize
    items = [["최고 규칙 레벨", 40, "a"], ["반복", 17, "b"], ["MITRE 전술", 10, "c"], ["새 요인", 3, "d"]]
    cards = humanize.risk_cards(items)
    assert sum(c["pts"] for c in cards) == 70 and [c["label"] for c in cards][:5] == ["룰 심각도", "공격 단계", "위협 정보", "자산 중요도", "취약점"]
    assert cards[0]["pts"] == 57 and cards[2]["pts"] == 0 and cards[2]["why"] and cards[-1]["label"] == "새 요인"


def test_recommend_links_only_existing_playbooks_and_never_targets_manager():
    from soc import humanize
    inc = {"id": 7, "corr_rule": "auth_bruteforce", "corr_key": "ip:10.0.0.9"}
    steps = humanize.recommend(inc, "db-02", "001", {"pb-block-ip": "차단"})
    assert steps[0]["playbook"]["href"] == "/incidents/7?tab=response&playbook=pb-block-ip&agent_id=001&src_ip=10.0.0.9"
    assert not any(s.get("playbook", {}).get("id") == "pb-enrich-notify" for s in steps)  # 등록되지 않은 플레이북은 권하지 않는다
    assert not any(s.get("playbook") for s in humanize.recommend(inc, "mgr", "000", {"pb-block-ip": "차단"}))  # Manager는 차단 대상이 아니다


def test_cve_page_uses_only_our_alerts_and_latest_check_result(site):
    import json as _json
    import sqlite3
    from soc import db, store
    from soc.webcore import cfg
    ev = sqlite3.connect(cfg["events_db"])
    now = db.now_ms()

    def sca(n, agent, result, t):
        raw = {"rule": {"id": "19007", "level": 7, "description": "x"}, "agent": {"id": agent, "name": "host-" + agent},
               "data": {"sca": {"check": {"id": "900", "title": "Ensure MACs", "result": result,
                                          "references": "https://nvd.nist.gov/vuln/detail/CVE-2099-0001"}}}}
        ev.execute("INSERT INTO events(uid,kind,ts,ingested_at,agent_id,agent_name,rule_id,rule_level,rule_desc,test,raw)"
                   " VALUES (?,?,?,?,?,?,?,?,?,0,?)", (f"a:cve{n}", "alert", t, t, agent, "host-" + agent, "19007", 7, "x", _json.dumps(raw)))
    sca(1, "001", "failed", now - 5000); sca(2, "002", "failed", now - 4000); sca(3, "002", "passed", now - 1000)
    ev.commit(); ev.close()
    row = next(r for r in store.cves(site["db"], now - 60_000) if r["cve"] == "CVE-2099-0001")
    assert row["affected"] == [("001", "host-001")] and row["cleared"] == [("002", "host-002")] and row["n"] == 3
    page = site["viewer"].get("/cve").text
    assert "CVE-2099-0001" in page and "host-001" in page and "CVSS" in page  # CVSS는 '표시하지 않는다'는 설명으로만 나온다


def test_overview_todo_counts_and_collection_anomalies(site):
    from soc.routes.ops import collection_anomalies

    class W:
        status = "ok"
        agents = [{"id": "000", "name": "mgr", "status": "active"}, {"id": "001", "name": "db", "status": "disconnected", "lastKeepAlive": None},
                  {"id": "002", "name": "quiet", "status": "active"}]
    src = [{"agent_id": "000", "agent_name": "mgr", "location": "journald", "n1h": 0, "n24": 480, "hours": 20},
           {"agent_id": "000", "agent_name": "mgr", "location": "sca", "n1h": 0, "n24": 600, "hours": 2}]  # 주기 점검은 이상이 아니다
    got = collection_anomalies(W, src, [], {"p95": 15_700}, "ok")
    titles = [t for _, t, _, _ in got]
    assert titles == ["db 에이전트 응답 없음", "quiet 로그 0건", "mgr journald 로그 0건", "반입 지연 15.7초"]
    assert collection_anomalies(W, [], [], None, "down")[0][0] == "bad"
    page = site["admin"].get("/").text
    assert "지금 처리할 일" in page and "수집 이상" in page and "/incidents?status=open&assignee=none" in page
    # 분석가가 보는 순서: 처리할 일 → 열린 사건 → 수집 이상 → 숫자 카드
    order = [page.index(x) for x in ("지금 처리할 일", "<h2>열린 사건", "<h2>수집 이상", 'class="kpis"')]
    assert order == sorted(order), order
    assert site["admin"].get("/incidents?status=open&assignee=none").status_code == 200


def test_pattern_translation_is_bounded():
    """{} 틀 번역: 값이 들어간 문장을 옮기되, 길거나 깊게 겹친 입력(로그·주소창에서 온 글자)에 끌려가지 않는다."""
    from soc import i18n
    t = i18n.translator("en")
    assert t("3분 전") == "3m ago" and t("경보 4건을 사건에 연결했습니다") == "Linked 4 alerts to the incident"
    assert t("반복 인증 실패 — 192.0.2.1") == i18n.EN["반복 인증 실패"] + " — 192.0.2.1"
    deep = " — ".join(["x"] * 3000)
    assert t(deep) == deep                      # 500자를 넘으면 그대로
    nested = " — ".join(["초 전"] * 40)          # 겹친 틀: 깊이 2에서 멈추고 예외 없이 끝난다
    assert isinstance(t(nested), str)
    assert t("{0.__class__}초 전") == "{0.__class__}s ago"   # 잡힌 값은 format의 인자로만 들어간다


def test_every_route_requires_a_session(site):
    """새 경로가 권한 검사 없이 추가되는 것을 막는다: 로그인 화면과 정적 파일 말고는 모두 need() 의존성을 거친다."""
    from fastapi.routing import APIRoute
    from soc import web
    unguarded = sorted(f"{sorted(r.methods)[0]} {r.path}" for r in web.app.routes if isinstance(r, APIRoute)
                       and not any(d.call.__qualname__.startswith("need.") for d in r.dependant.dependencies))
    assert unguarded == ["GET /login", "POST /login"]


def test_oversized_request_body_is_refused_before_reading(site):
    """실데이터(STEP 05): 로그인 전에도 32 MiB 첨부를 끝까지 읽었고, viewer의 큰 JSON을 CSRF 검사 전에 통째로 해석했다."""
    anon, v = site["anon"], site["viewer"]
    big = "A" * (3 << 20)
    assert anon.post("/login", data={"username": "x", "password": big}).status_code == 413
    assert v.post("/prefs", content=b'{"theme":"' + big.encode() + b'"}', headers={"content-type": "application/json"}).status_code == 413
    # 길이를 밝히지 않은(chunked) 본문은 얼마나 올지 알 수 없으므로 받지 않는다
    assert anon.post("/login", content=iter([b"username=x&password=y"]), headers={"content-type": "application/x-www-form-urlencoded"}).status_code == 411
    assert v.post("/prefs", data={"theme": "dark"}, headers={"x-csrf-token": v.csrf}).status_code == 303   # 보통 크기는 그대로
    assert anon.post("/login", data={"username": "x", "password": "y"}, headers={"origin": "https://evil.example"}).status_code == 403


def test_redirect_back_stays_inside_the_console(site):
    """실데이터(STEP 05): Referer에 바깥 주소를 넣으면 저장 뒤 그 주소로 이동했다."""
    v, a = site["viewer"], site["analyst"]
    go = lambda cl, url, data, ref: cl.post(url, data=data, headers={"x-csrf-token": cl.csrf, "referer": ref}).headers["location"]
    assert go(v, "/prefs", {"theme": "dark"}, "https://evil.example/x") == "/"
    assert go(v, "/prefs", {"theme": "dark"}, "//evil.example/x") == "/"
    assert go(v, "/prefs", {"theme": "dark"}, "https://testserver.evil.example/x") == "/"
    assert go(v, "/prefs", {"theme": "dark"}, "https://testserver/\\evil.example/x") == "/"       # 브라우저는 \\를 /로 읽는다
    assert go(v, "/prefs", {"theme": "light"}, "https://testserver/incidents?status=new") == "/incidents?status=new"
    assert go(a, "/incidents/1/update", {"op": "rescore"}, "https://evil.example/x") == "/incidents/1"
    assert go(a, "/incidents/1/update", {"op": "rescore"}, "https://testserver/incidents/1?tab=timeline") == "/incidents/1?tab=timeline"
    uid = site["db"].execute("SELECT uid FROM ev.events WHERE kind='alert' LIMIT 1").fetchone()[0]
    assert go(a, "/alerts/bulk", {"op": "ack", "uid": uid}, "https://evil.example/x").startswith("/alerts?")


def test_bad_numbers_in_the_address_are_not_server_errors(site):
    """실데이터(STEP 05): 숫자 자리에 글자나 SQLite가 담지 못하는 큰 수를 넣으면 500이 났다."""
    ad = site["admin"]
    huge = "9" * 20
    for url in ("/metrics?days=abc", "/mitre?days=abc", f"/metrics?days={huge}", f"/mitre?days=-{huge}", f"/api/live?from={huge}", f"/explorer?to={huge}",
                f"/api/search?cursor={huge},1", "/api/search?limit=abc", f"/incidents/{huge}", f"/runs/{huge}", "/audit?before=abc", f"/audit?before={huge}"):
        assert ad.get(url).status_code in (200, 400, 404), url
    assert ad.get("/metrics?days=7").status_code == 200 and ad.get("/mitre?days=30").status_code == 200


def test_initial_admin_password_file_is_removed_once_the_password_changes(site, tmp_path, monkeypatch):
    """STEP 05: 초기 관리자 비밀번호 파일이 비밀번호를 바꾼 뒤에도 남아 있었다(값은 무효지만 남길 이유가 없다)."""
    from soc import auth, db, web
    f = tmp_path / "initial-admin-password"
    monkeypatch.setenv("HNSOC_INITIAL_ADMIN_FILE", str(f))
    c = db.open_soc(str(tmp_path / "soc.db"))
    web.bootstrap_admin(c)
    assert f.exists() and oct(os.stat(f).st_mode & 0o777) == "0o600"
    uid = c.execute("SELECT id FROM users WHERE username='admin'").fetchone()[0]
    auth.set_password(c, uid, "New-passw0rd-for-test!")
    web.forget_initial_admin(c)
    assert not f.exists()
    web.forget_initial_admin(c)                            # 파일이 없어도 오류가 아니다


def test_trust_shows_security_checks(site, tmp_path):
    """보안 검사 결과는 문서를 그대로 읽어 보여 주고, 고친 항목·확인하지 못한 항목은 통과 수에 섞이지 않는다."""
    from soc import config
    from soc.routes import system
    f = tmp_path / "SECURITY_CHECKS.md"
    f.write_text("# x\n\n## 접근\n| 항목 | 결과 | 확인한 날 | 근거 |\n|---|---|---|---|\n| 가 | PASS | 2026-12-14 | e1 |\n| 나 | 수정함 — 재실행 통과 | 2026-12-14 | e2 |\n"
                 "| 다 | 미확인(도구 없음) | - | - |\n\n## 입력\n| 항목 | 결과 | 확인한 날 | 근거 |\n|---|---|---|---|\n| 라 | PASS | 2026-12-14 | e3 |\n", encoding="utf-8")
    inv = system.feature_inventory(f)
    assert [s["title"] for s in inv] == ["접근", "입력"] and len(inv[0]["rows"]) == 3
    assert system.tally(inv, system.SEC_LABELS, 1) == {"PASS": 2, "수정함": 1, "미확인": 1}
    real = system.tally(system.feature_inventory(config.ROOT / "docs" / "SECURITY_CHECKS.md"), system.SEC_LABELS, 1)
    assert sum(real.values()) >= 60 and set(real) <= set(system.SEC_LABELS) and real.get("미확인", 0) >= 1   # 모든 행이 세 라벨 중 하나, 못 한 것도 적혀 있다
    page = site["viewer"].get("/trust").text
    assert "보안 검사" in page and "docs/SECURITY_CHECKS.md" in page and "FEATURE_INVENTORY.md" in page
    assert f'<b>{real["PASS"]}</b>' in page and f'<b>{real["미확인"]}</b>' in page



def test_admin_deletes_only_disabled_accounts(site):
    """시험 계정을 지울 길이 없어 비활성 계정이 쌓였다. 비활성화한 계정만, 자기 자신이 아닐 때만 지운다."""
    from soc import auth
    a, c = site["admin"], site["db"]
    auth.create_user(c, "temp1", PW, "viewer")
    uid = c.execute("SELECT id FROM users WHERE username='temp1'").fetchone()[0]
    post = lambda cl, **d: cl.post("/settings/users", data={"_csrf": cl.csrf, **d})
    assert post(site["analyst"], op="delete", id=uid).status_code == 403
    assert post(a, op="delete", id=uid).status_code == 400                      # 아직 활성: 거부
    assert post(a, op="delete", id=1).status_code == 400                        # 자기 자신
    assert post(a, op="disable", id=uid).status_code == 303
    assert post(a, op="delete", id=uid).status_code == 303
    assert not c.execute("SELECT 1 FROM users WHERE id=?", (uid,)).fetchone()
    assert not c.execute("SELECT 1 FROM sessions WHERE user_id=?", (uid,)).fetchone()
    assert c.execute("SELECT target FROM audit WHERE action='user.delete'").fetchone()[0] == "temp1"
    assert "temp1" not in a.get("/settings").text
