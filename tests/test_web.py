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
        "/incidents/1?tab=timeline", "/incidents/1?tab=evidence", "/incidents/1?tab=ai", "/incidents/1?tab=response",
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
        assert "Security dashboard" in site["admin"].get("/").text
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
    """흔한 단어용 probe 형태, 예산 초과 시의 기본 형태, 처음부터 기본 형태가 같은 결과를 낸다."""
    from soc import store
    c, f = site["db"], {"q": "sshd", "range": "7d"}
    base, _ = store.search(c, f, 5)
    assert len(base) == 5
    counts = lambda: [(b["alert"], b["event"]) for b in store.histogram(c, f)["buckets"]]   # 시작 시각은 호출마다 ms 단위로 달라 건수만 비교
    hist = counts()
    monkeypatch.setattr(store, "COMMON_HITS", 2)             # 이 Fixture에서 sshd를 '흔한 단어'로 만든다
    assert counts() == hist and sum(a + e for a, e in hist) > 2   # 인덱스 훑기 형태도 같은 값
    probed, nxt = store.search(c, f, 5)
    page2, _ = store.search(c, f, 5, nxt)
    monkeypatch.setattr(store, "_run_within", lambda *a: None)  # 예산 초과 → 기본 형태로 되돌아감
    fallback, _ = store.search(c, f, 5)
    monkeypatch.undo()
    slow = "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < 50000000) SELECT count(*) FROM n"
    assert store._run_within(c, slow, [], 20) is None           # 오래 걸리는 질의는 예산에서 끊긴다
    assert store._run_within(c, "SELECT 1", [], 1000)[0][0] == 1 and c.execute("SELECT 2").fetchone()[0] == 2
    assert [r["uid"] for r in probed] == [r["uid"] for r in base] == [r["uid"] for r in fallback]
    assert page2 and not {r["uid"] for r in page2} & {r["uid"] for r in probed}
    tops, sampled = store.facets(c, f, ("agent_name", "rule_id"))
    assert tops["agent_name"] and not sampled
    with pytest.raises(store.QueryError):
        store.search(c, f, 5, "1,2,3")
