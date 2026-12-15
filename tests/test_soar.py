"""SOAR 실행기 테스트. Wazuh는 스텁이다(실제 차단·해제 실증은 Scenario 01B에서 실제 에이전트로 한다).
스텁이 확인해 주는 것은 실행기의 논리다: 승인 전 미실행, 해시 무결성, 독립 관측이 없으면 실패, 중복 실행 잠금."""
import json

import pytest

from soc import config, db, incidents, soar
from soc.normalize import INSERT_SQL, normalize

IP = "203.0.113.7"


class StubWazuh:
    agents = [{"id": "000", "name": "soc", "status": "active", "ip": "127.0.0.1"},
              {"id": "001", "name": "web-01", "status": "active", "ip": "192.168.111.161"},
              {"id": "002", "name": "win-01", "status": "active", "ip": "192.168.111.162", "os": {"platform": "windows"}}]

    def __init__(self, ev, observe=True):
        self.ev, self.observe, self.calls = ev, observe, []

    def agent(self, agent_id):
        return next((a for a in self.agents if a["id"] == agent_id), None)

    def active_response(self, agent_id, command, arguments=None, alert=None):
        self.calls.append((agent_id, command, alert))
        if self.observe:  # 에이전트의 active-responses.log가 경보로 돌아온 상황(적용 651, 만료 652, Windows netsh는 둘 다 657)
            for n, (rule, cmd) in enumerate((("651", "add"), ("652", "delete"))):
                rule = "657" if command.startswith("netsh") else rule
                line = json.dumps({"timestamp": "2099-01-01T00:00:0%d.000+0000" % n, "id": f"ar.{rule}.{cmd}.{len(self.calls)}",
                                   "agent": {"id": agent_id, "name": "web-01"}, "rule": {"id": rule, "level": 3,
                                   "description": "Host Blocked/Unblocked by firewall-drop Active Response"},
                                   "data": {"command": cmd, "parameters": {
                                       "alert": {"data": {"srcip": alert["data"]["srcip"]}},
                                       "program": "active-response/bin/" + ("netsh.exe" if rule == "657" else "firewall-drop")}},
                                   "full_log": f"active-response/bin/firewall-drop {alert['data']['srcip']}"},
                                  separators=(",", ":"))  # Wazuh의 JSON 출력처럼 공백 없이
                self.ev.execute(INSERT_SQL, normalize(line, "alert", 1, n, db.now_ms()))
        return {"affected_items": [agent_id]}


class NoPool:
    def submit(self, *a, **k):
        pass


@pytest.fixture
def env(tmp_path, monkeypatch):
    ev = db.init_events(str(tmp_path / "events.db"))
    c = db.open_soc(str(tmp_path / "soc.db"), str(tmp_path / "events.db"))
    cfg = config.load(str(tmp_path / "none.yaml"))
    cfg = {**cfg, "data_dir": str(tmp_path)}
    w = StubWazuh(ev)
    monkeypatch.setattr(soar, "_pool", NoPool())
    monkeypatch.setattr(soar, "_state", {"cfg": cfg, "wazuh": w})
    iid = incidents.create(c, "반복 인증 실패 — " + IP, "correlation", "correlation", "automation")
    return c, cfg, w, iid


def run_row(c, rid):
    return c.execute("SELECT * FROM playbook_runs WHERE id=?", (rid,)).fetchone()


def steps(c, rid):
    return {s["step_id"]: s["status"] for s in c.execute("SELECT * FROM run_steps WHERE run_id=? ORDER BY idx", (rid,))}


def nosleep(_):
    pass


def test_block_playbook_full_path(env):
    c, cfg, w, iid = env
    rid = soar.request_run(c, cfg, "pb-block-ip", iid, {"agent_id": "001", "src_ip": IP}, "analyst1")
    soar.execute(c, cfg, rid, sleep=nosleep)
    assert run_row(c, rid)["status"] == "waiting_approval" and not w.calls  # 승인 전에는 엔진을 건드리지 않는다
    with pytest.raises(soar.ActionError):
        soar.approve(c, rid, "admin", "0" * 64)                              # 다른 내용을 본 승인은 거부
    soar.approve(c, rid, "admin", run_row(c, rid)["params_hash"], reason="lab")
    soar.execute(c, cfg, rid, sleep=nosleep)
    r = run_row(c, rid)
    assert r["status"] == "succeeded" and r["approved_by"] == "admin", (r["error"], steps(c, rid))
    assert set(steps(c, rid).values()) == {"succeeded"}
    assert w.calls == [("001", "firewall-drop180", {"data": {"srcip": IP}, "rule": {"id": "100900", "description": f"HNSOC SOAR run {rid}"}})]
    assert c.execute("SELECT status FROM incidents WHERE id=?", (iid,)).fetchone()[0] == "contained"
    notes = [e["note"] for e in c.execute("SELECT note FROM evidence WHERE incident_id=?", (iid,))]
    assert "차단 적용 관측" in notes and "차단 해제 관측" in notes  # 관측 경보가 증거로 남는다


def test_api_success_without_observation_is_failure(env, monkeypatch):
    c, cfg, w, iid = env
    w.observe = False
    monkeypatch.setitem(soar.ACTIONS["wazuh.ar.firewall_drop"], "verify_timeout", 0)
    rid = soar.request_run(c, cfg, "pb-block-ip", iid, {"agent_id": "001", "src_ip": IP}, "analyst1")
    soar.execute(c, cfg, rid, sleep=nosleep)
    soar.approve(c, rid, "admin", run_row(c, rid)["params_hash"])
    soar.execute(c, cfg, rid, sleep=nosleep)
    r = run_row(c, rid)
    assert len(w.calls) == 1 and r["status"] == "failed" and "검증 실패" in r["error"]
    assert steps(c, rid)["block"] == "failed" and steps(c, rid)["contained"] == "skipped"
    assert c.execute("SELECT status FROM incidents WHERE id=?", (iid,)).fetchone()[0] != "contained"


def test_tampering_after_approval_is_refused(env):
    c, cfg, w, iid = env
    rid = soar.request_run(c, cfg, "pb-block-ip", iid, {"agent_id": "001", "src_ip": IP}, "analyst1")
    soar.execute(c, cfg, rid, sleep=nosleep)
    soar.approve(c, rid, "admin", run_row(c, rid)["params_hash"])
    c.execute("UPDATE playbook_runs SET params=? WHERE id=?", (json.dumps({"agent_id": "001", "src_ip": "198.51.100.1"}), rid))
    soar.execute(c, cfg, rid, sleep=nosleep)
    assert run_row(c, rid)["status"] == "failed" and "무결성" in run_row(c, rid)["error"] and not w.calls


def test_protected_targets_and_duplicate_lock(env):
    c, cfg, w, iid = env
    for target in ({"agent_id": "000", "src_ip": IP}, {"agent_id": "001", "src_ip": "127.0.0.1"},
                   {"agent_id": "001", "src_ip": "192.168.111.161"}, {"agent_id": "001", "src_ip": "not-an-ip"}):
        with pytest.raises(soar.ActionError):
            soar.request_run(c, cfg, "pb-block-ip", iid, target, "analyst1")
    soar.request_run(c, cfg, "pb-block-ip", iid, {"agent_id": "001", "src_ip": IP}, "analyst1")
    with pytest.raises(soar.ActionError, match="이미 진행 중"):
        soar.request_run(c, cfg, "pb-block-ip", iid, {"agent_id": "001", "src_ip": IP}, "analyst2")


@pytest.mark.parametrize("target", [
    {"agent_id": "0", "src_ip": IP}, {"agent_id": "00", "src_ip": IP}, {"agent_id": "0000", "src_ip": IP},   # Manager(000)의 다른 표기
    {"agent_id": "all", "src_ip": IP}, {"agent_id": "001,000", "src_ip": IP}, {"agent_id": " 001", "src_ip": IP},
    {"agent_id": "999", "src_ip": IP}, {"agent_id": 1, "src_ip": IP},   # 등록되지 않은 에이전트, 글자가 아닌 값
    {"src_ip": IP}, {"agent_id": "001"},               # 대상 누락
    {"agent_id": "001", "src_ip": "::ffff:127.0.0.1"}, {"agent_id": "001", "src_ip": "::ffff:192.168.111.161"},  # 보호 주소의 IPv6 표기
    {"agent_id": "001", "src_ip": "::ffff:c0a8:6fa1"}, {"agent_id": "001", "src_ip": "203.0.113.0/24"},
])
def test_block_request_refuses_disguised_and_unknown_targets(env, target):
    """실데이터(STEP 05): 이 값들이 요청 검사를 지나 승인 대기까지 갔다. 보호 대상 검사는 표기를 바꿔도 같아야 한다."""
    c, cfg, w, iid = env
    with pytest.raises(soar.ActionError):
        soar.request_run(c, cfg, "pb-block-ip", iid, target, "analyst1")
    assert c.execute("SELECT count(*) FROM playbook_runs").fetchone()[0] == 0


def test_restart_marks_running_as_interrupted_not_rerun(env):
    c, cfg, w, iid = env
    rid = soar.request_run(c, cfg, "pb-block-ip", iid, {"agent_id": "001", "src_ip": IP}, "analyst1")
    c.execute("UPDATE playbook_runs SET status='verifying' WHERE id=?", (rid,))
    assert soar.mark_interrupted(c) == 1 and run_row(c, rid)["status"] == "interrupted"
    soar.execute(c, cfg, rid, sleep=nosleep)
    assert run_row(c, rid)["status"] == "interrupted" and not w.calls


def test_playbook_validation_rejects_unsafe_definitions():
    ok = {"id": "pb-x1", "steps": [{"id": "a", "type": "approval"}, {"id": "b", "action": "wazuh.ar.firewall_drop"}]}
    assert soar.validate(ok) == []
    assert soar.validate({"id": "pb-x2", "steps": [{"id": "b", "action": "wazuh.ar.firewall_drop"}]})      # 승인 없는 차단
    assert soar.validate({"id": "pb-x3", "steps": [{"id": "b", "action": "shell.exec", "params": {"cmd": "id"}}]})  # 미등록 Action
    assert soar.validate({"id": "pb-x4", "steps": [{"id": "b", "action": "notify.note", "params": {"message": "m", "extra": 1}}]})


def test_block_verification_needs_the_exact_ip(env):
    """10.0.0.10의 차단 관측이 10.0.0.1 요청의 검증 근거가 되면 안 된다."""
    c, cfg, w, iid = env
    w.active_response("001", "firewall-drop180", alert={"data": {"srcip": "198.51.100.10"}})
    ctx = {"db": c}
    hit = soar._ar_alert(ctx, {"agent_id": "001", "src_ip": "198.51.100.10"}, {"requested_at": 0}, "add")
    miss = soar._ar_alert(ctx, {"agent_id": "001", "src_ip": "198.51.100.1"}, {"requested_at": 0}, "add")
    assert hit and miss is None


def test_malformed_playbook_file_does_not_break_the_list(env, tmp_path):
    c, cfg, w, iid = env
    d = tmp_path / "playbooks"
    d.mkdir()
    (d / "empty.yaml").write_text("")
    (d / "list.yaml").write_text("- a\n- b\n")
    (d / "noid.yaml").write_text("steps: []\n")
    (d / "badtrigger.yaml").write_text("id: pb-bad\ntrigger: manual\nsteps: [{id: n, action: notify.note, params: {message: m}}]\n")
    pbs = soar.load_playbooks(cfg)
    assert "pb-block-ip" in pbs and not pbs["pb-block-ip"]["_errors"]
    for name in ("empty.yaml", "list.yaml", "noid.yaml"):
        assert pbs[name]["_errors"]
    assert pbs["pb-bad"]["_errors"]
    with pytest.raises(soar.ActionError):
        soar.request_run(c, cfg, "pb-bad", iid, {}, "analyst1")


def test_windows_agent_uses_netsh_and_is_verified_by_rule_657(env):
    c, cfg, w, iid = env
    rid = soar.request_run(c, cfg, "pb-block-ip", iid, {"agent_id": "002", "src_ip": IP}, "analyst1")
    soar.execute(c, cfg, rid, sleep=nosleep)
    soar.approve(c, rid, "admin", run_row(c, rid)["params_hash"], reason="lab")
    soar.execute(c, cfg, rid, sleep=nosleep)
    assert [call[1] for call in w.calls] == ["netsh180"]
    assert run_row(c, rid)["status"] == "succeeded" and steps(c, rid)["await-unblock"] == "succeeded"


def test_verification_accepts_only_the_requested_program(env):
    """netsh의 657 경보가 firewall-drop 요청의 근거가 되면 안 되고, 방화벽이 꺼졌다는 경고가 있으면 netsh는 실패다."""
    c, cfg, w, iid = env
    w.active_response("002", "netsh180", alert={"data": {"srcip": IP}})
    ctx, p = {"db": c}, {"agent_id": "002", "src_ip": IP}
    assert soar._ar_alert(ctx, p, {"requested_at": 0, "program": "netsh"}, "add")
    assert soar._ar_alert(ctx, p, {"requested_at": 0, "program": "firewall-drop"}, "add") is None
    assert soar._ar_alert(ctx, p, {"requested_at": 0}, "delete") is None      # program이 없던 옛 기록은 firewall-drop
    assert not soar._netsh_no_effect(ctx, p, {"requested_at": 0, "program": "netsh"})
    line = json.dumps({"timestamp": "2099-01-01T00:00:00.000+0000", "agent": {"id": "002"},
                       "full_log": 'netsh.exe: {"message":"Active response may not have an effect"}'})
    w.ev.execute(INSERT_SQL, normalize(line, "event", 1, 99, db.now_ms()))
    assert soar._netsh_no_effect(ctx, p, {"requested_at": 0, "program": "netsh"})
    assert soar._fw_verify(ctx, p, {"requested_at": 0, "program": "netsh"}) == (False, soar.NO_EFFECT)


def test_wazuh_partial_response_is_error_with_data():
    """Wazuh API의 '일부만 성공'(error 2)은 오류로 남되 받은 항목을 들고 온다. 전부 실패(error 1)는 들고 오지 않는다."""
    from soc.wazuh import Wazuh, WazuhError
    data = {"affected_items": [{"id": 5501}], "failed_items": [{"id": [99999]}]}
    w = Wazuh.__new__(Wazuh)
    w._token = lambda kind: "t"
    for code, want in ((2, data), (1, None)):
        resp = type("R", (), {"status_code": 200, "json": lambda self, c=code: {"error": c, "message": "x", "data": data}})()
        w._client = lambda r=resp: type("C", (), {"request": lambda self, *a, **k: r})()
        with pytest.raises(WazuhError) as e:
            w.get("/rules")
        assert e.value.partial == want
