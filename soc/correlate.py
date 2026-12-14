"""상관분석·억제. 새 경보를 id 순으로 읽어 (1) 억제 규칙 적용 (2) 상관 규칙 평가 → 사건 생성/증거 추가.
Wazuh의 탐지는 건드리지 않는다: 억제된 경보도 events.db에 그대로 남고 조회할 수 있다."""
import logging
import threading
import time

from . import auth, incidents, store
from .db import now_ms

log = logging.getLogger("hnsoc.correlate")
AUTH_FAIL = ("authentication_failed", "authentication_failures", "invalid_login", "win_authentication_failed")
_fail_sql = "(" + " OR ".join(f"rule_groups LIKE '%,{g},%'" for g in AUTH_FAIL) + ")"


def _groups(a):
    return (a["rule_groups"] or "").strip(",").split(",")


def _is_fail(a):
    return any(g in AUTH_FAIL for g in _groups(a))


def _actor_key(a):
    """인증 계열의 묶음 기준: 출발지 IP 우선, 없으면 자산+사용자."""
    if a["src_ip"]:
        return f"ip:{a['src_ip']}", "src_ip=?", [a["src_ip"]]
    if a["user"]:
        return f"user:{a['agent_id']}/{a['user']}", "agent_id=? AND user=?", [a["agent_id"], a["user"]]
    return None, None, None


# 각 규칙: match(경보) → 평가 대상인가, key(경보) → (묶음 키, SQL 조건, 파라미터), members_sql → 같은 묶음의 구성원 조건
RULES = [
    {"id": "auth_bruteforce", "name": "반복 인증 실패", "window": 600, "threshold": 5,
     "desc": "같은 출발지 IP(없으면 자산+사용자)에서 10분 안에 인증 실패 경보 5건 이상",
     "match": _is_fail, "key": _actor_key, "members": _fail_sql},
    {"id": "auth_fail_then_success", "name": "인증 실패 뒤 성공", "window": 600, "threshold": 3,
     "desc": "같은 출발지 IP(없으면 자산+사용자)에서 10분 안에 인증 실패 3건 이상 뒤 인증 성공",
     "match": lambda a: "authentication_success" in _groups(a), "key": _actor_key, "members": _fail_sql,
     "include_trigger": True},
    {"id": "high_severity", "name": "고위험 단일 경보", "window": 1800, "threshold": 1,
     "desc": "rule.level 12 이상 경보 (같은 자산·규칙은 30분 동안 한 사건으로 묶음)",
     "match": lambda a: (a["rule_level"] or 0) >= 12,
     "key": lambda a: (f"agent:{a['agent_id']}/rule:{a['rule_id']}", "agent_id=? AND rule_id=?", [a["agent_id"], a["rule_id"]]),
     "members": "rule_level>=12"},
    # SCA(설정 점검) 결과는 뺀다: 점검 때마다 level 7 경보가 수십~수백 건 나오지만 침해 신호가 아니다(실데이터에서 확인)
    {"id": "host_multi_signal", "name": "한 자산의 다중 신호", "window": 900, "threshold": 3, "distinct": "rule_id",
     "desc": "같은 자산에서 15분 안에 level 7 이상인 서로 다른 규칙 3종 이상 (설정 점검 SCA 결과는 제외)",
     "match": lambda a: (a["rule_level"] or 0) >= 7 and "sca" not in _groups(a),
     "key": lambda a: (f"agent:{a['agent_id']}", "agent_id=?", [a["agent_id"]]),
     "members": "rule_level>=7 AND ifnull(rule_groups,'') NOT LIKE '%,sca,%'"},
]


def suppression_for(c, a, now=None):
    """경보에 맞는 유효한 억제 규칙(승인됨·기간 내). 조건 필드는 모두 AND, 비어 있으면 무시."""
    for s in c.execute("SELECT * FROM suppressions WHERE enabled=1 AND approved_by IS NOT NULL AND expires>?",
                       (now or now_ms(),)):
        conds = [(s["rule_id"], a["rule_id"]), (s["agent_id"], a["agent_id"]), (s["src_ip"], a["src_ip"]), (s["user"], a["user"])]
        if any(want for want, _ in conds) and all(not want or want == got for want, got in conds):
            return s
    return None


def evaluate(c, a):
    """경보 한 건을 상관 규칙에 대어 본다. 반환: 영향받은 사건 ID 목록."""
    hit = []
    for r in RULES:
        if not r["match"](a):
            continue
        key, cond, params = r["key"](a)
        if not key:
            continue
        lo = a["ts"] - r["window"] * 1000
        # 같은 규칙·묶음의 사건을 사람이 닫았으면 그 시각까지의 경보는 이미 판단한 것이다. 창에 남은 옛 경보로 닫자마자
        # 같은 사건이 다시 열리던 것(실데이터, STEP 04)을 막는다. 닫은 뒤의 경보는 기준을 처음부터 다시 채워야 한다.
        closed = c.execute("SELECT max(closed_at) FROM incidents WHERE corr_rule=? AND corr_key=? AND status='closed'",
                           (r["id"], key)).fetchone()[0]
        members = c.execute(
            f"SELECT uid, rule_id FROM ev.events WHERE kind='alert' AND test=0 AND ts BETWEEN ? AND ? AND {cond}"
            f" AND {r['members']} ORDER BY ts DESC LIMIT 200", [max(lo, (closed or 0) + 1), a["ts"]] + params).fetchall()
        # 억제된 경보는 근거에서 뺀다
        sup = {x["uid"] for x in c.execute(
            f"SELECT uid FROM alert_state WHERE suppressed_by IS NOT NULL AND uid IN ({','.join('?' * len(members))})",
            [m["uid"] for m in members])} if members else set()
        members = [m for m in members if m["uid"] not in sup]
        n = len({m[r["distinct"]] for m in members}) if r.get("distinct") else len(members)
        if n < r["threshold"]:
            continue
        uids = [m["uid"] for m in members] + ([a["uid"]] if r.get("include_trigger") else [])
        inc = c.execute("SELECT id FROM incidents WHERE corr_rule=? AND corr_key=? AND status!='closed'"
                        " AND ifnull(last_event_ts,created)>=? ORDER BY id DESC LIMIT 1", (r["id"], key, lo)).fetchone()
        new = inc is None
        iid = inc["id"] if inc else incidents.create(
            c, f"{r['name']} — {key.split(':', 1)[1]}", "correlation", "correlation", "automation",
            corr_rule=r["id"], corr_key=key)
        added, _ = incidents.add_evidence(c, iid, uids, "correlation", "automation", note=r["desc"])
        if new:
            incidents.tl(c, iid, "analysis", "correlation",
                         f"상관 규칙 '{r['name']}' 충족: {r['desc']} (관측 {n}건, 기준 {r['threshold']})", "automation")
            auth.audit(c, "correlation", "incident.create", iid, {"rule": r["id"], "key": key}, actor_type="automation")
            hit.append((iid, True))
        elif added:
            hit.append((iid, False))
    return hit


def run_once(c, on_incident=None, limit=2000):
    """커서 이후의 새 경보를 처리한다. 처리한 경보 수를 돌려준다."""
    cursor = auth.setting(c, "corr_cursor")
    if cursor is None:  # 최초 실행: 과거 전체가 아니라 지금부터
        auth.set_setting(c, "corr_cursor", store.max_id(c))
        return 0
    rows = store.alerts_after(c, cursor, limit)
    for a in rows:
        if a["test"]:
            continue
        s = suppression_for(c, a)
        if s:
            c.execute("INSERT INTO alert_state(uid,suppressed_by,updated) VALUES (?,?,?) ON CONFLICT(uid) DO UPDATE"
                      " SET suppressed_by=excluded.suppressed_by", (a["uid"], s["id"], now_ms()))
            c.execute("UPDATE suppressions SET hits=hits+1 WHERE id=?", (s["id"],))
            continue
        try:
            hits = evaluate(c, a)
        except (ValueError, TypeError, KeyError, AttributeError) as e:
            # 형식이 비정상인 경보 한 건만 건너뛴다(감사 로그에 남김). DB 오류는 위로 올려 커서를 전진시키지 않고 재시도한다.
            log.exception("correlation skipped alert %s", a["uid"])
            auth.audit(c, "correlation", "correlation.skip", a["uid"], {"error": f"{type(e).__name__}: {e}"[:200]},
                       actor_type="automation")
            continue
        for iid, new in hits:
            if new and on_incident:
                try:
                    on_incident(c, iid)
                except Exception:
                    log.exception("on_incident hook failed for incident %s", iid)
    if rows:
        auth.set_setting(c, "corr_cursor", rows[-1]["id"])
    return len(rows)


def start(state):
    from .webcore import get_db

    def hooks(c, iid):
        for name in ("soar", "ai"):
            mod = state.get(name + "_mod")
            if mod:
                mod.on_incident_created(c, iid)

    def loop():
        while True:
            try:
                n = run_once(get_db(), hooks)
            except Exception:
                log.exception("correlation cycle failed")
                n = 0
            time.sleep(1 if n >= 2000 else 5)
    threading.Thread(target=loop, daemon=True, name="correlate").start()
