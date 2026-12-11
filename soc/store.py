"""이벤트 저장소 접근 경계. events.db를 읽는 SQL은 이 파일에만 둔다(웹은 `ev` 스키마로 읽기 전용 ATTACH).
모든 값은 파라미터 바인딩. 페이지네이션은 (ts,id) 키셋."""
import collections
import json
import re
import sqlite3
import time

RANGES = {"15m": 900, "1h": 3600, "6h": 21600, "24h": 86400, "7d": 604800, "30d": 2592000}
TOP_FIELDS = {"agent_name", "rule_id", "rule_level", "src_ip", "dst_ip", "user", "decoder", "program", "location"}
COLS = ("id,uid,kind,ts,orig_ts,ingested_at,agent_id,agent_name,rule_id,rule_level,rule_desc,rule_groups,mitre,"
        "src_ip,dst_ip,user,decoder,program,location,message,test")


class QueryError(ValueError):
    pass


def fts_query(q):
    """사용자 입력 → 안전한 FTS5 식. 공백 = AND, 각 단어는 구문으로 인용, 끝의 *는 접두 검색, OR는 그대로."""
    out = []
    for tok in re.findall(r'"[^"]*"|\S+', q or ""):
        if tok.upper() == "OR" and out:
            out.append("OR")
            continue
        prefix = tok.endswith("*") and not tok.startswith('"')
        body = tok.strip('"').rstrip("*").replace('"', '""')
        if body:
            out.append(f'"{body}"' + ("*" if prefix else ""))
    while out and out[-1] == "OR":
        out.pop()
    return " ".join(out)


def time_window(f, now=None):
    """필터의 range/from/to → (from_ms, to_ms)."""
    now = now or int(time.time() * 1000)
    if f.get("from") or f.get("to"):
        try:
            return int(f.get("from") or 0), int(f.get("to") or now)
        except (TypeError, ValueError):
            raise QueryError("from/to must be epoch milliseconds")
    secs = RANGES.get(f.get("range") or "24h")
    if not secs:
        raise QueryError("unknown range")
    return now - secs * 1000, now


def where(f, fts_newest=None, probe=False, scan=False):
    """전문 조건의 형태 세 가지(결과는 같고 비용이 다르다. 실측은 DECISIONS 18):
    기본 — 일치 집합을 먼저 만든다. 드문 단어에 빠르다.
    probe — 시간 인덱스를 최신부터 따라가며 행마다 일치 여부만 확인한다. 흔한 단어의 '최근 N건'에 빠르다.
    fts_newest=N — 최근 반입된 일치 N건으로 줄인다(집계 표본용. 정확한 목록에는 쓰지 않는다)."""
    lo, hi = time_window(f)
    w, p = ["e.ts BETWEEN ? AND ?"], [lo, hi]
    if f.get("kind") in ("alert", "event"):
        w.append("e.kind=?"); p.append(f["kind"])
    for key, col in (("agent", "e.agent_id"), ("rule", "e.rule_id"), ("user", "e.user"), ("decoder", "e.decoder"),
                     ("location", "e.location")):
        if f.get(key):
            w.append(f"{col}=?"); p.append(f[key])
    if f.get("agent_name"):
        w.append("e.agent_name=?"); p.append(f["agent_name"])
    if f.get("ip"):
        w.append("(e.src_ip=? OR e.dst_ip=?)"); p += [f["ip"], f["ip"]]
    if f.get("group"):
        w.append("e.rule_groups LIKE ?"); p.append(f"%,{f['group']},%")
    if f.get("level"):
        try:
            w.append("e.rule_level>=?"); p.append(int(f["level"]))
        except ValueError:
            raise QueryError("level must be a number")
    if not f.get("test"):
        w.append("e.test=0")
    if f.get("no_twins"):
        # 경보가 된 로그는 archives에도 같은 Wazuh id·규칙으로 한 번 더 있다(실데이터 확인). 그 이벤트 쪽을 뺀다.
        w.append("NOT (e.kind='event' AND e.rule_id IS NOT NULL AND EXISTS (SELECT 1 FROM ev.events a"
                 " WHERE a.uid = 'a:' || json_extract(e.raw, '$.id') AND a.rule_id = e.rule_id))")
    q = fts_query(f.get("q"))
    if q and fts_newest:
        # rowid는 반입 순서라 시각과 거의 같은 순서다. 기간 끝 시각의 rowid를 상한으로 두고 그 아래에서 최근 N건만 본다.
        w.append("e.id IN (SELECT rowid FROM ev.events_fts WHERE events_fts MATCH ? AND rowid <= ifnull((SELECT id FROM"
                 " ev.events WHERE ts<=? ORDER BY ts DESC LIMIT 1), 0) ORDER BY rowid DESC LIMIT ?)")
        p += [q, hi, fts_newest]
    elif q and probe:
        w.append("EXISTS (SELECT 1 FROM ev.events_fts WHERE events_fts MATCH ? AND rowid=e.id)"); p.append(q)
    elif q:
        # scan: 단항 +로 rowid 조회를 막아 시간 인덱스(ev_ts, 커버링)를 훑으며 일치 여부만 본다. 일치가 많은 검색어의 집계용
        w.append(("+" if scan else "") + "e.id IN (SELECT rowid FROM ev.events_fts WHERE events_fts MATCH ?)"); p.append(q)
    return " AND ".join(w), p


def _run(c, sql, p):
    try:
        return c.execute(sql, p).fetchall()
    except sqlite3.OperationalError as e:
        if "fts5" in str(e) or "syntax" in str(e):
            raise QueryError(f"검색식 오류: {e}")
        raise


COMMON_HITS = 5000   # 일치가 이보다 많은 검색어는 '흔한 단어'로 보고 probe 형태를 먼저 시도한다
PROBE_BUDGET_MS = 250  # 흔하지만 이 기간에는 드문 단어면 probe가 오래 걸린다 → 예산을 넘기면 기본 형태로


def _common(c, q):
    return _run(c, "SELECT count(*) FROM (SELECT rowid FROM ev.events_fts WHERE events_fts MATCH ? LIMIT ?)",
                [q, COMMON_HITS + 1])[0][0] > COMMON_HITS


def _run_within(c, sql, p, ms):
    """예산(ms) 안에 끝나면 결과, 넘기면 None."""
    deadline = time.perf_counter() + ms / 1000
    c.set_progress_handler(lambda: time.perf_counter() > deadline, 5000)
    try:
        return _run(c, sql, p)
    except sqlite3.OperationalError as e:
        if "interrupt" in str(e):
            return None
        raise
    finally:
        c.set_progress_handler(None, 0)


def search(c, f, limit=100, cursor=None):
    """반환: (rows, next_cursor). cursor = 'ts,id' (이전 페이지의 마지막 행)."""
    try:
        after = [int(x) for x in cursor.split(",")] if cursor else None
        if after and len(after) != 2:
            raise ValueError
    except ValueError:
        raise QueryError("bad cursor")
    limit = max(1, min(int(limit), 500))

    def sql(probe):
        w, p = where(f, probe=probe)
        if after:
            w += " AND (e.ts, e.id) < (?, ?)"; p += after
        return f"SELECT {COLS} FROM ev.events e WHERE {w} ORDER BY e.ts DESC, e.id DESC LIMIT ?", p + [limit + 1]
    q, rows = fts_query(f.get("q")), None
    if q and _common(c, q):
        rows = _run_within(c, *sql(True), PROBE_BUDGET_MS)
    if rows is None:
        rows = _run(c, *sql(False))
    nxt = None
    if len(rows) > limit:
        rows = rows[:limit]
        nxt = f"{rows[-1]['ts']},{rows[-1]['id']}"
    return rows, nxt


def histogram(c, f, buckets=48):
    lo, hi = time_window(f)
    step = max(1000, (hi - lo) // buckets)
    # 흔한 단어는 일치 행을 하나씩 읽으면 느리다(실측 23만 건: 1.3초 → 0.08초). 드문 단어는 기존 형태가 빠르다(0.5 ms vs 55 ms)
    q = fts_query(f.get("q"))
    w, p = where(f, scan=bool(q) and _common(c, q))
    rows = _run(c, f"SELECT (e.ts-?)/? b, e.kind, count(*) n FROM ev.events e WHERE {w} GROUP BY b, e.kind",
                [lo, step] + p)
    out = [{"t": lo + i * step, "alert": 0, "event": 0} for i in range(buckets + 1)]
    for r in rows:
        if 0 <= r["b"] <= buckets:
            out[r["b"]][r["kind"]] = r["n"]
    return {"step": step, "buckets": out}


def top(c, f, field, n=10):
    if field not in TOP_FIELDS:
        raise QueryError("unknown field")
    w, p = where(f)
    return _run(c, f"SELECT e.{field} v, count(*) n FROM ev.events e WHERE {w} AND e.{field} IS NOT NULL"
                   f" GROUP BY e.{field} ORDER BY n DESC LIMIT ?", p + [n])


FACET_SAMPLE = 20000


def facets(c, f, fields, n=6):
    """필드별 상위 값. 최근 일치 FACET_SAMPLE건만 센다 — 전체를 세면 100만 건에서 필드마다 1초가 넘는다(실측, DECISIONS 18).
    반환: ({필드: [{v, n}]}, 표본 여부). 일치 건수가 표본 크기보다 적으면 정확한 값이다."""
    if any(x not in TOP_FIELDS for x in fields):
        raise QueryError("unknown field")
    w, p = where(f, fts_newest=FACET_SAMPLE)
    rows = _run(c, f"SELECT {', '.join('e.' + x for x in fields)} FROM ev.events e WHERE {w} ORDER BY e.ts DESC LIMIT ?",
                p + [FACET_SAMPLE])
    out = {}
    for i, x in enumerate(fields):
        cnt = collections.Counter(r[i] for r in rows if r[i] is not None)
        out[x] = [{"v": v, "n": k} for v, k in cnt.most_common(n)]
    return out, len(rows) >= FACET_SAMPLE


def count(c, f):
    w, p = where(f)
    return _run(c, f"SELECT count(*) n FROM ev.events e WHERE {w}", p)[0]["n"]


def get(c, uid):
    return c.execute("SELECT * FROM ev.events WHERE uid=?", (uid,)).fetchone()


def get_many(c, uids):
    return c.execute(f"SELECT * FROM ev.events WHERE uid IN ({','.join('?' * len(uids))})", list(uids)).fetchall() if uids else []


def alerts_after(c, last_id, limit=2000):
    """상관분석용: id 순으로 새 경보."""
    return c.execute(f"SELECT {COLS} FROM ev.events e WHERE e.id>? AND e.kind='alert' ORDER BY e.id LIMIT ?",
                     (last_id, limit)).fetchall()


def max_id(c):
    return c.execute("SELECT ifnull(max(id),0) FROM ev.events").fetchone()[0]


def related_event(c, alert):
    """경보 → archives 원본 이벤트 연결(실험적): 같은 agent·location·message, 시각 ±2초. 없으면 None(연결 불확실)."""
    return c.execute(
        "SELECT uid FROM ev.events WHERE kind='event' AND agent_id IS ? AND ts BETWEEN ? AND ? AND location IS ?"
        " AND message IS ? ORDER BY abs(ts-?) LIMIT 1",
        (alert["agent_id"], alert["ts"] - 2000, alert["ts"] + 2000, alert["location"], alert["message"], alert["ts"])
    ).fetchone()


def sources(c, now=None):
    """데이터 소스(agent × location)별 마지막 수신·유입량. events(archives) 기준, 없으면 alert도 포함."""
    now = now or int(time.time() * 1000)
    return c.execute(
        "SELECT agent_id, agent_name, location, decoder, max(ts) last_ts, count(*) n24, count(DISTINCT ts/3600000) hours,"
        # INDEXED BY: 시간 인덱스(ts,kind,test)로 부하·합성 행을 먼저 거른다. 없으면 자산 인덱스로 표 전체를 훑는다(47만 건에서 2.5초 → 0.1초)
        " sum(ts>=?) n1h, sum(kind='alert') alerts FROM ev.events INDEXED BY ev_ts WHERE ts>=? AND test=0"
        " GROUP BY agent_id, location ORDER BY agent_id, n24 DESC", (now - 3600_000, now - 86400_000)).fetchall()


def agent_last_seen(c):
    return {r["agent_id"]: r["t"] for r in
            c.execute("SELECT agent_id, max(ts) t FROM ev.events WHERE ts>=? GROUP BY agent_id",
                      (int(time.time() * 1000) - 7 * 86400_000,))}


def ingest_status(c):
    return c.execute("SELECT * FROM ev.ingest_status ORDER BY path").fetchall()


def ingest_errors(c, limit=50):
    return c.execute("SELECT * FROM ev.ingest_errors ORDER BY id DESC LIMIT ?", (limit,)).fetchall()


def ingest_delay(c, minutes=15):
    """반입 지연(Manager timestamp → DB 저장) p50/p95 ms. 최근 N분."""
    rows = c.execute("SELECT ingested_at-ts d FROM ev.events WHERE ingested_at>=? ORDER BY d",
                     (int(time.time() * 1000) - minutes * 60_000,)).fetchall()
    if not rows:
        return None
    d = [r["d"] for r in rows]
    return {"n": len(d), "p50": d[len(d) // 2], "p95": d[min(len(d) - 1, int(len(d) * 0.95))], "max": d[-1]}


def totals(c):
    return {r["kind"]: r["n"] for r in c.execute("SELECT kind, count(*) n FROM ev.events GROUP BY kind")}


# ---- 경보 센터(경보 + soc.db의 분류 상태) -----------------------------------
_STATE = {"open": "(s.status IS NULL OR s.status IN ('new','ack')) AND s.suppressed_by IS NULL",
          "new": "s.status IS NULL OR (s.status='new' AND s.suppressed_by IS NULL)", "ack": "s.status='ack'",
          "closed": "s.status='closed'", "false_positive": "s.status='false_positive'",
          "suppressed": "s.suppressed_by IS NOT NULL", "all": "1"}


def _alert_where(f):
    f = dict(f, kind="alert")
    w, p = where(f)
    state = f.get("status") or "open"
    if state not in _STATE:
        raise QueryError("unknown status")
    w += f" AND ({_STATE[state]})"
    if f.get("assignee"):
        w += " AND s.assignee=?"; p.append(f["assignee"])
    return w, p


def alerts(c, f, limit=100, cursor=None):
    w, p = _alert_where(f)
    if cursor:
        try:
            ts, i = (int(x) for x in cursor.split(","))
        except ValueError:
            raise QueryError("bad cursor")
        w += " AND (e.ts, e.id) < (?, ?)"; p += [ts, i]
    rows = _run(c, f"SELECT {','.join('e.' + x for x in COLS.split(','))}, ifnull(s.status,'new') status, s.assignee,"
                   f" s.incident_id, s.suppressed_by FROM ev.events e LEFT JOIN alert_state s ON s.uid=e.uid"
                   f" WHERE {w} ORDER BY e.ts DESC, e.id DESC LIMIT ?", p + [limit + 1])
    nxt = None
    if len(rows) > limit:
        rows = rows[:limit]
        nxt = f"{rows[-1]['ts']},{rows[-1]['id']}"
    return rows, nxt


def alert_groups(c, f, limit=200):
    """중복 묶음: 같은 규칙·자산의 경보를 한 줄로."""
    w, p = _alert_where(f)
    return _run(c, f"SELECT e.rule_id, e.rule_level, e.rule_desc, e.agent_id, e.agent_name, count(*) n, max(e.ts) last_ts,"
                   f" min(e.ts) first_ts, count(DISTINCT e.src_ip) ips, sum(s.incident_id IS NOT NULL) linked"
                   f" FROM ev.events e LEFT JOIN alert_state s ON s.uid=e.uid WHERE {w}"
                   f" GROUP BY e.rule_id, e.agent_id ORDER BY e.rule_level DESC, last_ts DESC LIMIT ?", p + [limit])


def alert_uids(c, f, limit=500):
    w, p = _alert_where(f)
    return [r["uid"] for r in _run(c, f"SELECT e.uid FROM ev.events e LEFT JOIN alert_state s ON s.uid=e.uid WHERE {w}"
                                      f" ORDER BY e.ts DESC LIMIT ?", p + [limit])]


def severity_distribution(c, since):
    r = c.execute("SELECT sum(rule_level>=15) critical, sum(rule_level BETWEEN 12 AND 14) high,"
                  " sum(rule_level BETWEEN 7 AND 11) medium, sum(rule_level<7) low FROM ev.events"
                  " WHERE kind='alert' AND test=0 AND ts>=?", (since,)).fetchone()
    return {k: r[k] or 0 for k in ("critical", "high", "medium", "low")}


def mitre_counts(c, since):
    """실제 경보의 rule.mitre 매핑 집계. 관측되지 않은 전술·기법은 만들지 않는다."""
    import json
    tactics = {}
    for r in c.execute("SELECT mitre, rule_id, max(rule_desc) d, count(*) n, max(ts) last FROM ev.events WHERE kind='alert'"
                       " AND test=0 AND mitre IS NOT NULL AND ts>=? GROUP BY mitre, rule_id", (since,)):
        m = json.loads(r["mitre"])
        for i, tid in enumerate(m.get("id") or []):
            tech = (m.get("technique") or [])[i] if i < len(m.get("technique") or []) else ""
            for tac in m.get("tactic") or ["(전술 미지정)"]:
                t = tactics.setdefault(tac, {}).setdefault(tid, {"name": tech, "n": 0, "rules": {}, "last": 0})
                t["n"] += r["n"]; t["rules"][r["rule_id"]] = r["d"]; t["last"] = max(t["last"], r["last"])
    return tactics


def rule_history(c, since, limit=300):
    return c.execute("SELECT rule_id, max(rule_level) level, max(rule_desc) d, count(*) n, max(ts) last, count(DISTINCT agent_id) agents"
                     " FROM ev.events WHERE kind='alert' AND test=0 AND ts>=? GROUP BY rule_id ORDER BY n DESC LIMIT ?",
                     (since, limit)).fetchall()


def live(c, after_id, f, limit=100):
    """실시간 모니터: id가 after보다 큰 최신 레코드(반입 순)."""
    w, p = ["e.id>?"], [after_id]
    if f.get("kind") in ("alert", "event"):
        w.append("e.kind=?"); p.append(f["kind"])
    if f.get("agent"):
        w.append("e.agent_id=?"); p.append(f["agent"])
    if f.get("level"):
        w.append("e.rule_level>=?"); p.append(int(f["level"]))
    if not f.get("test"):
        w.append("e.test=0")
    q = fts_query(f.get("q"))
    if q:
        w.append("e.id IN (SELECT rowid FROM ev.events_fts WHERE events_fts MATCH ?)"); p.append(q)
    rows = _run(c, f"SELECT {COLS} FROM ev.events e WHERE {' AND '.join(w)} ORDER BY e.id DESC LIMIT ?", p + [limit])
    return rows[::-1]


def cves(c, since_ms):
    """우리 경보 원문에 나온 CVE만 모은다(외부 피드·패키지 대조 없음).
    설정 점검(SCA) 경보는 자산·점검 항목별 최신 결과로 영향 여부를 가른다: 실패 = 영향, 통과 = 조치됨."""
    from .humanize import CVE_RE
    out = {}
    for r in c.execute("SELECT uid, ts, rule_id, rule_desc, agent_id, agent_name, raw FROM ev.events"
                       " WHERE kind='alert' AND test=0 AND ts>=? AND instr(raw,'CVE-')>0 ORDER BY ts", (since_ms,)):
        j = json.loads(r["raw"])
        data = j.get("data") if isinstance(j.get("data"), dict) else {}
        chk = (data.get("sca") or {}).get("check") if isinstance(data.get("sca"), dict) else None
        chk = chk if isinstance(chk, dict) else {}
        src = (f"sca:{chk.get('id')}", str(chk.get("title") or r["rule_desc"])) if chk else (f"rule:{r['rule_id']}", r["rule_desc"])
        state = {"failed": "affected", "passed": "passed"}.get(chk.get("result"), "na") if chk else "seen"
        for cve in set(CVE_RE.findall(r["raw"])):
            d = out.setdefault(cve, {"cve": cve, "n": 0, "last": 0, "sources": {}, "_h": {}})
            d["n"] += 1
            d["last"] = max(d["last"], r["ts"])
            d["sources"][src[0]] = {"title": src[1], "rule_id": r["rule_id"], "sca": bool(chk)}
            d["_h"][(r["agent_id"], src[0])] = (state, r["agent_name"])  # 시간순이라 마지막에 남는 것이 최신 결과
    for d in out.values():
        hit = {(aid, name) for (aid, _), (st, name) in d["_h"].items() if st in ("affected", "seen")}
        d["affected"] = sorted(hit)
        for key, s in d["sources"].items():
            s["failed"] = any(st == "affected" for (_, k), (st, _) in d["_h"].items() if k == key)
        d["cleared"] = sorted({(aid, name) for (aid, _), (st, name) in d.pop("_h").items()} - hit)
        d["attack"] = any(not s["sca"] for s in d["sources"].values())
    return sorted(out.values(), key=lambda d: (-len(d["affected"]), -d["last"]))
