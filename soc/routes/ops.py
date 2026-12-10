"""관제: 대시보드, 실시간 모니터, 자산·에이전트, SOC 지표, 엔진 상태."""
import os
import shutil
import time

from fastapi import APIRouter, Depends, HTTPException

from .. import incidents, store
from ..db import now_ms
from ..wazuh import WazuhError
from ..masking import mask
from ..webcore import Ctx, cfg, need, render, sev_of_level, state

router = APIRouter()
DAY = 86400_000


def wz():
    return state["wazuh"]


@router.get("/")
def dashboard(ctx: Ctx = Depends(need())):
    c, now = ctx.db, now_ms()
    f = {"range": "24h"}
    hist = store.histogram(c, f)
    tot = {"alert": sum(b["alert"] for b in hist["buckets"]), "event": sum(b["event"] for b in hist["buckets"])}
    inc = c.execute("SELECT sum(status!='closed') open, sum(status='new') new, sum(severity IN ('high','critical') AND status!='closed') hot"
                    " FROM incidents WHERE is_test=0").fetchone()
    runs = {r["status"]: r["n"] for r in c.execute("SELECT status, count(*) n FROM playbook_runs WHERE created>=? GROUP BY status", (now - 7 * DAY,))}
    w = wz()
    agents = {}
    for a in (w.agents if w else []):
        agents[a["status"]] = agents.get(a["status"], 0) + 1
    return render(ctx, "dashboard.html", hist=hist, tot=tot, inc=inc, runs=runs, agents=agents,
                  sev=store.severity_distribution(c, now - DAY), f=f,
                  top_rules=store.top(c, {"range": "24h", "kind": "alert"}, "rule_id", 8),
                  rule_names={r["rule_id"]: r["d"] for r in store.rule_history(c, now - DAY, 50)},
                  top_agents=store.top(c, {"range": "24h", "kind": "alert"}, "agent_name", 8),
                  recent=c.execute("SELECT * FROM incidents WHERE is_test=0 ORDER BY id DESC LIMIT 8").fetchall(),
                  ingest=store.ingest_status(c), delay=store.ingest_delay(c),
                  waiting=c.execute("SELECT count(*) FROM playbook_runs WHERE status='waiting_approval'").fetchone()[0])


@router.get("/live")
def live_page(ctx: Ctx = Depends(need())):
    return render(ctx, "live.html", agents=wz().agents if wz() else [])


@router.get("/api/live")
def api_live(ctx: Ctx = Depends(need())):
    q = ctx.request.query_params
    try:
        after = int(q.get("after") or 0)
        if after == 0:  # 첫 조회는 최근 50건만
            after = max(0, store.max_id(ctx.db) - 50)
        rows = store.live(ctx.db, after, q)
    except (store.QueryError, ValueError) as e:
        raise HTTPException(400, str(e))
    st = store.ingest_status(ctx.db)
    newest = max((r["last_event_ts"] or 0 for r in st), default=0)
    lagb = sum(r["lag_bytes"] or 0 for r in st)
    return {"last": rows[-1]["id"] if rows else after, "lag_bytes": lagb,
            "lag_s": round((now_ms() - newest) / 1000) if lagb and newest else 0 if st else None,
            "rows": [dict(uid=r["uid"], ts=r["ts"], kind=r["kind"], rule_id=r["rule_id"], rule_level=r["rule_level"],
                          rule_desc=r["rule_desc"], agent_name=r["agent_name"], message=mask(r["message"] or "")[0][:300],
                          sev=sev_of_level(r["rule_level"])) for r in rows]}


@router.get("/agents")
def agents(ctx: Ctx = Depends(need())):
    w = wz()
    return render(ctx, "agents.html", w=w, agents=w.agents if w else [], seen=store.agent_last_seen(ctx.db),
                  manager_ip=cfg["web"].get("advertise_ip", ""))


@router.get("/agents/{agent_id}")
def agent_detail(agent_id: str, ctx: Ctx = Depends(need())):
    w = wz()
    a = w.agent(agent_id) if w else None
    if not a:
        raise HTTPException(404, "에이전트가 없습니다")
    info, errors = {}, {}
    for key, path, params in (("os", f"/syscollector/{agent_id}/os", {}), ("hardware", f"/syscollector/{agent_id}/hardware", {}),
                              ("packages", f"/syscollector/{agent_id}/packages", {"limit": 1}),
                              ("ports", f"/syscollector/{agent_id}/ports", {"limit": 30}),
                              ("fim", f"/syscheck/{agent_id}", {"limit": 15, "sort": "-mtime", "select": "file,mtime,size,uname,perm,type"}),
                              ("sca", f"/sca/{agent_id}", {})):
        try:
            d = w.get(path, **params)
            info[key] = {"items": d.get("affected_items", []), "total": d.get("total_affected_items")}
        except WazuhError as e:
            errors[key] = str(e)
    return render(ctx, "agent.html", a=a, info=info, errors=errors,
                  sources=[s for s in store.sources(ctx.db) if s["agent_id"] == agent_id])


@router.get("/metrics")
def metrics(ctx: Ctx = Depends(need())):
    days = int(ctx.request.query_params.get("days", 30))
    m, by = incidents.metrics(ctx.db, now_ms() - days * DAY)
    daily = ctx.db.execute("SELECT strftime('%Y-%m-%d', created/1000, 'unixepoch', 'localtime') d, count(*) n,"
                           " sum(status='closed') closed FROM incidents WHERE created>=? AND is_test=0 GROUP BY d ORDER BY d",
                           (now_ms() - days * DAY,)).fetchall()
    cls = ctx.db.execute("SELECT ifnull(classification,'(미분류)') k, count(*) n FROM incidents WHERE created>=? AND is_test=0"
                         " AND status='closed' GROUP BY k", (now_ms() - days * DAY,)).fetchall()
    return render(ctx, "metrics.html", mx=m, by=by, days=days, daily=daily, cls=cls)


def meminfo():
    out = {}
    with open("/proc/meminfo") as f:
        for line in f:
            k, v = line.split(":")
            out[k] = int(v.split()[0]) * 1024
    return out


def fsize(path):
    try:
        return os.path.getsize(path)
    except OSError:
        return None


def dir_size(path):
    total = 0
    try:
        for root, _, files in os.walk(path):
            for n in files:
                try:
                    total += os.path.getsize(os.path.join(root, n))
                except OSError:
                    pass
    except OSError:
        return None
    return total


def health_data(c):
    w = wz()
    logs = cfg["wazuh"]["logs_dir"]
    du = shutil.disk_usage(cfg["data_dir"])
    pct = round(du.used / du.total * 100, 1)
    summary, errs, wz_err = {}, [], None
    if w and w.status != "down":
        try:
            for item in w.items("/manager/logs/summary"):
                summary.update(item)
            errs = w.items("/manager/logs", level="error", limit=30, sort="-timestamp")
        except WazuhError as e:
            wz_err = str(e)
    # Indexer 의존 기능 관련 오류는 숨기지 않고 "미지원(Lab Edition)"으로 분류해 보여 준다
    indexer = [e for e in errs if "indexer" in (e.get("tag", "") + e.get("description", "")).lower()]
    return dict(w=w, summary=summary, errs=[e for e in errs if e not in indexer], indexer=indexer, wz_err=wz_err,
                ingest=store.ingest_status(c), ingest_errors=store.ingest_errors(c, 20), delay=store.ingest_delay(c),
                totals=store.totals(c), mem=meminfo(), disk=dict(pct=pct, free=du.free, total=du.total,
                level="bad" if pct >= 90 else "warn" if pct >= 80 else "ok"),
                sizes={"events.db": fsize(cfg["events_db"]), "events.db-wal": fsize(cfg["events_db"] + "-wal"),
                       "soc.db": fsize(cfg["soc_db"]), "alerts.json": fsize(os.path.join(logs, "alerts", "alerts.json")),
                       "archives.json": fsize(os.path.join(logs, "archives", "archives.json")),
                       "logs/alerts (회전 포함)": dir_size(os.path.join(logs, "alerts")),
                       "logs/archives (회전 포함)": dir_size(os.path.join(logs, "archives"))})


@router.get("/health")
def health(ctx: Ctx = Depends(need())):
    return render(ctx, "health.html", **health_data(ctx.db))


@router.get("/api/health")
def api_health(ctx: Ctx = Depends(need())):
    d = health_data(ctx.db)
    w = d["w"]
    return {"manager": {"status": w.status if w else "down", "error": w.error if w else None, "daemons": w.daemons if w else {},
                        "version": (w.info or {}).get("version") if w else None},
            "ingest": [dict(r) for r in d["ingest"]], "ingest_delay_ms": d["delay"], "totals": d["totals"],
            "sizes": d["sizes"], "disk": d["disk"], "mem_available": d["mem"]["MemAvailable"],
            "swap_free": d["mem"]["SwapFree"], "time": time.time()}
