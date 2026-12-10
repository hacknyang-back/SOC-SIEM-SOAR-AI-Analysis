#!/usr/bin/env python3
"""저장·검색 성능 한계 벤치. 합성 데이터를 별도 디렉터리의 bench DB에만 넣는다(운영 DB와 분리).
실제 반입 경로(Tail → normalize → SQLite/FTS5)와 실제 검색 경로(store)를 그대로 쓴다.

  scripts/bench.py --events 100000 --tokenizer unicode61 --out evidence/M08/bench-100k-unicode61.json
모든 합성 레코드에는 HNSOC-LOADTEST 표식이 붙어 test=1로 저장된다."""
import argparse
import json
import os
import random
import resource
import shutil
import statistics
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from soc import db, store  # noqa: E402
from soc.ingest import Tail  # noqa: E402

RULES = [("5710", 5, "sshd: Attempt to login using a non-existent user", ["sshd", "authentication_failed"]),
         ("5503", 5, "PAM: User login failed.", ["pam", "authentication_failed"]),
         ("5402", 3, "Successful sudo to ROOT executed.", ["sudo"]),
         ("550", 7, "Integrity checksum changed.", ["syscheck"]),
         ("31101", 5, "Web server 400 error code.", ["web", "accesslog"]),
         ("5763", 10, "sshd: brute force trying to get access to the system.", ["sshd", "authentication_failures"])]
AGENTS = [(f"{i:03d}", f"node-{i:02d}") for i in range(1, 9)]


def synth(n, days, seed=1, order="time"):
    """(alerts, archives) 줄 생성기. 경보는 전체의 약 1/3.
    order=time: 실제 로그처럼 시각이 증가한다. random: 시각이 뒤섞인 최악 조건(인덱스 무작위 삽입)."""
    rnd = random.Random(seed)
    now = datetime.now(timezone.utc)
    for i in range(n):
        age = days * 86400 * (1 - (i + rnd.random()) / n) if order == "time" else rnd.uniform(0, days * 86400)
        ts = (now - timedelta(seconds=age)).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "+0000"
        aid, aname = rnd.choice(AGENTS)
        ip = f"203.0.{rnd.randint(0, 40)}.{rnd.randint(1, 254)}"
        user = f"user{rnd.randint(0, 400)}"
        kind = rnd.random()
        if kind < 0.6:
            log = f"sshd[{rnd.randint(100, 99999)}]: Failed password for invalid user {user} from {ip} port {rnd.randint(1024, 65000)} ssh2"
            loc, dec = "/var/log/auth.log", "sshd"
        elif kind < 0.85:
            log = f'{ip} - - "GET /app/item/{rnd.randint(1, 99999)}?q=tok{rnd.randint(0, 5000)} HTTP/1.1" {rnd.choice([200, 200, 404, 500])} {rnd.randint(100, 90000)}'
            loc, dec = "/var/log/nginx/access.log", "web-accesslog"
        else:
            log = f"sudo: {user} : TTY=pts/{rnd.randint(0, 9)} ; PWD=/home/{user} ; USER=root ; COMMAND=/usr/bin/systemctl restart svc{rnd.randint(0, 50)}"
            loc, dec = "journald", "sudo"
        d = {"timestamp": ts, "id": f"bench.{i}", "agent": {"id": aid, "name": aname, "ip": f"10.0.0.{int(aid)}"},
             "manager": {"name": "bench"}, "full_log": f"HNSOC-LOADTEST {log}", "decoder": {"name": dec}, "location": loc,
             "data": {"srcip": ip, "srcuser": user}}
        if i % 3 == 0:
            r = rnd.choice(RULES)
            yield "alert", json.dumps({**d, "rule": {"id": r[0], "level": r[1], "description": r[2], "groups": r[3]}})
        else:
            yield "event", json.dumps(d)


def pct(xs, p):
    xs = sorted(xs)
    return round(xs[min(len(xs) - 1, int(len(xs) * p))], 2)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--events", type=int, default=100_000)
    ap.add_argument("--days", type=float, default=7)
    ap.add_argument("--tokenizer", default="unicode61")
    ap.add_argument("--dir", help="작업 디렉터리(기본: 임시, 끝나면 삭제)")
    ap.add_argument("--out")
    ap.add_argument("--repeat", type=int, default=30)
    ap.add_argument("--order", choices=["time", "random"], default="time")
    ap.add_argument("--requery", action="store_true", help="--dir에 남아 있는 bench.db로 질의만 다시 잰다(반입 수치는 --out의 이전 값 유지)")
    a = ap.parse_args()
    work = a.dir or tempfile.mkdtemp(prefix="hnsoc-bench-")
    os.makedirs(work, exist_ok=True)
    dbp = os.path.join(work, "bench.db")
    if a.requery:
        prev = json.load(open(a.out))
        n, raw_bytes, ingest_s = prev["generated"], prev["raw_json_bytes"], prev["ingest_seconds"]
        total = __import__("sqlite3").connect(dbp).execute("SELECT count(*) FROM events").fetchone()[0]
    else:
        paths = {k: os.path.join(work, f"{k}.json") for k in ("alert", "event")}
        files = {k: open(p, "w") for k, p in paths.items()}
        n = {"alert": 0, "event": 0}
        for kind, line in synth(a.events, a.days, order=a.order):
            files[kind].write(line + "\n")
            n[kind] += 1
        for f in files.values():
            f.close()
        raw_bytes = sum(os.path.getsize(p) for p in paths.values())

        c = db.init_events(dbp, a.tokenizer)
        t0 = time.perf_counter()
        for kind, p in paths.items():
            t = Tail(c, p, kind, {"batch_lines": 1000, "max_read_bytes": 8 << 20, "loadtest": True})
            while t.poll():
                pass
        ingest_s = time.perf_counter() - t0
        c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        total = c.execute("SELECT count(*) FROM events").fetchone()[0]
        c.close()

    s = db.open_soc(os.path.join(work, "soc.db"), dbp)
    rnd = random.Random(2)
    base = {"range": "7d", "test": "1"}
    cases = {
        "최근 100건(필터 없음)": lambda: {},
        "전문: 흔한 단어 Failed": lambda: {"q": "Failed"},
        "전문: 구문 \"Failed password\"": lambda: {"q": '"Failed password"'},
        "전문: 드문 단어 userN": lambda: {"q": f"user{rnd.randint(0, 400)}"},
        "전문: 접두 tok12*": lambda: {"q": f"tok{rnd.randint(10, 99)}*"},
        "필드: 출발지 IP": lambda: {"ip": f"203.0.{rnd.randint(0, 40)}.{rnd.randint(1, 254)}"},
        "필드: 규칙+자산": lambda: {"rule": "5710", "agent": rnd.choice(AGENTS)[0], "kind": "alert"},
        "전문+필드": lambda: {"q": "sudo", "agent": rnd.choice(AGENTS)[0]},
        "경보 level>=7, 24h": lambda: {"kind": "alert", "level": "7", "range": "24h"},
    }
    res = {}
    for name, mk in cases.items():
        ts, rows = [], 0
        for _ in range(a.repeat):
            f = {**base, **mk()}
            t = time.perf_counter()
            r, _nxt = store.search(s, f, 100)
            ts.append((time.perf_counter() - t) * 1000)
            rows = max(rows, len(r))
        res[name] = {"p50_ms": pct(ts, .5), "p95_ms": pct(ts, .95), "max_ms": round(max(ts), 2), "rows": rows}
    def page(f):  # 탐색 화면 한 번이 돌리는 질의 묶음
        store.search(s, f, 100)
        store.histogram(s, f)
        store.facets(s, f, ("agent_name", "rule_id", "src_ip", "user"))
    for name, fn in {"히스토그램(7d, 전체)": lambda: store.histogram(s, base), "Top 10 출발지 IP(7d)": lambda: store.top(s, base, "src_ip"),
                     "건수(전문 Failed)": lambda: store.count(s, {**base, "q": "Failed"}),
                     "화면: 탐색(필터 없음, 7d)": lambda: page(base),
                     "화면: 탐색(전문 Failed, 24h)": lambda: page({**base, "q": "Failed", "range": "24h"}),
                     "화면: 탐색(전문 Failed, 7d)": lambda: page({**base, "q": "Failed"}),
                     "화면: 탐색(전문 드문 단어, 7d)": lambda: page({**base, "q": "user7"})}.items():
        ts = []
        for _ in range(max(5, a.repeat // 3)):
            t = time.perf_counter()
            fn()
            ts.append((time.perf_counter() - t) * 1000)
        res[name] = {"p50_ms": pct(ts, .5), "p95_ms": pct(ts, .95), "max_ms": round(max(ts), 2)}
    # 깊은 페이지네이션: 키셋으로 20쪽
    ts, cur = [], None
    for _ in range(20):
        t = time.perf_counter()
        r, cur = store.search(s, {**base, "q": "Failed"}, 100, cur)
        ts.append((time.perf_counter() - t) * 1000)
        if not cur:
            break
    res["키셋 페이지네이션 20쪽(전문 Failed)"] = {"p50_ms": pct(ts, .5), "p95_ms": pct(ts, .95), "max_ms": round(max(ts), 2)}

    out = {"when": datetime.now(timezone.utc).isoformat(timespec="seconds"), "events": total, "generated": n, "days": a.days,
           "tokenizer": a.tokenizer, "timestamp_order": a.order, "sqlite": __import__("sqlite3").sqlite_version, "raw_json_bytes": raw_bytes,
           "db_bytes": os.path.getsize(dbp), "bytes_per_event": round(os.path.getsize(dbp) / max(total, 1)),
           "ingest_seconds": round(ingest_s, 2), "ingest_eps": round(total / ingest_s),
           "peak_rss_mib": prev["peak_rss_mib"] if a.requery else round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1),
           "search_p95_worst_ms": max(v["p95_ms"] for v in res.values()), "queries": res,
           "note": "합성 데이터(HNSOC-LOADTEST). 실제 반입·검색 코드 경로 사용. 운영 DB와 분리된 bench.db."}
    text = json.dumps(out, ensure_ascii=False, indent=1)
    print(text)
    if a.out:
        os.makedirs(os.path.dirname(a.out), exist_ok=True)
        open(a.out, "w").write(text + "\n")
    if not a.dir:
        shutil.rmtree(work)


if __name__ == "__main__":
    main()
