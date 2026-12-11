#!/usr/bin/env python3
"""S4(분석·대응) 작업 부하 — 실제 콘솔에 로그인해 분석가가 하는 일을 N초 동안 되풀이한다.
  sudo HNSOC_PW_FILE=/etc/hacknyang-soc/verify-account.pass /opt/hacknyang-soc/.venv/bin/python scripts/workload.py \
       --user soc-verify --seconds 900 --out evidence/M08/S4-workload.json
한 주기(기본 180초): 없는 계정으로 SSH 실패 8회(실제 sshd 로그) → 상관분석이 만든 사건 확인 → 플레이북 실행 요청
→ AI 분석 요청(Provider가 연결돼 있으면) → 사건 종료. 그 사이 1초마다 검색 API와 탐색 화면을 번갈아 부른다.
가짜 데이터를 넣지 않는다. 사건은 분류 test로 닫는다."""
import argparse
import json
import os
import re
import subprocess
import time

import httpx

QUERIES = [{"q": "sshd", "range": "24h"}, {"q": "Failed OR Invalid", "range": "24h"}, {"range": "1h", "kind": "alert"},
           {"q": "sudo", "range": "7d"}, {"range": "24h", "level": "7"}, {"q": "session opened", "range": "24h", "kind": "event"}]


def pct(v, p):
    v = sorted(v)
    return round(v[min(len(v) - 1, int(len(v) * p))], 1) if v else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default=None)
    ap.add_argument("--user", required=True)
    ap.add_argument("--seconds", type=int, default=900)
    ap.add_argument("--cycle", type=int, default=180)
    ap.add_argument("--ssh-target", default=None, help="SSH 실패를 만들 대상(기본: 콘솔 주소의 호스트)")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    cfg = open(os.environ.get("HNSOC_CONFIG", "/etc/hacknyang-soc/soc.yaml")).read()
    host = re.search(r"^\s*host:\s*(\S+)", cfg, re.M).group(1)
    port = re.search(r"^\s*port:\s*(\d+)", cfg, re.M).group(1)
    ca = os.path.join(os.path.dirname(re.search(r"tls_cert:\s*(\S+)", cfg).group(1)), "ca.crt")
    c = httpx.Client(base_url=a.base or f"https://{host}:{port}", verify=ca, timeout=120)
    pw = open(os.environ["HNSOC_PW_FILE"]).read().strip()
    assert c.post("/login", data={"username": a.user, "password": pw}).status_code == 303, "로그인 실패"
    csrf = re.search(r'name="_csrf" value="([^"]+)"', c.get("/incidents").text).group(1)
    post = lambda path, **d: c.post(path, data={**d, "_csrf": csrf})
    lat = {"api_search": [], "explorer_page": [], "dashboard": []}
    log, errors, t_end, n, cycle_no = [], 0, time.time() + a.seconds, 0, 0
    next_cycle = time.time()
    open_inc, last_inc = None, max([int(x) for x in re.findall(r'href="/incidents/(\d+)"', c.get("/incidents?status=all").text)] or [0])
    while time.time() < t_end:
        if time.time() >= next_cycle:
            next_cycle += a.cycle
            cycle_no += 1
            if open_inc:   # 지난 주기의 사건을 닫아 다음 주기에 새 사건이 만들어지게 한다
                r = post(f"/incidents/{open_inc}/update", op="status", status="closed", classification="test", reason="S4 측정 주기 종료")
                log.append({"t": round(time.time()), "do": "close", "incident": open_inc, "http": r.status_code})
            user = f"hnsoc-s4-{cycle_no}-{int(time.time()) % 10000}"
            for _ in range(8):
                subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                                "-o", "ConnectTimeout=5", "-o", "LogLevel=ERROR", f"{user}@{a.ssh_target or host}", "true"],
                               capture_output=True)
            t0, open_inc = time.time(), None
            while time.time() - t0 < 45 and not open_inc:   # 상관분석이 이번 실패로 새 사건을 만들 때까지
                m = [int(x) for x in re.findall(r'href="/incidents/(\d+)"', c.get("/incidents?status=new").text)]
                # 이번 주기에 만든 계정 이름이 들어 있는 사건만 건드린다(같은 시각에 생긴 다른 사건을 닫지 않게)
                open_inc = next((i for i in sorted(m, reverse=True) if i > last_inc and user in c.get(f"/incidents/{i}?tab=timeline").text), None)
                time.sleep(1)
            last_inc = open_inc or last_inc
            log.append({"t": round(time.time()), "do": "ssh-failures", "user": user, "incident": open_inc, "detect_s": round(time.time() - t0, 1)})
            if open_inc:
                r = post("/runs", playbook="pb-enrich-notify", incident_id=open_inc, agent_id="", src_ip="")
                log.append({"t": round(time.time()), "do": "playbook", "incident": open_inc, "http": r.status_code, "to": r.headers.get("location")})
                r = post(f"/incidents/{open_inc}/analyze")
                log.append({"t": round(time.time()), "do": "ai-analyze", "incident": open_inc, "http": r.status_code,
                            "note": "" if r.status_code == 303 else " ".join(re.sub(r"<[^>]+>", " ", r.text).split())[-160:]})
        q = QUERIES[n % len(QUERIES)]
        for name, path, params in (("api_search", "/api/search", q), ("explorer_page", "/explorer", q), ("dashboard", "/", None)):
            if name == "dashboard" and n % 10:
                continue
            t0 = time.perf_counter()
            r = c.get(path, params=params)
            lat[name].append((time.perf_counter() - t0) * 1000)
            errors += r.status_code != 200
        n += 1
        time.sleep(1)
    if open_inc:   # 마지막 주기의 사건도 닫고 끝낸다
        r = post(f"/incidents/{open_inc}/update", op="status", status="closed", classification="test", reason="S4 측정 종료")
        log.append({"t": round(time.time()), "do": "close", "incident": open_inc, "http": r.status_code})
    out = {"seconds": a.seconds, "cycles": cycle_no, "http_errors": errors,
           "latency_ms": {k: {"n": len(v), "p50": pct(v, .5), "p95": pct(v, .95), "max": pct(v, 1)} for k, v in lat.items()},
           "log": log, "note": "지연은 TLS 포함 HTTP 왕복. explorer_page는 목록·히스토그램·상위 값까지 한 화면 전체."}
    json.dump(out, open(a.out, "w"), ensure_ascii=False, indent=1)
    print(json.dumps({k: out[k] for k in ("cycles", "http_errors", "latency_ms")}, ensure_ascii=False))


if __name__ == "__main__":
    main()
