#!/usr/bin/env python3
"""부하 생성기 — 실제 수집 경로로 이벤트를 흘린다(로컬 syslog → Wazuh → archives.json → hnsoc-ingest).
모든 줄에 HNSOC-LOADTEST 표식과 실행 ID·일련번호가 들어가므로 끝난 뒤 유실·중복을 셀 수 있다.

  SOC VM:      sudo -u hnsoc scripts/loadgen.py --eps 50 --seconds 900 --verify
  에이전트 VM: python3 loadgen.py --eps 20 --seconds 900          (검증은 SOC VM에서 --verify-run <ID>)

SOC VM에서 실행하면 부하 시험 모드 표식 파일(data_dir/loadtest.until)을 만들어 반입기가 이 이벤트를
test=1로 저장하게 한다(대시보드·상관분석에서 제외). 다른 VM에서만 실행할 때는 SOC VM에서 --mark-only로 먼저 켠다.
표준 라이브러리만 쓴다(에이전트 VM에 그대로 복사해 실행)."""
import argparse
import os
import socket
import sqlite3
import sys
import time
import uuid

MARK = "HNSOC-LOADTEST"
SAMPLES = ["sshd[{pid}]: Failed password for invalid user load{n} from 198.51.100.{o} port {port} ssh2",
           "sudo: loaduser : TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/id {n}",
           "kernel: [UFW BLOCK] IN=eth0 OUT= SRC=198.51.100.{o} DST=192.0.2.10 PROTO=TCP SPT={port} DPT=22",
           "app[{pid}]: GET /api/items/{n} 200 12ms client=198.51.100.{o}"]


def soc_paths():
    """SOC VM이면 (events.db, 표식 파일) 경로, 아니면 (None, None)."""
    for cfgp in (os.environ.get("HNSOC_CONFIG"), "/etc/hacknyang-soc/soc.yaml"):
        if cfgp and os.path.exists(cfgp):
            data = next((line.split(":", 1)[1].strip() for line in open(cfgp) if line.startswith("data_dir:")), None)
            if data:
                return os.path.join(data, "events.db"), os.path.join(data, "loadtest.until")
    return None, None


def verify(db, run, sent, wait=60):
    """반입 결과 대조: 일련번호별 건수로 유실·중복을 센다. archives(event)만 센다."""
    c = sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=10)
    deadline, seen = time.time() + wait, {}
    while True:
        seen = {}
        for (msg,) in c.execute("SELECT message FROM events WHERE kind='event' AND message LIKE ?", (f"%{MARK} run={run} %",)):
            try:
                seq = int(msg.split(" seq=", 1)[1].split()[0])
            except (IndexError, ValueError):
                continue
            seen[seq] = seen.get(seq, 0) + 1
        if sent is None or len(seen) >= sent or time.time() > deadline:
            break
        time.sleep(2)
    total = sent if sent is not None else (max(seen) + 1 if seen else 0)
    lost = [s for s in range(total) if s not in seen]
    dup = sum(v - 1 for v in seen.values() if v > 1)
    d = sorted(r[0] for r in c.execute("SELECT ingested_at - ts FROM events WHERE kind='event' AND message LIKE ?", (f"%{MARK} run={run} %",)))
    out = {"run": run, "sent": total, "ingested_distinct": len(seen), "lost": len(lost), "duplicates": dup,
           "ingest_delay_p50_ms": d[len(d) // 2] if d else None, "ingest_delay_p95_ms": d[int(len(d) * .95)] if d else None,
           "note": "지연 = SOC 반입 시각 - Manager 기록 시각(ms). ts는 초 단위일 수 있어 ±1초 오차가 있다."}
    print(out)
    return not lost and not dup


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--eps", type=float, default=20)
    ap.add_argument("--seconds", type=int, default=60)
    ap.add_argument("--run", default=uuid.uuid4().hex[:10])
    ap.add_argument("--file", help="syslog 대신 이 파일에 덧붙인다(에이전트 localfile로 수집되는 경로)")
    ap.add_argument("--verify", action="store_true", help="끝난 뒤 이 VM의 events.db로 유실·중복 확인(SOC VM)")
    ap.add_argument("--verify-run", help="보내지 않고 이 실행 ID만 확인")
    ap.add_argument("--mark-only", type=int, metavar="SECONDS", help="부하 시험 모드만 켠다(다른 VM에서 생성할 때)")
    a = ap.parse_args()
    db, flag = soc_paths()
    if (a.verify_run or a.mark_only) and not flag:
        sys.exit("이 옵션은 SOC VM(soc.yaml이 있는 곳)에서만 쓸 수 있습니다.")
    if a.verify_run:
        sys.exit(0 if verify(db, a.verify_run, None, wait=0) else 2)
    if a.mark_only:
        open(flag, "w").write(str(time.time() + a.mark_only))
        print("부하 시험 모드:", flag, f"({a.mark_only}초)")
        return
    if flag:
        try:
            open(flag, "w").write(str(time.time() + a.seconds + 120))
        except OSError as e:
            print(f"경고: 부하 시험 모드를 켜지 못했습니다({e}). 이벤트가 test=0으로 저장됩니다.", file=sys.stderr)
    host = socket.gethostname()
    if a.file:
        out = open(a.file, "a", buffering=1)
        def emit(line):
            out.write(time.strftime("%b %d %H:%M:%S ") + f"{host} {line}\n")
    else:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        s.connect("/dev/log")
        def emit(line):
            s.send(f"<14>{line}".encode())  # facility user, severity info
    total, t0 = int(a.eps * a.seconds), time.monotonic()
    print(f"run={a.run} eps={a.eps} seconds={a.seconds} total={total}", flush=True)
    for i in range(total):
        body = SAMPLES[i % len(SAMPLES)].format(pid=1000 + i % 5000, n=i, o=1 + i % 250, port=1024 + i % 60000)
        emit(f"hnsoc-load: {MARK} run={a.run} seq={i} {body}")
        ahead = t0 + (i + 1) / a.eps - time.monotonic()  # 목표 속도에 맞춰 쉰다
        if ahead > 0:
            time.sleep(ahead)
    print(f"sent={total} elapsed={time.monotonic() - t0:.1f}s", flush=True)
    ok = True
    if a.verify and db:
        ok = verify(db, a.run, total)
    if flag and os.path.exists(flag):
        time.sleep(15 if a.verify else 0)
        os.remove(flag)
    sys.exit(0 if ok else 2)


if __name__ == "__main__":
    main()
