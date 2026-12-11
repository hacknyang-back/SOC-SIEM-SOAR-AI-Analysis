#!/usr/bin/env python3
"""원본 대조 — Wazuh가 쓴 줄 수(날짜별 파일, 회전·압축본 포함)와 events.db 건수를 비교한다. root로 실행.
  sudo python3 scripts/verify_counts.py [soc.yaml]
보존 기간으로 지워진 날짜가 있으면 그만큼 DB가 적은 것이 정상이므로, 설치 후 보존 기간 안에서 쓰는 점검이다."""
import glob
import gzip
import os
import sqlite3
import sys
import time

cfg = sys.argv[1] if len(sys.argv) > 1 else "/etc/hacknyang-soc/soc.yaml"
val = lambda key, d: next((l.split(":", 1)[1].strip() for l in open(cfg) if l.strip().startswith(key + ":")), d)
logs, db = val("logs_dir", "/var/ossec/logs"), os.path.join(val("data_dir", "/var/lib/hacknyang-soc"), "events.db")
c = sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=10, isolation_level=None)
c.execute("BEGIN")   # 체크포인트와 건수를 같은 시점(읽기 스냅샷)으로 본다. 아니면 파일을 읽는 사이에 들어온 행만큼 어긋난다
c.execute("SELECT count(*) FROM checkpoints").fetchone()
print("# 원본 줄 수 vs DB 건수", time.strftime("%F %T %z"))
ok = True
for sub, kind in (("alerts", "alert"), ("archives", "event")):
    path = f"{logs}/{sub}/{sub}.json"
    row = c.execute("SELECT offset, inode FROM checkpoints WHERE path=?", (path,)).fetchone()
    off, inode = row if row else (0, None)
    total, seen_current = 0, False
    for f in sorted(glob.glob(f"{logs}/{sub}/*/*/*.json") + glob.glob(f"{logs}/{sub}/*/*/*.json.gz")):
        if f.endswith(".gz"):
            n = sum(1 for _ in gzip.open(f, "rb"))
        elif os.stat(f).st_ino == inode:      # 오늘 파일(alerts.json과 같은 inode): 체크포인트까지만 센다
            n, seen_current = open(f, "rb").read(off).count(b"\n"), True
        else:
            n = sum(1 for _ in open(f, "rb"))
        total += n
        print(f"  {f}: {n}줄")
    n_db = c.execute("SELECT count(*) FROM events WHERE kind=?", (kind,)).fetchone()[0]
    errs = c.execute("SELECT count(*) FROM ingest_errors WHERE path=?", (path,)).fetchone()[0]
    dup = c.execute("SELECT count(*) FROM (SELECT uid FROM events WHERE kind=? GROUP BY uid HAVING count(*)>1)", (kind,)).fetchone()[0]
    same = total == n_db + errs and seen_current
    ok &= same
    print(f"{sub}: 원본 {total}줄, DB {kind} {n_db}건, 반입 오류 {errs}건, 중복 uid {dup}, 체크포인트 offset {off} inode {inode}"
          f"{'' if seen_current else ' (체크포인트 inode와 같은 날짜 파일 없음)'} → {'일치' if same else '불일치'}")
print("RESULT", "PASS" if ok else "FAIL")
sys.exit(0 if ok else 1)
