"""hnsoc-ingest: Wazuh alerts.json / archives.json을 tail하여 events.db에 반입한다.

- 체크포인트(path, inode, offset, 첫 줄 해시)는 이벤트 INSERT와 같은 트랜잭션에 저장 → kill -9 후 누락·중복 0
- 회전: 실행 중에는 열린 fd로 이전 inode를 끝까지 읽고, 재시작 시에는 회전 디렉터리에서 inode/첫 줄 해시로 찾는다(.gz 포함)
- 역압: 주기당 max_read_bytes만 읽는다(메모리 큐 상한). 남은 양은 lag_bytes로 노출
"""
import glob
import gzip
import hashlib
import json
import logging
import os
import signal
import sqlite3
import time

from . import config, db
from .normalize import INSERT_SQL, normalize

log = logging.getLogger("hnsoc.ingest")
HEAD_MAX = 65536


def head_hash_of(f):
    """파일 정체성: 첫 줄의 sha256 (rename·gzip 후에도 유지됨). 첫 줄이 아직 완성되지 않았으면 None."""
    f.seek(0)
    head = f.read(HEAD_MAX)
    nl = head.find(b"\n")
    return hashlib.sha256(head[:nl]).hexdigest()[:16] if nl >= 0 else None


def loadtest_active(cfg, now_ms):
    """부하 시험 모드: 운영자가 만든 표식 파일(만료 epoch 초)이 유효할 때만 HNSOC-LOADTEST 표식을 인정한다."""
    if cfg.get("loadtest") is True:  # bench.py 전용(별도 DB)
        return True
    try:
        with open(cfg["loadtest_flag"]) as f:
            return float(f.read().strip()) * 1000 > now_ms
    except (KeyError, OSError, ValueError):
        return False


class Tail:
    def __init__(self, conn, path, kind, cfg):
        self.c, self.path, self.kind = conn, path, kind
        self.batch = cfg["batch_lines"]
        self.max_read = cfg["max_read_bytes"]
        self.cfg = cfg
        self.f = None
        self.inode = self.head = None
        self.offset = 0
        self.total = self.errors = 0
        self.last_event_ts = None
        self.last_ingest_at = None
        self.state = "waiting"
        r = self.c.execute("SELECT total, errors FROM ingest_status WHERE path=?", (path,)).fetchone()
        if r:
            self.total, self.errors = r["total"], r["errors"]

    # ---- 열기·회전 처리 -------------------------------------------------
    def _open(self):
        try:
            f = open(self.path, "rb")
        except OSError as e:
            self.state = f"cannot open: {e.strerror}"
            return False
        st = os.fstat(f.fileno())
        ck = self.c.execute("SELECT inode, offset, head_hash FROM checkpoints WHERE path=?", (self.path,)).fetchone()
        self.f, self.inode, self.offset, self.head = f, st.st_ino, 0, head_hash_of(f)
        if ck:
            same = (ck["head_hash"] == self.head) if ck["head_hash"] and self.head else (ck["inode"] == st.st_ino)
            if same and st.st_size >= ck["offset"]:
                self.offset = ck["offset"]
            elif ck["offset"] > 0 or ck["head_hash"]:
                self._drain_rotated(ck)  # 중단된 동안 회전됨 → 이전 파일 잔여분 먼저
        self.state = "ok"
        return True

    def _rotated_candidates(self):
        d = os.path.dirname(self.path)
        files = glob.glob(os.path.join(d, "*", "*", "*.json")) + glob.glob(os.path.join(d, "*", "*", "*.json.gz"))
        return sorted(files, key=lambda p: os.path.getmtime(p), reverse=True)[:12]

    def _drain_rotated(self, ck):
        for p in self._rotated_candidates():
            try:
                opener = gzip.open if p.endswith(".gz") else open
                with opener(p, "rb") as f:
                    if (ck["head_hash"] and head_hash_of(f) == ck["head_hash"]) or (
                            not p.endswith(".gz") and os.stat(p).st_ino == ck["inode"]):
                        f.seek(ck["offset"])
                        off, tail = ck["offset"], b""
                        while True:  # 줄이 청크 경계에 걸릴 수 있으므로 꼬리를 이어 붙인다
                            more = f.read(self.max_read)
                            new = self._ingest_chunk(tail + more, off, ck["head_hash"], final=not more, save_ck=False)
                            tail, off = (tail + more)[new - off:], new
                            if not more:
                                break
                        log.info("drained rotated %s from offset %d to %d", p, ck["offset"], off)
                        return
            except OSError as e:
                log.warning("rotated candidate %s: %s", p, e)
        self._error(ck["offset"], "rotated file not found; events after checkpoint may be lost", "")
        self._commit_status()

    # ---- 읽기·반입 -------------------------------------------------------
    def poll(self):
        """한 주기 처리. 반환: 반입한 줄 수."""
        if not self.f and not self._open():
            self._commit_status()
            return 0
        want = self.max_read
        while True:
            self.f.seek(self.offset)
            data = self.f.read(want)
            if b"\n" in data or len(data) < want:
                break
            want *= 2  # max_read보다 긴 한 줄: 줄 끝이 보일 때까지만 확장
        before, start = self.total, self.offset
        if data:
            if self.head is None:
                self.head = head_hash_of(self.f)
            self.offset = self._ingest_chunk(data, self.offset, self.head)
        if self.offset == start:  # 진전 없음(빈 읽기, 또는 개행 없는 꼬리뿐): 회전됐는지 확인
            self._check_rotation()
        return self.total - before

    def _check_rotation(self):
        try:
            st = os.stat(self.path)
        except OSError:
            st = None
        size = os.fstat(self.f.fileno()).st_size
        if st and st.st_ino == self.inode and st.st_size >= self.offset:
            return
        if st and st.st_ino == self.inode:  # 같은 inode가 축소됨(copytruncate)
            self._error(self.offset, "file truncated; restarting from 0", "")
            self.offset, self.head = 0, None
            return
        # inode 변경 = 회전. 이전 fd에 남은 것(개행 없는 마지막 줄 포함)을 끝까지 읽고 새 파일로.
        if size > self.offset:
            self.f.seek(self.offset)
            self.offset = self._ingest_chunk(self.f.read(), self.offset, self.head, final=True)
        log.info("rotation detected on %s (inode %s), reopening", self.path, self.inode)
        self.f.close()
        self.f = None
        self.c.execute("BEGIN IMMEDIATE")
        self.c.execute("INSERT OR REPLACE INTO checkpoints VALUES (?,?,?,?,?)", (self.path, 0, 0, None, db.now_ms()))
        self.c.execute("COMMIT")

    def _ingest_chunk(self, data, base, file_id, final=False, save_ck=True):
        """data의 완성된 줄을 batch 단위 트랜잭션으로 반입하고 새 offset을 돌려준다."""
        end = len(data) if final else data.rfind(b"\n") + 1  # 개행 없는 꼬리는 다음 주기에
        pos = 0
        while pos < end:
            rows, errs, n, start, inserted = [], [], 0, pos, 0
            now = db.now_ms()
            test_ok = loadtest_active(self.cfg, now)
            while pos < end and n < self.batch:
                nl = data.find(b"\n", pos, end)
                nxt = end if nl < 0 else nl + 1
                raw = data[pos:nl if nl >= 0 else end]
                if raw.strip():
                    try:
                        rows.append(normalize(raw.decode("utf-8", "replace"), self.kind, file_id, base + pos, now, test_ok))
                    except (ValueError, TypeError, AttributeError) as e:  # 손상 줄: 원문 보존 후 계속
                        errs.append((now, self.path, base + pos, str(e)[:300], raw.decode("utf-8", "replace")[:20000]))
                    n += 1
                pos = nxt
            self.c.execute("BEGIN IMMEDIATE")
            try:
                inserted = self.c.executemany(INSERT_SQL, rows).rowcount if rows else 0
                if errs:
                    self.c.executemany("INSERT INTO ingest_errors(ts,path,offset,error,line) VALUES (?,?,?,?,?)", errs)
                self.total += inserted
                self.errors += len(errs)
                if rows:
                    self.last_event_ts = rows[-1][2]
                    self.last_ingest_at = now
                if save_ck:
                    self.c.execute("INSERT OR REPLACE INTO checkpoints VALUES (?,?,?,?,?)",
                                   (self.path, self.inode, base + pos, file_id, now))
                self._status_row(lag=None)
                self.c.execute("COMMIT")
                if save_ck:
                    self.offset = base + pos
            except BaseException:
                self.total -= inserted
                self.errors -= len(errs)
                self.c.execute("ROLLBACK")
                raise
            if pos == start:
                break
        return base + pos

    # ---- 상태 노출 -------------------------------------------------------
    def _error(self, offset, msg, line):
        self.errors += 1
        self.c.execute("INSERT INTO ingest_errors(ts,path,offset,error,line) VALUES (?,?,?,?,?)",
                       (db.now_ms(), self.path, offset, msg, line))
        log.warning("%s @%s: %s", self.path, offset, msg)

    def _status_row(self, lag, eps=None):
        self.c.execute(
            "INSERT INTO ingest_status(path,kind,state,last_ingest_at,last_event_ts,lag_bytes,eps,total,errors,updated)"
            " VALUES (?,?,?,?,?,?,?,?,?,?) ON CONFLICT(path) DO UPDATE SET state=excluded.state,"
            " last_ingest_at=excluded.last_ingest_at, last_event_ts=excluded.last_event_ts,"
            " lag_bytes=coalesce(excluded.lag_bytes, lag_bytes), eps=coalesce(excluded.eps, eps),"
            " total=excluded.total, errors=excluded.errors, updated=excluded.updated",
            (self.path, self.kind, self.state, self.last_ingest_at, self.last_event_ts, lag, eps,
             self.total, self.errors, db.now_ms()))

    def _commit_status(self, eps=None):
        lag = 0
        if self.f:
            try:
                lag = max(0, os.fstat(self.f.fileno()).st_size - self.offset)
            except OSError:
                pass
        self._status_row(lag, eps)


def retention(c, soc_db_path, cfg):
    """보존 삭제: 시간 범위 배치 DELETE(트리거가 FTS 동기화) → incremental_vacuum → WAL TRUNCATE."""
    days = dict(cfg["retention"])
    try:  # UI에서 바꾼 값이 있으면 우선 (soc.db는 읽기 전용으로만 연다)
        s = sqlite3.connect(f"file:{soc_db_path}?mode=ro", uri=True, timeout=5)
        row = s.execute("SELECT value FROM settings WHERE key='retention'").fetchone()
        s.close()
        if row:
            days.update(json.loads(row[0]))
    except sqlite3.Error:
        pass
    deleted = 0
    for kind, key in (("event", "event_days"), ("alert", "alert_days")):
        cutoff = db.now_ms() - int(days[key]) * 86400_000
        while True:
            cur = c.execute("DELETE FROM events WHERE id IN (SELECT id FROM events WHERE kind=? AND ts<? LIMIT 2000)",
                            (kind, cutoff))
            deleted += cur.rowcount
            if cur.rowcount < 2000:
                break
            time.sleep(0.05)  # 검색 응답 지연을 줄이기 위해 배치 사이에 양보
    c.execute("DELETE FROM ingest_errors WHERE ts<?", (db.now_ms() - 30 * 86400_000,))
    if deleted:
        c.execute("PRAGMA incremental_vacuum(20000)").fetchall()
        c.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
        log.info("retention deleted %d rows (%s)", deleted, days)
    return deleted


def run(cfg=None, once=False):
    cfg = cfg or config.load()
    icfg = {**cfg["ingest"], "loadtest_flag": os.path.join(cfg["data_dir"], "loadtest.until")}
    os.makedirs(cfg["data_dir"], exist_ok=True)
    c = db.init_events(cfg["events_db"], icfg["fts_tokenizer"])
    logs = cfg["wazuh"]["logs_dir"]
    tails = [Tail(c, os.path.join(logs, "alerts", "alerts.json"), "alert", icfg),
             Tail(c, os.path.join(logs, "archives", "archives.json"), "event", icfg)]
    stop = []
    signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
    signal.signal(signal.SIGINT, lambda *_: stop.append(1))
    last_status = last_ret = time.monotonic()
    counts = [0] * len(tails)
    log.info("ingest started: %s", [t.path for t in tails])
    while not stop:
        n = 0
        for i, t in enumerate(tails):
            try:
                got = t.poll()
            except sqlite3.OperationalError as e:  # 잠금 등 일시 오류: 체크포인트부터 다시
                log.error("%s: %s", t.path, e)
                got = 0
            counts[i] += got
            n += got
        now = time.monotonic()
        if now - last_status >= 2:
            for i, t in enumerate(tails):
                t._commit_status(eps=round(counts[i] / (now - last_status), 1))
            counts = [0] * len(tails)
            last_status = now
        if now - last_ret >= 600:
            retention(c, cfg["soc_db"], cfg)
            last_ret = now
        if once:
            if n == 0:
                break
        elif n == 0:
            time.sleep(icfg["poll_seconds"])
    for t in tails:
        t._commit_status(eps=0)
    c.close()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    run()
