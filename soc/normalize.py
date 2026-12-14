"""Wazuh JSON(alerts.json / archives.json) → events 테이블 컬럼. 원본은 덮어쓰지 않고 raw로 그대로 보존한다.
매핑표는 docs/DATA_MODEL.md와 일치해야 한다."""
import hashlib
import ipaddress
import json
from datetime import datetime

LOADTEST_MARK = "HNSOC-LOADTEST"


def _get(d, path):
    for k in path.split("."):
        if not isinstance(d, dict):
            return None
        d = d.get(k)
    return d


def _first(d, *paths):
    for p in paths:
        v = _get(d, p)
        if v not in (None, "", "-"):
            return str(v)
    return None


def parse_ts(s):
    """'2026-12-10T15:07:08.123+0900' → epoch ms (UTC)."""
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            return int(datetime.strptime(s, fmt).timestamp() * 1000)
        except (ValueError, TypeError):
            pass
    raise ValueError(f"bad timestamp: {s!r}")


def _syslog_device(j):
    """Manager가 Syslog로 직접 받은 장비 로그면 (장비 이름, 장비 주소). Wazuh는 이런 로그를 agent 000, location=보낸 주소로 적는다.
    자산 이름을 Manager로 두면 "Manager에 로그인 실패"처럼 틀린 문장이 되므로 보낸 장비로 바꾼다. agent_id는 000 그대로다
    (수집한 것은 Manager이고, 에이전트가 없는 장비에는 Active Response를 보낼 수 없다)."""
    loc = j.get("location")
    if _get(j, "agent.id") != "000" or not isinstance(loc, str):
        return None
    try:
        ipaddress.ip_address(loc)
    except ValueError:
        return None
    return _first(j, "predecoder.hostname") or loc, loc


def normalize(line, kind, file_id, offset, now_ms, test_ok=False):
    """한 줄(str) → INSERT용 튜플. 파싱 실패 시 ValueError."""
    j = json.loads(line)
    if not isinstance(j, dict):
        raise ValueError("not a JSON object")
    ts = parse_ts(j.get("timestamp"))
    rule = j.get("rule") or {}
    wid = j.get("id")
    if kind == "alert" and wid:
        uid = f"a:{wid}"
    else:
        uid = f"{kind[0]}:{hashlib.sha256(line.encode()).hexdigest()[:32]}:{file_id}:{offset}"
    mitre = rule.get("mitre")
    groups = rule.get("groups")
    sysc = j.get("syscheck") or {}
    message = (j.get("full_log") or _get(j, "data.win.system.message")
               or (f"{sysc.get('event', 'fim')} {sysc.get('path')}" if sysc.get("path") else None))
    level = rule.get("level")
    dev = _syslog_device(j)
    return (
        uid, kind, ts,
        _first(j, "predecoder.timestamp", "data.win.system.systemTime", "data.timestamp"),
        now_ms,
        _first(j, "agent.id"), dev[0] if dev else _first(j, "agent.name"), dev[1] if dev else _first(j, "agent.ip"),
        _first(rule, "id"), level if isinstance(level, int) else None, rule.get("description"),
        "," + ",".join(groups) + "," if groups else None,
        json.dumps(mitre, ensure_ascii=False) if mitre else None,
        _first(j, "data.srcip", "data.src_ip", "data.win.eventdata.ipAddress"),
        _first(j, "data.dstip", "data.dest_ip", "data.win.eventdata.destinationIp"),
        _first(j, "data.dstuser", "data.srcuser", "data.win.eventdata.targetUserName", "data.user",
               "syscheck.uname_after"),
        _first(j, "decoder.name"), _first(j, "predecoder.program_name"), j.get("location"),
        message,
        1 if test_ok and LOADTEST_MARK in line else 0,  # 로그 내용만으로는 test가 되지 않는다(탐지 우회 방지)
        line,
    )


INSERT_SQL = ("INSERT OR IGNORE INTO events(uid,kind,ts,orig_ts,ingested_at,agent_id,agent_name,agent_ip,"
              "rule_id,rule_level,rule_desc,rule_groups,mitre,src_ip,dst_ip,user,decoder,program,location,"
              "message,test,raw) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
