"""Wazuh JSON(alerts.json / archives.json) → events 테이블 컬럼. 원본은 덮어쓰지 않고 raw로 그대로 보존한다.
매핑표는 docs/DATA_MODEL.md와 일치해야 한다."""
import re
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
    """Manager가 Syslog로 직접 받은 장비 로그면 보낸 주소. Wazuh는 이런 로그를 agent 000, location=보낸 주소로 적는다.
    자산 이름을 Manager로 두면 "Manager에 로그인 실패"처럼 틀린 문장이 되므로 보낸 주소를 자산 이름으로 쓴다.
    Syslog 헤더의 호스트 이름은 보내는 쪽이 마음대로 적는 값이라 쓰지 않는다(등록된 자산 이름을 사칭할 수 있다. 원문에는 남는다).
    agent_id는 000 그대로다(수집한 것은 Manager이고, 에이전트가 없는 장비에는 Active Response를 보낼 수 없다)."""
    loc = j.get("location")
    if _get(j, "agent.id") != "000" or not isinstance(loc, str):
        return None
    try:
        ipaddress.ip_address(loc)
    except ValueError:
        return None
    return loc


# Wazuh의 su 디코더는 Ubuntu 22.04의 "FAILED SU (to root) guru on pts/2"에서 필드를 내지 않는다(실데이터, STEP 04).
# 대상 계정이 없으면 상관분석이 이 실패를 누구의 것으로도 묶지 못한다. su가 쓴 줄(Wazuh의 su 디코더)에만 적용한다:
# 다른 프로그램의 로그 본문에 같은 글자가 들어 있어도 계정으로 삼지 않는다.
_SU_FAIL = re.compile(r" su(?:\[\d+\])?: FAILED SU \(to ([\w.-]{1,64})\) ")


def fields(j):
    """Wazuh 이벤트(dict) → 출처별로 이름이 다른 값을 한 이름으로. 반입(normalize)과, 증거 스냅샷에서 값을 다시 뽑는
    화면·사건·AI 입력이 모두 이 매핑을 쓴다(Linux의 data.srcip, Windows의 data.win.eventdata.ipAddress, Suricata의 data.src_ip …)."""
    sysc = j.get("syscheck") if isinstance(j.get("syscheck"), dict) else {}
    dev = _syslog_device(j)
    return {
        "orig_ts": _first(j, "predecoder.timestamp", "data.win.system.systemTime", "data.timestamp"),
        "agent_id": _first(j, "agent.id"), "agent_name": dev or _first(j, "agent.name"), "agent_ip": dev or _first(j, "agent.ip"),
        "src_ip": _first(j, "data.srcip", "data.src_ip", "data.win.eventdata.ipAddress"),
        "dst_ip": _first(j, "data.dstip", "data.dest_ip", "data.win.eventdata.destinationIp"),
        "user": _first(j, "data.dstuser", "data.srcuser", "data.win.eventdata.targetUserName", "data.user", "syscheck.uname_after")
                or (m.group(1) if _first(j, "decoder.name") == "su" and (m := _SU_FAIL.search(str(j.get("full_log") or ""))) else None),
        "decoder": _first(j, "decoder.name"), "program": _first(j, "predecoder.program_name"), "location": j.get("location"),
        "message": (j.get("full_log") or _get(j, "data.win.system.message")
                    or (f"{sysc.get('event', 'fim')} {sysc.get('path')}" if sysc.get("path") else None)),
    }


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
    level = rule.get("level")
    f = fields(j)
    return (
        uid, kind, ts, f["orig_ts"], now_ms,
        f["agent_id"], f["agent_name"], f["agent_ip"],
        _first(rule, "id"), level if isinstance(level, int) else None, rule.get("description"),
        "," + ",".join(groups) + "," if groups else None,
        json.dumps(mitre, ensure_ascii=False) if mitre else None,
        f["src_ip"], f["dst_ip"], f["user"], f["decoder"], f["program"], f["location"], f["message"],
        1 if test_ok and LOADTEST_MARK in line else 0,  # 로그 내용만으로는 test가 되지 않는다(탐지 우회 방지)
        line,
    )


INSERT_SQL = ("INSERT OR IGNORE INTO events(uid,kind,ts,orig_ts,ingested_at,agent_id,agent_name,agent_ip,"
              "rule_id,rule_level,rule_desc,rule_groups,mitre,src_ip,dst_ip,user,decoder,program,location,"
              "message,test,raw) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
