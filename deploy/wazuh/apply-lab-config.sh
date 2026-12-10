#!/usr/bin/env bash
# HackNyang SOC Nexus — Wazuh Manager "Lab Edition" 설정 적용 (root). 여러 번 실행해도 같은 결과.
#   - alerts.json + archives.json(JSON) 출력, 평문 archives.log 끔
#   - Indexer 의존 기능(취약점 탐지, indexer 연결) 끔
#   - 에이전트 등록에 비밀번호 요구(authd.pass)
#   - SOAR용 firewall-drop Active Response(timeout) 정의, 사용자 규칙 배포
# 적용 전 원본을 ossec.conf.orig-<날짜>로 한 번만 백업한다.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "root로 실행하세요: sudo bash $0" >&2; exit 1; }
HERE="$(cd "$(dirname "$0")" && pwd)"
CONF=/var/ossec/etc/ossec.conf
AR_TIMEOUT="${HNSOC_AR_TIMEOUT:-180}"
[ -f "$CONF" ] || { echo "Wazuh Manager가 설치되어 있지 않습니다($CONF 없음)" >&2; exit 1; }
ls "$CONF".orig-* >/dev/null 2>&1 || cp -p "$CONF" "$CONF.orig-$(date +%Y%m%d)"

python3 - "$CONF" "$AR_TIMEOUT" <<'PY'
import re, sys
path, timeout = sys.argv[1], sys.argv[2]
s = open(path, encoding="utf-8").read()

def set_tag(s, tag, value, within=None):
    """<tag>…</tag>의 값을 바꾼다. within이 있으면 그 블록 안에서만."""
    pat = re.compile(rf"(<{tag}>)[^<]*(</{tag}>)")
    if within:
        blk = re.search(rf"<{within}>.*?</{within}>", s, re.S)
        if not blk:
            return s, False
        new = pat.sub(rf"\g<1>{value}\g<2>", blk.group(0), count=1)
        return s[:blk.start()] + new + s[blk.end():], new != blk.group(0) or f"<{tag}>{value}</{tag}>" in new
    new = pat.sub(rf"\g<1>{value}\g<2>", s, count=1)
    return new, f"<{tag}>{value}</{tag}>" in new

report = []
for tag, value, within in [("jsonout_output", "yes", "global"), ("alerts_log", "yes", "global"), ("logall", "no", "global"),
                           ("logall_json", "yes", "global"), ("enabled", "no", "vulnerability-detection"),
                           ("enabled", "no", "indexer"), ("use_password", "yes", "auth")]:
    s, ok = set_tag(s, tag, value, within)
    report.append(f"{'OK ' if ok else 'MISSING'} {within}/{tag}={value}")

# HackNyang 전용 블록(표식 사이)을 통째로 다시 쓴다
block = f"""<!-- HNSOC-BEGIN (deploy/wazuh/apply-lab-config.sh가 관리. 직접 고치지 마세요) -->
<ossec_config>
  <!-- SOAR 승인 기반 차단: API가 'firewall-drop{timeout}' 명령을 대상 에이전트에 요청한다.
       100900번 규칙은 일부러 만들지 않았으므로 로그로는 차단이 일어나지 않는다. timeout 뒤 에이전트(execd)가 해제한다. -->
  <active-response>
    <disabled>no</disabled>
    <command>firewall-drop</command>
    <location>local</location>
    <rules_id>100900</rules_id>
    <timeout>{timeout}</timeout>
  </active-response>
</ossec_config>
<!-- HNSOC-END -->
"""
s = re.sub(r"<!-- HNSOC-BEGIN.*?<!-- HNSOC-END -->\n?", "", s, flags=re.S).rstrip("\n") + "\n\n" + block
open(path, "w", encoding="utf-8").write(s)
print("\n".join(report))
PY

install -o wazuh -g wazuh -m 0660 "$HERE/hacknyang_rules.xml" /var/ossec/etc/rules/hacknyang_rules.xml

# 에이전트 등록 비밀번호(없을 때만 생성). root와 wazuh만 읽는다.
PASS=/var/ossec/etc/authd.pass
if [ ! -s "$PASS" ]; then
  (umask 077; head -c 24 /dev/urandom | base64 | tr -d '/+=' | head -c 24 > "$PASS")
  chown root:wazuh "$PASS"; chmod 640 "$PASS"
  echo "에이전트 등록 비밀번호를 만들었습니다: $PASS (sudo cat 으로 확인)"
fi

# 문법 검증 후 재시작. 실패하면 재시작하지 않는다.
/var/ossec/bin/wazuh-analysisd -t
systemctl restart wazuh-manager
sleep 5
systemctl is-active wazuh-manager
echo "적용 완료. 오류 확인: grep -E 'ERROR|CRITICAL' /var/ossec/logs/ossec.log | tail"
