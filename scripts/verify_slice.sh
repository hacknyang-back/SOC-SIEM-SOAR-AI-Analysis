#!/usr/bin/env bash
# 수직 슬라이스 검증: 실제 로그 한 줄이 Wazuh를 거쳐 SOC DB의 이벤트와 경보로 들어오는지 확인한다.
#   scripts/verify_slice.sh [대기초=30]     (SOC VM, events.db를 읽을 수 있는 계정으로)
set -euo pipefail
WAIT="${1:-30}"
DB="$(awk -F': *' '/^data_dir:/{print $2}' "${HNSOC_CONFIG:-/etc/hacknyang-soc/soc.yaml}")/events.db"
ID="HNSOC-TEST-$(cat /proc/sys/kernel/random/uuid)"
T0=$(date +%s%3N)
logger -t hnsoc-verify "$ID vertical slice check"
echo "보냄: $ID"
q() { python3 - "$DB" "$ID" <<'PY'
import sqlite3, sys
c = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True, timeout=5)
rows = c.execute("SELECT kind, rule_id, rule_level, agent_id, location, ts, ingested_at FROM events WHERE message LIKE ?", (f"%{sys.argv[2]}%",)).fetchall()
for r in rows: print("  ", r)
print("KINDS", ",".join(sorted({r[0] for r in rows})))
PY
}
for i in $(seq 1 "$WAIT"); do
  out="$(q)"
  if grep -q "KINDS alert,event" <<<"$out"; then
    echo "$out"; echo "PASS: 이벤트(archives)와 경보(alerts) 모두 반입됨 — $(( $(date +%s%3N) - T0 )) ms"; exit 0
  fi
  sleep 1
done
echo "$out"; echo "FAIL: ${WAIT}초 안에 이벤트+경보가 모두 보이지 않음"; exit 1
