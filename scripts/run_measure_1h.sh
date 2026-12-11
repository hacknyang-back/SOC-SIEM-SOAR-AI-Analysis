#!/usr/bin/env bash
# 4 GiB 1시간 연속 측정: S2(자연 로그 15분) → S3(50/200/500 EPS 각 5분) → S4(분석·대응 15분) → 자연 로그로 마무리.
# 끊기지 않게 실행: setsid nohup scripts/run_measure_1h.sh >> evidence/M08/run1h.log 2>&1 < /dev/null &   (sudo NOPASSWD와 soc-verify 계정 필요)
set -u
REPO=/home/guru/security-operations-center; OUT=$REPO/evidence/M08; PY=/opt/hacknyang-soc/.venv/bin/python
log() { echo "$(date +%T) $*"; }
# 반입기가 막 재시작했으면 꺼져 있던 동안의 로그를 따라잡느라 지연이 크게 잡힌다(2026-12-10 S2 첫 표본 15.7초). 90초 지난 뒤 시작한다.
until [ $(( $(date +%s) - $(date -d "$(systemctl show -p ActiveEnterTimestamp --value hnsoc-ingest)" +%s) )) -ge 90 ]; do sleep 5; done
STAMP="$(mktemp)"   # 이 실행에서 생긴 측정 파일만 고르기 위한 기준 시각
log "start: C1H 3900s"; sudo -n systemctl start --no-block 'hnsoc-measure@C1H:3900.service'
log "S2 자연 로그 900s"; sudo -n systemctl start --no-block 'hnsoc-measure@S2:900.service'; sleep 905
log "S3 부하 1000s"; sudo -n systemctl start --no-block 'hnsoc-measure@S3:1000.service'
for eps in 50 200 500; do
  log "S3 loadgen $eps EPS 300s"
  sudo -n -u hnsoc $PY /opt/hacknyang-soc/scripts/loadgen.py --eps $eps --seconds 300 --verify > $OUT/S3-loadgen-$eps.txt 2>&1
  log "S3 $eps EPS exit $? : $(tail -1 $OUT/S3-loadgen-$eps.txt | cut -c1-260)"
done
sleep 60
log "S4 분석·대응 900s"; sudo -n systemctl start --no-block 'hnsoc-measure@S4:900.service'
T="$(sudo -n mktemp -d)"   # root 전용(0700) 임시 디렉터리: 남이 미리 만들어 둔 파일·링크를 따라가지 않게
if sudo -n env HNSOC_PW_FILE=/etc/hacknyang-soc/verify-account.pass $PY $REPO/scripts/workload.py --user soc-verify --seconds 900 --out "$T/S4-workload.json"; then
  sudo -n cat "$T/S4-workload.json" > $OUT/S4-workload.json
else
  log "S4 workload 실패 — 결과 없음"
fi
sudo -n rm -rf "$T"
log "S4 끝. C1H가 끝날 때까지 자연 로그"
until [ "$(systemctl is-active 'hnsoc-measure@C1H:3900.service')" != activating ]; do sleep 20; done
# 측정 결과는 root가 아니라 hnsoc 권한으로, 일반 파일만 읽어 온다
sudo -n -u hnsoc find /var/lib/hacknyang-soc/measure -maxdepth 1 -type f -newer "$STAMP" -name 'measure-*' | while read -r f; do
  sudo -n -u hnsoc cat -- "$f" > "$OUT/$(basename "$f")"
done
rm -f "$STAMP"
sudo -n python3 $REPO/scripts/verify_counts.py | tail -3
log "done"
