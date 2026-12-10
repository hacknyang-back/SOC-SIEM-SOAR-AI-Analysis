#!/usr/bin/env bash
# 4 GiB 1시간 연속 측정: S2(자연 로그 15분) → S3(50/200/500 EPS 각 5분) → S4(분석·대응 15분) → 자연 로그로 마무리.
# 끊기지 않게 실행: setsid nohup scripts/run_measure_1h.sh >> evidence/M08/run1h.log 2>&1 < /dev/null &   (sudo NOPASSWD와 soc-verify 계정 필요)
set -u
REPO=/home/guru/security-operations-center; OUT=$REPO/evidence/M08; PY=/opt/hacknyang-soc/.venv/bin/python
log() { echo "$(date +%T) $*"; }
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
sudo -n env HNSOC_PW_FILE=/etc/hacknyang-soc/verify-account.pass $PY $REPO/scripts/workload.py --user soc-verify --seconds 900 --out /tmp/S4-workload.json
sudo -n cat /tmp/S4-workload.json > $OUT/S4-workload.json; sudo -n rm -f /tmp/S4-workload.json
log "S4 끝. C1H가 끝날 때까지 자연 로그"
until [ "$(systemctl is-active 'hnsoc-measure@C1H:3900.service')" != activating ]; do sleep 20; done
sudo -n bash -c "cp /var/lib/hacknyang-soc/measure/measure-{S2,S3,S4,C1H}-* $OUT/ && chown guru: $OUT/*"
sudo -n python3 $REPO/scripts/verify_counts.py | tail -3
log "done"
