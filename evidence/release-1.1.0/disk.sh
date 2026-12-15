#!/usr/bin/env bash
# 디스크 실측(읽기만 한다): sudo bash disk.sh
echo "# 디스크 실측 — $(date '+%Y-%m-%d %H:%M') $(hostname), 설치본 v$(sed -n 's/^VERSION = "\(.*\)"/\1/p' /opt/hacknyang-soc/soc/config.py)"
echo "## 제품 (du -sb, 바이트)"
for d in /opt/hacknyang-soc /opt/hacknyang-soc/.venv /opt/hacknyang-soc/web /opt/hacknyang-soc/web/static/hn/fonts /opt/hacknyang-soc/docs /opt/hacknyang-soc/assets /opt/hacknyang-soc.prev /etc/hacknyang-soc; do du -sb $d; done
echo "## 데이터 /var/lib/hacknyang-soc"
for d in /var/lib/hacknyang-soc /var/lib/hacknyang-soc/backups /var/lib/hacknyang-soc/measure; do du -sb $d; done
ls -l /var/lib/hacknyang-soc/*.db* | awk '{print $5, $9}'
echo "### 백업 파일"; ls -l /var/lib/hacknyang-soc/backups | awk 'NR>1{print $5, $9}'
echo "## Wazuh Manager /var/ossec"
for d in /var/ossec /var/ossec/logs /var/ossec/logs/archives /var/ossec/logs/alerts /var/ossec/queue /var/ossec/ruleset /var/ossec/framework /var/ossec/wodles /var/ossec/lib /var/ossec/var /var/ossec/stats; do du -sb $d 2>&1; done
echo "### Wazuh 로그 파일"; find /var/ossec/logs/archives /var/ossec/logs/alerts -type f -printf '%s %p\n' | sort -k2
echo "## 파일시스템"; df -B1 / | tail -1
dpkg-query -W -f='${Package} ${Version} Installed-Size ${Installed-Size} KiB\n' wazuh-manager
