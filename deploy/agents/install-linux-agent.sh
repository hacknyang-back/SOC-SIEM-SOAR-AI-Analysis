#!/usr/bin/env bash
# HackNyang SOC Sentinel — Linux 에이전트 설치·등록 (대상 VM에서 root로 실행. Debian/Ubuntu)
#   sudo bash install-linux-agent.sh <SOC VM IP> <등록 비밀번호> [그룹=default] [에이전트 버전=4.14.11-1]
# 등록 비밀번호는 SOC VM에서: sudo cat /var/ossec/etc/authd.pass
# 에이전트 버전은 Manager와 같거나 낮아야 한다. 이 스크립트는 이 VM에만 영향을 준다.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "root로 실행하세요" >&2; exit 1; }
MANAGER="${1:?SOC VM IP가 필요합니다}"; PASS="${2:?등록 비밀번호가 필요합니다}"; GROUP="${3:-default}"; VER="${4:-4.14.11-1}"
if ! dpkg -s wazuh-agent >/dev/null 2>&1; then
  apt-get update -qq && apt-get install -y -qq gnupg apt-transport-https curl >/dev/null
  curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import
  chmod 644 /usr/share/keyrings/wazuh.gpg
  echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list
  apt-get update -qq
  WAZUH_MANAGER="$MANAGER" WAZUH_REGISTRATION_PASSWORD="$PASS" WAZUH_AGENT_GROUP="$GROUP" \
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "wazuh-agent=$VER"
  apt-mark hold wazuh-agent >/dev/null   # Manager보다 높은 버전으로 자동 업그레이드되지 않게
else
  echo "wazuh-agent가 이미 설치되어 있습니다. Manager 주소만 확인합니다."
  sed -i "s|<address>.*</address>|<address>$MANAGER</address>|" /var/ossec/etc/ossec.conf
fi
systemctl daemon-reload
systemctl enable -q wazuh-agent
systemctl restart wazuh-agent
sleep 8
grep -E "Connected to the server|ERROR" /var/ossec/logs/ossec.log | tail -5 || true
echo "SOC 화면 '자산·에이전트'에서 active로 보이면 연결된 것입니다."
