#!/usr/bin/env bash
# 설치 상태 점검(읽기 전용). 실패 항목이 있으면 종료 코드 1.
set -uo pipefail
fail=0
ok()  { echo "PASS  $*"; }
bad() { echo "FAIL  $*"; fail=1; }
chk() { local desc="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$desc"; else bad "$desc"; fi; }
for u in wazuh-manager hnsoc-ingest hnsoc-web; do chk "서비스 $u active" systemctl is-active "$u"; done
chk "서비스 계정 hnsoc는 로그인 불가" bash -c 'getent passwd hnsoc | grep -q nologin'
chk "hnsoc는 wazuh 그룹이 아님" bash -c '! id -nG hnsoc | grep -qw wazuh'
chk "hnsoc-web이 root가 아님" bash -c '[ "$(ps -o user= -p "$(systemctl show -p MainPID --value hnsoc-web)")" = hnsoc ]'
chk "Wazuh API가 127.0.0.1에만 바인딩" bash -c 'ss -ltnH | awk "\$4 ~ /:55000\$/" | grep -q "127.0.0.1:55000" && ! ss -ltnH | awk "\$4 ~ /:55000\$/" | grep -qE "(0\.0\.0\.0|\*|\[::\]):55000"'
chk "웹 콘솔이 0.0.0.0에 바인딩되지 않음" bash -c '! ss -ltnH | awk "\$4 ~ /:8443\$/" | grep -qE "(0\.0\.0\.0|\*|\[::\]):8443"'
chk "secrets.env 권한 640 root:hnsoc" bash -c '[ "$(stat -c "%a %U:%G" /etc/hacknyang-soc/secrets.env)" = "640 root:hnsoc" ]'
chk "Indexer·Dashboard·Filebeat 미설치" bash -c '! dpkg -l wazuh-indexer wazuh-dashboard filebeat 2>/dev/null | grep -q "^ii"'
chk "wazuh-manager 버전 고정(apt-mark hold)" bash -c 'apt-mark showhold | grep -qx wazuh-manager'
chk "웹 응답(로그인 화면)" bash -c 'curl -sk -o /dev/null -w "%{http_code}" "https://$(awk "/^  host:/{print \$2}" /etc/hacknyang-soc/soc.yaml):8443/login" | grep -qx 200'
chk "기본 Wazuh API 비밀번호(wazuh/wazuh) 거부" bash -c '! curl -sk -u wazuh:wazuh -X POST "https://127.0.0.1:55000/security/user/authenticate?raw=true" | grep -q "^eyJ"'
chk "설치본이 설치 때의 무결성 목록과 같음(soc-ctl verify)" soc-ctl verify
exit $fail
