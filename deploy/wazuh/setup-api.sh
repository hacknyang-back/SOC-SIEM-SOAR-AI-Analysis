#!/usr/bin/env bash
# HackNyang SOC Nexus — Wazuh Server API 보안 설정 (root). 여러 번 실행해도 안전.
#   1) API를 127.0.0.1에만 바인딩   2) 기본 계정(wazuh, wazuh-wui) 비밀번호를 무작위로 변경
#   3) SOC 전용 RBAC 계정 생성: hnsoc-ro(조회·logtest), hnsoc-ar(Active Response만, Manager 000 제외)
#   4) API 인증서를 /etc/hacknyang-soc/wazuh-api.crt로 고정(pin)   5) 계정 비밀값을 secrets.env에 기록
# 관리자 비밀번호는 /etc/hacknyang-soc/wazuh-admin.pass(root 0600)에만 남기고 SOC 설정에는 넣지 않는다.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "root로 실행하세요: sudo bash $0" >&2; exit 1; }
ETC=/etc/hacknyang-soc
API=https://127.0.0.1:55000
APICONF=/var/ossec/api/configuration/api.yaml
CRT=/var/ossec/api/configuration/ssl/server.crt
install -d -m 0750 "$ETC"
getent group hnsoc >/dev/null && chgrp hnsoc "$ETC"

genpw() { echo "$(head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 26)aZ9@"; }  # API 정책: 대·소문자, 숫자, 기호
call() { # call METHOD PATH [JSON]
  local m="$1" p="$2" d="${3:-}"
  if [ -n "$d" ]; then curl -sS --cacert "$CRT" --resolve wazuh:55000:127.0.0.1 -k -X "$m" "$API$p" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d "$d"
  else curl -sS -k -X "$m" "$API$p" -H "Authorization: Bearer $TOKEN"; fi
}
jget() { python3 -c "import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1], {'d': d}))" "$1"; }

# 1) 바인딩: host 줄을 127.0.0.1로(주석 포함 기존 host 줄 제거 후 추가)
if ! grep -qE "^host: \['127\.0\.0\.1'\]" "$APICONF"; then
  cp -pn "$APICONF" "$APICONF.orig-$(date +%Y%m%d)" || true
  sed -i -E '/^#? ?host:/d' "$APICONF"
  printf "host: ['127.0.0.1']\n" >> "$APICONF"
  systemctl restart wazuh-manager
fi
for i in $(seq 1 60); do curl -sk -o /dev/null "$API/" && break; sleep 2; done

# 2) 관리자 인증: 저장된 비밀번호가 있으면 그것으로, 없으면 설치 기본값으로 로그인해 즉시 변경
ADMIN_PASS_FILE="$ETC/wazuh-admin.pass"
login() { curl -sS -k -u "wazuh:$1" -X POST "$API/security/user/authenticate?raw=true"; }
if [ -s "$ADMIN_PASS_FILE" ]; then
  TOKEN="$(login "$(cat "$ADMIN_PASS_FILE")")"
else
  TOKEN="$(login wazuh)"
  case "$TOKEN" in eyJ*) ;; *) echo "기본 계정으로 로그인하지 못했습니다: $TOKEN" >&2; exit 1;; esac
  NEW="$(genpw)"
  (umask 077; printf '%s' "$NEW" > "$ADMIN_PASS_FILE")
  for name in wazuh wazuh-wui; do
    uid="$(call GET "/security/users?search=$name" | jget "[u['id'] for u in d['data']['affected_items'] if u['username']=='$name'][0]")"
    pw="$NEW"; [ "$name" = wazuh-wui ] && pw="$(genpw)"   # wazuh-wui는 쓰지 않으므로 버리는 무작위 값
    call PUT "/security/users/$uid" "{\"password\": \"$pw\"}" | jget "'  '+'$name'+' password changed: '+str(d.get('error'))"
  done
  TOKEN="$(login "$NEW")"
fi
case "$TOKEN" in eyJ*) ;; *) echo "관리자 로그인 실패: $TOKEN" >&2; exit 1;; esac

# 3) RBAC: 정책·역할·사용자를 이름으로 찾아 없으면 만든다
ensure() { # ensure KIND NAME JSON → id   (KIND: policies|roles|users)
  local kind="$1" name="$2" body="$3" key=name id
  [ "$kind" = users ] && key=username
  id="$(call GET "/security/$kind?search=$name&limit=500" | jget "next((str(x['id']) for x in d['data']['affected_items'] if x['$key']=='$name'), '')")"
  if [ -z "$id" ]; then
    id="$(call POST "/security/$kind" "$body" | jget "str(d['data']['affected_items'][0]['id']) if d.get('data',{}).get('affected_items') else 'ERR '+str(d)")"
  fi
  echo "$id"
}
P_LOGTEST="$(ensure policies hnsoc_logtest '{"name":"hnsoc_logtest","policy":{"actions":["logtest:run"],"resources":["*:*:*"],"effect":"allow"}}')"
P_AR="$(ensure policies hnsoc_ar_allow '{"name":"hnsoc_ar_allow","policy":{"actions":["active-response:command"],"resources":["agent:id:*"],"effect":"allow"}}')"
P_AR_DENY="$(ensure policies hnsoc_ar_deny_manager '{"name":"hnsoc_ar_deny_manager","policy":{"actions":["active-response:command"],"resources":["agent:id:000"],"effect":"deny"}}')"
P_AGENT_READ="$(ensure policies hnsoc_agent_read '{"name":"hnsoc_agent_read","policy":{"actions":["agent:read"],"resources":["agent:id:*"],"effect":"allow"}}')"
R_RO_BUILTIN="$(call GET '/security/roles?search=readonly&limit=500' | jget "next(str(x['id']) for x in d['data']['affected_items'] if x['name']=='readonly')")"
R_RO="$(ensure roles hnsoc_observe '{"name":"hnsoc_observe"}')"
R_AR="$(ensure roles hnsoc_respond '{"name":"hnsoc_respond"}')"
call POST "/security/roles/$R_RO/policies?policy_ids=$P_LOGTEST" >/dev/null
call POST "/security/roles/$R_AR/policies?policy_ids=$P_AR_DENY,$P_AR,$P_AGENT_READ" >/dev/null

SECRETS="$ETC/secrets.env"
touch "$SECRETS"; chmod 640 "$SECRETS"; getent group hnsoc >/dev/null && chown root:hnsoc "$SECRETS"
setsecret() { sed -i "/^$1=/d" "$SECRETS"; printf '%s=%s\n' "$1" "$2" >> "$SECRETS"; }
mkuser() { # mkuser NAME ROLE_IDS ENV_PREFIX — 매번 비밀번호를 새로 발급해 secrets.env와 일치시킨다
  local name="$1" roles="$2" prefix="$3" pw id
  pw="$(genpw)"
  id="$(ensure users "$name" "{\"username\":\"$name\",\"password\":\"$pw\"}")"
  call PUT "/security/users/$id" "{\"password\": \"$pw\"}" >/dev/null
  call POST "/security/users/$id/roles?role_ids=$roles" >/dev/null
  setsecret "${prefix}_USER" "$name"; setsecret "${prefix}_PASS" "$pw"
  echo "  $name (id $id) roles=$roles"
}
mkuser hnsoc-ro "$R_RO_BUILTIN,$R_RO" HNSOC_WAZUH_RO
mkuser hnsoc-ar "$R_AR" HNSOC_WAZUH_AR

# 4) 인증서 고정
install -m 0644 "$CRT" "$ETC/wazuh-api.crt"
echo "API 인증서 SHA-256: $(openssl x509 -in "$ETC/wazuh-api.crt" -noout -fingerprint -sha256 | cut -d= -f2)"
echo "완료. 바인딩 확인: ss -ltnp | grep 55000"
