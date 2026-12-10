#!/usr/bin/env bash
# 로컬 CA + 서버 인증서 생성 (멱등: 이미 있으면 건너뜀). 사용: gen-tls.sh <dir> [SAN ...]
set -euo pipefail
dir=$1; shift
mkdir -p "$dir"; cd "$dir"
[ -s server.crt ] && [ -s server.key ] && { echo "TLS already present in $dir"; exit 0; }
sans="DNS:localhost,IP:127.0.0.1"
for s in "$@"; do
  if [[ $s =~ ^[0-9.]+$ ]]; then sans="$sans,IP:$s"; else sans="$sans,DNS:$s"; fi
done
umask 077
openssl req -x509 -newkey rsa:3072 -nodes -days 3650 -keyout ca.key -out ca.crt -subj "/CN=HackNyang SOC Local CA" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout server.key -out server.csr -subj "/CN=hacknyang-soc" 2>/dev/null
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 825 -out server.crt \
  -extfile <(printf "subjectAltName=%s\nextendedKeyUsage=serverAuth\n" "$sans") 2>/dev/null
rm -f server.csr
chmod 644 ca.crt server.crt
echo "created CA and server cert in $dir (SAN: $sans)"
