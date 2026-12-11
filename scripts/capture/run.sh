#!/usr/bin/env bash
# 캡처·점검 스크립트 실행기: 검증 계정 비밀번호와 콘솔 인증서 공개키 고정값을 root로 읽어 환경변수로만 넘긴다(화면·인자에 안 나옴).
#   scripts/capture/run.sh shot.js <출력 폴더> light /            scripts/capture/run.sh check.js crawl <출력 폴더>
set -euo pipefail
cd "$(dirname "$0")"
exec sudo sh -c 'export HNSOC_VERIFY_PW="$(cat /etc/hacknyang-soc/verify-account.pass)" \
  HNSOC_SPKI="$(openssl x509 -in /etc/hacknyang-soc/tls/server.crt -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64)"; \
  exec sudo -u "$SUDO_USER" --preserve-env=HNSOC_VERIFY_PW,HNSOC_SPKI,HNSOC_BASE,HNSOC_USER node "$@"' sh "$@"
