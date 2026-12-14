#!/usr/bin/env bash
# 캡처·점검 스크립트 실행기: 검증 계정 비밀번호와 콘솔 인증서 공개키 고정값을 root로 읽어 이 셸의 환경변수로만 넘긴다(화면·인자에 안 나옴).
#   scripts/capture/run.sh shot.js <출력 폴더> light /            scripts/capture/run.sh check.js crawl <출력 폴더>
# sudo의 --preserve-env로 넘기지 않는다: sudo는 그렇게 넘긴 변수의 값을 로그에 남긴다(ENV=HNSOC_VERIFY_PW=값).
# STEP 05에서 그 줄이 journald → Wazuh → 이벤트·증거·백업으로 퍼진 것을 찾았다. sudo cat은 파일 이름만 남긴다.
set -euo pipefail
cd "$(dirname "$0")"
HNSOC_VERIFY_PW="$(sudo cat /etc/hacknyang-soc/verify-account.pass)"
HNSOC_SPKI="$(sudo openssl x509 -in /etc/hacknyang-soc/tls/server.crt -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64)"
export HNSOC_VERIFY_PW HNSOC_SPKI
exec node "$@"
