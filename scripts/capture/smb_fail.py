#!/usr/bin/env python3
"""없는 계정으로 SMB 로그온을 N번 실패시킨다(Windows 보안 로그 4625, 로그온 유형 3). ops.js가 Windows 대상의 공격 흉내로 부른다.
   scripts/capture/.venv/bin/python smb_fail.py <대상 IP> <출발지 IP> [횟수=8]     준비: python3 -m venv .venv && .venv/bin/pip install smbprotocol
출력: 로그온이 거부된 횟수. 연결조차 안 되면 종료 코드 2."""
import socket
import sys
import uuid

from smbprotocol.connection import Connection
from smbprotocol.exceptions import SMBException
from smbprotocol.session import Session

host, src, n = sys.argv[1], sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 8
_connect = socket.create_connection
socket.create_connection = lambda addr, timeout=None, **kw: _connect(addr, timeout, source_address=(src, 0))  # 출발지 주소 고정
refused = 0
for i in range(n):
    c = Connection(uuid.uuid4(), host, 445)
    try:
        c.connect(timeout=5)
    except (OSError, SMBException, ValueError) as e:
        print(f"connect failed: {type(e).__name__}", file=sys.stderr)
        sys.exit(2)
    try:
        Session(c, "hnsoc-s3-nouser", f"wrong-{uuid.uuid4().hex[:8]}", require_encryption=False).connect()
    except SMBException:
        refused += 1
    finally:
        c.disconnect(True)
print(refused)
