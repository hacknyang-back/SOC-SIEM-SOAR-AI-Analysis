#!/usr/bin/env python3
"""점검 스크립트가 버튼의 결과를 DB에서 확인할 때 쓰는 읽기 전용 질의 도우미.
   sudo -n python3 dbq.py soc|events "SELECT … WHERE x=?" [값…]  →  JSON 행 목록. 쓰기는 mode=ro라 실패한다."""
import json, sqlite3, sys
db, sql, *params = sys.argv[1:]
assert db in ("soc", "events")
c = sqlite3.connect(f"file:/var/lib/hacknyang-soc/{db}.db?mode=ro", uri=True, timeout=10)
c.row_factory = sqlite3.Row
print(json.dumps([dict(r) for r in c.execute(sql, params)], ensure_ascii=False))
