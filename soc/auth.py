"""로컬 계정·세션·역할·감사. 비밀번호는 argon2id, 세션 토큰은 해시만 저장한다."""
import hashlib
import json
import secrets
import time

from argon2 import PasswordHasher
from argon2.exceptions import Argon2Error, InvalidHashError

from .db import now_ms

ph = PasswordHasher(memory_cost=19456, time_cost=2, parallelism=1)  # OWASP 최소 권장, 4 GiB VM 고려
SESSION_HOURS = 12
ROLE_RANK = {"viewer": 0, "analyst": 1, "admin": 2}
# 권한 → 필요한 최소 역할. 'approve'는 역할이 아니라 responder 플래그로 검사한다.
PERMS = {"read": "viewer", "triage": "analyst", "respond": "analyst", "admin": "admin"}

_fails = {}  # shortcut: 로그인 실패 카운터는 프로세스 메모리(단일 워커), 다중 워커로 가면 DB로 옮길 것
MAX_FAILS, LOCK_SECONDS = 5, 300


def can(user, perm):
    if not user:
        return False
    if perm == "approve":
        return bool(user["responder"]) and ROLE_RANK[user["role"]] >= 1
    return ROLE_RANK[user["role"]] >= ROLE_RANK[PERMS[perm]]


def check_password_policy(pw):
    if len(pw) < 10 or pw.isalpha() or pw.isdigit():
        return "비밀번호는 10자 이상이며 문자와 숫자/기호를 함께 써야 합니다."
    return None


def create_user(c, username, password, role="viewer", responder=0, must_change=0):
    c.execute("INSERT INTO users(username,pw_hash,role,responder,must_change,created) VALUES (?,?,?,?,?,?)",
              (username, ph.hash(password), role, int(responder), int(must_change), now_ms()))


def set_password(c, user_id, password, must_change=0):
    c.execute("UPDATE users SET pw_hash=?, must_change=? WHERE id=?", (ph.hash(password), must_change, user_id))
    c.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))


def reset_password(c, username, password):
    """서버에서 하는 재설정(soc-ctl passwd). 콘솔에 들어갈 수 없을 때의 유일한 복구 경로라 root만 부를 수 있게 둔다."""
    u = c.execute("SELECT id FROM users WHERE username=?", (username,)).fetchone()
    err = "사용자가 없습니다." if not u else check_password_policy(password)
    if err:
        raise ValueError(err)
    set_password(c, u["id"], password)
    audit(c, "soc-ctl", "user.password_reset", username, {"via": "server"}, actor_type="system")


def locked(key):
    f = _fails.get(key)
    return bool(f and f[0] >= MAX_FAILS and time.time() - f[1] < LOCK_SECONDS)


def _fail(key):
    now = time.time()
    for k in [k for k, (_, t) in _fails.items() if now - t > LOCK_SECONDS]:  # 기한이 지난 것을 지워 사전이 끝없이 늘지 않게
        del _fails[k]
    n, t = _fails.get(key, (0, 0))
    _fails[key] = (n + 1, now)


def login(c, username, password, ip):
    """성공 시 (token, None), 실패 시 (None, 사유)."""
    keys = (f"u:{username}", f"ip:{ip}")
    if any(locked(k) for k in keys):
        audit(c, username or "?", "login.locked", ip=ip)
        return None, "로그인 시도가 너무 많습니다. 5분 뒤 다시 시도하세요."
    u = c.execute("SELECT * FROM users WHERE username=? AND disabled=0", (username,)).fetchone()
    ok = False
    try:
        # 없는 계정도 같은 비용으로 검증(계정 존재 여부 노출 방지)
        ok = ph.verify(u["pw_hash"] if u else _DUMMY, password) and bool(u)
    except (Argon2Error, InvalidHashError):
        ok = False
    if not ok:
        for k in keys:
            _fail(k)
        audit(c, username or "?", "login.fail", ip=ip)
        return None, "아이디 또는 비밀번호가 올바르지 않습니다."
    for k in keys:
        _fails.pop(k, None)
    token = secrets.token_urlsafe(32)
    c.execute("INSERT INTO sessions VALUES (?,?,?,?,?,?)",
              (hashlib.sha256(token.encode()).hexdigest(), u["id"], secrets.token_urlsafe(24), now_ms(),
               now_ms() + SESSION_HOURS * 3600_000, ip))
    c.execute("DELETE FROM sessions WHERE expires<?", (now_ms(),))
    audit(c, username, "login.ok", ip=ip)
    return token, None


_DUMMY = ph.hash("not-a-real-password")


def session_user(c, token):
    if not token:
        return None
    return c.execute(
        "SELECT u.*, s.csrf, s.token_hash FROM sessions s JOIN users u ON u.id=s.user_id"
        " WHERE s.token_hash=? AND s.expires>? AND u.disabled=0",
        (hashlib.sha256(token.encode()).hexdigest(), now_ms())).fetchone()


def logout(c, token):
    c.execute("DELETE FROM sessions WHERE token_hash=?", (hashlib.sha256((token or "").encode()).hexdigest(),))


def audit(c, actor, action, target=None, detail=None, ip=None, actor_type="human"):
    c.execute("INSERT INTO audit(ts,actor,actor_type,action,target,detail,ip) VALUES (?,?,?,?,?,?,?)",
              (now_ms(), actor, actor_type, action, None if target is None else str(target),
               json.dumps(detail, ensure_ascii=False) if detail is not None else None, ip))


def setting(c, key, default=None):
    r = c.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return json.loads(r[0]) if r else default


def set_setting(c, key, value):
    c.execute("INSERT OR REPLACE INTO settings VALUES (?,?)", (key, json.dumps(value, ensure_ascii=False)))


if __name__ == "__main__":      # soc-ctl passwd <아이디>: 새 비밀번호는 표준 입력으로만 받는다(명령 인자·환경에 남지 않게)
    import sys
    from . import config, db
    try:
        reset_password(db.open_soc(config.load()["soc_db"]), sys.argv[2], sys.stdin.readline().rstrip("\n"))
    except ValueError as e:
        sys.exit(str(e))
    print(f"{sys.argv[2]}: 비밀번호를 바꿨습니다. 열려 있던 세션은 모두 종료됐습니다.")
