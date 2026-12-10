"""웹 공통: 스레드별 DB 연결, 세션·CSRF·권한 의존성, 템플릿 렌더링."""
import json
import secrets
import threading
from datetime import datetime, timezone
from urllib.parse import urlencode
from zoneinfo import ZoneInfo

from fastapi import HTTPException, Request
from fastapi.templating import Jinja2Templates
from markupsafe import Markup

from . import auth, config, db, i18n, masking, store

cfg = config.load()
_local = threading.local()
templates = Jinja2Templates(directory=str(config.ROOT / "web" / "templates"))
templates.env.autoescape = True  # 확장자와 무관하게(.j2 보고서 포함) 항상 이스케이프
COOKIE = "hnsoc_session"
state = {"wazuh": None, "executor": None}  # 백그라운드 구성요소(web.py에서 채움)

# 좌측 메뉴: 구현된 화면만 등록한다(빈 메뉴 금지). (경로, 이름, 권한)
NAV = [
    ("관제", [("/", "보안 대시보드", "read"), ("/live", "실시간 이벤트", "read"), ("/agents", "자산·에이전트", "read"),
            ("/metrics", "SOC 지표", "read"), ("/health", "엔진 상태", "read")]),
    ("탐지·검색", [("/explorer", "로그 탐색", "read"), ("/sources", "데이터 소스", "read"), ("/rules", "탐지 규칙", "read"),
               ("/correlation", "상관분석", "read"), ("/hunting", "위협 헌팅", "read"),
               ("/suppressions", "경보 튜닝·억제", "read"), ("/mitre", "MITRE ATT&CK", "read")]),
    ("조사", [("/alerts", "경보 센터", "read"), ("/incidents", "사건 센터", "read"), ("/entities", "엔터티 관계", "read"),
            ("/watchlist", "워치리스트", "read")]),
    ("AI 분석", [("/ai", "AI 분석 센터", "read"), ("/ai/provider", "AI Provider", "read"),
              ("/ai/evaluation", "분석 평가", "read")]),
    ("대응", [("/playbooks", "플레이북", "read"), ("/runs", "대응 작업", "read"), ("/integrations", "제품 연동", "read")]),
    ("학습·시스템", [("/learn", "학습 센터", "read"), ("/lab", "실습 랩", "read"), ("/reports", "보고서", "read"),
                ("/trust", "검증 상태", "read"), ("/settings", "시스템 설정", "admin"), ("/audit", "감사 로그", "admin")]),
]
ROUTES = set()  # 실제 등록된 GET 경로(web.py에서 채움) — 미구현 메뉴는 표시하지 않는다


def get_db():
    c = getattr(_local, "c", None)
    if c is None:
        c = _local.c = db.open_soc(cfg["soc_db"], cfg["events_db"])
        c.execute("PRAGMA cache_size=-8192")  # 웹 스레드당 8 MiB
    return c


class Redirect(Exception):
    def __init__(self, url):
        self.url = url


class Ctx:
    def __init__(self, request, user, form):
        self.request, self.user, self.form = request, user, form
        self.lang = request.cookies.get("lang", "ko")
        self._ = i18n.translator(self.lang)
        self.ip = request.client.host if request.client else None

    @property
    def db(self):
        return get_db()

    @property
    def name(self):
        return self.user["username"]

    def can(self, perm):
        return auth.can(self.user, perm)

    def audit(self, action, target=None, detail=None):
        auth.audit(self.db, self.name, action, target, detail, self.ip)

    def f(self, key, default=""):
        v = self.form.get(key, default)
        return v.strip() if isinstance(v, str) else v


def need(perm="read"):
    """세션 + (POST면) CSRF + 서버 측 권한 검사. 모든 라우트가 이 의존성을 거친다."""
    async def dep(request: Request):
        c = get_db()
        user = auth.session_user(c, request.cookies.get(COOKIE))
        api = request.url.path.startswith("/api/")
        if not user:
            if api:
                raise HTTPException(401, "login required")
            raise Redirect("/login")
        form = {}
        if request.method != "GET":
            ctype = request.headers.get("content-type", "")
            if ctype.startswith("application/json"):
                form = await request.json()
                token = request.headers.get("x-csrf-token", "")
            else:
                form = dict(await request.form())
                token = form.pop("_csrf", "") or request.headers.get("x-csrf-token", "")
            if not secrets.compare_digest(str(token), user["csrf"]):
                raise HTTPException(403, "CSRF token mismatch")
        ctx = Ctx(request, user, form)
        if user["must_change"] and request.url.path not in ("/account/password", "/logout"):
            raise Redirect("/account/password")
        if not auth.can(user, perm):
            ctx.audit("denied", request.url.path, {"need": perm, "method": request.method})
            raise HTTPException(403, f"권한이 없습니다 ({perm})")
        return ctx
    return dep


# ---- 템플릿 도우미 --------------------------------------------------------
def tz():
    return ZoneInfo(cfg["timezone"])


def fmt_ts(ms, fmt="%Y-%m-%d %H:%M:%S"):
    if not ms:
        return "-"
    return datetime.fromtimestamp(ms / 1000, timezone.utc).astimezone(tz()).strftime(fmt)


def fmt_iso(s):
    """Wazuh API의 ISO 시각(UTC) → 설정한 시간대. Manager 자신의 keepalive는 9999년 표식이라 '-'로 둔다."""
    try:
        return "-" if not s or s.startswith("9999") else fmt_ts(int(datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp() * 1000))
    except (ValueError, AttributeError):
        return str(s)


def ago(ms):
    if not ms:
        return "-"
    s = max(0, int(datetime.now(timezone.utc).timestamp() - ms / 1000))
    for n, unit in ((86400, "일"), (3600, "시간"), (60, "분")):
        if s >= n:
            return f"{s // n}{unit} 전"
    return f"{s}초 전"


def dur(ms):
    if ms is None:
        return "-"
    s = int(ms / 1000)
    return f"{s // 3600}시간 {s % 3600 // 60}분" if s >= 3600 else f"{s // 60}분 {s % 60}초" if s >= 60 else f"{s}초"


def sev_of_level(level):
    """Wazuh rule.level(0~15) → 심각도."""
    if level is None:
        return "none"
    return "critical" if level >= 15 else "high" if level >= 12 else "medium" if level >= 7 else "low"


def qs(base=None, **over):
    d = {k: v for k, v in (base or {}).items() if v not in (None, "")}
    for k, v in over.items():
        if v in (None, ""):
            d.pop(k, None)
        else:
            d[k] = v
    return urlencode(d)


templates.env.filters.update(masked=lambda s: masking.mask(s or '')[0], ts=fmt_ts, iso=fmt_iso, ago=ago, dur=dur, sev=sev_of_level,
                             fromjson=lambda s: json.loads(s) if s else None,
                             pretty=lambda o: json.dumps(o, ensure_ascii=False, indent=2),
                             size=lambda n: "-" if n is None else next(
                                 f"{n / 1024 ** i:.1f} {u}" for i, u in ((3, "GiB"), (2, "MiB"), (1, "KiB"), (0, "B"))
                                 if n >= 1024 ** i or i == 0))
templates.env.globals.update(qs=qs, ranges=list(store.RANGES))


def topbar_health(c):
    rows = store.ingest_status(c)
    now = db.now_ms()
    ingest = "down"
    if rows:
        stale = max(now - (r["updated"] or 0) for r in rows) > 15_000
        ingest = "down" if stale else "warn" if any((r["lag_bytes"] or 0) > 1_000_000 or r["state"] != "ok" for r in rows) else "ok"
    w = state["wazuh"]
    return {"ingest": ingest, "manager": (w.status if w else "down"),
            "ai": auth.setting(c, "ai", cfg["ai"]).get("provider", "none")}


def render(ctx, name, status_code=200, **kw):
    c = ctx.db
    nav = [(g, [(p, l) for p, l, perm in items if p in ROUTES and ctx.can(perm)]) for g, items in NAV]
    path = ctx.request.url.path
    active = max((p for _, items in nav for p, _ in items if path == p or (p != "/" and path.startswith(p + "/"))),
                 key=len, default=path)
    base = dict(ctx=ctx, user=ctx.user, _=ctx._, lang=ctx.lang, csrf=ctx.user["csrf"], can=ctx.can,
                nav=[(g, i) for g, i in nav if i], active=active, health=topbar_health(c),
                theme=ctx.request.cookies.get("theme", "light"), flash=ctx.request.query_params.get("m"),
                version=config.VERSION, tzname=cfg["timezone"], now=db.now_ms(),
                csrf_field=Markup(f'<input type="hidden" name="_csrf" value="{ctx.user["csrf"]}">'))
    base.update(kw)
    return templates.TemplateResponse(ctx.request, name, base, status_code=status_code)
