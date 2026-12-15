"""공통 디자인 체계(HADS, web/static/hn)는 패키지 원본 그대로여야 하고, 화면은 정해진 순서로 불러야 한다."""
import hashlib
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HN = ROOT / "web" / "static" / "hn"


def test_vendored_design_system_is_unmodified():
    """패키지가 함께 준 SHA256SUMS와 한 글자도 다르지 않다(examples/는 싣지 않았다). 고칠 것은 brand/sentinel.css와 app.css에서 고친다."""
    rows = [line.split(None, 1) for line in (HN / "SHA256SUMS").read_text().splitlines() if line.strip()]
    rows = [(h, name.strip().lstrip("*")) for h, name in rows if not name.strip().lstrip("*").startswith("examples/")]
    assert len(rows) >= 8, rows
    bad = [name for h, name in rows if hashlib.sha256((HN / name).read_bytes()).hexdigest() != h]
    assert not bad, bad
    # 글꼴과 라이선스 전문이 함께 있다(NOTICE에 적은 것)
    for f in ("PretendardVariable.woff2", "JetBrainsMono-Regular.woff2", "JetBrainsMono-SemiBold.woff2", "LICENSE.Pretendard.txt", "LICENSE.JetBrainsMono.txt"):
        assert (HN / "fonts" / f).stat().st_size > 1000, f
    notice = (ROOT / "NOTICE").read_text(encoding="utf-8")
    assert "Pretendard" in notice and "SIL Open Font License" in notice and "HackNyang Admin Design System" in notice


def test_pages_load_tokens_brand_components_then_product_css():
    order = ["hn-fonts.css", "hn-tokens.css", "brand/sentinel.css", "hn-components.css", "app.css"]
    for page in ("base.html", "login.html"):
        html = (ROOT / "web" / "templates" / page).read_text(encoding="utf-8")
        at = [html.index(x) for x in order]
        assert at == sorted(at), (page, at)
    # 제품 CSS는 색 값을 직접 쓰지 않는다: 색은 공통 토큰과 브랜드 파일에서만 온다
    css = re.sub(r"/\*.*?\*/", "", (ROOT / "web" / "static" / "app.css").read_text(encoding="utf-8"), flags=re.S)
    assert not re.findall(r"#[0-9a-fA-F]{3,8}\b|rgba?\(", css)


def test_chart_axis_helpers():
    # soc.webcore는 불러올 때 설정(HNSOC_CONFIG)을 읽는다. 여기서 불러오면 뒤따르는 test_web이 개발용 var/ DB에 대고 돌게 되므로
    # 필터 함수만 소스에서 꺼내 확인한다
    src = (ROOT / "soc" / "webcore.py").read_text(encoding="utf-8")
    ns = {}
    exec(src[src.index("def _nice(n):"):src.index("templates.env.filters.update(nice=")], ns)   # 순수 함수 하나
    nice = ns["_nice"]
    comma = lambda n: f"{n:,}" if isinstance(n, (int, float)) else n
    assert [nice(n) for n in (0, 1, 9, 37, 100, 101, 1234, 9999)] == [2, 2, 10, 40, 100, 200, 2000, 10000]
    assert comma(1234567) == "1,234,567" and comma("-") == "-"
