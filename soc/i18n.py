"""한국어가 원문(키)이고 영어는 사전(i18n_en.json)으로 번역한다. 사전에 없으면 한국어 그대로 보인다."""
import json
import re
from pathlib import Path

_path = Path(__file__).with_name("i18n_en.json")
try:
    EN = json.loads(_path.read_text(encoding="utf-8")) if _path.exists() else {}
except ValueError:  # 사전 파일이 깨져 있어도 화면은 한국어로 뜬다
    EN = {}


def translator(lang):
    if lang == "en":
        return lambda s: EN.get(s, s)
    return lambda s: s


def keys():
    """번역 대상 문자열: 템플릿의 _('…')와 코드에서 화면으로 나가는 이름들."""
    root = Path(__file__).resolve().parent.parent
    out = set()
    for p in (root / "web" / "templates").glob("*.html"):
        # Jinja 태그 안의 한글 문자열 리터럴 전부: _('…')와 m.label('…')처럼 매크로가 번역하는 것
        for tag in re.findall(r"\{[{%].*?[%}]\}", p.read_text(encoding="utf-8"), re.S):
            out.update(re.sub(r"\\(.)", r"\1", m) for m in re.findall(r"'((?:[^'\\]|\\.)*)'", tag))
    from . import correlate, humanize, soar, webcore
    for group, items in webcore.NAV:
        out.add(group)
        out.update(name for _path, name, _perm in items)
    for a in soar.ACTIONS.values():
        out.update(str(a[k]) for k in ("title", "effect", "reversible", "method", "verify_desc", "rollback_desc") if a.get(k))
    out.update(soar.FORBIDDEN)
    out.update(webcore.NAMES.values())
    for label, _names, zero in humanize.RISK_PARTS:
        out.update((label, zero))
    for r in correlate.RULES:
        out.update((r["name"], r["desc"]))
    return sorted(k for k in out if re.search("[가-힣]", k))


if __name__ == "__main__":
    print(json.dumps(keys(), ensure_ascii=False, indent=0))
