"""마스킹 사본: UI 표시·내보내기·AI 전송용. 보호된 원본(evidence.snapshot, events.raw)은 바꾸지 않는다."""
import re

# 비밀 이름: 본문(kv_secret)과 JSON 키(_SECRET_KEY)가 같은 목록을 쓴다. passed·bypass 같은 단어는 제외.
_KW = (r"pass(?:word|wd|phrase|code|key)|pass(?![a-z])|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key"
       r"|auth[_-]?(?:key|code|pass|string|data)|(?<![a-z])auth(?:orization)?(?![a-z])"
       # _PW로 끝나는 이름(sudo의 ENV=…_PW=값, STEP 05 실데이터)과 credential(s). 앞뒤가 글자면 다른 단어다(pwn, incredible)
       r"|(?<![a-z])pw(?![a-z])|(?<![a-z])cred(?:ential)?s?(?![a-z])")

RULES = [
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|$)", re.S)),
    ("bearer", re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{12,}")),
    # 키 이름 앞뒤에 접두·접미가 붙어도(db_password, api_token_v2) 잡는다. 접두 길이를 제한해 역추적 비용을 묶는다.
    ("kv_secret", re.compile(r"(?i)([A-Za-z0-9_.-]{0,40}(?:" + _KW + r")[A-Za-z0-9_-]{0,20})"
                             r"(\\?[\"']?\s*[=:]\s*\\?[\"']?)"
                             r"((?<=\")[^\"]{3,}(?=\")|(?<=')[^']{3,}(?=')|[^\s\"'\\,;&}]{3,})")),
    ("url_cred", re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://[^\s:/@]+):([^\s@/]+)@")),
    ("aws_key", re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("anthropic_key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("kr_rrn", re.compile(r"\b\d{6}-[1-4]\d{6}\b")),
    ("card", re.compile(r"\b(?:\d{4}[- ]){3}\d{4}\b")),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
]


_PATH = re.compile(r"/[\w./+-]*")


def _work_dir(key, val):
    """sudo 로그의 PWD=/작업 폴더(Wazuh 디코더의 data.pwd)는 비밀번호가 아니다. 실데이터의 모든 sudo 줄에서 경로가 가려졌다(STEP 04).
    경로 글자만으로 된 값만 예외다: '=', ':', '?', '@'가 섞이면(/x?token=…) 뒤에 붙은 비밀값이 함께 빠져나가므로 가린다.
    shortcut: 비밀번호가 /로 시작하고 경로 글자만이면 가려지지 않는다, 그런 사례가 나오면 sudo 줄(USER=…COMMAND=)에서만 예외로 좁힐 것."""
    return key.lower() == "pwd" and isinstance(val, str) and bool(_PATH.fullmatch(val))


def _kv(m, hits):
    if _work_dir(m.group(1), m.group(3)):
        return m.group(0)
    hits.append(1)
    return f"{m.group(1)}{m.group(2)}[MASKED:secret]"


def mask(text):
    """반환: (마스킹된 문자열, 마스킹 건수)."""
    if not text:
        return text, 0
    n = 0
    for name, rx in RULES:
        if name == "kv_secret":
            hits = []
            text, k = rx.sub(lambda m: _kv(m, hits), text), len(hits)
        elif name == "url_cred":
            text, k = rx.subn(lambda m: f"{m.group(1)}:[MASKED:secret]@", text)
        else:
            text, k = rx.subn(f"[MASKED:{name}]", text)
        n += k
    return text, n


_SECRET_KEY = re.compile(r"(?i)" + _KW)


def mask_obj(o):
    """JSON 객체를 구조를 유지한 채 마스킹. 비밀 이름의 키는 값을 통째로 가린다. 반환: (사본, 건수)."""
    n = 0
    if isinstance(o, dict):
        out = {}
        for k, v in o.items():
            if _SECRET_KEY.search(str(k)) and v not in ("", None, [], {}) and not _work_dir(str(k), v):  # 목록·객체 값도 통째로 가린다
                out[k], k_n = "[MASKED:secret]", 1
            else:
                out[k], k_n = mask_obj(v)
            n += k_n
        return out, n
    if isinstance(o, list):
        out = []
        for v in o:
            m, k_n = mask_obj(v)
            out.append(m)
            n += k_n
        return out, n
    if isinstance(o, str):
        return mask(o)
    return o, 0
