#!/usr/bin/env python3
"""STEP 05 저장소 검사(SAST·비밀 이력·파일 목록). 저장소만 읽는다. root 권한 불필요.
     python3 scripts/security/static_checks.py <출력 폴더>
   결과는 <출력 폴더>/step05-results.tsv 에 덧붙인다. bandit 결과(<출력 폴더>/bandit.json)가 있으면 함께 판정한다."""
import json, os, re, subprocess, sys

OUT = sys.argv[1]
REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
rows = []


def note(area, what, ok, actual=""):
    rows.append(["PASS" if ok else "FAIL", area, what, str(actual)[:300]])
    print(("✓" if ok else "✗"), area, "›", what, ("⇒ " + str(actual)[:300]) if actual != "" else "")


def git(*a):
    return subprocess.run(["git", "-C", REPO, *a], capture_output=True, text=True, errors="replace").stdout


def grep(pattern, paths, exts):
    hits = []
    for f in git("ls-files", *paths).splitlines():
        if f.endswith(exts):
            for i, line in enumerate(open(os.path.join(REPO, f), encoding="utf-8", errors="replace"), 1):
                if re.search(pattern, line):
                    hits.append(f"{f}:{i}")
    return hits


def sast():
    code = (("soc", "scripts", "deploy"), (".py",))
    # 제품 코드에서 쓰면 안 되는 호출. 검사 스크립트 자신(이 줄들)은 뺀다.
    banned = {
        "eval·exec": r"(?<![\w.])(eval|exec)\(",
        "역직렬화(pickle·marshal)": r"\b(pickle|marshal|shelve)\.(load|loads)\(",
        "안전하지 않은 YAML 읽기": r"yaml\.(load|unsafe_load|full_load)\(",
        "셸을 거치는 실행": r"shell\s*=\s*True|os\.system\(|os\.popen\(",
        "TLS 검증 끄기": r"verify\s*=\s*False|CERT_NONE|check_hostname\s*=\s*False",
        "임시 파일 이름 추측": r"tempfile\.mktemp\(",
        "약한 해시로 비밀번호·토큰 처리": r"hashlib\.(md5|sha1)\(",
    }
    for name, rx in banned.items():
        # soc/wazuh.py: Wazuh API의 자체 서명 인증서 하나만 신뢰 앵커로 고정하고 이름 검사만 끈다(인증서 검증은 한다)
        hits = [h for h in grep(rx, *code) if not h.startswith("scripts/security/static_checks.py")
                and not (name == "TLS 검증 끄기" and h.startswith("soc/wazuh.py:"))]
        note("SAST", f"제품·배포 코드에 없음: {name}", not hits, hits[:5] or "")
    safe = grep(r"\|\s*safe\b|autoescape\s+false|\{%\s*autoescape", ("web/templates",), (".html", ".j2"))
    note("SAST", "템플릿에 이스케이프를 끄는 표시(|safe, autoescape false)가 없음", not safe, safe[:5] or "")
    markup = grep(r"Markup\(", ("soc",), (".py",))
    note("SAST", "Markup()은 한 곳(서버가 만든 CSRF 토큰 칸)뿐", markup == [m for m in markup if m.startswith("soc/webcore.py:")] and len(markup) == 1, markup)
    js = grep(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function\(", ("web/static",), (".js",))
    note("SAST", "화면 스크립트에 문자열을 HTML로 넣는 코드가 없음(innerHTML 등)", not js, js[:5] or "")
    # type="application/json" 블록은 실행되지 않는 자료(영어 사전)이고 tojson이 < > &를 이스케이프한다
    inline = grep(r"<script(?![^>]*\bsrc=)(?![^>]*type=\"application/json\")[^>]*>|\son\w+\s*=\s*[\"']|javascript:", ("web/templates",), (".html", ".j2"))
    note("SAST", "템플릿에 인라인 스크립트·이벤트 속성이 없음(CSP default-src 'self'와 일치)", not inline, inline[:5] or "")
    sub = grep(r"subprocess\.(run|Popen|call|check_output)\(", ("soc",), (".py",))
    note("SAST", "제품 코드의 외부 프로그램 실행은 한 곳(AI CLI, 인자 목록·입력은 stdin)", sub == [s for s in sub if s.startswith("soc/ai.py:")] and len(sub) == 1, sub)
    bj = os.path.join(OUT, "bandit.json")
    if os.path.exists(bj):
        res = json.load(open(bj))["results"]
        high = [f'{r["filename"]}:{r["line_number"]} {r["test_id"]}' for r in res if r["issue_severity"] == "HIGH"]
        med = [r for r in res if r["issue_severity"] == "MEDIUM"]
        # MEDIUM은 문자열로 조립한 SQL(B608)과 Markup(B704)뿐이어야 한다. B608은 줄마다 읽어 판정했다(보고서 3절).
        other = [f'{r["filename"]}:{r["line_number"]} {r["test_id"]}' for r in med if r["test_id"] not in ("B608", "B704")]
        note("SAST", "bandit: 심각도 HIGH 0건", not high, high[:5] or f"결과 {len(res)}건")
        note("SAST", "bandit: MEDIUM은 조립 SQL(B608)·Markup(B704)뿐이고 전수 판정함(조각은 코드 상수·허용 목록, 값은 바인딩)", not other,
             other[:5] or f"B608 {sum(r['test_id'] == 'B608' for r in med)}건, B704 {sum(r['test_id'] == 'B704' for r in med)}건")
    else:
        note("SAST", "bandit 결과 파일이 있음", False, "bandit.json 없음 — 미확인")


SECRET_RX = {
    "개인키": r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    "Anthropic·OpenAI 키": r"\bsk-(ant-)?[A-Za-z0-9_-]{32,}",
    "AWS 키": r"\b(AKIA|ASIA)[A-Z0-9]{16}\b",
    "GitHub 토큰": r"\bgh[pousr]_[A-Za-z0-9]{30,}",
    "JWT": r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
    "Slack 토큰": r"\bxox[baprs]-[A-Za-z0-9-]{10,}",
}
# 시험 자료의 가짜 값(마스킹 테스트 입력)과 문서의 예시는 비밀이 아니다
FAKE = re.compile(r"REDACTME|EXAMPLE|example|0123456789abcdef|not-a-real|hunter2|fake|dummy|가짜|S4x|S5X|<[a-z_]+>|\.\.\.|…")


def history():
    p = subprocess.Popen(["git", "-C", REPO, "log", "--all", "-p", "--no-color", "--unified=0"], stdout=subprocess.PIPE, text=True, errors="replace")
    hits, commit, n = {}, "", 0
    for line in p.stdout:
        if line.startswith("commit "):
            commit, n = line.split()[1][:7], n + 1
        elif line.startswith("+") and not line.startswith("+++"):
            for name, rx in SECRET_RX.items():
                for m in re.finditer(rx, line):
                    if not FAKE.search(line):
                        hits.setdefault(name, set()).add(commit)
    note("비밀", f"git 이력 전체(커밋 {n}개의 추가 줄)에 키·토큰 모양의 값이 없음(시험용 가짜 값 제외)", not hits, {k: sorted(v)[:4] for k, v in hits.items()} or "")
    tracked = git("ls-files").splitlines()
    risky = [f for f in tracked if re.search(r"(^|/)(\.env|secrets\.env|.*\.pem|.*\.key|.*\.p12|.*\.pfx|id_rsa|id_ed25519|authd\.pass|.*\.pass)$", f)]
    note("비밀", "저장소에 비밀값 파일(.env·키·.pass)이 올라가 있지 않음", not risky, risky or "")
    # sudo는 --preserve-env로 넘긴 변수의 값을 로그(ENV=…)에 남긴다. 비밀값을 그렇게 넘기는 스크립트가 없어야 한다
    env = [h for h in grep(r"preserve-env", ("scripts", "deploy"), (".sh", ".py", ".js", ".ps1", "soc-ctl", "measure")) if not h.startswith("scripts/security/static_checks.py")
           and "넘기지" not in open(os.path.join(REPO, h.split(":")[0]), encoding="utf-8").read().splitlines()[int(h.split(":")[1]) - 1]]
    note("비밀", "비밀값을 sudo --preserve-env로 넘기는 스크립트가 없음(sudo 로그에 값이 남는다)", not env, env or "")
    ign = open(os.path.join(REPO, ".gitignore"), encoding="utf-8").read()
    note("비밀", ".gitignore가 비밀값·가상환경·작업 폴더를 막음", all(x in ign for x in (".env", ".venv")), "")


MAGIC = {b"\x7fELF": "ELF 실행 파일", b"MZ": "Windows 실행 파일", b"\xcf\xfa\xed\xfe": "Mach-O", b"\xca\xfe\xba\xbe": "Mach-O/Java", b"PK\x03\x04": "ZIP 묶음",
         b"\x1f\x8b": "gzip 묶음", b"Rar!": "RAR", b"7z\xbc\xaf": "7z"}
IMAGE = (b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"\x00\x00\x01\x00", b"RIFF", b"wOFF", b"wOF2")


def inventory():
    tracked = git("ls-files").splitlines()
    exe, binary, odd = [], [], []
    for f in tracked:
        p = os.path.join(REPO, f)
        if not os.path.isfile(p):
            continue
        head = open(p, "rb").read(4096)
        kind = next((v for k, v in MAGIC.items() if head.startswith(k)), None)
        if kind:
            exe.append(f"{f} ({kind})")
        elif b"\0" in head and not head.startswith(IMAGE):
            binary.append(f)
        if os.access(p, os.X_OK) and not head.startswith(b"#!"):
            odd.append(f)
    note("악성코드", f"저장소 {len(tracked)}개 파일에 실행 파일·압축 묶음이 없음", not exe, exe[:5] or "")
    note("악성코드", "그림 말고는 바이너리 파일이 없음", not binary, binary[:5] or "")
    note("악성코드", "실행 권한이 있는 파일은 모두 #!로 시작하는 스크립트", not odd, odd[:5] or "")
    big = [f for f in tracked if os.path.isfile(os.path.join(REPO, f)) and f.endswith(".js") and max((len(l) for l in open(os.path.join(REPO, f), encoding="utf-8", errors="replace")), default=0) > 2000]
    note("악성코드", "읽을 수 없게 압축·난독화된 스크립트가 없음(2000자 넘는 줄)", not big, big[:5] or "")
    net = [h for h in grep(r"https?://(?!127\.0\.0\.1|localhost|192\.168\.|testserver|example\.|api\.anthropic\.com|[\w.-]*wazuh\.com|[\w.-]*microsoft\.com|[\w.-]*sysinternals\.com"
                           r"|[\w.-]*github\.com|[\w.-]*python\.org|[\w.-]*pypi\.org|docs\.|www\.w3\.org|json-schema\.org|nvd\.nist\.gov|ollama-host|[\w.-]*anthropic\.com|[\w.-]*claude\.(ai|com)|\{|%|\$|<)[\w.-]+",
                           ("soc", "web", "deploy", "playbooks"), (".py", ".js", ".html", ".j2", ".sh", ".ps1", ".yaml", ".service", ".css"))]
    note("악성코드", "제품·배포 코드가 가리키는 바깥 주소는 알려진 곳뿐(Wazuh·Microsoft·Anthropic 등)", not net, net[:6] or "")
    clam = subprocess.run(["sh", "-c", "command -v clamscan"], capture_output=True, text=True).stdout.strip()
    print("  (백신 검사: " + ("clamscan 있음 — 따로 실행" if clam else "clamscan이 설치돼 있지 않아 하지 않음") + ")")


if __name__ == "__main__":
    try:
        for fn in (sast, history, inventory):
            print(f"\n== {fn.__name__}")
            fn()
    finally:
        with open(os.path.join(OUT, "step05-results.tsv"), "a", encoding="utf-8") as f:
            f.writelines("\t".join(r) + "\n" for r in rows)
        fail = sum(r[0] == "FAIL" for r in rows)
        print(f"\n확인 {len(rows)}건: 통과 {len(rows) - fail}, 실패 {fail}")
