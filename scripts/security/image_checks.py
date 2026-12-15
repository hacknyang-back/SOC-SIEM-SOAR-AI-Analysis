#!/usr/bin/env python3
"""저장소에 든 그림(PNG)을 OCR로 읽어 공개하면 안 되는 값이 찍혀 있는지 본다.

  sudo python3 scripts/security/image_checks.py <결과 TSV> [그림…]   # 그림을 안 주면 추적 중인 PNG 전부
  python3 scripts/security/image_checks.py --selftest           # 검사기가 심어 둔 값을 찾는지

찾는 것: 이 서버의 실제 비밀값(root로 실행할 때만 대조, 값은 출력하지 않음), 토큰·개인키 모양,
비밀번호류 낱말 뒤의 값, 공인 IP, 이메일, MAC 주소. 실습망 주소·호스트 이름·계정은 건수만 센다.
shortcut: OCR(tesseract 4, 2배 확대)은 글자를 틀리게 읽을 수 있다. 비밀값은 앞 8자만 맞아도 잡지만
'없음'은 '읽힌 글자 안에는 없음'이다. 더 필요하면 화면을 만든 원본 데이터에서 대조한다.
"""
import collections, concurrent.futures, glob, io, ipaddress, os, re, subprocess, sys, tempfile

SECRET_FILES = ["/etc/hacknyang-soc/secrets.env", "/var/ossec/etc/authd.pass",
                "/etc/hacknyang-soc/verify-account.pass", "/etc/hacknyang-soc/wazuh-admin.pass"]
SHAPES = {
    "토큰 모양": r"sk-ant-[\w-]{8,}|\bsk-[A-Za-z0-9]{20,}|\bgh[pousr]_[A-Za-z0-9]{20,}|\bAKIA[A-Z0-9]{12,}|eyJ[\w-]{10,}\.[\w-]{10,}",
    "개인키": r"BEGIN [A-Z ]*PRIVATE KEY",
    "비밀번호 해시": r"\$(?:6|y|2[aby]|argon2\w*)\$\S{16,}",
    "비밀 낱말 뒤의 값": r"(?i)(?:password|passwd|secret|token|api[_-]?key|비밀번호)\s*[:=]\s*(?![<\[{(*•…])([^\s<>\"']{8,})",
    "이메일": r"[A-Za-z0-9._%+-]{2,}@[A-Za-z0-9-]+\.[A-Za-z]{2,}",
    "MAC 주소": r"\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b",
}
INFO = {"실습망 주소": r"192\.168\.111\.\d{1,3}", "호스트 이름": r"dev-linux-01|db-0[23]|DESKTOP-EV2DGOM", "OS 계정": r"\bguru\b"}


def ocr(path):
    from PIL import Image
    from PIL import ImageOps, ImageStat
    im = Image.open(path).convert("L")
    if ImageStat.Stat(im).mean[0] < 110: im = ImageOps.invert(im)   # 다크 화면: tesseract 4는 어두운 바탕의 밝은 글자를 놓친다
    im = im.resize((im.width * 2, im.height * 2), Image.LANCZOS)   # 작은 UI 글자는 확대해야 읽힌다
    buf = io.BytesIO(); im.save(buf, "PNG")
    # OMP_THREAD_LIMIT=1: tesseract 4는 프로세스마다 스레드 4개를 띄운다. 코어가 적은 VM에서는 서로 밀어내 장당 60초가 걸렸다(1개면 5~9초)
    r = subprocess.run(["tesseract", "stdin", "stdout", "-l", "eng", "--psm", "11"], input=buf.getvalue(), capture_output=True,
                       env={**os.environ, "OMP_THREAD_LIMIT": "1"})
    return r.stdout.decode("utf-8", "replace")


def secrets():
    vals = set()
    for f in SECRET_FILES:
        try: lines = open(f, encoding="utf-8", errors="replace").read().split("\n")
        except OSError: continue
        for line in lines:
            v = line.split("=", 1)[1] if "=" in line and f.endswith(".env") else line
            v = v.strip().strip("\"'")
            if len(v) >= 8: vals.add(v)
    return vals


def scan(path, text, secret_vals):
    flat = re.sub(r"\s+", "", text)
    out = []
    for v in secret_vals:   # 값은 내보내지 않는다. 앞 8자만 맞아도 잡는다(OCR이 뒤를 틀릴 수 있어서)
        if v in flat or v[:8] in flat: out.append(("실제 비밀값", "(값 숨김)"))
    # OCR은 낱말 사이에 없는 공백을 끼워 넣는다("sk- ant-", "example. org"): 줄마다 공백을 뺀 글자도 같이 본다
    both = text + "\n" + "\n".join(re.sub(r"[ \t]+", "", line) for line in text.split("\n"))
    for name, pat in SHAPES.items():
        for m in re.finditer(pat, both):
            s = m.group(0)
            out.append((name, s.split("@")[-1] if name == "이메일" else s[:12] + "…" if name != "MAC 주소" else s))
    for ip in re.findall(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])", both):
        try:
            if ipaddress.ip_address(ip).is_global: out.append(("공인 IP", ip))
        except ValueError: pass
    info = {k: len(re.findall(p, text)) for k, p in INFO.items()}
    return out, info


def selftest():
    from PIL import Image, ImageDraw, ImageFont
    font = ImageFont.truetype(glob.glob("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf")[0], 14)
    planted = ["token=sk-ant-FAKE0123456789abcdef", "8.8.4.4", "someone@example.org", "password: Zx9-plantedValue77", "00:0c:29:aa:bb:cc"]
    for bg, fg in (("#ffffff", "#111111"), ("#0b1a30", "#e8eef7")):
        im = Image.new("RGB", (900, 220), bg); d = ImageDraw.Draw(im)
        for i, t in enumerate(planted): d.text((20, 15 + i * 38), t, font=font, fill=fg)
        with tempfile.NamedTemporaryFile(suffix=".png") as f:  # 이름을 짐작할 수 없는 임시 파일(root로 돌리므로 고정 경로를 쓰지 않는다)
            im.save(f.name); found, _ = scan(f.name, ocr(f.name), {"Zx9-plantedValue77"})
        kinds = {k for k, _ in found}
        want = {"실제 비밀값", "토큰 모양", "공인 IP", "이메일", "비밀 낱말 뒤의 값", "MAC 주소"}
        assert want <= kinds, (bg, want - kinds)
    print("selftest: 라이트·다크 그림에 심은 6종을 모두 찾음")


def main():
    if "--selftest" in sys.argv: return selftest()
    out = sys.argv[1]
    files = sys.argv[2:] or [f for f in subprocess.run(["git", "ls-files", "*.png"], capture_output=True, text=True).stdout.split("\n") if f]
    sv = secrets()
    rows, info_total, chars = [], collections.Counter(), 0
    with concurrent.futures.ThreadPoolExecutor(2) as ex:
        for n, (f, text) in enumerate(zip(files, ex.map(ocr, files)), 1):
            chars += len(text)
            if n % 25 == 0: print(f"… {n}/{len(files)}", flush=True)
            found, info = scan(f, text, sv); info_total.update(info)
            for kind, sample in sorted(set(found)): rows.append((f, kind, sample))
    with open(out, "w", encoding="utf-8") as fh:
        fh.write("file\tkind\tsample\n" + "".join("\t".join(r) + "\n" for r in rows))
    by = collections.Counter(k for _, k, _ in rows)
    print(f"그림 {len(files)}장, 읽은 글자 {chars}자, 대조한 실제 비밀값 {len(sv)}개")
    print("지적:", dict(by) if by else "없음")
    print("건수만 센 것:", dict(info_total))


if __name__ == "__main__":
    main()
