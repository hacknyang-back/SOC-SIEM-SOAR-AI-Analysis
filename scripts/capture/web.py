"""검증 전용 계정으로 설치된 콘솔에 로그인한 httpx 클라이언트. 비밀번호는 root 전용 파일에서 읽는다."""
import re, sys, httpx
BASE = "https://192.168.111.155:8443"
def client():
    pw = open("/etc/hacknyang-soc/verify-account.pass").read().strip()  # root로 실행
    c = httpx.Client(base_url=BASE, verify="/etc/hacknyang-soc/tls/ca.crt", timeout=60, follow_redirects=False)
    r = c.post("/login", data={"username": "soc-verify", "password": pw})
    assert r.status_code == 303, (r.status_code, r.text[:200])
    c.csrf = re.search(r'name="_csrf" value="([^"]+)"', c.get("/incidents").text).group(1)
    c.do = lambda path, **data: c.post(path, data={**data, "_csrf": c.csrf})
    return c
