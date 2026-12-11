"""영어 사전(soc/i18n_en.json)에 항목을 더한다. 파일 형식(indent=0, 키 정렬)을 유지해 diff를 작게 둔다.
사용: python3 scripts/capture/en.py '{"한국어": "English", ...}'   또는 표준 입력으로 JSON"""
import json, sys
P = __file__.rsplit("/scripts/", 1)[0] + "/soc/i18n_en.json"
d = json.load(open(P, encoding="utf-8"))
add = json.loads(sys.stdin.read())
kept = {k: d[k] for k in add if k in d and d[k] != add[k] and "--force" not in sys.argv}
d.update({k: v for k, v in add.items() if k not in kept})
if kept:
    print("이미 있는 항목은 그대로 둠(--force로 덮어씀):", kept)
open(P, "w", encoding="utf-8").write(json.dumps(d, ensure_ascii=False, indent=0, sort_keys=True) + "\n")
print(len(add), "added/updated; total", len(d))
