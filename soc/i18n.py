"""한국어가 원문(키)이고 영어는 사전으로 번역한다. 사전에 없으면 한국어 그대로 보인다."""
EN = {}


def translator(lang):
    if lang == "en":
        return lambda s: EN.get(s, s)
    return lambda s: s
