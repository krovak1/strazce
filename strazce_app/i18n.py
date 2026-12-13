"""Lokalizace Strážce (čeština / angličtina).

Zdrojové texty v kódu jsou české; tr() je pro angličtinu přeloží podle katalogu
strazce_app/locale/en.py. Jazyk se určí jednou při spuštění:
  1. proměnná STRAZCE_LANG (cs/en),
  2. volba "language" v nastavení (auto/cs/en),
  3. jazyk systému (LANGUAGE, LC_ALL, LC_MESSAGES, LANG) – čeština a slovenština => cs, jinak en.
Změna jazyka se projeví po restartu aplikace.
"""
import json
import os

LANGUAGES = {"auto": None, "cs": "Čeština", "en": "English"}


def system_language():
    for var in ("LANGUAGE", "LC_ALL", "LC_MESSAGES", "LANG"):
        v = os.environ.get(var, "")
        v = v.split(":")[0].strip()
        if v and v not in ("C", "POSIX") and not v.startswith("C."):
            return "cs" if v.lower().startswith(("cs", "sk")) else "en"
    return "en"


def _config_language():
    home = os.path.expanduser("~")
    cfg = os.path.join(os.environ.get("XDG_CONFIG_HOME", os.path.join(home, ".config")), "strazce", "nastaveni.json")
    try:
        with open(cfg, encoding="utf-8") as f:
            return json.load(f).get("language", "auto")
    except (OSError, ValueError, AttributeError):
        return "auto"


def detect():
    env = os.environ.get("STRAZCE_LANG", "").strip().lower()
    if env in ("cs", "en"):
        return env
    cfg = _config_language()
    if cfg in ("cs", "en"):
        return cfg
    return system_language()


LANG = detect()
_MESSAGES = {}
_PLURALS = {}


def set_language(code):
    """Přepne jazyk (používají testy a průvodce; UI vytvořené dříve se nepřeloží)."""
    global LANG, _MESSAGES, _PLURALS
    LANG = code if code in ("cs", "en") else system_language()
    if LANG == "en":
        from .locale import en
        _MESSAGES, _PLURALS = en.MESSAGES, en.PLURALS
    else:
        _MESSAGES, _PLURALS = {}, {}


def tr(text):
    """Přeloží český zdrojový text do aktuálního jazyka (chybějící překlad = původní text)."""
    if not _MESSAGES:
        return text
    return _MESSAGES.get(text, text)


def plural_word(n, one, few, many):
    """Správný tvar slova podle čísla: cs 1 hrozba / 2 hrozby / 5 hrozeb, en 1 threat / 2 threats."""
    n = int(n)
    if _PLURALS:
        forms = _PLURALS.get(f"{one}|{few}|{many}")
        if forms:
            return forms[0] if n == 1 else forms[1]
    return one if n == 1 else few if 2 <= n % 100 <= 4 and not 12 <= n % 100 <= 14 else many


def number(n):
    """Číslo s oddělovačem tisíců (cs nezlomitelná mezera, en čárka)."""
    s = f"{int(n):,}"
    return s if LANG == "en" else s.replace(",", " ")


def thousands():
    """Oddělovač tisíců pro aktuální jazyk."""
    return "," if LANG == "en" else "\u00a0"


def helper_args():
    """Přepínač jazyka pro strazce-helper (pkexec maže proměnné prostředí)."""
    return ["--lang=en"] if LANG == "en" else []


set_language(LANG)
