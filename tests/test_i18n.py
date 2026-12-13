"""Lokalizace: úplnost anglického katalogu, zástupné symboly, plurály, pomocník."""
import ast
import glob
import os
import string
import subprocess

from strazce_app import i18n
from strazce_app.locale import en

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FILES = [os.path.join(ROOT, "strazce.py")] + glob.glob(os.path.join(ROOT, "strazce_app", "**", "*.py"), recursive=True)
CZ = set("áčďéěíňóřšťúůýžÁČĎÉĚÍŇÓŘŠŤÚŮÝŽ")


def _calls(name):
    for p in FILES:
        for n in ast.walk(ast.parse(open(p, encoding="utf-8").read())):
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == name:
                yield p, n


def _fields(s):
    return sorted((f, spec, conv) for _, f, spec, conv in string.Formatter().parse(s) if f is not None)


def test_every_message_translated():
    missing = []
    for p, n in _calls("tr"):
        a = n.args[0]
        assert isinstance(a, ast.Constant), f"{p}:{n.lineno} tr() potřebuje doslovný text"
        if a.value not in en.MESSAGES:
            missing.append(f"{os.path.relpath(p, ROOT)}:{n.lineno} {a.value!r}")
    assert not missing, "Chybí anglický překlad:\n" + "\n".join(missing)


def test_plurals_translated():
    for p, n in _calls("plural"):
        key = "|".join(a.value for a in n.args[1:4])
        assert key in en.PLURALS, f"{p}:{n.lineno} plurál {key}"


def test_placeholders_match():
    for cs, eng in en.MESSAGES.items():
        assert _fields(cs) == _fields(eng), (cs, eng)
        assert not any(c in CZ for c in eng.replace("Strážce", "").replace("Café", "")), eng


def test_switch_language():
    try:
        i18n.set_language("en")
        assert i18n.tr("Přehled") == "Overview"
        assert i18n.plural_word(1, "hrozba", "hrozby", "hrozeb") == "threat"
        assert i18n.plural_word(3, "hrozba", "hrozby", "hrozeb") == "threats"
        assert i18n.number(12345) == "12,345"
        assert i18n.helper_args() == ["--lang=en"]
        i18n.set_language("cs")
        assert i18n.tr("Přehled") == "Přehled"
        assert i18n.plural_word(3, "hrozba", "hrozby", "hrozeb") == "hrozby"
        assert i18n.plural_word(5, "hrozba", "hrozby", "hrozeb") == "hrozeb"
        assert i18n.helper_args() == []
    finally:
        i18n.set_language("cs")


def test_system_language(monkeypatch):
    for v in ("LANGUAGE", "LC_ALL", "LC_MESSAGES", "LANG"):
        monkeypatch.delenv(v, raising=False)
    monkeypatch.setenv("LANG", "cs_CZ.UTF-8")
    assert i18n.system_language() == "cs"
    monkeypatch.setenv("LANG", "sk_SK.UTF-8")
    assert i18n.system_language() == "cs"
    monkeypatch.setenv("LANG", "de_DE.UTF-8")
    assert i18n.system_language() == "en"
    monkeypatch.setenv("LANGUAGE", "en_US:cs")
    assert i18n.system_language() == "en"


def test_helper_language():
    helper = os.path.join(ROOT, "helper", "strazce-helper")
    if os.geteuid() != 0:
        return
    r = subprocess.run([helper, "--lang=en", "fw-zone", "x", "y"], capture_output=True, text=True)
    assert "ERROR: Invalid connection." in r.stderr
    r = subprocess.run([helper, "fw-zone", "x", "y"], capture_output=True, text=True)
    assert "CHYBA: Neplatné připojení." in r.stderr
    # žádná česká hláška pomocníka bez anglické varianty
    for line in open(helper, encoding="utf-8"):
        s = line.strip()
        if s.startswith("#") or not any(c in CZ for c in s):
            continue
        if ('die "' in s or 'log "' in s) and '$(m ' not in s:
            raise AssertionError(s)
