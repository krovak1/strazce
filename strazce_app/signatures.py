"""Vlastní databáze ClamAV: povolené soubory (.sfp), ignorované detekce (.ign2),
blokované soubory (.hsb) a importované signatury/YARA pravidla."""
import os
import re
import shutil
import tempfile

from .config import SIGNATURES_DIR
from .clamav import which, run
from . import database, system
from .quarantine import sha256_file
from .i18n import tr

ALLOW_FILE = os.path.join(SIGNATURES_DIR, "strazce-povolene.sfp")
IGNORE_FILE = os.path.join(SIGNATURES_DIR, "strazce-ignorovane.ign2")
BLOCK_FILE = os.path.join(SIGNATURES_DIR, "strazce-blokovane.hsb")

IMPORT_EXT = (".ndb", ".hdb", ".hsb", ".mdb", ".msb", ".ldb", ".yar", ".yara", ".cdb", ".ign2",
              ".sfp", ".fp", ".cbc", ".pdb", ".wdb", ".ftm", ".cvd", ".cld")


def _read(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return [ln.rstrip("\n") for ln in f if ln.strip()]
    except OSError:
        return []


def _write(path, lines):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if lines:
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
    else:
        try:
            os.remove(path)
        except OSError:
            pass


def clean_sig(sig):
    return sig.replace(".UNOFFICIAL", "").strip()


def _safe_name(name):
    return re.sub(r"[^A-Za-z0-9._-]", "_", name)[:60] or "soubor"


# ---- povolené soubory (ochrana proti falešnému poplachu)

def allow_file(path, note=None):
    h = sha256_file(path)
    size = os.path.getsize(path)
    lines = [l for l in _read(ALLOW_FILE) if not l.startswith(h + ":")]
    lines.append(f"{h}:{size}:{_safe_name(note or os.path.basename(path))}")
    _write(ALLOW_FILE, lines)
    database.log("system", "info", tr('Soubor povolen: {v0}').format(v0=os.path.basename(path)), h)
    return h


def allow_hash(sha256, size, name):
    lines = [l for l in _read(ALLOW_FILE) if not l.startswith(sha256 + ":")]
    lines.append(f"{sha256}:{size}:{_safe_name(name)}")
    _write(ALLOW_FILE, lines)


def allowed():
    out = []
    for l in _read(ALLOW_FILE):
        p = l.split(":")
        if len(p) >= 3:
            out.append({"hash": p[0], "size": p[1], "name": p[2], "line": l})
    return out


def remove_allowed(line):
    _write(ALLOW_FILE, [l for l in _read(ALLOW_FILE) if l != line])


# ---- ignorované detekce (podle názvu signatury)

def ignore_signature(sig):
    sig = clean_sig(sig)
    lines = _read(IGNORE_FILE)
    if sig not in lines:
        lines.append(sig)
        _write(IGNORE_FILE, lines)
        database.log("system", "info", tr('Detekce ignorována: {sig}').format(sig=sig))


def ignored():
    return _read(IGNORE_FILE)


def remove_ignored(sig):
    _write(IGNORE_FILE, [l for l in _read(IGNORE_FILE) if l != sig])


# ---- blokované soubory (vlastní detekce podle otisku)

def block_file(path, name=None):
    size = os.path.getsize(path)
    if size <= 5:
        return None          # ClamAV soubory do 5 bajtů nekontroluje
    h = sha256_file(path)
    sig = "Strazce.Uzivatel." + _safe_name(name or os.path.basename(path))
    lines = [l for l in _read(BLOCK_FILE) if not l.startswith(h + ":")]
    lines.append(f"{h}:{size}:{sig}")
    _write(BLOCK_FILE, lines)
    database.log("system", "warning", tr('Soubor označen jako škodlivý: {v0}').format(v0=os.path.basename(path)), h)
    return sig


def blocked():
    out = []
    for l in _read(BLOCK_FILE):
        p = l.split(":")
        if len(p) >= 3:
            out.append({"hash": p[0], "size": p[1], "name": p[2], "line": l})
    return out


def remove_blocked(line):
    _write(BLOCK_FILE, [l for l in _read(BLOCK_FILE) if l != line])


# ---- import databází / YARA

def validate(path):
    """Ověří, že ClamAV soubor signatur dokáže načíst."""
    exe = which("clamscan")
    if not exe:
        return False, tr('clamscan nenalezen')
    with tempfile.NamedTemporaryFile(prefix="strazce-test-", delete=True) as t:
        t.write(b"strazce")
        t.flush()
        rc, out, err = run([exe, "--no-summary", "--database=" + path, t.name], 120)
    if rc in (0, 1):
        return True, ""
    msg = (err or out).strip().splitlines()
    return False, msg[-1] if msg else f"chyba {rc}"


def import_file(path):
    ext = os.path.splitext(path)[1].lower()
    if ext not in IMPORT_EXT:
        return False, tr('Nepodporovaný typ souboru')
    ok, msg = validate(path)
    if not ok:
        return False, tr('ClamAV soubor odmítl: ') + msg
    dest = os.path.join(SIGNATURES_DIR, os.path.basename(path))
    shutil.copy2(path, dest)
    database.log("update", "success", tr('Importována databáze signatur: {v0}').format(v0=os.path.basename(path)))
    return True, dest


def imported():
    own = {os.path.basename(p) for p in (ALLOW_FILE, IGNORE_FILE, BLOCK_FILE)}
    out = []
    for fn in sorted(os.listdir(SIGNATURES_DIR)):
        if fn in own or not fn.lower().endswith(IMPORT_EXT):
            continue
        p = os.path.join(SIGNATURES_DIR, fn)
        out.append({"file": fn, "path": p, "size": os.path.getsize(p)})
    return out


def remove_imported(fn):
    try:
        os.remove(os.path.join(SIGNATURES_DIR, os.path.basename(fn)))
    except OSError:
        pass


def sync_to_system():
    """Zkopíruje vlastní signatury do systémové databáze, aby je používal i clamd a ochrana při přístupu."""
    ok, msg = system.run_helper(["sync-signatures", SIGNATURES_DIR])
    if ok:
        database.log("update", "success", tr('Vlastní signatury aktivovány i pro systémovou ochranu'))
    return ok, msg
