"""Karanténa: soubory se zašifrují (nejdou spustit ani omylem otevřít) a uloží s metadaty."""
import hashlib
import json
import os
import secrets
import stat
import tempfile
import time
import uuid

from .config import QUARANTINE_DIR
from . import database, system
from .i18n import tr

MAGIC = b"STRAZCEQ1"
CHUNK = 1 << 20


def _xor(data: bytes, key: bytes) -> bytes:
    if not data:
        return data
    k = (key * (len(data) // len(key) + 1))[:len(data)]
    return (int.from_bytes(data, "little") ^ int.from_bytes(k, "little")).to_bytes(len(data), "little")


def _meta_path(qid):
    return os.path.join(QUARANTINE_DIR, qid + ".json")


def _blob_path(qid):
    return os.path.join(QUARANTINE_DIR, qid + ".bin")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(CHUNK), b""):
            h.update(b)
    return h.hexdigest()


def quarantine(path, signature, source="scan"):
    """Přesune soubor do karantény. Vrací (ok, zpráva)."""
    if not os.path.isfile(path) or os.path.islink(path):
        return False, tr('Soubor už neexistuje')
    qid = time.strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:8]
    key = secrets.token_bytes(32)
    try:
        st = os.stat(path)
        h = hashlib.sha256()
        with open(path, "rb") as src, open(_blob_path(qid), "wb") as dst:
            os.fchmod(dst.fileno(), 0o600)
            dst.write(MAGIC)
            for b in iter(lambda: src.read(CHUNK), b""):
                h.update(b)
                dst.write(_xor(b, key))
    except PermissionError:
        # Soubor patří rootovi – přesuneme ho přes pomocníka s oprávněním správce
        ok, msg = system.run_helper(["quarantine-take", path, _blob_path(qid) + ".raw", str(os.getuid())])
        if not ok:
            _cleanup(qid)
            return False, tr('Nedostatečná oprávnění: ') + msg
        raw = _blob_path(qid) + ".raw"
        st = os.stat(raw)
        h = hashlib.sha256()
        with open(raw, "rb") as src, open(_blob_path(qid), "wb") as dst:
            dst.write(MAGIC)
            for b in iter(lambda: src.read(CHUNK), b""):
                h.update(b)
                dst.write(_xor(b, key))
        os.remove(raw)
        removed_by_helper = True
    except OSError as e:
        _cleanup(qid)
        return False, str(e)
    else:
        removed_by_helper = False

    meta = {"id": qid, "path": path, "name": os.path.basename(path), "signature": signature,
            "size": st.st_size, "mode": stat.S_IMODE(st.st_mode), "sha256": h.hexdigest(),
            "ts": time.time(), "source": source, "key": key.hex()}
    with open(_meta_path(qid), "w", encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=False, indent=1)
    os.chmod(_meta_path(qid), 0o600)

    if not removed_by_helper:
        try:
            os.remove(path)
        except PermissionError:
            ok, msg = system.run_helper(["remove", path])
            if not ok:
                delete(qid, log=False)
                return False, tr('Soubor nelze odstranit: ') + msg
        except OSError as e:
            delete(qid, log=False)
            return False, str(e)
    database.add_threat(path, signature, source, tr('karanténa'))
    database.log("quarantine", "warning", tr('Přesunuto do karantény: {v0}').format(v0=os.path.basename(path)),
                 f"{path}\n{signature}")
    return True, qid


def _cleanup(qid):
    for p in (_blob_path(qid), _meta_path(qid), _blob_path(qid) + ".raw"):
        try:
            os.remove(p)
        except OSError:
            pass


def items():
    out = []
    if not os.path.isdir(QUARANTINE_DIR):
        return out
    for fn in os.listdir(QUARANTINE_DIR):
        if fn.endswith(".json"):
            try:
                with open(os.path.join(QUARANTINE_DIR, fn), encoding="utf-8") as f:
                    out.append(json.load(f))
            except (OSError, ValueError):
                pass
    return sorted(out, key=lambda m: m.get("ts", 0), reverse=True)


def get(qid):
    try:
        with open(_meta_path(qid), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def _decrypt_to(meta, dest):
    key = bytes.fromhex(meta["key"])
    with open(_blob_path(meta["id"]), "rb") as src, open(dest, "wb") as dst:
        if src.read(len(MAGIC)) != MAGIC:
            raise ValueError(tr('Poškozený soubor karantény'))
        # klíč se opakuje po 32 bajtech a CHUNK je jeho násobkem – zarovnání sedí
        for b in iter(lambda: src.read(CHUNK), b""):
            dst.write(_xor(b, key))


def restore(qid, dest=None):
    meta = get(qid)
    if not meta:
        return False, tr('Položka nenalezena')
    target = dest or meta["path"]
    if os.path.exists(target):
        root, ext = os.path.splitext(target)
        target = f"{root} (obnoveno){ext}"
    try:
        os.makedirs(os.path.dirname(target), exist_ok=True)
        _decrypt_to(meta, target)
        os.chmod(target, meta.get("mode", 0o644) & 0o777)
    except OSError as e:
        return False, tr('Obnovení selhalo ({e}). Zkuste obnovit do jiné složky.').format(e=e)
    delete(qid, log=False)
    database.log("quarantine", "info", tr('Obnoveno z karantény: {name}').format(name=meta['name']), target)
    return True, target


def export_temp(qid):
    """Dešifruje do dočasného souboru (pro odeslání vzorku). Volající soubor smaže."""
    meta = get(qid)
    if not meta:
        return None
    fd, tmp = tempfile.mkstemp(prefix="strazce-vzorek-", suffix="-" + meta["name"])
    os.close(fd)
    _decrypt_to(meta, tmp)
    os.chmod(tmp, 0o600)
    return tmp


def delete(qid, log=True):
    meta = get(qid)
    _cleanup(qid)
    if log and meta:
        database.log("quarantine", "info", tr('Trvale smazáno z karantény: {name}').format(name=meta['name']), meta["path"])
    return True


def total_size():
    return sum(m.get("size", 0) for m in items())
