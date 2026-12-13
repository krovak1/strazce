"""Aktualizace virové databáze (freshclam) a samotné aplikace (GitHub Releases)."""
import json
import os
import re
import ssl
import tempfile
import urllib.request

from .config import VERSION, GITHUB_REPO
from . import clamav, system, database
from .i18n import tr
from . import i18n


def freshclam_status():
    unit = clamav.freshclam_unit()
    if not unit:
        return {"unit": None, "active": False, "enabled": False}
    active, enabled = clamav.systemctl_state(unit)
    return {"unit": unit, "active": active == "active", "enabled": enabled == "enabled"}


def freshclam_last_log(lines=8):
    for p in ("/var/log/clamav/freshclam.log", "/var/log/freshclam.log"):
        try:
            with open(p, encoding="utf-8", errors="replace") as f:
                return f.readlines()[-lines:]
        except OSError:
            continue
    rc, out, _ = clamav.run(["journalctl", "-u", clamav.freshclam_unit() or "clamav-freshclam",
                             "-n", str(lines), "--no-pager", "-o", "cat"], 5)
    return out.splitlines()[-lines:] if rc == 0 else []


def parse_freshclam_line(line):
    """Převede výstup freshclam na lidskou zprávu."""
    l = line.strip()
    m = re.search(r"(\w+)\.c[vl]d (?:database )?is up[- ]to[- ]date", l)
    if m:
        return tr('✔ {v0} je aktuální').format(v0=clamav.DB_LABELS.get(m.group(1), m.group(1)))
    m = re.search(r"(\w+)\.c[vl]d updated \(version: (\d+), sigs: (\d+)", l)
    if m:
        return tr('⬆ {v0} aktualizována na verzi {v1} ({v2:,} signatur)').format(v0=clamav.DB_LABELS.get(m.group(1), m.group(1)), v1=m.group(2), v2=int(m.group(3))).replace(",", i18n.thousands())
    if "Downloading" in l or "Retrieving" in l:
        return "⬇ " + l
    if "ERROR" in l or "WARNING" in l:
        return "⚠ " + l
    if "Database test passed" in l:
        return tr('✔ Test databáze prošel')
    return l


def check_app_update(timeout=8):
    """Vrátí dict s novou verzí nebo None."""
    url = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Strazce/" + VERSION,
                                                   "Accept": "application/vnd.github+json"})
        with urllib.request.urlopen(req, timeout=timeout, context=ssl.create_default_context()) as r:
            data = json.load(r)
    except Exception:
        return None
    tag = (data.get("tag_name") or "").lstrip("vV")
    if not tag or _ver(tag) <= _ver(VERSION):
        return None
    fam = clamav.distro_family()
    want = {"fedora": ".rpm", "debian": ".deb", "arch": ".pkg.tar.zst"}.get(fam)
    asset = None
    for a in data.get("assets", []):
        if want and a.get("name", "").endswith(want):
            asset = a
            break
    return {"version": tag, "notes": data.get("body") or "", "url": data.get("html_url"),
            "asset_name": asset["name"] if asset else None,
            "asset_url": asset["browser_download_url"] if asset else None}


def _ver(v):
    return tuple(int(x) for x in re.findall(r"\d+", v)[:4]) or (0,)


def download_and_install(info, progress=None):
    if not info.get("asset_url"):
        return False, tr('Pro tuto distribuci není v release připraven balíček.')
    tmpdir = tempfile.mkdtemp(prefix="strazce-update-")
    dest = os.path.join(tmpdir, info["asset_name"])
    try:
        req = urllib.request.Request(info["asset_url"], headers={"User-Agent": "Strazce/" + VERSION})
        with urllib.request.urlopen(req, timeout=60) as r, open(dest, "wb") as f:
            total = int(r.headers.get("Content-Length") or 0)
            done = 0
            while True:
                b = r.read(65536)
                if not b:
                    break
                f.write(b)
                done += len(b)
                if progress and total:
                    progress(int(done * 100 / total))
    except Exception as e:
        return False, tr('Stažení selhalo: {e}').format(e=e)
    os.chmod(tmpdir, 0o755)
    os.chmod(dest, 0o644)
    ok, msg = system.run_helper(["install-package", dest])
    database.log("update", "success" if ok else "warning",
                 tr('Aktualizace aplikace na {version}').format(version=info['version']) + ("" if ok else " selhala"), msg[-2000:])
    return ok, msg
