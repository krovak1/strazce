"""Vrstva nad ClamAV: zjištění instalace, databáze, clamd klient, sestavení parametrů."""
import os
import re
import shutil
import socket
import struct
import subprocess
import time
import functools
import glob

from .config import SIGNATURES_DIR
from .i18n import tr

DEFAULT_DB_DIR = "/var/lib/clamav"

CLAMD_CONFS = ["/etc/clamav/clamd.conf", "/etc/clamd.d/scan.conf", "/etc/clamd.conf",
               "/usr/local/etc/clamd.conf"]
FRESHCLAM_CONFS = ["/etc/clamav/freshclam.conf", "/etc/freshclam.conf", "/usr/local/etc/freshclam.conf"]
SOCKET_GUESSES = ["/run/clamav/clamd.ctl", "/var/run/clamav/clamd.ctl", "/run/clamd.scan/clamd.sock",
                  "/var/run/clamd.scan/clamd.sock", "/run/clamav/clamd.sock", "/tmp/clamd.socket"]

DB_LABELS = {
    "main": tr('Hlavní databáze'),
    "daily": tr('Denní aktualizace'),
    "bytecode": tr('Bytecode (chytré detekce)'),
}


def which(name):
    p = shutil.which(name)
    if p:
        return p
    for d in ("/usr/sbin", "/sbin", "/usr/local/sbin", "/usr/local/bin"):
        c = os.path.join(d, name)
        if os.access(c, os.X_OK):
            return c
    return None


def run(cmd, timeout=30):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout, r.stderr
    except (OSError, subprocess.TimeoutExpired) as e:
        return -1, "", str(e)


def os_release():
    info = {}
    try:
        with open("/etc/os-release", encoding="utf-8") as f:
            for line in f:
                if "=" in line:
                    k, v = line.rstrip().split("=", 1)
                    info[k] = v.strip('"')
    except OSError:
        pass
    return info


def distro_family():
    i = os_release()
    ids = (i.get("ID", "") + " " + i.get("ID_LIKE", "")).lower()
    if any(x in ids for x in ("fedora", "rhel", "centos", "suse")):
        return "fedora"
    if any(x in ids for x in ("arch", "manjaro", "endeavouros")):
        return "arch"
    if any(x in ids for x in ("debian", "ubuntu", "neon", "mint")):
        return "debian"
    return "other"


INSTALL_HINT = {
    "fedora": "sudo dnf install clamav clamd clamav-update",
    "debian": "sudo apt install clamav clamav-daemon clamav-freshclam",
    "arch": "sudo pacman -S clamav",
    "other": tr('Nainstalujte balíčky ClamAV (clamav, clamd, freshclam) z vaší distribuce.'),
}


def parse_conf(path):
    """Načte klíč-hodnota z clamd.conf/freshclam.conf (ignoruje komentáře)."""
    out = {}
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split(None, 1)
                key = parts[0]
                val = parts[1].strip() if len(parts) > 1 else "yes"
                out.setdefault(key, val)
    except OSError:
        pass
    return out


def db_dir():
    """Složka databáze podle konfigurace (distribuční i oficiální instalace v /usr/local)."""
    for c in FRESHCLAM_CONFS + CLAMD_CONFS:
        d = parse_conf(c).get("DatabaseDirectory")
        if d and os.path.isdir(d):
            return d
    if not os.path.isdir(DEFAULT_DB_DIR) and os.path.isdir("/usr/local/share/clamav"):
        return "/usr/local/share/clamav"
    return DEFAULT_DB_DIR


def read_cvd_header(path):
    """Hlavička CVD/CLD: ClamAV-VDB:čas sestavení:verze:počet:úroveň:md5:podpis:autor:stime"""
    try:
        with open(path, "rb") as f:
            hdr = f.read(512).decode("latin-1", errors="replace")
    except OSError:
        return None
    if not hdr.startswith("ClamAV-VDB:"):
        return None
    p = hdr.split(":")
    try:
        build_ts = None
        if len(p) > 8:
            try:
                build_ts = int(p[8].strip().split()[0])
            except (ValueError, IndexError):
                build_ts = None
        return {
            "build_time": p[1],
            "version": int(p[2]),
            "signatures": int(p[3]),
            "flevel": int(p[4]),
            "builder": p[7] if len(p) > 7 else "",
            "build_ts": build_ts,
        }
    except (ValueError, IndexError):
        return None


def database_info():
    """Seznam databází (oficiálních i třetích stran) s verzí, počtem signatur a stářím."""
    d = db_dir()
    result = []
    total = 0
    newest = 0
    if not os.path.isdir(d):
        return {"dir": d, "items": [], "total": 0, "newest_ts": None}
    for path in sorted(glob.glob(os.path.join(d, "*"))):
        name = os.path.basename(path)
        base, ext = os.path.splitext(name)
        ext = ext.lower()
        mtime = os.path.getmtime(path)
        if ext in (".cvd", ".cld"):
            h = read_cvd_header(path)
            if not h:
                continue
            ts = h["build_ts"] or mtime
            result.append({"name": base, "label": DB_LABELS.get(base, base), "file": name,
                           "version": h["version"], "signatures": h["signatures"],
                           "build_time": h["build_time"], "ts": ts, "official": True})
            total += h["signatures"]
            newest = max(newest, ts)
        elif ext in (".ndb", ".hdb", ".hsb", ".mdb", ".msb", ".ldb", ".yar", ".yara",
                     ".cdb", ".ign2", ".fp", ".sfp", ".ftm", ".pdb", ".wdb", ".cbc"):
            try:
                with open(path, "rb") as f:
                    n = sum(1 for ln in f if ln.strip() and not ln.startswith(b"#"))
            except OSError:
                n = 0
            result.append({"name": base, "label": tr('Třetí strana: {name}').format(name=name), "file": name,
                           "version": None, "signatures": n, "build_time": time.ctime(mtime),
                           "ts": mtime, "official": False})
            if ext not in (".ign2", ".fp", ".sfp"):
                total += n
    return {"dir": d, "items": result, "total": total, "newest_ts": newest or None}


def official_db_args():
    """--database=… jen pro oficiální databáze (bez vlastních signatur strazce-* zkopírovaných pro clamd)."""
    d = db_dir()
    files = [os.path.join(d, f) for f in sorted(os.listdir(d))] if os.path.isdir(d) else []
    files = [f for f in files if os.path.isfile(f) and not os.path.basename(f).startswith("strazce-")
             and os.path.splitext(f)[1].lower() not in (".dat", ".conf", ".txt", ".sample")]
    return ["--database=" + f for f in files] or ["--database=" + d]


def db_age_days():
    info = database_info()
    if not info["newest_ts"]:
        return None
    return max(0.0, (time.time() - info["newest_ts"]) / 86400.0)


@functools.lru_cache(maxsize=1)
def engine_version():
    exe = which("clamscan")
    if not exe:
        return None
    rc, out, _ = run([exe, "--version"], 10)
    m = re.match(r"ClamAV\s+([\d.]+)", out.strip())
    return m.group(1) if m else out.strip() or None


@functools.lru_cache(maxsize=1)
def supported_options():
    exe = which("clamscan")
    if not exe:
        return set()
    rc, out, err = run([exe, "--help"], 15)
    return set(re.findall(r"^\s+(--[a-z0-9-]+)", out + err, re.M))


def installed():
    return {
        "clamscan": which("clamscan"),
        "clamdscan": which("clamdscan"),
        "clamd": which("clamd"),
        "freshclam": which("freshclam"),
        "clamonacc": which("clamonacc"),
        "sigtool": which("sigtool"),
        "clamconf": which("clamconf"),
        "clamsubmit": which("clamsubmit"),
    }


# ---------------------------------------------------------------- systemd

def systemctl_state(unit, user=False):
    base = ["systemctl"] + (["--user"] if user else [])
    _, active, _ = run(base + ["is-active", unit], 5)
    _, enabled, _ = run(base + ["is-enabled", unit], 5)
    return active.strip(), enabled.strip()


@functools.lru_cache(maxsize=1)
def unit_files():
    rc, out, _ = run(["systemctl", "list-unit-files", "--no-legend", "--no-pager"], 10)
    return [ln.split()[0] for ln in out.splitlines() if ln.strip()]


def find_unit(candidates):
    units = unit_files()
    for c in candidates:
        if c in units:
            return c
        if c.endswith("@scan.service") and c.replace("scan", "") in units:
            return c
    return None


def freshclam_unit():
    return find_unit(["clamav-freshclam.service", "freshclam.service"])


def clamd_unit():
    return find_unit(["clamav-daemon.service", "clamd@scan.service", "clamd.service"])


def onaccess_unit():
    return find_unit(["clamav-clamonacc.service", "clamonacc.service"])


# ---------------------------------------------------------------- clamd

def clamd_conf_path():
    for c in CLAMD_CONFS:
        if os.path.isfile(c):
            conf = parse_conf(c)
            if "Example" not in conf:
                return c
    for c in CLAMD_CONFS:
        if os.path.isfile(c):
            return c
    return None


def clamd_address():
    """Vrátí ('unix', cesta) nebo ('tcp', (host, port)) nebo None."""
    path = clamd_conf_path()
    if path:
        conf = parse_conf(path)
        if conf.get("LocalSocket"):
            return ("unix", conf["LocalSocket"])
        if conf.get("TCPSocket"):
            return ("tcp", (conf.get("TCPAddr", "127.0.0.1").split()[0], int(conf["TCPSocket"])))
    for s in SOCKET_GUESSES:
        if os.path.exists(s):
            return ("unix", s)
    return None


class ClamdError(Exception):
    pass


class Clamd:
    """Minimalistický klient clamd protokolu (z-příkazy, předání deskriptoru souboru)."""

    def __init__(self, address=None, timeout=60, transport=None):
        self.address = address or clamd_address()
        self.timeout = timeout
        # "fildes" = předání deskriptoru (rychlé), "stream" = poslání obsahu (obejde SELinux/oprávnění)
        self.transport = transport or _TRANSPORT.get("mode") or "fildes"

    def _connect(self):
        if not self.address:
            raise ClamdError(tr('clamd není nakonfigurován'))
        kind, addr = self.address
        if kind == "unix":
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        else:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        try:
            s.connect(addr)
        except OSError as e:
            s.close()
            raise ClamdError(str(e))
        return s

    @staticmethod
    def _recv_all(s):
        chunks = []
        while True:
            try:
                b = s.recv(4096)
            except socket.timeout:
                raise ClamdError(tr('clamd neodpověděl včas'))
            if not b:
                break
            chunks.append(b)
            if b.endswith(b"\0"):
                break
        return b"".join(chunks).rstrip(b"\0").decode("utf-8", errors="replace")

    def command(self, cmd):
        s = self._connect()
        try:
            s.sendall(b"z" + cmd.encode() + b"\0")
            return self._recv_all(s)
        finally:
            s.close()

    def ping(self):
        self.last_error = None
        try:
            return self.command("PING").strip() == "PONG"
        except ClamdError as e:
            self.last_error = str(e)
            return False

    def _optional(self, cmd):
        r = self.command(cmd).strip()
        return None if "UNAVAILABLE" in r else r

    def version(self):
        return self._optional("VERSION")

    def stats(self):
        return self._optional("STATS")

    def reload(self):
        return self._optional("RELOAD")

    def scan_file(self, path):
        """Vrátí (stav, signatura): stav = 'OK' | 'FOUND' | 'ERROR'."""
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        except OSError as e:
            return "ERROR", str(e)
        try:
            if self.address and self.address[0] == "unix" and self.transport == "fildes":
                s = self._connect()
                try:
                    s.sendall(b"zFILDES\0")
                    socket.send_fds(s, [b"\0"], [fd])
                    resp = self._recv_all(s)
                finally:
                    s.close()
            else:
                resp = self._instream(fd)
        except OSError as e:          # spojení přerušeno, clamd restartuje, odmítnutý deskriptor…
            return "ERROR", str(e)
        finally:
            os.close(fd)
        return self._parse(resp)

    def _instream(self, fd):
        s = self._connect()
        try:
            s.sendall(b"zINSTREAM\0")
            while True:
                chunk = os.read(fd, 1 << 16)
                if not chunk:
                    break
                s.sendall(struct.pack("!L", len(chunk)) + chunk)
            s.sendall(struct.pack("!L", 0))
            return self._recv_all(s)
        finally:
            s.close()

    @staticmethod
    def _parse(resp):
        resp = resp.strip()
        if resp.endswith("FOUND"):
            body = resp[:-len("FOUND")].strip()
            sig = body.rsplit(": ", 1)[-1] if ": " in body else body
            return "FOUND", sig
        if resp.endswith("OK"):
            return "OK", ""
        return "ERROR", resp


_TRANSPORT = {"mode": None, "error": None, "ts": 0}
EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def clamd_selftest(force=False):
    """Ověří, že clamd soubory od tohoto uživatele opravdu zkontroluje (SELinux, oprávnění, předání fd).
    Vrátí 'fildes' | 'stream' | None. Výsledek se pamatuje 5 minut."""
    import tempfile
    if not force and _TRANSPORT["ts"] and time.time() - _TRANSPORT["ts"] < 300:
        return _TRANSPORT["mode"]
    _TRANSPORT.update(mode=None, error=None, ts=time.time())
    if not Clamd(timeout=3).ping():
        _TRANSPORT["error"] = tr('clamd neodpovídá')
        return None
    fd, p = tempfile.mkstemp(prefix="strazce-autotest-", suffix=".com")
    try:
        os.write(fd, EICAR)
        os.close(fd)
        errors = []
        for mode in ("fildes", "stream"):
            try:
                state, sig = Clamd(timeout=30, transport=mode).scan_file(p)
            except ClamdError as e:
                state, sig = "ERROR", str(e)
            if state != "ERROR":          # FOUND i OK = komunikace funguje (OK třeba při povoleném EICAR)
                _TRANSPORT.update(mode=mode, error="; ".join(errors) or None)
                return mode
            errors.append(f"{mode}: {sig}")
        _TRANSPORT["error"] = "; ".join(errors)
        return None
    finally:
        try:
            os.remove(p)
        except OSError:
            pass


def clamd_status():
    addr = clamd_address()
    c = Clamd(addr, timeout=3)
    alive = c.ping() if addr else False
    ver = None
    if alive:
        try:
            ver = c.version()
        except ClamdError:
            pass
    err = getattr(c, "last_error", None)
    denied = bool(err and ("Permission denied" in err or "Errno 13" in err))
    return {"address": addr, "alive": alive, "version": ver, "unit": clamd_unit(), "denied": denied}


# ---------------------------------------------------------------- clamscan argumenty

MB = 1024 * 1024


def build_clamscan_args(c, with_custom_db=True):
    """Převede nastavení BFU na kompletní sadu přepínačů clamscan."""
    sup = supported_options()
    eo = c.get("engine_opts")
    args = []

    def flag(name, value):
        if name in sup:
            args.append(f"{name}={'yes' if value else 'no'}")

    def num(name, value):
        if name in sup:
            args.append(f"{name}={value}")

    flag("--detect-pua", eo.get("detect_pua"))
    flag("--heuristic-alerts", eo.get("heuristic_alerts", True))
    flag("--alert-macros", eo.get("alert_macros"))
    flag("--alert-encrypted", eo.get("alert_encrypted"))
    flag("--alert-broken", eo.get("alert_broken"))
    flag("--alert-exceeds-max", eo.get("alert_exceeds_max"))
    flag("--alert-phishing-ssl", eo.get("phishing_ssl"))
    flag("--alert-phishing-cloak", eo.get("phishing_cloak"))
    flag("--scan-image-fuzzy-hash", eo.get("scan_image_fuzzy", True))

    flag("--scan-archive", c.get("scan_archives"))
    flag("--scan-mail", c.get("scan_mail"))
    flag("--phishing-sigs", c.get("scan_mail"))
    flag("--phishing-scan-urls", c.get("scan_mail"))
    flag("--scan-pdf", c.get("scan_pdf"))
    flag("--scan-ole2", c.get("scan_office"))
    flag("--scan-xmldocs", c.get("scan_office"))
    flag("--scan-onenote", c.get("scan_office"))
    flag("--scan-html", c.get("scan_html"))
    flag("--scan-swf", c.get("scan_html"))
    flag("--scan-pe", c.get("scan_pe"))
    flag("--scan-elf", c.get("scan_elf"))
    flag("--scan-image", c.get("scan_images"))
    flag("--bytecode", c.get("bytecode"))
    flag("--allmatch", c.get("allmatch"))

    num("--max-filesize", f"{int(c.get('max_filesize_mb'))}M")
    num("--max-scansize", f"{int(c.get('max_scansize_mb'))}M")
    num("--max-recursion", int(c.get("max_recursion")))
    num("--max-files", int(c.get("max_files")))

    if with_custom_db:
        # vlastní databáze první: .ign2 (ignorované detekce) musí být načteny před signaturami
        if os.path.isdir(SIGNATURES_DIR) and any(
                os.path.getsize(os.path.join(SIGNATURES_DIR, f)) > 0 for f in os.listdir(SIGNATURES_DIR)):
            args += ["--database=" + SIGNATURES_DIR]
        args += official_db_args()
    return args


def describe_signature(sig):
    """Vysvětlí název detekce lidsky (Win.Trojan.X → Trojský kůň pro Windows)."""
    s = sig.replace(".UNOFFICIAL", "")
    parts = s.split(".")
    platforms = {"Win": "Windows", "Unix": "Linux/Unix", "Osx": "macOS", "Andr": "Android",
                 "Doc": tr('dokumenty'), "Xls": "Excel", "Pdf": "PDF", "Html": "web", "Js": "JavaScript",
                 "Email": "e-mail", "Multios": tr('více systémů'), "Java": "Java", "Php": "PHP",
                 "Txt": "text", "Img": tr('obrázky'), "Archive": tr('archivy'), "Ios": "iOS", "Py": "Python"}
    kinds = {"Trojan": tr('Trojský kůň'), "Virus": "Virus", "Worm": tr('Červ'), "Ransomware": tr('Ransomware (vyděračský)'),
             "Downloader": tr('Stahovač škodlivého kódu'), "Exploit": tr('Exploit (zneužití chyby)'),
             "Phishing": tr('Phishing (podvodná stránka/e-mail)'), "Adware": "Adware (reklamy)",
             "Spyware": tr('Spyware (sledování)'), "Backdoor": tr('Zadní vrátka'), "Coinminer": tr('Těžař kryptoměn'),
             "Malware": tr('Škodlivý software'), "Packed": tr('Podezřele zabalený program'), "Dropper": "Dropper",
             "Keylogger": tr('Keylogger (zaznamenávání kláves)'), "Rootkit": "Rootkit", "Tool": tr('Nástroj'),
             "Test": tr('Testovací soubor (neškodný)'), "Macro": tr('Makro'), "Joke": tr('Vtip (neškodný)'),
             "Infostealer": tr('Krádež údajů'), "Webshell": "Webshell"}
    if s.startswith("PUA."):
        return tr('Potenciálně nechtěná aplikace')
    if s.startswith("Heuristics.Encrypted"):
        return tr('Šifrovaný soubor – nelze zkontrolovat obsah')
    if s.startswith("Heuristics.OLE2.ContainsMacros"):
        return tr('Dokument obsahuje makra')
    if s.startswith("Heuristics.Broken"):
        return tr('Poškozený spustitelný soubor')
    if s.startswith("Heuristics.Limits"):
        return tr('Soubor překročil limity kontroly')
    if s.startswith("Heuristics.Phishing"):
        return tr('Podezření na phishing')
    if s.startswith("Heuristics"):
        return tr('Heuristická detekce (podezřelé chování)')
    if "eicar" in s.lower():
        return tr('Testovací soubor EICAR (neškodný)')
    if len(parts) >= 2:
        plat = platforms.get(parts[0], parts[0])
        kind = kinds.get(parts[1], parts[1])
        return f"{kind} – {plat}"
    return tr('Škodlivý kód')


def severity(sig):
    s = sig.lower()
    if s.startswith("pua.") or "eicar" in s or s.startswith("heuristics.limits") \
            or s.startswith("heuristics.encrypted") or ".test." in s:
        return "low"
    if s.startswith("heuristics") or "adware" in s or "macro" in s:
        return "medium"
    return "high"


# ---------------------------------------------------------------- nastavení clamd podle Strážce

ENGINE_TO_CLAMD = {
    "detect_pua": ["DetectPUA"],
    "heuristic_alerts": ["HeuristicAlerts"],
    "alert_macros": ["AlertOLE2Macros"],
    "alert_encrypted": ["AlertEncrypted"],
    "alert_broken": ["AlertBrokenExecutables"],
    "alert_exceeds_max": ["AlertExceedsMax"],
    "phishing_ssl": ["AlertPhishingSSLMismatch"],
    "phishing_cloak": ["AlertPhishingCloak"],
    "scan_image_fuzzy": ["ScanImageFuzzyHash"],
}
SCAN_TO_CLAMD = {
    "scan_archives": ["ScanArchive"],
    "scan_mail": ["ScanMail", "PhishingSignatures", "PhishingScanURLs"],
    "scan_pdf": ["ScanPDF"],
    "scan_office": ["ScanOLE2", "ScanXMLDOCS", "ScanOneNote"],
    "scan_html": ["ScanHTML", "ScanSWF"],
    "scan_pe": ["ScanPE"],
    "scan_elf": ["ScanELF"],
    "scan_images": ["ScanImage"],
    "bytecode": ["Bytecode"],
}


def clamd_options(c):
    """Nastavení Strážce převedené na volby clamd.conf (Klíč=Hodnota)."""
    out = ["ConcurrentDatabaseReload=no"]   # bez dočasného zdvojení paměti při aktualizaci
    eo = c.get("engine_opts")
    for k, keys in ENGINE_TO_CLAMD.items():
        out += [f"{x}={'yes' if eo.get(k) else 'no'}" for x in keys]
    for k, keys in SCAN_TO_CLAMD.items():
        out += [f"{x}={'yes' if c.get(k) else 'no'}" for x in keys]
    out += [f"MaxFileSize={int(c.get('max_filesize_mb'))}M", f"MaxScanSize={int(c.get('max_scansize_mb'))}M",
            f"MaxRecursion={int(c.get('max_recursion'))}", f"MaxFiles={int(c.get('max_files'))}",
            f"StreamMaxLength={int(c.get('max_filesize_mb'))}M"]
    return out


def config_hash(c):
    """Otisk nastavení + vlastních signatur – podle něj se pozná, zda clamd používá aktuální stav."""
    import hashlib
    h = hashlib.sha256("\n".join(clamd_options(c)).encode())
    if os.path.isdir(SIGNATURES_DIR):
        for fn in sorted(os.listdir(SIGNATURES_DIR)):
            p = os.path.join(SIGNATURES_DIR, fn)
            try:
                st = os.stat(p)
            except OSError:
                continue
            h.update(f"{fn}:{st.st_size}:{int(st.st_mtime)}".encode())
    return h.hexdigest()[:16]


def clamd_memory():
    """Paměť (RSS v bajtech) běžícího clamd, nebo None."""
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            with open(f"/proc/{pid}/comm") as f:
                if f.read().strip() != "clamd":
                    continue
            with open(f"/proc/{pid}/status") as f:
                for line in f:
                    if line.startswith("VmRSS:"):
                        return int(line.split()[1]) * 1024
        except OSError:
            continue
    return None
