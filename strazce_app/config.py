"""Nastavení a cesty aplikace Strážce."""
import json
import os
import copy
import threading
from .i18n import tr

APP_NAME = "Strážce"
APP_ID = "strazce"
VERSION = "2.1.0"
GITHUB_REPO = "krovak1/strazce"

HOME = os.path.expanduser("~")
CONFIG_DIR = os.path.join(os.environ.get("XDG_CONFIG_HOME", os.path.join(HOME, ".config")), APP_ID)
DATA_DIR = os.path.join(os.environ.get("XDG_DATA_HOME", os.path.join(HOME, ".local", "share")), APP_ID)
QUARANTINE_DIR = os.path.join(DATA_DIR, "karantena")
SIGNATURES_DIR = os.path.join(DATA_DIR, "signatury")
REPORTS_DIR = os.path.join(DATA_DIR, "reporty")
CONFIG_FILE = os.path.join(CONFIG_DIR, "nastaveni.json")
DB_FILE = os.path.join(DATA_DIR, "protokol.sqlite")

HELPER_PATHS = [
    "/usr/libexec/strazce/strazce-helper",
    "/usr/lib/strazce/strazce-helper",
    os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "helper", "strazce-helper"),
]


def _xdg_dir(name, fallback):
    """Vrátí XDG uživatelskou složku (Stažené, Plocha…) i v české lokalizaci."""
    try:
        with open(os.path.join(HOME, ".config", "user-dirs.dirs"), encoding="utf-8") as f:
            for line in f:
                if line.startswith(f"XDG_{name}_DIR="):
                    val = line.split("=", 1)[1].strip().strip('"')
                    return val.replace("$HOME", HOME)
    except OSError:
        pass
    for cand in fallback:
        p = os.path.join(HOME, cand)
        if os.path.isdir(p):
            return p
    return os.path.join(HOME, fallback[0])


DOWNLOADS = _xdg_dir("DOWNLOAD", ["Stažené", "Downloads"])
DESKTOP = _xdg_dir("DESKTOP", ["Plocha", "Desktop"])
DOCUMENTS = _xdg_dir("DOCUMENTS", ["Dokumenty", "Documents"])

# Úrovně ochrany pro BFU – každá je sada přepínačů clamscan
PROTECTION_LEVELS = {
    "standard": {
        "label": tr('Standardní'),
        "desc": tr('Viry, trojské koně, phishing. Nejméně falešných poplachů.'),
        "opts": {"detect_pua": False, "heuristic_alerts": True, "alert_macros": False,
                 "alert_encrypted": False, "alert_broken": False, "alert_exceeds_max": False,
                 "phishing_ssl": False, "phishing_cloak": False, "scan_image_fuzzy": True},
    },
    "high": {
        "label": tr('Zvýšená'),
        "desc": tr('Navíc potenciálně nechtěné aplikace (adware, toolbary) a dokumenty s makry.'),
        "opts": {"detect_pua": True, "heuristic_alerts": True, "alert_macros": True,
                 "alert_encrypted": False, "alert_broken": False, "alert_exceeds_max": False,
                 "phishing_ssl": True, "phishing_cloak": True, "scan_image_fuzzy": True},
    },
    "max": {
        "label": tr('Maximální'),
        "desc": tr('Paranoidní režim: hlásí i šifrované archivy, poškozené programy a soubory, které nešly celé zkontrolovat.'),
        "opts": {"detect_pua": True, "heuristic_alerts": True, "alert_macros": True,
                 "alert_encrypted": True, "alert_broken": True, "alert_exceeds_max": True,
                 "phishing_ssl": True, "phishing_cloak": True, "scan_image_fuzzy": True},
    },
}

DEFAULTS = {
    "theme": "dark",
    "language": "auto",
    "protection_level": "standard",
    "custom_level": False,          # True = uživatel si přepínače upravil ručně
    "engine_opts": dict(PROTECTION_LEVELS["standard"]["opts"]),
    "scan_archives": True,
    "scan_mail": True,
    "scan_pdf": True,
    "scan_office": True,
    "scan_html": True,
    "scan_pe": True,
    "scan_elf": True,
    "scan_images": True,
    "bytecode": True,
    "allmatch": False,
    "max_filesize_mb": 100,
    "max_scansize_mb": 400,
    "max_recursion": 17,
    "max_files": 10000,
    "detection_action": "quarantine",   # quarantine | ask | log
    "exclusions": ["/proc", "/sys", "/dev", "/run", "/var/lib/clamav",
                   os.path.join(HOME, ".cache", "thumbnails")],
    "exclude_ext": [],
    "realtime_enabled": True,
    "realtime_paths": [DOWNLOADS, DESKTOP, "/tmp"],
    "realtime_scan_new_only": True,
    "usb_autoscan": "ask",            # ask | scan | off
    "schedule": "weekly",             # off | daily | weekly
    "schedule_time": "12:30",
    "schedule_day": 3,                # 1=Po … 7=Ne
    "schedule_type": "smart",
    "start_minimized_tray": True,
    "autostart": True,
    "notify": True,
    "check_app_updates": True,
    "db_warn_days": 3,
    "submit_email": "",
    "first_run_done": False,
    "setup_done": False,
    "eco_mode": False,
    "privacy_guard": True,
    "privacy_trusted": [],
    "fw_setup_done": False,
    "net_asked": [],
    "spy_last": None,
    "spy_ignored": [],
    "clamd_applied": None,
    "use_root_for_full": False,
    "last_scan": None,
    "last_full_scan": None,
}


class Config:
    _lock = threading.RLock()

    def __init__(self):
        for d in (CONFIG_DIR, DATA_DIR, QUARANTINE_DIR, SIGNATURES_DIR, REPORTS_DIR):
            os.makedirs(d, exist_ok=True)
        try:
            os.chmod(QUARANTINE_DIR, 0o700)
        except OSError:
            pass
        self.data = copy.deepcopy(DEFAULTS)
        self.load()

    def load(self):
        try:
            with open(CONFIG_FILE, encoding="utf-8") as f:
                stored = json.load(f)
            for k, v in stored.items():
                if k == "engine_opts" and isinstance(v, dict):
                    self.data["engine_opts"].update(v)
                else:
                    self.data[k] = v
        except (OSError, ValueError):
            pass

    def save(self):
        with self._lock:
            tmp = CONFIG_FILE + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.data, f, ensure_ascii=False, indent=2)
            os.replace(tmp, CONFIG_FILE)

    def get(self, key, default=None):
        return self.data.get(key, DEFAULTS.get(key, default))

    def set(self, key, value, save=True):
        self.data[key] = value
        if save:
            self.save()

    def set_level(self, level):
        if level in PROTECTION_LEVELS:
            self.data["protection_level"] = level
            self.data["custom_level"] = False
            self.data["engine_opts"] = dict(PROTECTION_LEVELS[level]["opts"])
            self.save()


_cfg = None


def cfg():
    global _cfg
    if _cfg is None:
        _cfg = Config()
    return _cfg
