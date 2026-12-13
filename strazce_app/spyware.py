#!/usr/bin/env python3
"""Antispyware a kontrola rootkitů: hledá, jak by se škodlivý kód usadil v systému.

Modul je samostatný (jen standardní knihovna), aby ho pomocník mohl spustit jako root:
    python3 -I spyware.py --deep   → JSON se zjištěními pro celý systém
"""
import glob
import hashlib
import json
import os
import pwd
import re
import stat
import subprocess
import sys
try:
    from .i18n import tr
except ImportError:
    # Spuštěno samostatně jako root (python3 -I … --deep) – katalog se čte jen jako data ze stejné složky.
    def _standalone_tr():
        if "--lang=en" not in sys.argv:
            return lambda s: s
        import ast
        p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "locale", "en.py")
        try:
            if os.geteuid() == 0 and os.stat(p).st_uid != 0:
                return lambda s: s
            with open(p, encoding="utf-8") as f:
                tree = ast.parse(f.read())
            for node in tree.body:
                if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", "") == "MESSAGES":
                    msgs = ast.literal_eval(node.value)
                    return lambda s: msgs.get(s, s)
        except (OSError, ValueError, SyntaxError):
            pass
        return lambda s: s
    tr = _standalone_tr()

SUSPICIOUS_CMD = re.compile(
    r"(curl|wget)\b[^\n|;]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b|base64\s+(-d|--decode)|/dev/(tcp|udp)/|"
    r"\bn(c|cat)\b[^\n]*\s-(e|c)\b|python[23]?\s+-c\s|perl\s+-e\s|\bsocat\b|\bmkfifo\b|xmrig|minerd|"
    r"cryptonight|stratum\+tcp|\beval\s*\$\(|chmod\s+\+x\s+/tmp|LD_PRELOAD=", re.I)
TMP_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/")
OK_HIDDEN = {".local", ".config", ".var", ".cargo", ".npm", ".nvm", ".steam", ".mozilla", ".wine", ".pyenv",
             ".rustup", ".deno", ".bun", ".sdkman", ".dotnet", ".rbenv", ".gem", ".go", ".m2", ".gradle",
             ".vscode", ".vscode-oss", ".cache", ".jdks", ".nix-profile", ".volta", ".fly", ".krew",
             ".kube", ".android", ".pub-cache", ".conda", ".miniconda3", ".anaconda3", ".juliaup"}
INPUT_OK = {"Xorg", "X", "Xwayland", "kwin_wayland", "kwin_x11", "gnome-shell", "mutter", "sway", "Hyprland",
            "weston", "labwc", "wayfire", "river", "niri", "cosmic-comp", "systemd-logind", "libinput",
            "libinput-debug", "ibus-daemon", "ibus-x11", "fcitx5", "fcitx", "steam", "steamwebhelper",
            "antimicrox", "sc-controller", "inputplumber", "upowerd", "acpid", "thermald", "keyd", "kanata",
            "ydotoold", "iio-sensor-proxy", "sddm-greeter", "sddm-greeter-qt6", "gdm-wayland-session",
            "gsd-media-keys", "gsd-power", "kded6", "kded5", "kwin_wayland_wrapper", "evdev", "touchegg",
            "fusuma", "libinput-gestures", "input-remapper", "input-remapper-service", "gamescope",
            "triggerhappy", "thd", "logkeys-none", "kscreenlocker_greet", "plasma-kwin_wayland", "fprintd",
            "openrgb", "piper", "ratbagd", "solaar", "wluma", "brightnessctl", "lisgd", "gnome-remote-desktop"}
PROTECTED_DOMAINS = ("google.", "facebook.", "microsoft.", "apple.", "paypal.", "seznam.cz", "csob.cz",
                     "kb.cz", "csas.cz", "moneta.cz", "fio.cz", "rb.cz", "airbank.cz", "mbank.", "unicredit",
                     "github.com", "mozilla.org", "clamav.net", "fedoraproject.org", "debian.org", "ubuntu.com")


def _fid(*parts):
    return hashlib.sha1("|".join(str(p) for p in parts).encode()).hexdigest()[:12]


def _read(path, limit=2_000_000):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read(limit)
    except OSError:
        return ""


def _finding(level, category, title, desc, path=None, line=None, pid=None, actions=(), extra=None):
    f = {"id": _fid(category, path, line, title), "level": level, "category": category, "title": title,
         "desc": desc, "path": path, "line": line, "pid": pid, "actions": list(actions)}
    if extra:
        f.update(extra)
    return f


def _hidden_odd(path, home):
    """Spuštění z neobvyklé skryté složky v domově (~/.něco/…)."""
    if not path or not home or not path.startswith(home + "/."):
        return False
    first = path[len(home) + 1:].split("/", 1)[0]
    return first not in OK_HIDDEN


def _exec_target(cmd):
    m = re.match(r'\s*"?([^"\s]+)', cmd or "")
    return m.group(1) if m else ""


# ---------------------------------------------------------------- jednotlivé kontroly

def check_autostart(home, inventory):
    out = []
    for f in sorted(glob.glob(os.path.join(home, ".config/autostart/*.desktop"))):
        txt = _read(f)
        if re.search(r"^Hidden\s*=\s*true", txt, re.M | re.I):
            continue
        m = re.search(r"^Exec\s*=\s*(.+)$", txt, re.M)
        cmd = m.group(1).strip() if m else ""
        name = (re.search(r"^Name\s*=\s*(.+)$", txt, re.M) or [None, os.path.basename(f)])[1]
        inventory.append({"category": tr('Spouštění po přihlášení'), "name": name, "detail": cmd, "path": f})
        target = _exec_target(cmd)
        if SUSPICIOUS_CMD.search(cmd) or target.startswith(TMP_DIRS) or _hidden_odd(target, home):
            out.append(_finding("high", tr('Spouštění po přihlášení'), tr('Podezřelý program po přihlášení: {name}').format(name=name),
                                tr('Spouští: {v0}').format(v0=cmd[:200]), f, actions=["quarantine", "open", "ignore"]))
    return out


def check_systemd_user(home, inventory):
    out = []
    for f in sorted(glob.glob(os.path.join(home, ".config/systemd/user/*.service"))):
        name = os.path.basename(f)
        if name.startswith("strazce-"):
            continue
        txt = _read(f)
        cmds = re.findall(r"^Exec(?:Start|StartPre|StartPost)\s*=\s*[-@+!]*(.+)$", txt, re.M)
        cmd = " ; ".join(c.strip() for c in cmds)
        inventory.append({"category": tr('Služby uživatele (systemd)'), "name": name, "detail": cmd, "path": f})
        if any(SUSPICIOUS_CMD.search(c) or _exec_target(c).startswith(TMP_DIRS) or _hidden_odd(_exec_target(c), home)
               for c in cmds):
            out.append(_finding("high", tr('Služby uživatele (systemd)'), tr('Podezřelá služba: {name}').format(name=name),
                                tr('Spouští: {v0}').format(v0=cmd[:200]), f, actions=["disable_unit", "quarantine", "open", "ignore"],
                                extra={"unit": name}))
    return out


def check_crontab(user, inventory, text=None):
    out = []
    if text is None:
        try:
            text = subprocess.run(["crontab", "-l"], capture_output=True, text=True, timeout=5).stdout
        except (OSError, subprocess.TimeoutExpired):
            text = ""
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or re.match(r"^\w+=", s):
            continue
        inventory.append({"category": tr('Plánované úlohy (cron)'), "name": user, "detail": s, "path": None})
        if SUSPICIOUS_CMD.search(s) or any(t in s for t in TMP_DIRS):
            out.append(_finding("high", tr('Plánované úlohy (cron)'), tr('Podezřelá plánovaná úloha'),
                                s[:200], None, line=s, actions=["remove_cron", "ignore"], extra={"user": user}))
    return out


SHELL_RC = [".bashrc", ".bash_profile", ".bash_login", ".profile", ".zshrc", ".zprofile", ".config/fish/config.fish"]
RC_PATTERNS = [
    (re.compile(r"^\s*alias\s+sudo\s*=", re.M), tr('Přesměrovaný příkaz sudo – klasický způsob krádeže hesla')),
    (re.compile(r"^\s*(function\s+)?sudo\s*\(\)", re.M), tr('Podvržená funkce sudo – může krást heslo')),
    (re.compile(r"PROMPT_COMMAND\s*=.*(curl|wget|nc |/dev/tcp)", re.M), tr('Příkaz spouštěný po každém příkazu v terminálu odesílá data')),
    (SUSPICIOUS_CMD, tr('Podezřelý příkaz při spuštění terminálu')),
]


def check_shell_rc(home):
    out = []
    for rel in SHELL_RC:
        f = os.path.join(home, rel)
        txt = _read(f)
        if not txt:
            continue
        for ln in txt.splitlines():
            if ln.strip().startswith("#"):
                continue
            for rx, why in RC_PATTERNS:
                if rx.search(ln):
                    out.append(_finding("high", tr('Nastavení terminálu'), why, f"{rel}: {ln.strip()[:200]}", f,
                                        line=ln, actions=["remove_line", "open", "ignore"]))
                    break
    return out


def check_preload():
    out = []
    if os.environ.get("LD_PRELOAD"):
        out.append(_finding("high", tr('Podvržené knihovny'), tr('Proměnná LD_PRELOAD je nastavená'),
                            tr('Do všech programů se vkládá: {LD_PRELOAD}').format(LD_PRELOAD=os.environ['LD_PRELOAD']), None, actions=["ignore"]))
    txt = _read("/etc/ld.so.preload").strip()
    if txt:
        out.append(_finding("high", tr('Podvržené knihovny'), tr('Soubor /etc/ld.so.preload není prázdný'),
                            tr('Do všech programů se vkládá: {v0} – typický znak rootkitu.').format(v0=txt[:200]),
                            "/etc/ld.so.preload", actions=["open", "ignore"]))
    return out


def _uid_name(uid):
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


def check_processes(only_uid=None):
    out = []
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        base = f"/proc/{pid}"
        try:
            st = os.stat(base)
            if only_uid is not None and st.st_uid != only_uid:
                continue
            comm = _read(base + "/comm").strip()
            try:
                exe = os.readlink(base + "/exe")
            except OSError:
                continue          # vlákna jádra a cizí procesy bez oprávnění
            user = _uid_name(st.st_uid)
            deleted = exe.endswith(" (deleted)")
            path = exe[:-10] if deleted else exe
            if path.startswith(TMP_DIRS) or path.startswith("/memfd:"):
                out.append(_finding("high", tr('Běžící procesy'), tr('Program běží z dočasné složky: {comm}').format(comm=comm),
                                    tr('{path} (PID {pid}, uživatel {user}). Škodlivý kód se tak často spouští.').format(path=path, pid=pid, user=user),
                                    path if not path.startswith("/memfd:") else None, pid=int(pid),
                                    actions=["kill", "quarantine", "ignore"]))
            elif deleted and not path.startswith(("/usr/", "/opt/", "/app/", "/snap/", "/nix/", "/var/lib/flatpak/")):
                out.append(_finding("high", tr('Běžící procesy'), tr('Program běží, ale jeho soubor byl smazán: {comm}').format(comm=comm),
                                    tr('{path} (PID {pid}, uživatel {user}). Malware tak zakrývá stopy.').format(path=path, pid=pid, user=user),
                                    None, pid=int(pid), actions=["kill", "ignore"]))
            elif _read(base + "/cmdline", 200).startswith("[") or comm.startswith(("kworker", "kthreadd", "ksoftirqd")):
                out.append(_finding("high", tr('Běžící procesy'), tr('Program se maskuje jako jádro systému: {comm}').format(comm=comm),
                                    tr('{path} (PID {pid}). Skutečná vlákna jádra nemají soubor programu.').format(path=path, pid=pid),
                                    path, pid=int(pid), actions=["kill", "quarantine", "ignore"]))
        except OSError:
            continue
    return out


def check_keyloggers(only_uid=None):
    out = []
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        base = f"/proc/{pid}"
        try:
            if only_uid is not None and os.stat(base).st_uid != only_uid:
                continue
            fds = os.listdir(base + "/fd")
        except OSError:
            continue
        hit = False
        for fd in fds:
            try:
                if os.readlink(f"{base}/fd/{fd}").startswith("/dev/input/event"):
                    hit = True
                    break
            except OSError:
                continue
        if not hit:
            continue
        comm = _read(base + "/comm").strip()
        if comm in INPUT_OK or comm.startswith(("gsd-", "kwin", "plasma", "xdg-desktop-portal", "systemd")):
            continue
        try:
            exe = os.readlink(base + "/exe")
        except OSError:
            exe = ""
        out.append(_finding("medium", tr('Odposlech klávesnice'), tr('Program čte přímo vstup klávesnice/myši: {comm}').format(comm=comm),
                            tr('{exe} (PID {pid}). Běžné u ovladačů her a nástrojů pro zkratky, ale stejně se chovají i keyloggery. Pokud program neznáte, ukončete ho.').format(exe=exe, pid=pid),
                            exe or None, pid=int(pid), actions=["kill", "ignore"]))
    return out


def check_authorized_keys(home, user, inventory):
    out = []
    f = os.path.join(home, ".ssh/authorized_keys")
    for ln in _read(f).splitlines():
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        parts = s.split()
        kind = next((p for p in parts if p.startswith(("ssh-", "ecdsa-", "sk-"))), tr('klíč'))
        comment = parts[-1] if len(parts) >= 3 else tr('(bez popisu)')
        inventory.append({"category": tr('Klíče pro vzdálené přihlášení (SSH)'), "name": f"{user}: {comment}",
                          "detail": kind, "path": f})
        if user == "root":
            out.append(_finding("medium", tr('Vzdálený přístup'), tr('Do účtu root se lze přihlásit SSH klíčem'),
                                f"{kind} {comment}", f, line=s, actions=["remove_line", "ignore"]))
    return out


def check_suid(paths):
    out = []
    for base in paths:
        for root, dirs, files in os.walk(base):
            if root.count("/") - base.count("/") > 6:
                dirs[:] = []
                continue
            for fn in files:
                p = os.path.join(root, fn)
                try:
                    st = os.lstat(p)
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode) and st.st_mode & (stat.S_ISUID | stat.S_ISGID):
                    out.append(_finding("high", tr('Nebezpečná oprávnění'),
                                        tr('Program s právy jiného uživatele: {fn}').format(fn=fn),
                                        tr('{p} (vlastník {v0}) – takové soubory v této složce nemají co dělat, slouží k získání práv správce.').format(p=p, v0=_uid_name(st.st_uid)),
                                        p, actions=["quarantine", "ignore"]))
    return out


def check_hosts():
    out = []
    for ln in _read("/etc/hosts").splitlines():
        s = ln.split("#", 1)[0].strip()
        if not s:
            continue
        parts = s.split()
        ip, names = parts[0], parts[1:]
        if ip.startswith(("127.", "0.0.0.0", "::1", "fe80", "ff0", "::")) or ip in ("255.255.255.255",):
            continue
        for n in names:
            if any(d in n.lower() for d in PROTECTED_DOMAINS):
                out.append(_finding("high", tr('Přesměrování webu'), tr('Stránka {n} je přesměrovaná na {ip}').format(n=n, ip=ip),
                                    tr('Soubor /etc/hosts posílá známou stránku na jinou adresu – tak fungují podvodné napodobeniny bank a e-mailů.'), "/etc/hosts", line=ln, actions=["open", "ignore"]))
    return out


def check_kernel(inventory):
    try:
        t = int(_read("/proc/sys/kernel/tainted").strip() or 0)
    except ValueError:
        t = 0
    if t & (1 << 13) or t & (1 << 12):
        inventory.append({"category": tr('Jádro systému'), "name": tr('Načteny moduly mimo distribuci'),
                          "detail": tr('Typicky ovladač NVIDIA nebo VirtualBox. Pokud takové nepoužíváte, prověřte to.'),
                          "path": None})
    return []


def check_browser_extensions(home, inventory):
    for ej in glob.glob(os.path.join(home, ".mozilla/firefox/*/extensions.json")) + \
            glob.glob(os.path.join(home, ".var/app/org.mozilla.firefox/.mozilla/firefox/*/extensions.json")):
        try:
            data = json.loads(_read(ej))
        except ValueError:
            continue
        for a in data.get("addons", []):
            if a.get("type") == "extension" and a.get("location") == "app-profile":
                name = (a.get("defaultLocale") or {}).get("name") or a.get("id")
                inventory.append({"category": tr('Rozšíření prohlížeče'), "name": f"Firefox: {name}",
                                  "detail": tr('zapnuto') if a.get("active") else tr('vypnuto'), "path": ej})
    for browser, rel in (("Chrome", ".config/google-chrome"), ("Chromium", ".config/chromium"),
                         ("Brave", ".config/BraveSoftware/Brave-Browser"), ("Edge", ".config/microsoft-edge"),
                         ("Vivaldi", ".config/vivaldi"), ("Opera", ".config/opera")):
        for man in glob.glob(os.path.join(home, rel, "*/Extensions/*/*/manifest.json")):
            try:
                m = json.loads(_read(man))
            except ValueError:
                continue
            name = m.get("name", "?")
            if name.startswith("__MSG_"):
                key = name[6:-2]
                for loc in ("cs", "en", "en_US"):
                    msgs = os.path.join(os.path.dirname(man), "_locales", loc, "messages.json")
                    try:
                        d = json.loads(_read(msgs))
                        name = next((v.get("message") for k, v in d.items() if k.lower() == key.lower()), name)
                        break
                    except ValueError:
                        continue
            inventory.append({"category": tr('Rozšíření prohlížeče'), "name": f"{browser}: {name}",
                              "detail": f"verze {m.get('version', '?')}", "path": os.path.dirname(man)})
    return []


# ---------------------------------------------------------------- hloubková kontrola (root)

def deep_checks():
    out, inv = [], []
    out += check_preload()
    out += check_processes()
    out += check_keyloggers()
    out += check_hosts()
    homes = []
    for p in pwd.getpwall():
        if (p.pw_uid >= 1000 or p.pw_uid == 0) and os.path.isdir(p.pw_dir) and p.pw_dir not in ("/", "/nonexistent"):
            homes.append(p)
    for p in homes:
        out += check_authorized_keys(p.pw_dir, p.pw_name, inv)
    out += check_suid(["/tmp", "/var/tmp", "/dev/shm"] + [p.pw_dir for p in homes if p.pw_uid >= 1000])
    # systémové plánované úlohy
    for f in ["/etc/crontab"] + glob.glob("/etc/cron.d/*") + glob.glob("/var/spool/cron/*") + \
            glob.glob("/var/spool/cron/crontabs/*"):
        out += [dict(x, path=f, actions=["open", "ignore"]) for x in check_crontab(os.path.basename(f), inv, _read(f))]
    # systémové služby přidané do /etc/systemd/system
    for f in glob.glob("/etc/systemd/system/*.service"):
        if os.path.islink(f) or os.path.basename(f).startswith("strazce-"):
            continue
        cmds = re.findall(r"^Exec(?:Start|StartPre|StartPost)\s*=\s*[-@+!]*(.+)$", _read(f), re.M)
        if any(SUSPICIOUS_CMD.search(c) or _exec_target(c).startswith(TMP_DIRS) or "/." in _exec_target(c)
               for c in cmds):
            out.append(_finding("high", tr('Systémové služby'), tr('Podezřelá systémová služba: {v0}').format(v0=os.path.basename(f)),
                                tr('Spouští: {v0}').format(v0=' ; '.join(cmds)[:200]), f, actions=["quarantine", "open", "ignore"]))
    rc = _read("/etc/rc.local")
    if rc and (SUSPICIOUS_CMD.search(rc) or any(t in rc for t in TMP_DIRS)):
        out.append(_finding("high", tr('Systémové služby'), tr('Podezřelý obsah /etc/rc.local'), rc.strip()[:200],
                            "/etc/rc.local", actions=["open", "ignore"]))
    # sudo bez hesla
    for f in ["/etc/sudoers"] + glob.glob("/etc/sudoers.d/*"):
        for ln in _read(f).splitlines():
            s = ln.strip()
            if s and not s.startswith("#") and "NOPASSWD" in s and re.search(r"\bALL\s*$", s):
                out.append(_finding("medium", tr('Práva správce'), tr('Někdo může používat sudo bez hesla'),
                                    f"{os.path.basename(f)}: {s[:150]}", f, line=s, actions=["open", "ignore"]))
    return out, inv


# ---------------------------------------------------------------- uživatelská kontrola (bez práv správce)

def user_checks():
    home = os.path.expanduser("~")
    user = _uid_name(os.getuid())
    out, inv = [], []
    out += check_autostart(home, inv)
    out += check_systemd_user(home, inv)
    out += check_crontab(user, inv)
    out += check_shell_rc(home)
    out += check_preload()
    out += check_processes(os.getuid())
    out += check_keyloggers(os.getuid())
    out += check_authorized_keys(home, user, inv)
    out += check_suid(["/tmp", "/var/tmp", "/dev/shm", home])
    out += check_hosts()
    out += check_kernel(inv)
    out += check_browser_extensions(home, inv)
    # deduplikace
    seen, uniq = set(), []
    for f in out:
        if f["id"] not in seen:
            seen.add(f["id"])
            uniq.append(f)
    return uniq, inv


def parse_rkhunter(text):
    out = []
    for ln in text.splitlines():
        s = ln.strip()
        if s.startswith("Warning:") or s.startswith('Varování:'):
            msg = s.split(":", 1)[1].strip()
            out.append(_finding("medium", tr('Kontrola rootkitů (rkhunter)'), tr('rkhunter hlásí varování'), msg[:300],
                                None, line=s, actions=["ignore"]))
    return out


if __name__ == "__main__":
    if "--deep" in sys.argv:
        f, i = deep_checks()
        print(json.dumps({"findings": f, "inventory": i}, ensure_ascii=False))
    else:
        f, i = user_checks()
        print(json.dumps({"findings": f, "inventory": i}, ensure_ascii=False, indent=1))
