"""Integrace se systémem: pomocník s právy správce (pkexec), oznámení, autostart, plánovač."""
import os
import shutil
import subprocess
import sys

from .config import HELPER_PATHS, APP_NAME, CONFIG_DIR
from .clamav import run
from .i18n import tr
from . import i18n


def helper_path():
    for p in HELPER_PATHS:
        if os.path.isfile(p):
            return p
    return None


def run_helper(args, timeout=900):
    """Spustí strazce-helper přes pkexec (zobrazí systémové okno pro heslo)."""
    hp = helper_path()
    if not hp:
        return False, tr('Pomocník strazce-helper není nainstalován')
    if os.geteuid() == 0:
        cmd = [hp] + i18n.helper_args() + args
    else:
        pk = shutil.which("pkexec")
        if not pk:
            return False, tr('Chybí pkexec (polkit)')
        cmd = [pk, hp] + i18n.helper_args() + args
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as e:
        return False, str(e)
    out = (r.stdout + "\n" + r.stderr).strip()
    if r.returncode in (126, 127) and "pkexec" in cmd[0]:
        return False, tr('Ověření bylo zrušeno')
    return r.returncode == 0, out


def helper_popen(args):
    """Spustí pomocníka jako proces se streamovaným výstupem (aktualizace, kontrola jako root)."""
    hp = helper_path()
    if not hp:
        raise FileNotFoundError("strazce-helper")
    args = i18n.helper_args() + list(args)
    cmd = [hp] + args if os.geteuid() == 0 else ["pkexec", hp] + args
    return subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                            bufsize=1, errors="replace")


def notify(title, body="", urgency="normal", icon="security-high"):
    exe = shutil.which("notify-send")
    if exe:
        try:
            subprocess.Popen([exe, "-a", APP_NAME, "-u", urgency, "-i", icon, title, body],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return True
        except OSError:
            pass
    return False


def launcher_cmd():
    if getattr(sys, "frozen", False):
        return sys.executable
    exe = shutil.which("strazce")
    if exe:
        return exe
    return f"{sys.executable} {os.path.abspath(sys.argv[0])}"


AUTOSTART = os.path.join(os.path.expanduser("~"), ".config", "autostart", "strazce.desktop")


def set_autostart(enabled):
    if enabled:
        os.makedirs(os.path.dirname(AUTOSTART), exist_ok=True)
        with open(AUTOSTART, "w", encoding="utf-8") as f:
            f.write(tr('[Desktop Entry]\nType=Application\nName=Strážce – ochrana\nExec={v0} --tray\nIcon=strazce\nX-GNOME-Autostart-enabled=true\nX-KDE-autostart-after=panel\nNoDisplay=true\n').format(v0=launcher_cmd()))
    else:
        try:
            os.remove(AUTOSTART)
        except OSError:
            pass


USER_UNITS = os.path.join(os.path.expanduser("~"), ".config", "systemd", "user")
DAYS = {1: "Mon", 2: "Tue", 3: "Wed", 4: "Thu", 5: "Fri", 6: "Sat", 7: "Sun"}


def set_schedule(mode, hhmm="12:30", day=3, scan_type="smart"):
    """Plánovaná kontrola přes systemd --user timer (běží i bez otevřeného okna)."""
    svc = os.path.join(USER_UNITS, "strazce-kontrola.service")
    tmr = os.path.join(USER_UNITS, "strazce-kontrola.timer")
    if mode == "off":
        run(["systemctl", "--user", "disable", "--now", "strazce-kontrola.timer"], 10)
        for p in (svc, tmr):
            try:
                os.remove(p)
            except OSError:
                pass
        run(["systemctl", "--user", "daemon-reload"], 10)
        return True
    os.makedirs(USER_UNITS, exist_ok=True)
    with open(svc, "w", encoding="utf-8") as f:
        f.write("[Unit]\nDescription=Strážce – plánovaná antivirová kontrola\n\n[Service]\nType=oneshot\n"
                f"ExecStart={launcher_cmd()} --headless --scan {scan_type}\nNice=15\nIOSchedulingClass=idle\n")
    cal = f"*-*-* {hhmm}:00" if mode == "daily" else f"{DAYS.get(int(day), 'Wed')} *-*-* {hhmm}:00"
    with open(tmr, "w", encoding="utf-8") as f:
        f.write("[Unit]\nDescription=Strážce – plán kontrol\n\n[Timer]\n"
                f"OnCalendar={cal}\nPersistent=true\nRandomizedDelaySec=120\n\n[Install]\nWantedBy=timers.target\n")
    run(["systemctl", "--user", "daemon-reload"], 10)
    rc, _, _ = run(["systemctl", "--user", "enable", "--now", "strazce-kontrola.timer"], 10)
    return rc == 0


def next_scheduled():
    """Čas příští plánované kontroly v jazyce aplikace (systemctl čteme v locale C)."""
    import datetime
    try:
        r = subprocess.run(["systemctl", "--user", "list-timers", "strazce-kontrola.timer", "--no-legend",
                            "--no-pager"], capture_output=True, text=True, timeout=5,
                           env=dict(os.environ, LC_ALL="C", LANG="C"))
    except (OSError, subprocess.TimeoutExpired):
        return None
    line = r.stdout.strip().splitlines()
    if r.returncode != 0 or not line:
        return None
    parts = line[0].split()
    if len(parts) < 3 or parts[0] in ("-", "n/a"):
        return None
    try:
        t = datetime.datetime.strptime(parts[1] + " " + parts[2][:5], "%Y-%m-%d %H:%M")
    except ValueError:
        return " ".join(parts[:3])
    days = [tr('po'), tr('út'), tr('st'), tr('čt'), tr('pá'), tr('so'), tr('ne')]
    return f"{days[t.weekday()]} {t.strftime(tr('%d. %m. %H:%M'))}"


def open_path(path):
    exe = shutil.which("xdg-open")
    if exe:
        subprocess.Popen([exe, path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def show_in_folder(path):
    d = path if os.path.isdir(path) else os.path.dirname(path)
    if shutil.which("dolphin") and not os.path.isdir(path):
        subprocess.Popen(["dolphin", "--select", path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    else:
        open_path(d)


def removable_mounts():
    """Připojená výměnná média (USB, SD) uživatele."""
    out = []
    user = os.environ.get("USER") or os.path.basename(os.path.expanduser("~"))
    roots = [f"/run/media/{user}", f"/media/{user}", "/media"]
    try:
        with open("/proc/mounts", encoding="utf-8") as f:
            for line in f:
                parts = line.split()
                if len(parts) < 2:
                    continue
                mp = parts[1].replace("\\040", " ")
                if any(mp.startswith(r + "/") for r in roots):
                    out.append(mp)
    except OSError:
        pass
    return sorted(set(out))
