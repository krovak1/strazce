"""Soukromí: kdo právě používá webkameru a mikrofon, vypnutí kamery, ztlumení mikrofonu."""
import glob
import json
import os
import re
import shutil
import subprocess

from .clamav import run

CAMERA_BLOCK_FILE = "/etc/modprobe.d/strazce-kamera.conf"
_desktop_names = None


def _app_names():
    """Mapování názvu programu → název aplikace z .desktop souborů (firefox → Firefox)."""
    global _desktop_names
    if _desktop_names is not None:
        return _desktop_names
    names = {}
    dirs = ["/usr/share/applications", "/var/lib/flatpak/exports/share/applications",
            os.path.expanduser("~/.local/share/applications"),
            os.path.expanduser("~/.local/share/flatpak/exports/share/applications")]
    for d in dirs:
        for f in glob.glob(os.path.join(d, "*.desktop")):
            try:
                name = execv = None
                with open(f, encoding="utf-8", errors="ignore") as fh:
                    in_main = False
                    for line in fh:
                        line = line.strip()
                        if line.startswith("["):
                            in_main = line == "[Desktop Entry]"
                        elif in_main and line.startswith("Name=") and not name:
                            name = line[5:]
                        elif in_main and line.startswith("Name[cs]="):
                            name = line[9:]
                        elif in_main and line.startswith("Exec=") and not execv:
                            execv = line[5:]
                if name and execv:
                    parts = [p for p in execv.split() if not p.startswith("%") and "=" not in p[:1]]
                    for p in parts[:3]:
                        b = os.path.basename(p.strip('"'))
                        if b and b not in ("env", "flatpak", "run", "sh", "bash"):
                            names.setdefault(b.lower(), name)
                    names.setdefault(os.path.basename(f)[:-8].split(".")[-1].lower(), name)
            except OSError:
                continue
    _desktop_names = names
    return names


def friendly(comm, exe=None):
    n = _app_names()
    for key in filter(None, [comm, os.path.basename(exe or "")]):
        k = key.lower()
        for cand in (k, k.split("-")[0], re.sub(r"(-bin|-wrapped|\.bin)$", "", k)):
            if cand in n:
                return n[cand]
    return comm


def _proc(pid):
    try:
        with open(f"/proc/{pid}/comm") as f:
            comm = f.read().strip()
        exe = os.readlink(f"/proc/{pid}/exe") if os.path.exists(f"/proc/{pid}/exe") else ""
    except OSError:
        return None, None
    return comm, exe


def camera_users():
    """Procesy, které mají otevřenou kameru (/dev/video*)."""
    users = {}
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        fd_dir = f"/proc/{pid}/fd"
        try:
            for fd in os.listdir(fd_dir):
                try:
                    t = os.readlink(os.path.join(fd_dir, fd))
                except OSError:
                    continue
                if t.startswith("/dev/video"):
                    comm, exe = _proc(pid)
                    if comm and comm not in ("pipewire", "wireplumber"):
                        users[int(pid)] = {"pid": int(pid), "comm": comm, "name": friendly(comm, exe)}
                    break
        except OSError:
            continue
    return list(users.values())


def mic_users():
    """Aplikace, které právě nahrávají zvuk (PipeWire, záložně PulseAudio)."""
    users = []
    if shutil.which("pw-dump"):
        rc, out, _ = run(["pw-dump"], 5)
        try:
            objs = json.loads(out) if rc == 0 else []
        except ValueError:
            objs = []
        for o in objs:
            info = o.get("info") or {}
            props = info.get("props") or {}
            if props.get("media.class") == "Stream/Input/Audio" and info.get("state") == "running":
                comm = props.get("application.process.binary") or props.get("application.name") or "?"
                if comm in ("pipewire", "wireplumber", "pavucontrol", "plasmashell"):
                    continue
                pid = props.get("application.process.id")
                users.append({"pid": int(pid) if str(pid).isdigit() else None, "comm": comm,
                              "name": props.get("application.name") or friendly(comm)})
        return users
    if shutil.which("pactl"):
        rc, out, _ = run(["pactl", "list", "source-outputs"], 5)
        for block in out.split("Source Output #")[1:]:
            m = re.search(r'application\.name = "([^"]+)"', block)
            b = re.search(r'application\.process\.binary = "([^"]+)"', block)
            corked = "Corked: yes" in block
            if m and not corked:
                users.append({"pid": None, "comm": b.group(1) if b else m.group(1), "name": m.group(1)})
    return users


def camera_present():
    return bool(glob.glob("/dev/video*")) or bool(glob.glob("/sys/class/video4linux/*"))


def camera_blocked():
    return os.path.exists(CAMERA_BLOCK_FILE)


def mic_muted():
    if shutil.which("wpctl"):
        rc, out, _ = run(["wpctl", "get-volume", "@DEFAULT_AUDIO_SOURCE@"], 3)
        if rc == 0:
            return "MUTED" in out
    if shutil.which("pactl"):
        rc, out, _ = run(["pactl", "get-source-mute", "@DEFAULT_SOURCE@"], 3)
        if rc == 0:
            return "yes" in out.lower() or "ano" in out.lower()
    return None


def set_mic_muted(muted):
    if shutil.which("wpctl"):
        return run(["wpctl", "set-mute", "@DEFAULT_AUDIO_SOURCE@", "1" if muted else "0"], 3)[0] == 0
    if shutil.which("pactl"):
        return run(["pactl", "set-source-mute", "@DEFAULT_SOURCE@", "1" if muted else "0"], 3)[0] == 0
    return False


def snapshot():
    return {"camera": camera_users(), "mic": mic_users(), "camera_present": camera_present(),
            "camera_blocked": camera_blocked(), "mic_muted": mic_muted()}
