"""Skóre zabezpečení: srozumitelné kontroly systému s tlačítkem Opravit."""
import json
import os
import re
import shutil
import time

from .clamav import run, distro_family, systemctl_state
from . import firewall, dns
from .i18n import tr


def security_updates():
    """Počet čekajících (bezpečnostních) aktualizací, nebo None, pokud to nejde zjistit."""
    fam = distro_family()
    if fam == "fedora" and shutil.which("dnf"):
        for cmd in (["dnf", "-q", "--cacheonly", "advisory", "list", "--security", "--updates"],
                    ["dnf", "-q", "--cacheonly", "updateinfo", "list", "--security", "--available"],
                    ["dnf", "-q", "--cacheonly", "updateinfo", "list", "--security"]):
            rc, out, _ = run(cmd, 90)
            if rc == 0:
                adv = {ln.split()[0] for ln in out.splitlines() if re.match(r"^\S*FEDORA-\S+", ln.strip())}
                return len(adv)
        return None
    if fam == "debian" and shutil.which("apt-get"):
        rc, out, _ = run(["apt-get", "-s", "-o", "Debug::NoLocking=1", "upgrade"], 90)
        if rc == 0:
            return sum(1 for ln in out.splitlines() if ln.startswith("Inst") and "-security" in ln)
        return None
    if fam == "arch" and shutil.which("checkupdates"):
        rc, out, _ = run(["checkupdates"], 90)
        if rc in (0, 2):
            return len([l for l in out.splitlines() if l.strip()])
    return None


def auto_updates_enabled():
    for t in ("dnf5-automatic.timer", "dnf-automatic.timer", "dnf-automatic-install.timer"):
        if systemctl_state(t)[1] == "enabled":
            return True
    try:
        with open("/etc/apt/apt.conf.d/20auto-upgrades") as f:
            if re.search(r'Unattended-Upgrade\s+"1"', f.read()):
                return True
    except OSError:
        pass
    for tool in ("kreadconfig6", "kreadconfig5"):
        if shutil.which(tool):
            rc, out, _ = run([tool, "--file", "PlasmaDiscoverUpdates", "--group", "Global", "--key",
                              "UseUnattendedUpdates"], 5)
            if out.strip() == "true":
                return True
            break
    return False


def secure_boot():
    """True/False, nebo None pro počítač bez UEFI."""
    if not os.path.isdir("/sys/firmware/efi"):
        return None
    if shutil.which("mokutil"):
        rc, out, err = run(["mokutil", "--sb-state"], 5)
        if "enabled" in (out + err).lower():
            return True
        if "disabled" in (out + err).lower():
            return False
    for f in os.listdir("/sys/firmware/efi/efivars") if os.path.isdir("/sys/firmware/efi/efivars") else []:
        if f.startswith("SecureBoot-"):
            try:
                with open(os.path.join("/sys/firmware/efi/efivars", f), "rb") as fh:
                    return fh.read()[-1] == 1
            except OSError:
                pass
    return None


def disk_encrypted():
    rc, out, _ = run(["lsblk", "-J", "-o", "NAME,TYPE,MOUNTPOINT"], 10)
    try:
        tree = json.loads(out).get("blockdevices", [])
    except ValueError:
        return None

    def walk(nodes, crypt=False):
        res = {}
        for n in nodes:
            c = crypt or n.get("type") == "crypt"
            mp = n.get("mountpoint")
            if mp:
                res[mp] = c
            res.update(walk(n.get("children") or [], c))
        return res
    mps = walk(tree)
    for mp in ("/home", "/"):
        if mp in mps:
            return mps[mp]
    return None


def ssh_server_running():
    for u in ("sshd.service", "ssh.service"):
        if systemctl_state(u)[0] == "active":
            return True
    return False


def screen_lock():
    for tool in ("kreadconfig6", "kreadconfig5"):
        if shutil.which(tool):
            rc, out, _ = run([tool, "--file", "kscreenlockerrc", "--group", "Daemon", "--key", "Autolock"], 5)
            return out.strip() != "false"
    if shutil.which("gsettings"):
        rc, out, _ = run(["gsettings", "get", "org.gnome.desktop.screensaver", "lock-enabled"], 5)
        if rc == 0:
            return out.strip() == "true"
    return None


def enable_screen_lock():
    for tool in ("kwriteconfig6", "kwriteconfig5"):
        if shutil.which(tool):
            run([tool, "--file", "kscreenlockerrc", "--group", "Daemon", "--key", "Autolock", "true"], 5)
            run([tool, "--file", "kscreenlockerrc", "--group", "Daemon", "--key", "LockOnResume", "true"], 5)
            return True
    if shutil.which("gsettings"):
        return run(["gsettings", "set", "org.gnome.desktop.screensaver", "lock-enabled", "true"], 5)[0] == 0
    return False


def collect(c, av_status, fw_snap=None, overall_state="ok"):
    """Vrátí {"score": 0–100, "items": [...]}. av_status = stav z Core (antivirus)."""
    items = []

    def add(key, title, ok, points, detail, fix=None, fix_label=None, level=None, partial=0):
        items.append({"key": key, "title": title, "ok": ok, "points": points if ok else partial, "max": points,
                      "detail": detail, "fix": None if ok else fix, "fix_label": fix_label,
                      "level": level or ("ok" if ok else "warn")})

    # antivirus
    av_ok = overall_state in ("ok",) or (av_status and av_status["installed"]["clamscan"] and
                                         (av_status["db_age"] or 99) <= c.get("db_warn_days") and
                                         c.get("realtime_enabled"))
    add("antivirus", tr('Antivirová ochrana'), bool(av_ok), 20,
        tr('Databáze je aktuální a ochrana v reálném čase běží.') if av_ok else tr('Ochrana není kompletní – viz Přehled.'),
        "overview", tr('Zobrazit'), "danger", partial=10 if av_status and av_status["installed"]["clamscan"] else 0)

    fw = fw_snap or firewall.snapshot()
    add("firewall", "Firewall", fw["running"], 15,
        tr('Firewall chrání počítač před nevyžádanými spojeními.') if fw["running"]
        else (tr('Firewall je vypnutý.') if fw["installed"] else tr('Firewall není nainstalovaný.')),
        "fw_setup", tr('Zapnout'), "danger")

    if fw["running"]:
        unknown = [cn["name"] for cn in fw["connections"] if not cn["zone"]]
        add("netprofile", tr('Profil aktuální sítě'), not unknown, 5,
            tr('Všechny sítě mají nastavený profil.') if not unknown
            else tr('Síť „{v0}“ nemá určený profil (Domácí / Veřejná).').format(v0=unknown[0]), "fw_profile", tr('Nastavit'))
        open_wifi = [cn["name"] for cn in fw["connections"] if cn.get("wifi_security") == ""]
        if open_wifi:
            add("openwifi", tr('Nezabezpečená Wi-Fi'), False, 0,
                tr('Síť „{v0}“ není šifrovaná – ostatní mohou vidět váš provoz. Používejte jen HTTPS stránky.').format(v0=open_wifi[0]),
                None, None, "warn")

    upd = security_updates()
    if upd is None:
        add("updates", tr('Bezpečnostní aktualizace'), True, 15, tr('Stav aktualizací nelze zjistit – aktualizujte systém pravidelně.'),
            level="info")
    else:
        add("updates", tr('Bezpečnostní aktualizace'), upd == 0, 15,
            tr('Systém je aktuální.') if upd == 0 else tr('Čeká {upd} bezpečnostních aktualizací.').format(upd=upd),
            "sec_updates", tr('Nainstalovat'), "danger" if upd > 5 else "warn", partial=8 if upd <= 3 else 0)

    au = auto_updates_enabled()
    add("autoupdates", tr('Automatické aktualizace systému'), au, 5,
        tr('Bezpečnostní opravy se instalují samy.') if au else tr('Opravy systému se neinstalují automaticky.'),
        "auto_updates" if distro_family() in ("fedora", "debian") else None, tr('Zapnout'))

    sb = secure_boot()
    if sb is not None:
        add("secureboot", tr('Zabezpečené spouštění (Secure Boot)'), sb, 5,
            tr('Při startu se ověřuje, že systém nikdo nepodvrhl.') if sb
            else tr('Secure Boot je vypnutý. Zapíná se v nastavení UEFI (BIOS) počítače.'), None, None, "info")

    enc = disk_encrypted()
    if enc is not None:
        add("encryption", tr('Šifrování disku'), enc, 10,
            tr('Data jsou při ztrátě nebo krádeži počítače chráněná.') if enc
            else tr('Disk není šifrovaný – při krádeži notebooku lze data přečíst. Šifrování se zapíná při instalaci systému.'),
            None, None, "info")

    ssh = ssh_server_running()
    add("ssh", tr('Vzdálený přístup (SSH server)'), not ssh, 5,
        tr('SSH server neběží.') if not ssh else tr('Na počítači běží SSH server – pokud se k němu nepřipojujete na dálku, vypněte ho.'),
        "ssh_disable", tr('Vypnout'))

    sl = screen_lock()
    if sl is not None:
        add("screenlock", tr('Automatické zamykání obrazovky'), sl, 5,
            tr('Obrazovka se při nečinnosti zamkne.') if sl else tr('Obrazovka se sama nezamyká.'), "screen_lock", tr('Zapnout'))

    pg = c.get("privacy_guard")
    add("privacy", tr('Hlídání kamery a mikrofonu'), bool(pg), 5,
        tr('Dostanete upozornění, když aplikace zapne kameru nebo mikrofon.') if pg else tr('Hlídání je vypnuté.'),
        "privacy_on", tr('Zapnout'))

    dk = dns.current_key()
    add("dns", tr('Bezpečné DNS'), dk != "auto", 5,
        tr('Používáte {v0}.').format(v0=dns.BY_KEY.get(dk, {}).get('name', dk)) if dk != "auto"
        else tr('DNS od poskytovatele neblokuje podvodné stránky ani reklamy.'), "dns", tr('Vybrat'))

    spy = c.get("spy_last") or {}
    ts, high = spy.get("ts"), spy.get("high", 0)
    fresh = ts and time.time() - ts < 14 * 86400
    add("spyware", tr('Kontrola spywaru a rootkitů'), bool(fresh and not high), 10,
        (tr('Žádné nálezy.') if not high else tr('Nalezeno {high} podezřelých položek.').format(high=high)) if ts
        else tr('Kontrola ještě neproběhla.'), "spy_scan", tr('Zkontrolovat'), "danger" if high else "warn",
        partial=5 if ts and not fresh and not high else 0)

    mx = sum(i["max"] for i in items) or 1
    score = round(100 * sum(i["points"] for i in items) / mx)
    return {"score": score, "items": items, "ts": time.time(), "fw": fw}
