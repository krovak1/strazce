"""Firewall pro běžné uživatele: firewalld + NetworkManager (profil sítě = zóna firewalld)."""
import functools
import json
import os
import re

from .clamav import which, run
from .i18n import tr

# Profily sítí, jak je vidí uživatel → zóny firewalld
PROFILES = {
    "home": {"zone": "home", "label": tr('Domácí síť'), "icon": "home",
             "desc": tr('Doma nebo u známých. Fungují sdílené složky, tiskárny a propojení s telefonem.')},
    "work": {"zone": "work", "label": tr('Pracovní síť'), "icon": "monitor",
             "desc": tr('V práci nebo ve škole. Tiskárny fungují, sdílení je omezené.')},
    "public": {"zone": "public", "label": tr('Veřejná síť'), "icon": "lock",
               "desc": tr('Kavárna, hotel, letiště, vlak. Počítač je pro ostatní v síti neviditelný.')},
}
SHELTER_ZONE = "drop"
ZONE_TO_PROFILE = {v["zone"]: k for k, v in PROFILES.items()}

# Doporučené výchozí služby pro jednotlivé profily (příchozí spojení)
RECOMMENDED = {
    "home": ["dhcpv6-client", "mdns", "samba-client", "ipp-client"],
    "work": ["dhcpv6-client", "mdns", "ipp-client"],
    "public": ["dhcpv6-client"],
}

# Katalog „aplikací a služeb“ srozumitelně: firewalld služby + náhradní porty
CATALOG = [
    {"key": "samba", "name": tr('Sdílení souborů (Samba / Windows síť)'), "icon": "folder",
     "desc": tr('Ostatní počítače v síti mohou otevřít vaše sdílené složky.'), "services": ["samba"],
     "ports": ["139/tcp", "445/tcp", "137/udp", "138/udp"], "detect": ["smbd"]},
    {"key": "printers", "name": tr('Tiskárny a skenery v síti'), "icon": "file",
     "desc": tr('Vyhledání síťových tiskáren a skenerů.'), "services": ["ipp-client", "mdns"],
     "ports": ["631/udp", "5353/udp"], "detect": []},
    {"key": "kdeconnect", "name": tr('Propojení s telefonem (KDE Connect / GSConnect)'), "icon": "usb",
     "desc": tr('Přenos souborů, oznámení a schránky mezi telefonem a počítačem.'), "services": ["kdeconnect"],
     "ports": ["1714-1764/tcp", "1714-1764/udp"], "detect": ["kdeconnectd", "gsconnect"]},
    {"key": "dlna", "name": tr('Mediální server (DLNA, Jellyfin, Plex)'), "icon": "monitor",
     "desc": tr('Televize a přehrávače v síti mohou přehrávat vaše filmy a hudbu.'),
     "services": ["minidlna", "jellyfin", "plex"], "ports": ["8200/tcp", "1900/udp", "8096/tcp", "32400/tcp"],
     "detect": ["minidlnad", "jellyfin", "Plex Media Server", "gerbera", "rygel"]},
    {"key": "steam", "name": tr('Steam – streamování her a přenosy v síti'), "icon": "play",
     "desc": tr('Remote Play a rychlé kopírování her mezi počítači doma.'), "services": ["steam-streaming"],
     "ports": ["27031-27036/udp", "27036-27037/tcp"], "detect": ["steam"]},
    {"key": "syncthing", "name": tr('Synchronizace souborů (Syncthing)'), "icon": "update",
     "desc": tr('Synchronizace složek mezi vašimi zařízeními.'), "services": ["syncthing"],
     "ports": ["22000/tcp", "22000/udp", "21027/udp"], "detect": ["syncthing"]},
    {"key": "rdp", "name": tr('Vzdálená plocha (RDP / VNC)'), "icon": "monitor",
     "desc": tr('Ovládání tohoto počítače na dálku z jiného zařízení.'), "services": ["rdp", "vnc-server"],
     "ports": ["3389/tcp", "5900-5903/tcp"], "detect": ["xrdp", "krdpserver", "gnome-remote-desktop", "x11vnc", "krfb", "wayvnc"]},
    {"key": "ssh", "name": tr('Vzdálený terminál (SSH)'), "icon": "cpu",
     "desc": tr('Přihlášení do příkazové řádky z jiného počítače. Běžný uživatel ho nepotřebuje.'),
     "services": ["ssh"], "ports": ["22/tcp"], "detect": ["sshd"]},
    {"key": "web", "name": tr('Webový server'), "icon": "external",
     "desc": tr('Webové stránky nebo aplikace běžící na tomto počítači.'), "services": ["http", "https"],
     "ports": ["80/tcp", "443/tcp"], "detect": ["httpd", "nginx", "apache2", "caddy"]},
    {"key": "minecraft", "name": tr('Herní server Minecraft'), "icon": "play",
     "desc": tr('Hraní s ostatními na serveru spuštěném na tomto počítači.'), "services": ["minecraft"],
     "ports": ["25565/tcp", "25565/udp"], "detect": []},
]
CATALOG_BY_KEY = {c["key"]: c for c in CATALOG}

PORT_RE = re.compile(r"^\d{1,5}(-\d{1,5})?/(tcp|udp)$")


def installed():
    return bool(which("firewall-cmd"))


def _fc(args, timeout=15):
    return run(["firewall-cmd"] + args, timeout)


@functools.lru_cache(maxsize=1)
def known_services():
    rc, out, _ = _fc(["--get-services"])
    return set(out.split()) if rc == 0 else set()


def running():
    if not installed():
        return False
    rc, out, _ = _fc(["--state"], 5)
    return rc == 0 and out.strip() == "running"


def zone_info(zone):
    """Služby a porty povolené v zóně (aktuální běhová konfigurace)."""
    rc, out, _ = _fc(["--zone=" + zone, "--list-all"])
    info = {"services": [], "ports": [], "target": "default"}
    if rc != 0:
        return info
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("services:"):
            info["services"] = line.split(":", 1)[1].split()
        elif line.startswith("ports:"):
            info["ports"] = line.split(":", 1)[1].split()
        elif line.startswith("target:"):
            info["target"] = line.split(":", 1)[1].strip()
    return info


def default_zone():
    rc, out, _ = _fc(["--get-default-zone"], 5)
    return out.strip() if rc == 0 else None


def log_denied():
    rc, out, _ = _fc(["--get-log-denied"], 5)
    return out.strip() if rc == 0 else "off"


# ---------------------------------------------------------------- NetworkManager

def active_connections():
    """Aktivní síťová připojení: název, UUID, typ, zařízení, zóna, zabezpečení Wi-Fi."""
    if not which("nmcli"):
        return []
    rc, out, _ = run(["nmcli", "-t", "-f", "NAME,UUID,TYPE,DEVICE", "connection", "show", "--active"], 10)
    conns = []
    for line in out.splitlines():
        parts = re.split(r"(?<!\\):", line)
        if len(parts) < 4:
            continue
        name, uuid, ctype, dev = [p.replace("\\:", ":") for p in parts[:4]]
        if ctype in ("loopback", "bridge", "tun") or not dev or dev == "lo":
            continue
        rc2, z, _ = run(["nmcli", "-g", "connection.zone", "connection", "show", uuid], 5)
        conns.append({"name": name, "uuid": uuid, "type": ctype, "device": dev, "zone": z.strip(),
                      "wifi_security": None})
    sec = wifi_security()
    for c in conns:
        if "wireless" in c["type"] or c["type"] == "wifi":
            c["wifi_security"] = sec.get(c["name"])
    return conns


def wifi_security():
    rc, out, _ = run(["nmcli", "-t", "-f", "ACTIVE,SSID,SECURITY", "device", "wifi"], 10)
    res = {}
    for line in out.splitlines():
        parts = re.split(r"(?<!\\):", line)
        if len(parts) >= 3 and parts[0] in ("yes", "ano"):
            res[parts[1].replace("\\:", ":")] = parts[2] or ""
    return res


def connection_profile(conn, dz=None):
    z = conn.get("zone") or dz or default_zone()
    if z == SHELTER_ZONE:
        return "shelter"
    return ZONE_TO_PROFILE.get(z)


# ---------------------------------------------------------------- otevřené porty / programy

def listening():
    """Programy, které čekají na spojení ze sítě (ne jen z tohoto počítače)."""
    exe = which("ss")
    out = []
    if not exe:
        return out
    rc, txt, _ = run([exe, "-H", "-tulpn"], 10)
    for line in txt.splitlines():
        p = line.split()
        if len(p) < 5:
            continue
        proto, local = p[0], p[4]
        if proto not in ("tcp", "udp"):
            continue
        addr, _, port = local.rpartition(":")
        addr = addr.strip("[]")
        if addr.startswith("127.") or addr in ("::1",) or addr.startswith("%lo"):
            continue
        if "%lo" in addr:
            continue
        m = re.search(r'users:\(\("([^"]+)",pid=(\d+)', line)
        out.append({"proto": proto, "port": port, "addr": addr or "*",
                    "process": m.group(1) if m else None, "pid": int(m.group(2)) if m else None})
    seen, uniq = set(), []
    for o in out:
        k = (o["proto"], o["port"], o["process"])
        if k not in seen:
            seen.add(k)
            uniq.append(o)
    return sorted(uniq, key=lambda o: (o["process"] or "~", int(o["port"]) if o["port"].isdigit() else 0))


def port_allowed(port, proto, zi):
    """Je port povolen v zóně (přímo nebo službou)?"""
    try:
        p = int(port)
    except ValueError:
        return False
    for spec in zi.get("ports", []) + _service_ports(zi.get("services", [])):
        m = re.match(r"^(\d+)(?:-(\d+))?/(\w+)$", spec)
        if m and m.group(3) == proto and int(m.group(1)) <= p <= int(m.group(2) or m.group(1)):
            return True
    return False


@functools.lru_cache(maxsize=256)
def _service_ports_one(svc):
    rc, out, _ = _fc(["--service=" + svc, "--get-ports", "--permanent"], 5)
    return tuple(out.split()) if rc == 0 else ()


def _service_ports(services):
    res = []
    for s in services:
        res += list(_service_ports_one(s))
    return res


def running_processes():
    names = set()
    for pid in os.listdir("/proc"):
        if pid.isdigit():
            try:
                with open(f"/proc/{pid}/comm") as f:
                    names.add(f.read().strip())
            except OSError:
                pass
    return names


def detect_used():
    """Které služby z katalogu uživatel zjevně používá (běží jejich program)."""
    procs = running_processes() | {l["process"] for l in listening() if l["process"]}
    used = []
    for c in CATALOG:
        if any(d in procs or any(p.startswith(d[:15]) for p in procs) for d in c["detect"]):
            used.append(c["key"])
    return used


def catalog_state(zi):
    """Stav položek katalogu v zóně: True/False."""
    st = {}
    for c in CATALOG:
        svc = [s for s in c["services"] if s in zi["services"]]
        st[c["key"]] = bool(svc) or any(p in zi["ports"] for p in c["ports"])
    return st


def catalog_args(key):
    """Argumenty pro pomocníka: služby, které firewalld zná, jinak porty."""
    c = CATALOG_BY_KEY[key]
    ks = known_services()
    svcs = [s for s in c["services"] if s in ks]
    if svcs:
        return svcs, []
    return [], list(c["ports"])


# ---------------------------------------------------------------- statistika blokování

def blocked_last_24h():
    """Počet zablokovaných pokusů o spojení (vyžaduje LogDenied)."""
    rc, out, _ = run(["journalctl", "-k", "--since", "-24h", "-o", "cat", "--no-pager",
                      "-g", "(REJECT|DROP)"], 10)
    if rc not in (0, 1):
        return None
    return sum(1 for ln in out.splitlines() if "REJECT" in ln or "DROP" in ln)


def snapshot():
    """Kompletní stav pro GUI (běží ve vlákně)."""
    inst = installed()
    run_ = running() if inst else False
    dz = default_zone() if run_ else None
    conns = active_connections()
    zones = {}
    if run_:
        for z in set([dz] + [c["zone"] for c in conns if c["zone"]] + [p["zone"] for p in PROFILES.values()]):
            if z:
                zones[z] = zone_info(z)
    ufw = bool(which("ufw")) and run(["systemctl", "is-active", "ufw"], 5)[1].strip() == "active"
    return {"installed": inst, "running": run_, "default_zone": dz, "connections": conns, "zones": zones,
            "log_denied": log_denied() if run_ else "off", "ufw_active": ufw,
            "blocked24": blocked_last_24h() if run_ else None}
