"""Bezpečné DNS: výběr veřejného DNS serveru (AdGuard, Quad9, Cloudflare, CZ.NIC…) s šifrováním DNS-over-TLS."""
import os
import socket

from .clamav import which, run
from .i18n import tr

DROPIN_RESOLVED = "/etc/systemd/resolved.conf.d/strazce-dns.conf"
DROPIN_NM = "/etc/NetworkManager/conf.d/strazce-dns.conf"

PROVIDERS = [
    {"key": "auto", "name": tr('Automaticky (od poskytovatele internetu)'), "group": tr('Výchozí'),
     "desc": tr('DNS server z routeru. Bez filtrování a bez šifrování.'), "servers": []},
    {"key": "adguard", "name": "AdGuard DNS", "group": tr('Blokování reklam'),
     "desc": tr('Blokuje reklamy, sledovací skripty a podvodné stránky ve všech aplikacích.'),
     "servers": ["94.140.14.14#dns.adguard-dns.com", "94.140.15.15#dns.adguard-dns.com",
                 "2a10:50c0::ad1:ff#dns.adguard-dns.com", "2a10:50c0::ad2:ff#dns.adguard-dns.com"]},
    {"key": "dns4eu-noads", "name": tr('DNS4EU – blokování reklam'), "group": tr('Blokování reklam'),
     "desc": tr('Evropský DNS (provozuje česká firma Whalebone). Blokuje reklamy, malware a phishing.'),
     "servers": ["86.54.11.13#noads.joindns4.eu", "86.54.11.213#noads.joindns4.eu",
                 "2a13:1001::86:54:11:13#noads.joindns4.eu", "2a13:1001::86:54:11:213#noads.joindns4.eu"]},
    {"key": "adguard-family", "name": tr('AdGuard DNS – rodinná ochrana'), "group": tr('Blokování reklam'),
     "desc": tr('Jako AdGuard DNS, navíc blokuje stránky pro dospělé a vynucuje bezpečné vyhledávání.'),
     "servers": ["94.140.14.15#family.adguard-dns.com", "94.140.15.16#family.adguard-dns.com",
                 "2a10:50c0::bad1:ff#family.adguard-dns.com", "2a10:50c0::bad2:ff#family.adguard-dns.com"]},
    {"key": "adguard-unfiltered", "name": tr('AdGuard DNS – bez filtrování'), "group": tr('Rychlé a soukromé'),
     "desc": tr('Šifrované DNS bez blokování.'),
     "servers": ["94.140.14.140#unfiltered.adguard-dns.com", "94.140.14.141#unfiltered.adguard-dns.com",
                 "2a10:50c0::1:ff#unfiltered.adguard-dns.com", "2a10:50c0::2:ff#unfiltered.adguard-dns.com"]},
    {"key": "quad9", "name": "Quad9", "group": tr('Ochrana před malwarem'),
     "desc": tr('Švýcarská nezisková služba. Blokuje škodlivé a phishingové domény, neukládá IP adresy.'),
     "servers": ["9.9.9.9#dns.quad9.net", "149.112.112.112#dns.quad9.net",
                 "2620:fe::fe#dns.quad9.net", "2620:fe::9#dns.quad9.net"]},
    {"key": "dns4eu", "name": tr('DNS4EU – ochranný'), "group": tr('Ochrana před malwarem'),
     "desc": tr('Evropský DNS financovaný EU. Blokuje škodlivé a podvodné stránky, IP adresy anonymizuje.'),
     "servers": ["86.54.11.1#protective.joindns4.eu", "86.54.11.201#protective.joindns4.eu",
                 "2a13:1001::86:54:11:1#protective.joindns4.eu", "2a13:1001::86:54:11:201#protective.joindns4.eu"]},
    {"key": "cloudflare-malware", "name": tr('Cloudflare – ochrana před malwarem'), "group": tr('Ochrana před malwarem'),
     "desc": tr('Velmi rychlé, blokuje škodlivé domény.'),
     "servers": ["1.1.1.2#security.cloudflare-dns.com", "1.0.0.2#security.cloudflare-dns.com",
                 "2606:4700:4700::1112#security.cloudflare-dns.com", "2606:4700:4700::1002#security.cloudflare-dns.com"]},
    {"key": "cloudflare-family", "name": tr('Cloudflare – rodinná ochrana'), "group": tr('Ochrana před malwarem'),
     "desc": tr('Blokuje škodlivé domény a obsah pro dospělé.'),
     "servers": ["1.1.1.3#family.cloudflare-dns.com", "1.0.0.3#family.cloudflare-dns.com",
                 "2606:4700:4700::1113#family.cloudflare-dns.com", "2606:4700:4700::1003#family.cloudflare-dns.com"]},
    {"key": "cloudflare", "name": "Cloudflare 1.1.1.1", "group": tr('Rychlé a soukromé'),
     "desc": tr('Jedno z nejrychlejších DNS na světě, bez filtrování.'),
     "servers": ["1.1.1.1#cloudflare-dns.com", "1.0.0.1#cloudflare-dns.com",
                 "2606:4700:4700::1111#cloudflare-dns.com", "2606:4700:4700::1001#cloudflare-dns.com"]},
    {"key": "cznic", "name": "CZ.NIC ODVR", "group": tr('Rychlé a soukromé'),
     "desc": tr('Český otevřený DNS od správce domény .cz, s ověřováním DNSSEC.'),
     "servers": ["193.17.47.1#odvr.nic.cz", "185.43.135.1#odvr.nic.cz",
                 "2001:148f:ffff::1#odvr.nic.cz", "2001:148f:fffe::1#odvr.nic.cz"]},
    {"key": "google", "name": "Google Public DNS", "group": tr('Rychlé a soukromé'),
     "desc": tr('Spolehlivé a rychlé DNS od Googlu, bez filtrování.'),
     "servers": ["8.8.8.8#dns.google", "8.8.4.4#dns.google", "2001:4860:4860::8888#dns.google",
                 "2001:4860:4860::8844#dns.google"]},
]
BY_KEY = {p["key"]: p for p in PROVIDERS}


def current_key():
    """Který poskytovatel je nastavený Strážcem (podle jeho konfiguračního souboru)."""
    for path in (DROPIN_RESOLVED, DROPIN_NM):
        try:
            with open(path, encoding="utf-8") as f:
                for line in f:
                    if line.startswith("# strazce-dns:"):
                        return line.split(":", 1)[1].strip()
        except OSError:
            continue
    return "auto"


def resolved_active():
    rc, out, _ = run(["systemctl", "is-active", "systemd-resolved"], 5)
    return out.strip() == "active"


def current_servers():
    """Skutečně používané DNS servery (pro zobrazení)."""
    if which("resolvectl"):
        rc, out, _ = run(["resolvectl", "dns"], 5)
        servers = []
        for line in out.splitlines():
            if ":" in line:
                servers += line.split(":", 1)[1].split()
        if servers:
            return list(dict.fromkeys(servers))
    try:
        with open("/etc/resolv.conf") as f:
            return [l.split()[1] for l in f if l.startswith("nameserver")]
    except OSError:
        return []


def encrypted():
    """Používá se šifrované DNS-over-TLS?"""
    if not which("resolvectl"):
        return False
    rc, out, _ = run(["resolvectl", "status"], 5)
    return "+DNSOverTLS" in out


def test(domain="seznam.cz", blocked_test="doubleclick.net"):
    """Funguje překlad jmen? A blokuje se reklamní doména?"""
    res = {"works": False, "ads_blocked": None}
    try:
        socket.setdefaulttimeout(5)
        socket.getaddrinfo(domain, 443)
        res["works"] = True
    except OSError:
        pass
    try:
        addrs = {a[4][0] for a in socket.getaddrinfo(blocked_test, 443)}
        res["ads_blocked"] = addrs <= {"0.0.0.0", "::", "127.0.0.1", "::1"}
    except OSError:
        res["ads_blocked"] = True       # NXDOMAIN = zablokováno
    finally:
        socket.setdefaulttimeout(None)
    return res


def helper_args(key):
    p = BY_KEY[key]
    if key == "auto":
        return ["dns-reset"]
    return ["dns-set", key] + p["servers"]
