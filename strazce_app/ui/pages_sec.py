"""Stránky Firewall a síť, Soukromí a Zabezpečení."""
import os
import subprocess
import time

from PyQt6.QtCore import Qt, QTimer
from PyQt6.QtWidgets import (QSizePolicy, QWidget, QVBoxLayout, QHBoxLayout, QGridLayout, QLabel, QPushButton, QFrame,
                             QTabWidget, QComboBox, QLineEdit, QListWidget, QListWidgetItem, QTreeWidget,
                             QTreeWidgetItem, QAbstractItemView, QDialog, QButtonGroup, QRadioButton)

from .. import firewall, dns, privacy, spyware, security, system, database, quarantine
from ..config import HOME
from .theme import T, pixmap, icon, qc
from .widgets import Card, Toggle, SettingRow, RingProgress, label, hline
from .dialogs import HelperDialog, confirm, info
from .core import run_async, plural
from .pages import Page, btn, table, item
from ..i18n import tr

LEVEL = {"high": (tr('Vysoká'), "danger"), "medium": (tr('Střední'), "warn"), "info": (tr('Informace'), "info")}


def _badge(text, color_key):
    l = QLabel(text)
    c = qc(color_key)
    l.setStyleSheet(f"background: rgba({c.red()},{c.green()},{c.blue()},38); color:{T[color_key]};"
                    "border-radius:9px; padding:2px 9px; font-weight:700; font-size:11px;")
    return l


class ProfileCard(QFrame):
    def __init__(self, key, on_click):
        super().__init__()
        self.key = key
        p = firewall.PROFILES[key]
        self.setObjectName("Card2")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setMinimumHeight(110)
        self.setMaximumHeight(140)
        l = QVBoxLayout(self)
        l.setContentsMargins(16, 14, 16, 14)
        top = QHBoxLayout()
        self.ic = QLabel()
        top.addWidget(self.ic)
        top.addSpacing(4)
        top.addWidget(label(p["label"], "H3"), 1)
        self.check = QLabel()
        top.addWidget(self.check)
        l.addLayout(top)
        l.addWidget(label(p["desc"], "Muted", wrap=True))
        l.addStretch()
        self.on_click = on_click
        self.set_selected(False)

    def set_selected(self, on):
        self.ic.setPixmap(pixmap(firewall.PROFILES[self.key]["icon"], T["accent"] if on else T["muted"], 22))
        self.check.setPixmap(pixmap("check", T["accent"], 18, 2.4) if on else pixmap("check", "transparent", 18))
        self.setStyleSheet(f"#Card2{{border:2px solid {T['accent']};}}" if on else "")

    def mouseReleaseEvent(self, e):
        self.on_click(self.key)


# =================================================================== FIREWALL A SÍŤ

class FirewallPage(Page):
    title = tr('Firewall a síť')
    subtitle = tr('Chrání počítač před nevyžádanými spojeními ze sítě a internetu. Stačí říct, v jaké síti právě jste.')

    def __init__(self, core, win):
        super().__init__(core, win)
        self.snap = None
        self.tabs = QTabWidget()
        self.tabs.addTab(self._tab_fw(), icon("firewall", T["muted"], 16), "Firewall")
        self.tabs.addTab(self._tab_apps(), icon("tools", T["muted"], 16), tr('Aplikace a služby'))
        self.tabs.addTab(self._tab_dns(), icon("globe", T["muted"], 16), tr('Bezpečné DNS'))
        self.lay.addWidget(self.tabs, 1)

    # ---------------------------------------------------------------- záložka Firewall
    def _tab_fw(self):
        w = QWidget()
        l = QVBoxLayout(w)
        l.setContentsMargins(0, 16, 0, 0)
        l.setSpacing(14)
        hero = Card(pad=22)
        hl = QHBoxLayout()
        self.fw_ic = QLabel()
        self.fw_ic.setFixedSize(64, 64)
        self.fw_ic.setAlignment(Qt.AlignmentFlag.AlignCenter)
        hl.addWidget(self.fw_ic)
        hl.addSpacing(8)
        col = QVBoxLayout()
        self.fw_title = label(tr('Zjišťuji stav firewallu…'), "H2")
        self.fw_sub = label("", "Muted", wrap=True)
        col.addWidget(self.fw_title)
        col.addWidget(self.fw_sub)
        hl.addLayout(col, 1)
        self.fw_btn = btn(tr('Zapnout a nastavit firewall'), "firewall", "Primary", self.setup_firewall)
        hl.addWidget(self.fw_btn)
        self.fw_toggle = Toggle()
        self.fw_toggle.toggled.connect(self._toggle_fw)
        hl.addWidget(self.fw_toggle)
        hero.lay.addLayout(hl)
        l.addWidget(hero)

        self.net_card = Card()
        self.net_title = label(tr('Aktuální síť'), "H2")
        self.net_card.lay.addWidget(self.net_title)
        self.net_sub = label("", "Muted", wrap=True)
        self.net_card.lay.addWidget(self.net_sub)
        self.net_warn = label("", None, wrap=True)
        self.net_warn.hide()
        self.net_card.lay.addWidget(self.net_warn)
        row = QHBoxLayout()
        row.setSpacing(12)
        self.prof_cards = {}
        for k in firewall.PROFILES:
            pc = ProfileCard(k, self._choose_profile)
            self.prof_cards[k] = pc
            row.addWidget(pc, 1)
        self.net_card.lay.addLayout(row)
        self.net_combo = QComboBox()
        self.net_combo.currentIndexChanged.connect(lambda: self._show_profiles())
        self.net_card.lay.addWidget(self.net_combo)
        l.addWidget(self.net_card)

        sc = Card()
        self.shelter = Toggle()
        self.shelter.toggled.connect(self._shelter)
        sc.lay.addWidget(SettingRow(tr('Režim úkrytu'),
                                    tr('Okamžitě zablokuje všechna spojení ze sítě do počítače – třeba na letišti nebo při podezření na útok. Internet dál funguje. Vypne se i restartem.'),
                                    self.shelter, "lock"))
        sc.lay.addWidget(hline())
        br = QHBoxLayout()
        br.addWidget(btn(tr('Obnovit doporučené nastavení'), "restore", None, self._recommended))
        br.addWidget(btn(tr('Vrátit původní nastavení systému'), "trash", "Ghost", self._reset))
        br.addStretch()
        sc.lay.addLayout(br)
        l.addWidget(sc)
        l.addStretch()
        for card in (hero, self.net_card, sc):     # karty nenatahovat do výšky nejdelší záložky
            card.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Maximum)
        return w

    def _active_conn(self):
        if not self.snap or not self.snap["connections"]:
            return None
        i = max(0, self.net_combo.currentIndex())
        return self.snap["connections"][min(i, len(self.snap["connections"]) - 1)]

    def _show_profiles(self):
        cn = self._active_conn()
        prof = firewall.connection_profile(cn, self.snap.get("default_zone")) if cn else None
        for k, pc in self.prof_cards.items():
            pc.set_selected(k == prof and bool(cn and cn["zone"]))
        if not cn:
            self.net_sub.setText(tr('Počítač není připojený k žádné síti.'))
            self.net_warn.hide()
            return
        kind = "Wi-Fi" if ("wireless" in cn["type"] or cn["type"] == "wifi") else tr('Kabel') if "ethernet" in cn["type"] else cn["type"]
        if not cn["zone"]:
            self.net_sub.setText(tr('<b>{name}</b> ({kind}) – zatím jste neurčili, o jakou síť jde. Dokud to neuděláte, chrání ji Strážce jako veřejnou. Vyberte jednu z možností:').format(name=cn['name'], kind=kind))
        else:
            self.net_sub.setText(tr('<b>{name}</b> ({kind}) – profil {v0}. Kliknutím profil změníte.').format(name=cn['name'], kind=kind, v0=firewall.PROFILES.get(prof, {}).get('label', cn['zone'])))
        self.net_warn.setVisible(cn.get("wifi_security") == "")
        if cn.get("wifi_security") == "":
            self.net_warn.setText(tr('⚠ Tato Wi-Fi není zabezpečená heslem – ostatní mohou vidět váš provoz. Doporučujeme profil Veřejná síť a zapnuté bezpečné DNS.'))
            self.net_warn.setStyleSheet(f"color:{T['warn']}; font-weight:600;")
        else:
            self.net_warn.setText("")

    def _choose_profile(self, key):
        cn = self._active_conn()
        if not cn:
            return
        if not (self.snap and self.snap["running"]):
            self.setup_firewall(profile=key)
            return
        ok, msg = system.run_helper(["fw-zone", cn["uuid"], firewall.PROFILES[key]["zone"], cn["device"]])
        self.toast(tr('Síť „{name}“: {label}.').format(name=cn['name'], label=firewall.PROFILES[key]['label']) if ok else tr('Nepodařilo se: ') + msg[-150:],
                   "ok" if ok else "danger")
        if ok:
            asked = set(self.core.c.get("net_asked") or [])
            asked.add(cn["uuid"])
            self.core.c.set("net_asked", sorted(asked))
        self.reload()

    def setup_firewall(self, profile=None):
        """První nastavení: zapnout firewalld, doporučené profily, povolit to, co uživatel zjevně používá."""
        used = firewall.detect_used()
        used = [u for u in used if u != "ssh"]
        names = [firewall.CATALOG_BY_KEY[u]["name"] for u in used]
        txt = (tr('Strážce zapne firewall a nastaví ho tak, aby:<br>• neznámé sítě byly chráněné jako <b>veřejné</b>,<br>• sdílení a propojení fungovalo jen v <b>domácí síti</b>.'))
        if names:
            txt += tr('<br><br>Zjistil jsem, že používáte:<br>• ') + "<br>• ".join(names) + tr('<br>Tyto služby povolím v domácí síti.')
        if not confirm(self, tr('Nastavit firewall'), txt, tr('Nastavit')):
            return
        args = ["fw-setup"]
        cn = self._active_conn() or (self.snap["connections"][0] if self.snap and self.snap["connections"] else None)
        if cn:
            prof = profile or "home"
            args += [cn["uuid"], firewall.PROFILES[prof]["zone"], cn["device"]]
        for u in used:
            svcs, ports = firewall.catalog_args(u)
            args += [f"svc:{s}" for s in svcs] + [f"port:{p}" for p in ports]
        dlg = HelperDialog(self, tr('Nastavení firewallu'), args, success_text=tr('Firewall je zapnutý'),
                           fail_text=tr('Firewall se nepodařilo nastavit'))
        dlg.exec()
        if dlg.ok:
            self.core.c.set("fw_setup_done", True)
            if cn:
                asked = set(self.core.c.get("net_asked") or [])
                asked.add(cn["uuid"])
                self.core.c.set("net_asked", sorted(asked))
            database.log("system", "success", tr('Firewall zapnut a nastaven'), ", ".join(names))
        firewall.known_services.cache_clear()
        self.reload()
        self.core.refresh_security()

    def _toggle_fw(self, on):
        if on and not self.core.c.get("fw_setup_done"):
            self.fw_toggle.setCheckedSilently(False)
            self.setup_firewall()
            return
        if not on and not confirm(self, tr('Vypnout firewall?'), tr('Počítač nebude chráněný před nevyžádanými spojeními ze sítě. Doporučujeme ho nechat zapnutý.'), tr('Vypnout'), True):
            self.fw_toggle.setCheckedSilently(True)
            return
        ok, msg = system.run_helper(["fw-enable" if on else "fw-disable"])
        if not ok:
            self.fw_toggle.setCheckedSilently(not on)
            self.toast(tr('Nepodařilo se: ') + msg[-150:], "danger")
        database.log("system", "info" if on else "warning", tr('Firewall zapnut') if on else tr('Firewall vypnut'))
        self.reload()
        self.core.refresh_security()

    def _shelter(self, on):
        devs = [c["device"] for c in (self.snap or {}).get("connections", [])]
        ok, msg = system.run_helper(["fw-shelter", "on" if on else "off"] + devs)
        if not ok:
            self.shelter.setCheckedSilently(not on)
            self.toast(tr('Nepodařilo se: ') + msg[-150:], "danger")
        else:
            self.toast(tr('Režim úkrytu zapnut – počítač je v síti neviditelný.') if on else tr('Režim úkrytu vypnut.'),
                       "warn" if on else "ok")
            database.log("system", "warning" if on else "info", tr('Režim úkrytu zapnut') if on else tr('Režim úkrytu vypnut'))
        self.reload()

    def _recommended(self):
        if confirm(self, tr('Obnovit doporučené nastavení?'), tr('Povolené služby ve všech profilech se vrátí na doporučené hodnoty. Služby, které jste povolili ručně, bude potřeba povolit znovu.'), tr('Obnovit')):
            ok, msg = system.run_helper(["fw-recommended", "home", "work", "public"])
            self.toast(tr('Doporučené nastavení obnoveno.') if ok else msg[-150:], "ok" if ok else "danger")
            self.reload()

    def _reset(self):
        if confirm(self, tr('Vrátit původní nastavení?'), tr('Firewall se vrátí do stavu před úpravami Strážcem.'), tr('Vrátit'), True):
            ok, msg = system.run_helper(["fw-reset"])
            if ok:
                self.core.c.set("fw_setup_done", False)
            self.toast(tr('Původní nastavení obnoveno.') if ok else msg[-150:], "ok" if ok else "danger")
            self.reload()

    # ---------------------------------------------------------------- záložka Aplikace a služby
    def _tab_apps(self):
        w = QWidget()
        l = QVBoxLayout(w)
        l.setContentsMargins(0, 16, 0, 0)
        l.setSpacing(14)
        top = QHBoxLayout()
        top.addWidget(label(tr('Upravit profil:'), "H3"))
        self.app_prof = QComboBox()
        for k, p in firewall.PROFILES.items():
            self.app_prof.addItem(icon(p["icon"], T["muted"], 16), p["label"], k)
        self.app_prof.currentIndexChanged.connect(self._fill_apps)
        top.addWidget(self.app_prof)
        top.addStretch()
        l.addLayout(top)
        self.apps_card = Card()
        self.apps_card.lay.addWidget(label(tr('Co smí přicházet ze sítě'), "H2"))
        self.apps_card.lay.addWidget(label(tr('Zapněte jen to, co opravdu používáte. Odchozí spojení (prohlížení webu, e-mail, hry) fungují vždy.'), "Muted", wrap=True))
        self.apps_box = QVBoxLayout()
        self.apps_card.lay.addLayout(self.apps_box)
        l.addWidget(self.apps_card)

        lc = Card()
        lc.lay.addWidget(label(tr('Programy, které čekají na spojení ze sítě'), "H2"))
        lc.lay.addWidget(label(tr('Seznam programů v tomto počítači, ke kterým se může někdo připojit. Zelené jsou dosažitelné, ostatní firewall blokuje.'), "Muted", wrap=True))
        self.listen_t = table(["Program", "Port", tr('V tomto profilu')], 0)
        self.listen_t.setMinimumHeight(200)
        lc.lay.addWidget(self.listen_t)
        r = QHBoxLayout()
        r.addWidget(btn(tr('Povolit vybraný'), "check", None, lambda: self._listen_act("add")))
        r.addWidget(btn(tr('Zablokovat vybraný'), "x", None, lambda: self._listen_act("remove")))
        r.addStretch()
        self.port_edit = QLineEdit()
        self.port_edit.setPlaceholderText(tr('vlastní port, např. 8080/tcp'))
        self.port_edit.setMaximumWidth(220)
        r.addWidget(self.port_edit)
        r.addWidget(btn(tr('Povolit port'), "plus", None, self._add_port))
        lc.lay.addLayout(r)
        self.custom_ports = label("", "Muted", wrap=True)
        lc.lay.addWidget(self.custom_ports)
        l.addWidget(lc)
        l.addStretch()
        return w

    def _zone(self):
        return firewall.PROFILES[self.app_prof.currentData() or "home"]["zone"]

    def _fill_apps(self):
        while self.apps_box.count():
            wd = self.apps_box.takeAt(0).widget()
            if wd:
                wd.deleteLater()
        if not self.snap:
            return
        if not self.snap["running"]:
            self.apps_box.addWidget(label(tr('Firewall je vypnutý – nejdřív ho zapněte na záložce Firewall.'), "Muted"))
            return
        zi = self.snap["zones"].get(self._zone(), {"services": [], "ports": []})
        st = firewall.catalog_state(zi)
        used = set(self._used)
        for c in firewall.CATALOG:
            t = Toggle(st[c["key"]])
            t.toggled.connect(lambda on, k=c["key"], t=t: self._toggle_app(k, on, t))
            row = SettingRow(c["name"], c["desc"], t, c["icon"])
            if c["key"] in used:
                row.title.setText(c["name"] + "   ")
                b = _badge(tr('používáte'), "accent")
                row.layout().insertWidget(2, b, 0, Qt.AlignmentFlag.AlignVCenter)
            self.apps_box.addWidget(row)
        self._fill_listen(zi)

    def _toggle_app(self, key, on, t):
        svcs, ports = firewall.catalog_args(key)
        if key == "ssh" and on and self.app_prof.currentData() == "public":
            if not confirm(self, tr('Povolit SSH ve veřejné síti?'), tr('Kdokoli ve stejné síti se pak může pokusit přihlásit do vašeho počítače. Nedoporučujeme.'), tr('Přesto povolit'), True):
                t.setCheckedSilently(False)
                return
        args = ["fw-allow", self._zone(), "add" if on else "remove"] + [f"svc:{s}" for s in svcs] + [f"port:{p}" for p in ports]
        ok, msg = system.run_helper(args)
        if not ok:
            t.setCheckedSilently(not on)
            self.toast(tr('Nepodařilo se: ') + msg[-150:], "danger")
        else:
            database.log("system", "info", f"Firewall ({firewall.PROFILES[self.app_prof.currentData()]['label']}): "
                         + (tr('{name}: povoleno') if on else tr('{name}: zakázáno')).format(name=firewall.CATALOG_BY_KEY[key]['name']))
        self.reload(quiet=True)

    def _fill_listen(self, zi):
        self.listen_t.setRowCount(0)
        for o in self._listen:
            r = self.listen_t.rowCount()
            self.listen_t.insertRow(r)
            name = privacy.friendly(o["process"]) if o["process"] else tr('(neznámý – spuštěný jiným uživatelem)')
            self.listen_t.setItem(r, 0, item(name, o))
            self.listen_t.setItem(r, 1, item(f"{o['port']}/{o['proto']}"))
            allowed = firewall.port_allowed(o["port"], o["proto"], zi) or zi.get("target") == "ACCEPT"
            self.listen_t.setItem(r, 2, item(tr('dosažitelný ze sítě') if allowed else tr('blokováno firewallem'),
                                             color="ok" if allowed else "muted"))
        cp = [p for p in zi.get("ports", []) if not any(p in c["ports"] for c in firewall.CATALOG)]
        self.custom_ports.setText((tr('Ručně povolené porty: ') + ", ".join(cp)) if cp else "")

    def _listen_act(self, op):
        r = self.listen_t.currentRow()
        if r < 0:
            self.toast(tr('Vyberte program v tabulce.'), "warn")
            return
        o = self.listen_t.item(r, 0).data(Qt.ItemDataRole.UserRole)
        ok, msg = system.run_helper(["fw-allow", self._zone(), op, f"port:{o['port']}/{o['proto']}"])
        self.toast((tr('Povoleno.') if op == "add" else tr('Zablokováno.')) if ok else msg[-150:], "ok" if ok else "danger")
        self.reload(quiet=True)

    def _add_port(self):
        p = self.port_edit.text().strip().lower().replace(" ", "")
        if "/" not in p:
            p += "/tcp"
        if not firewall.PORT_RE.match(p):
            self.toast(tr('Zadejte port ve tvaru 8080/tcp nebo 6000-6010/udp.'), "warn")
            return
        ok, msg = system.run_helper(["fw-allow", self._zone(), "add", f"port:{p}"])
        self.toast(f"Port {p} povolen." if ok else msg[-150:], "ok" if ok else "danger")
        self.port_edit.clear()
        self.reload(quiet=True)

    # ---------------------------------------------------------------- záložka DNS
    def _tab_dns(self):
        w = QWidget()
        l = QVBoxLayout(w)
        l.setContentsMargins(0, 16, 0, 0)
        l.setSpacing(14)
        cur = Card(pad=20)
        hl = QHBoxLayout()
        self.dns_ic = QLabel()
        self.dns_ic.setPixmap(pixmap("globe", T["accent"], 34))
        hl.addWidget(self.dns_ic)
        hl.addSpacing(8)
        col = QVBoxLayout()
        self.dns_title = label("", "H2")
        self.dns_sub = label("", "Muted", wrap=True)
        col.addWidget(self.dns_title)
        col.addWidget(self.dns_sub)
        hl.addLayout(col, 1)
        hl.addWidget(btn(tr('Otestovat'), "flask", None, self._dns_test))
        cur.lay.addLayout(hl)
        self.dns_test_lbl = label("", None, wrap=True)
        cur.lay.addWidget(self.dns_test_lbl)
        l.addWidget(cur)
        info_c = Card()
        info_c.lay.addWidget(label(tr('Co je DNS?'), "H3"))
        info_c.lay.addWidget(label(tr('DNS je „telefonní seznam internetu“ – překládá názvy stránek na adresy. Bezpečný DNS server dokáže ve všech aplikacích najednou zablokovat podvodné a škodlivé stránky, reklamy i sledování. Strážce komunikaci s ním navíc šifruje, pokud to síť dovolí.'), "Muted", wrap=True))
        l.addWidget(info_c)
        lc = Card()
        lc.lay.addWidget(label(tr('Vyberte DNS server'), "H2"))
        self.dns_group = QButtonGroup(self)
        self.dns_radios = {}
        last_group = None
        grid = None
        for i, p in enumerate(dns.PROVIDERS):
            if p["group"] != last_group:
                last_group = p["group"]
                lc.lay.addWidget(label(p["group"], "H3"))
                grid = QGridLayout()
                grid.setHorizontalSpacing(12)
                grid.setVerticalSpacing(10)
                lc.lay.addLayout(grid)
                n = 0
            f = QFrame()
            f.setObjectName("Card2")
            fl = QVBoxLayout(f)
            fl.setContentsMargins(14, 10, 14, 10)
            rb = QRadioButton(p["name"])
            rb.setStyleSheet("font-weight:700;")
            self.dns_group.addButton(rb)
            self.dns_radios[p["key"]] = (rb, f)
            fl.addWidget(rb)
            fl.addWidget(label(p["desc"], "Muted", wrap=True))
            grid.addWidget(f, n // 2, n % 2)
            n += 1
        r = QHBoxLayout()
        r.addStretch()
        r.addWidget(btn(tr('Použít vybraný DNS'), "check", "Primary", self._dns_apply))
        lc.lay.addLayout(r)
        l.addWidget(lc)
        l.addStretch()
        return w

    def _fill_dns(self, key=None, servers=None, enc=None):
        key = key or dns.current_key()
        p = dns.BY_KEY.get(key, dns.BY_KEY["auto"])
        for k, (rb, f) in self.dns_radios.items():
            rb.setChecked(k == key)
            f.setStyleSheet(f"#Card2{{border:2px solid {T['accent']};}}" if k == key else "")
        self.dns_title.setText(tr('Používáte: {name}').format(name=p['name']))
        sub = p["desc"]
        if servers:
            sub += f"<br>Servery: {', '.join(servers[:4])}"
        if enc is not None:
            sub += "<br>" + (tr('🔒 Šifrované spojení (DNS-over-TLS)') if enc else tr('Spojení s DNS serverem není šifrované'))
        self.dns_sub.setText(sub)

    def _dns_apply(self):
        key = next((k for k, (rb, f) in self.dns_radios.items() if rb.isChecked()), "auto")
        p = dns.BY_KEY[key]
        dlg = HelperDialog(self, tr('Nastavení DNS'), dns.helper_args(key), success_text=f"DNS: {p['name']}",
                           fail_text=tr('DNS se nepodařilo nastavit'))
        dlg.exec()
        if dlg.ok:
            database.log("system", "success", tr('DNS nastaveno: {name}').format(name=p['name']))
        self.reload(quiet=True)
        QTimer.singleShot(1500, self._dns_test)
        self.core.refresh_security()

    def _dns_test(self):
        self.dns_test_lbl.setText(tr('Testuji…'))
        self.dns_test_lbl.setStyleSheet("")

        def done(r):
            parts = [tr('✅ Internet funguje') if r["works"] else tr('❌ Překlad jmen nefunguje')]
            if r["ads_blocked"] is not None:
                parts.append(tr('reklamy se blokují') if r["ads_blocked"] else tr('reklamy se neblokují'))
            self.dns_test_lbl.setText(" · ".join(parts))
            self.dns_test_lbl.setStyleSheet(f"color:{T['ok'] if r['works'] else T['danger']}; font-weight:600;")
        run_async(dns.test, on_done=done)

    # ---------------------------------------------------------------- načtení stavu
    def reload(self, quiet=False):
        def work():
            snap = firewall.snapshot()
            used = firewall.detect_used()
            lis = firewall.listening()
            return snap, used, lis, dns.current_key(), dns.current_servers(), dns.encrypted()
        run_async(work, on_done=self._loaded)

    def _loaded(self, res):
        snap, used, lis, dkey, dsrv, denc = res
        self.snap, self._used, self._listen = snap, used, lis
        run_, inst = snap["running"], snap["installed"]
        col = T["ok"] if run_ else T["danger"]
        self.fw_ic.setPixmap(pixmap("firewall", col, 34))
        c = qc(col)
        self.fw_ic.setStyleSheet(f"background:rgba({c.red()},{c.green()},{c.blue()},40);border-radius:16px;")
        setup = self.core.c.get("fw_setup_done")
        if run_:
            self.fw_title.setText(tr('Firewall je zapnutý'))
            b = snap.get("blocked24")
            self.fw_sub.setText(tr('Počítač je chráněný před nevyžádanými spojeními.') +
                                (tr(' Za posledních 24 hodin zablokováno {v0} o připojení.').format(v0=plural(b, 'pokus', 'pokusy', 'pokusů'))
                                 if b else ""))
        else:
            self.fw_title.setText(tr('Firewall je vypnutý') if inst else tr('Firewall není nainstalovaný'))
            self.fw_sub.setText(tr('Kdokoli ve stejné síti se může pokusit připojit k programům ve vašem počítači.')
                                + (tr(' Používáte ufw – Strážce ho nahradí firewalld.') if snap.get("ufw_active") else ""))
        self.fw_btn.setVisible(not (run_ and setup))
        self.fw_btn.setText(tr('Nastavit firewall') if run_ else tr('Zapnout a nastavit firewall'))
        self.fw_toggle.setVisible(bool(setup) or run_)
        self.fw_toggle.setCheckedSilently(run_)
        self.net_combo.blockSignals(True)
        self.net_combo.clear()
        for cn in snap["connections"]:
            wifi = "wireless" in cn["type"] or cn["type"] == "wifi"
            self.net_combo.addItem(icon("wifi" if wifi else "ethernet", T["muted"], 16), f"{cn['name']} ({cn['device']})")
        self.net_combo.setVisible(len(snap["connections"]) > 1)
        self.net_combo.blockSignals(False)
        self._show_profiles()
        shelter = False
        self.shelter.setEnabled(run_)
        # aktuální zóna rozhraní = drop?
        try:
            rc, out, _ = firewall._fc(["--get-active-zones"], 5)
            shelter = out.splitlines()[0].strip() == firewall.SHELTER_ZONE if out.strip() else False
        except Exception:
            pass
        self.shelter.setCheckedSilently(shelter)
        cur = firewall.connection_profile(self._active_conn(), snap.get("default_zone")) if self._active_conn() else None
        if cur in firewall.PROFILES and self.app_prof.currentData() != cur and not getattr(self, "_prof_set", False):
            self._prof_set = True
            self.app_prof.setCurrentIndex(self.app_prof.findData(cur))
        self._fill_apps()
        self._fill_dns(dkey, dsrv, denc)

    def on_show(self):
        self.reload()


# =================================================================== SOUKROMÍ

class DeviceCard(Card):
    def __init__(self, dev):
        super().__init__(pad=22)
        self.dev = dev
        top = QHBoxLayout()
        self.ic = QLabel()
        self.ic.setFixedSize(58, 58)
        self.ic.setAlignment(Qt.AlignmentFlag.AlignCenter)
        top.addWidget(self.ic)
        top.addSpacing(6)
        col = QVBoxLayout()
        col.addWidget(label(tr('Webkamera') if dev == "camera" else tr('Mikrofon'), "H2"))
        self.state = label("", "Muted", wrap=True)
        col.addWidget(self.state)
        top.addLayout(col, 1)
        self.lay.addLayout(top)
        self.users = label("", None, wrap=True)
        self.lay.addWidget(self.users)
        self.button = QPushButton()
        self.button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.lay.addWidget(self.button, 0, Qt.AlignmentFlag.AlignLeft)

    def show_state(self, in_use, users, off):
        col = T["danger"] if in_use else (T["muted"] if off else T["ok"])
        self.ic.setPixmap(pixmap("camera" if self.dev == "camera" else "mic", col, 30))
        c = qc(col)
        self.ic.setStyleSheet(f"background:rgba({c.red()},{c.green()},{c.blue()},40);border-radius:16px;")
        if off:
            self.state.setText(tr('Vypnutá – žádná aplikace ji nemůže použít.') if self.dev == "camera"
                               else tr('Ztlumený – aplikace nic neuslyší.'))
        elif in_use:
            self.state.setText(tr('Právě se používá'))
        else:
            self.state.setText(tr('Nepoužívá se'))
        self.users.setText(("● " + ", ".join(users)) if in_use else "")
        self.users.setStyleSheet(f"color:{T['danger']}; font-weight:700;")


class PrivacyPage(Page):
    title = tr('Soukromí')
    subtitle = tr('Uvidíte, která aplikace zapnula kameru nebo mikrofon, a jedním klikem je můžete vypnout.')

    def __init__(self, core, win):
        super().__init__(core, win)
        row = QHBoxLayout()
        row.setSpacing(14)
        self.cam = DeviceCard("camera")
        self.mic = DeviceCard("mic")
        self.cam.button.clicked.connect(self._cam_btn)
        self.mic.button.clicked.connect(self._mic_btn)
        row.addWidget(self.cam, 1)
        row.addWidget(self.mic, 1)
        self.lay.addLayout(row)
        c = Card()
        self.guard = Toggle(core.c.get("privacy_guard"))
        self.guard.toggled.connect(self._guard)
        c.lay.addWidget(SettingRow(tr('Upozornit, když aplikace zapne kameru nebo mikrofon'),
                                   tr('Strážce hlídá přístup ke kameře a mikrofonu a ohlásí každou aplikaci, která je začne používat. Spotřeba je zanedbatelná.'), self.guard, "eye"))
        c.lay.addWidget(hline())
        c.lay.addWidget(label(tr('Důvěryhodné aplikace (bez upozornění)'), "H3"))
        self.trusted = QListWidget()
        self.trusted.setMaximumHeight(110)
        c.lay.addWidget(self.trusted)
        r = QHBoxLayout()
        r.addWidget(btn(tr('Odebrat'), "minus", None, self._untrust))
        r.addStretch()
        c.lay.addLayout(r)
        self.lay.addWidget(c)
        h = Card()
        h.lay.addWidget(label(tr('Historie přístupů'), "H2"))
        self.hist = table([tr('Čas'), tr('Zařízení'), tr('Aplikace')], 2)
        self.hist.setMinimumHeight(200)
        h.lay.addWidget(self.hist)
        r2 = QHBoxLayout()
        r2.addWidget(btn(tr('Označit jako důvěryhodnou'), "check", None, self._trust_selected))
        r2.addStretch()
        h.lay.addLayout(r2)
        self.lay.addWidget(h)
        self.lay.addStretch()
        self.snap = None
        self._connect_monitor()

    def _connect_monitor(self):
        m = self.core.privacy_mon
        if m and not getattr(m, "_page_connected", False):
            m.changed.connect(self._update)
            m._page_connected = True
            if m.snap:
                self._update(m.snap)

    def _update(self, snap):
        self.snap = snap
        cam_users = [u["name"] for u in snap["camera"]]
        mic_users = [u["name"] for u in snap["mic"]]
        self.cam.show_state(bool(cam_users), cam_users, snap["camera_blocked"])
        self.mic.show_state(bool(mic_users), mic_users, bool(snap["mic_muted"]))
        if not snap["camera_present"] and not snap["camera_blocked"]:
            self.cam.state.setText(tr('Kamera nebyla nalezena.'))
        self.cam.button.setVisible(snap["camera_present"] or snap["camera_blocked"])
        self.cam.button.setText(tr('Zapnout kameru') if snap["camera_blocked"] else tr('Vypnout kameru'))
        self.cam.button.setIcon(icon("check" if snap["camera_blocked"] else "lock", T["text"], 16))
        self.mic.button.setText(tr('Zapnout mikrofon') if snap["mic_muted"] else tr('Ztlumit mikrofon'))
        self.mic.button.setIcon(icon("check" if snap["mic_muted"] else "x", T["text"], 16))
        self.mic.button.setEnabled(snap["mic_muted"] is not None)

    def _cam_btn(self):
        blocked = bool(self.snap and self.snap["camera_blocked"])
        if not blocked and not confirm(self, tr('Vypnout webkameru?'), tr('Kamera se vypne pro všechny aplikace, dokud ji tady znovu nezapnete (i po restartu).'), tr('Vypnout')):
            return
        ok, msg = system.run_helper(["cam-unblock" if blocked else "cam-block"])
        self.toast(msg.strip().splitlines()[-1].lstrip("> ") if ok and msg.strip() else (tr('Hotovo.') if ok else msg[-150:]),
                   "ok" if ok else "danger")
        database.log("privacy", "info", tr('Webkamera zapnuta') if blocked else tr('Webkamera vypnuta'))
        if self.core.privacy_mon:
            self.core.privacy_mon.snap = None

    def _mic_btn(self):
        muted = bool(self.snap and self.snap["mic_muted"])
        if privacy.set_mic_muted(not muted):
            self.toast(tr('Mikrofon zapnut.') if muted else tr('Mikrofon ztlumen.'), "ok")
            if self.core.privacy_mon:
                self.core.privacy_mon.snap = None
        else:
            self.toast(tr('Mikrofon se nepodařilo přepnout.'), "danger")

    def _guard(self, on):
        self.core.c.set("privacy_guard", on)
        self.core.start_privacy()
        self._connect_monitor()
        self.core.refresh_security()

    def _fill(self):
        self.trusted.clear()
        for n in self.core.c.get("privacy_trusted") or []:
            self.trusted.addItem(QListWidgetItem(icon("check", T["ok"], 16), n))
        self.hist.setRowCount(0)
        for e in database.events("privacy", 200):
            if e["detail"] not in ("camera", "mic"):
                continue
            r = self.hist.rowCount()
            self.hist.insertRow(r)
            name = e["title"].rsplit(" zapnul", 1)[0]
            self.hist.setItem(r, 0, item(time.strftime(tr('%d. %m. %Y %H:%M:%S'), time.localtime(e["ts"]))))
            self.hist.setItem(r, 1, item(tr('Kamera') if e["detail"] == "camera" else tr('Mikrofon')))
            self.hist.setItem(r, 2, item(name, name))

    def _trust_selected(self):
        r = self.hist.currentRow()
        if r < 0:
            return
        name = self.hist.item(r, 2).data(Qt.ItemDataRole.UserRole)
        t = set(self.core.c.get("privacy_trusted") or [])
        t.add(name)
        self.core.c.set("privacy_trusted", sorted(t))
        self._fill()

    def _untrust(self):
        it = self.trusted.currentItem()
        if it:
            self.core.c.set("privacy_trusted", [n for n in self.core.c.get("privacy_trusted") if n != it.text()])
            self._fill()

    def on_show(self):
        self._connect_monitor()
        if not self.core.privacy_mon:
            run_async(privacy.snapshot, on_done=self._update)
        self._fill()


# =================================================================== ZABEZPEČENÍ

class CheckRow(QFrame):
    def __init__(self, it, on_fix):
        super().__init__()
        self.setObjectName("Card2")
        l = QHBoxLayout(self)
        l.setContentsMargins(14, 11, 14, 11)
        l.setSpacing(12)
        lvl = "ok" if it["ok"] else it["level"]
        col = {"ok": T["ok"], "warn": T["warn"], "danger": T["danger"], "info": T["info"]}[lvl]
        ic = QLabel()
        ic.setPixmap(pixmap("check" if it["ok"] else ("info" if lvl == "info" else "alert"), col, 22, 2.2))
        l.addWidget(ic)
        c = QVBoxLayout()
        c.setSpacing(2)
        c.addWidget(label(it["title"], "H3"))
        c.addWidget(label(it["detail"], "Muted", wrap=True))
        l.addLayout(c, 1)
        if it["max"]:
            pts = label(f"{it['points']}/{it['max']}", "Muted")
            l.addWidget(pts)
        if it.get("fix"):
            b = QPushButton(it.get("fix_label") or tr('Opravit'))
            b.setObjectName("Fix")
            b.setCursor(Qt.CursorShape.PointingHandCursor)
            b.clicked.connect(lambda: on_fix(it["fix"]))
            l.addWidget(b)


class SecurityPage(Page):
    title = tr('Zabezpečení')
    subtitle = tr('Celkový přehled zabezpečení počítače. U každé slabiny najdete tlačítko, které ji opraví.')

    def __init__(self, core, win):
        super().__init__(core, win)
        hero = QFrame()
        hero.setObjectName("Hero")
        self.hero = hero
        hl = QHBoxLayout(hero)
        hl.setContentsMargins(28, 22, 28, 22)
        hl.setSpacing(24)
        self.ring = RingProgress(150)
        self.ring.sub_text = "ze 100"
        hl.addWidget(self.ring)
        col = QVBoxLayout()
        col.addStretch()
        self.s_title = label(tr('Zjišťuji…'), "H1")
        self.s_sub = label("", "Muted", wrap=True)
        col.addWidget(self.s_title)
        col.addWidget(self.s_sub)
        col.addSpacing(8)
        r = QHBoxLayout()
        self.fixall = btn(tr('Opravit vše, co jde'), "wrench", "Primary", self._fix_all)
        r.addWidget(self.fixall)
        r.addWidget(btn(tr('Zkontrolovat znovu'), "update", None, self.core.refresh_security))
        r.addStretch()
        col.addLayout(r)
        col.addStretch()
        hl.addLayout(col, 1)
        self.lay.addWidget(hero)
        self.checks = QVBoxLayout()
        self.checks.setSpacing(8)
        self.lay.addLayout(self.checks)

        sp = Card()
        top = QHBoxLayout()
        ic = QLabel()
        ic.setPixmap(pixmap("spy", T["accent"], 26))
        top.addWidget(ic)
        tc = QVBoxLayout()
        tc.addWidget(label(tr('Kontrola spywaru a rootkitů'), "H2"))
        self.spy_sub = label(tr('Hledá programy, které se tajně spouštějí, odposlouchávají klávesnici, kradou hesla nebo se skrývají v systému.'), "Muted", wrap=True)
        tc.addWidget(self.spy_sub)
        top.addLayout(tc, 1)
        sp.lay.addLayout(top)
        br = QHBoxLayout()
        self.spy_btn = btn(tr('Rychlá kontrola'), "scan", "Primary", lambda: self.spy_scan(False))
        self.spy_deep_btn = btn(tr('Hloubková kontrola celého systému'), "lock", None, lambda: self.spy_scan(True))
        br.addWidget(self.spy_btn)
        br.addWidget(self.spy_deep_btn)
        br.addStretch()
        sp.lay.addLayout(br)
        self.spy_t = table([tr('Závažnost'), tr('Nález'), tr('Podrobnosti')], 2)
        self.spy_t.setMinimumHeight(170)
        self.spy_t.setWordWrap(True)
        self.spy_t.itemSelectionChanged.connect(self._spy_sel)
        sp.lay.addWidget(self.spy_t)
        ar = QGridLayout()
        ar.setHorizontalSpacing(8)
        ar.setVerticalSpacing(8)
        self.act_btns = {}
        for n, (key, txt, ic_) in enumerate( (("quarantine", tr('Do karantény'), "box"), ("kill", tr('Ukončit proces'), "stop"),
                              ("disable_unit", tr('Vypnout službu'), "power"), ("remove_cron", tr('Odebrat úlohu'), "trash"),
                              ("remove_line", tr('Odebrat řádek'), "trash"), ("open", tr('Otevřít'), "external"),
                              ("ignore", tr('Důvěřuji – nehlásit'), "check"))):
            b = btn(txt, ic_, None, lambda _=False, k=key: self._spy_act(k))
            b.setEnabled(False)
            self.act_btns[key] = b
            ar.addWidget(b, n // 4, n % 4)
        sp.lay.addLayout(ar)
        sp.lay.addWidget(hline())
        sp.lay.addWidget(label(tr('Co se v počítači spouští a co je nainstalováno'), "H3"))
        self.inv = QTreeWidget()
        self.inv.setHeaderLabels([tr('Položka'), tr('Podrobnosti')])
        self.inv.setMinimumHeight(180)
        self.inv.setColumnWidth(0, 330)
        sp.lay.addWidget(self.inv)
        self.lay.addWidget(sp)
        self.lay.addStretch()
        self.findings = []
        core.security_ready.connect(self._show)

    # ---------------------------------------------------------------- skóre
    def _show(self, res):
        sc = res["score"]
        self.ring.set_value(sc / 100)
        self.ring.center_text = str(sc)
        lvl = "ok" if sc >= 85 else "warn" if sc >= 60 else "danger"
        self.s_title.setText({"ok": tr('Výborné zabezpečení'), "warn": tr('Dobré, ale jde to lépe'),
                              "danger": tr('Slabé zabezpečení')}[lvl])
        fixable = [i for i in res["items"] if i.get("fix") and not i["ok"]]
        self.s_sub.setText(tr('Všechno důležité je v pořádku.') if not fixable else
                           tr('{v0} můžete zlepšit.').format(v0=plural(len(fixable), 'věc', 'věci', 'věcí')))
        self.fixall.setVisible(bool([i for i in fixable if i["fix"] in AUTO_FIX]))
        c = qc(T[lvl])
        self.hero.setStyleSheet(f"#Hero{{background:qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 rgba({c.red()},{c.green()},"
                                f"{c.blue()},40), stop:0.6 {T['surface']}, stop:1 {T['surface']});border:1px solid "
                                f"rgba({c.red()},{c.green()},{c.blue()},90);}}")
        while self.checks.count():
            w = self.checks.takeAt(0).widget()
            if w:
                w.deleteLater()
        for it in sorted(res["items"], key=lambda i: (i["ok"], {"danger": 0, "warn": 1, "info": 2, "ok": 3}[i["level"]])):
            self.checks.addWidget(CheckRow(it, self.win.fix_security))
        self._spy_summary()

    def _fix_all(self):
        items = [i for i in (self.core.security or {}).get("items", []) if i.get("fix") in AUTO_FIX and not i["ok"]]
        for it in items:
            self.win.fix_security(it["fix"], batch=True)
        self.core.refresh_security()

    # ---------------------------------------------------------------- spyware
    def _spy_summary(self):
        last = self.core.c.get("spy_last")
        if last:
            self.spy_sub.setText(tr('Poslední kontrola: {v0} · ').format(v0=time.strftime(tr('%d. %m. %Y %H:%M'), time.localtime(last['ts'])))
                                 + (tr('bez nálezů') if not last.get("count") else
                                    plural(last["count"], "nález", "nálezy", "nálezů")))

    def spy_scan(self, deep=False):
        self.spy_btn.setEnabled(False)
        self.spy_deep_btn.setEnabled(False)
        self.spy_sub.setText(tr('Kontroluji…'))

        def work():
            f, inv = spyware.user_checks()
            extra = []
            if deep:
                ok, out = system.run_helper(["spy-deep"], timeout=600)
                if ok:
                    import json
                    try:
                        d = json.loads(out[out.index("{"):])
                        f += d["findings"]
                        inv += d["inventory"]
                    except (ValueError, KeyError):
                        extra.append(tr('Hloubkovou kontrolu se nepodařilo vyhodnotit.'))
                else:
                    extra.append(tr('Hloubková kontrola: ') + (out.strip().splitlines() or [tr('zrušeno')])[-1])
                ok2, out2 = system.run_helper(["rkhunter-check"], timeout=900)
                if ok2 and tr('rkhunter není') not in out2:
                    f += spyware.parse_rkhunter(out2)
            seen, uniq = set(), []
            for x in f:
                if x["id"] not in seen:
                    seen.add(x["id"])
                    uniq.append(x)
            return uniq, inv, extra
        run_async(work, on_done=self._spy_done)

    def _spy_done(self, res):
        f, inv, extra = res
        ign = set(self.core.c.get("spy_ignored") or [])
        self.findings = [x for x in f if x["id"] not in ign]
        high = sum(1 for x in self.findings if x["level"] == "high")
        self.core.c.set("spy_last", {"ts": time.time(), "count": len(self.findings), "high": high})
        database.log("scan", "danger" if high else "success",
                     tr('Kontrola spywaru: ') + (plural(len(self.findings), "nález", "nálezy", "nálezů") if self.findings else tr('bez nálezů')),
                     "\n".join(f"{x['title']}: {x['desc']}" for x in self.findings[:30]))
        self.spy_btn.setEnabled(True)
        self.spy_deep_btn.setEnabled(True)
        self._fill_findings()
        self.inv.clear()
        cats = {}
        for i in inv:
            parent = cats.get(i["category"])
            if parent is None:
                parent = QTreeWidgetItem([i["category"], ""])
                parent.setIcon(0, icon("folder", T["muted"], 16))
                self.inv.addTopLevelItem(parent)
                cats[i["category"]] = parent
            ch = QTreeWidgetItem([i["name"], i.get("detail") or ""])
            ch.setToolTip(1, i.get("detail") or "")
            parent.addChild(ch)
        for p in cats.values():
            p.setText(0, f"{p.text(0)} ({p.childCount()})")
        self._spy_summary()
        if extra:
            self.toast(" ".join(extra), "warn")
        if high:
            system.notify(tr('Strážce: podezřelé nálezy'), plural(high, "nález", "nálezy", "nálezů") + tr(' vysoké závažnosti.'),
                          "critical", "security-low")
        self.core.refresh_security()

    def _fill_findings(self):
        self.spy_t.setRowCount(0)
        order = {"high": 0, "medium": 1, "info": 2}
        for x in sorted(self.findings, key=lambda x: order.get(x["level"], 3)):
            r = self.spy_t.rowCount()
            self.spy_t.insertRow(r)
            lt, lc = LEVEL.get(x["level"], ("?", "info"))
            self.spy_t.setItem(r, 0, item(lt, x, color=lc))
            self.spy_t.setItem(r, 1, item(x["title"]))
            self.spy_t.setItem(r, 2, item(x["desc"], tip=x["desc"]))
        if not self.findings:
            self.spy_t.insertRow(0)
            self.spy_t.setItem(0, 0, item("✓", color="ok"))
            self.spy_t.setItem(0, 1, item(tr('Nic podezřelého nebylo nalezeno')))
            self.spy_t.setItem(0, 2, item(""))
        self.spy_t.resizeRowsToContents()

    def _cur(self):
        r = self.spy_t.currentRow()
        if r < 0 or not self.findings:
            return None
        return self.spy_t.item(r, 0).data(Qt.ItemDataRole.UserRole)

    def _spy_sel(self):
        x = self._cur()
        for k, b in self.act_btns.items():
            b.setEnabled(bool(x) and k in x.get("actions", []))

    def _spy_act(self, act):
        x = self._cur()
        if not x:
            return
        ok, msg = True, ""
        if act == "ignore":
            ign = set(self.core.c.get("spy_ignored") or [])
            ign.add(x["id"])
            self.core.c.set("spy_ignored", sorted(ign))
        elif act == "open":
            if x.get("path"):
                system.open_path(x["path"]) if os.path.isfile(x["path"]) else system.show_in_folder(x["path"])
            return
        elif act == "kill":
            if not confirm(self, tr('Ukončit proces?'), f"{x['title']}<br>PID {x['pid']}", tr('Ukončit'), True):
                return
            try:
                os.kill(x["pid"], 9)
            except PermissionError:
                ok, msg = system.run_helper(["kill-pid", str(x["pid"])])
            except ProcessLookupError:
                pass
        elif act == "quarantine":
            if not x.get("path") or not os.path.isfile(x["path"]):
                self.toast(tr('Soubor už neexistuje.'), "warn")
                return
            ok, msg = quarantine.quarantine(x["path"], "Strazce.Spyware." + x["category"].replace(" ", "_"), "antispyware")
            self.core.quarantine_changed.emit()
        elif act == "disable_unit":
            from ..clamav import run as _run
            rc, out, err = _run(["systemctl", "--user", "disable", "--now", x.get("unit", "")], 15)
            ok, msg = rc == 0, err
        elif act == "remove_cron":
            ok, msg = _remove_cron_line(x.get("line", ""))
        elif act == "remove_line":
            ok, msg = _remove_line(x.get("path"), x.get("line"))
        if ok:
            database.log("system", "info", f"Antispyware: {act}", f"{x['title']}\n{x['desc']}")
            self.findings = [f for f in self.findings if f["id"] != x["id"]]
            self._fill_findings()
            self.toast(tr('Hotovo.'), "ok")
        else:
            self.toast(tr('Nepodařilo se: ') + str(msg)[-150:], "danger")

    def on_show(self):
        if self.core.security:
            self._show(self.core.security)
        else:
            self.core.refresh_security()
        self._spy_summary()


AUTO_FIX = {"fw_setup", "sec_updates", "auto_updates", "ssh_disable", "screen_lock", "privacy_on", "spy_scan"}


def _remove_cron_line(line):
    try:
        cur = subprocess.run(["crontab", "-l"], capture_output=True, text=True, timeout=5).stdout
        new = "\n".join(l for l in cur.splitlines() if l.strip() != line.strip()) + "\n"
        r = subprocess.run(["crontab", "-"], input=new, capture_output=True, text=True, timeout=5)
        return r.returncode == 0, r.stderr
    except (OSError, subprocess.TimeoutExpired) as e:
        return False, str(e)


def _remove_line(path, line):
    if not path or not line:
        return False, tr('Chybí údaje')
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            content = f.read()
        backup = path + ".strazce-zaloha"
        with open(backup, "w", encoding="utf-8") as f:
            f.write(content)
        lines = [l for l in content.split("\n") if l != line]
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))
        return True, tr('Záloha: {backup}').format(backup=backup)
    except PermissionError:
        return False, tr('Soubor patří správci – upravte ho ručně.')
    except OSError as e:
        return False, str(e)


# =================================================================== DOTAZ NA NOVOU SÍŤ

class NetworkDialog(QDialog):
    """Jako ve Windows: „Jakou síť jste právě připojili?“"""

    def __init__(self, parent, conn):
        super().__init__(parent)
        self.choice = None
        self.setWindowTitle(tr('Nová síť'))
        self.setMinimumWidth(820)
        l = QVBoxLayout(self)
        l.setContentsMargins(26, 24, 26, 20)
        l.setSpacing(14)
        top = QHBoxLayout()
        ic = QLabel()
        wifi = "wireless" in conn["type"] or conn["type"] == "wifi"
        ic.setPixmap(pixmap("wifi" if wifi else "ethernet", T["accent"], 34))
        top.addWidget(ic)
        col = QVBoxLayout()
        col.addWidget(label(tr('Připojili jste se k síti „{name}“').format(name=conn['name']), "H2"))
        col.addWidget(label(tr('Jde o síť, které důvěřujete? Podle toho Strážce nastaví firewall.'), "Muted", wrap=True))
        top.addLayout(col, 1)
        l.addLayout(top)
        if conn.get("wifi_security") == "":
            w = label(tr('⚠ Tato Wi-Fi není zabezpečená heslem. Doporučujeme Veřejnou síť.'), None, wrap=True)
            w.setStyleSheet(f"color:{T['warn']}; font-weight:600;")
            l.addWidget(w)
        row = QHBoxLayout()
        row.setSpacing(12)
        for k in ("home", "work", "public"):
            pc = ProfileCard(k, self._pick)
            pc.setMinimumHeight(150)
            pc.setMaximumHeight(220)
            row.addWidget(pc, 1)
        l.addLayout(row)
        b = QHBoxLayout()
        b.addStretch()
        later = QPushButton(tr('Rozhodnu se později'))
        later.setObjectName("Ghost")
        later.clicked.connect(self.reject)
        b.addWidget(later)
        l.addLayout(b)

    def _pick(self, key):
        self.choice = key
        self.accept()
