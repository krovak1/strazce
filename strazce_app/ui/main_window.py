"""Hlavní okno, systémová lišta, integrace (USB, jediná instance, příkazy z Dolphinu)."""
import os
import sys
import time

from PyQt6.QtCore import Qt, QTimer, QSize, QProcess, QByteArray, QRectF
from PyQt6.QtGui import QIcon, QPixmap, QPainter, QAction
from PyQt6.QtSvg import QSvgRenderer
from PyQt6.QtWidgets import (QMainWindow, QWidget, QHBoxLayout, QVBoxLayout, QStackedWidget, QLabel,
                             QSystemTrayIcon, QMenu, QApplication, QPushButton, QMessageBox)

from ..config import APP_NAME, VERSION
from .. import clamav, database, quarantine, signatures, system, updater
from .theme import T, icon, pixmap, stylesheet, set_theme as apply_theme
from .widgets import NavButton, ShieldWidget, Toast, label
from .pages import (OverviewPage, ScanPage, UpdatePage, ProtectionPage, QuarantinePage, ToolsPage,
                    LogsPage, SettingsPage)
from .pages_sec import FirewallPage, PrivacyPage, SecurityPage, NetworkDialog, AUTO_FIX
from .. import firewall as fwmod, security as secmod
from .dialogs import HelperDialog, confirm, info
from .core import Core, run_async
from ..i18n import tr


def shield_icon(color, size=64, mark="check"):
    marks = {"check": '<path d="M21 33l7 7 15-16" stroke="white" stroke-width="5.5" fill="none" stroke-linecap="round" stroke-linejoin="round"/>',
             "x": '<path d="M24 25l16 16M40 25L24 41" stroke="white" stroke-width="5.5" stroke-linecap="round"/>',
             "warn": '<path d="M32 21v14" stroke="white" stroke-width="5.5" stroke-linecap="round"/><circle cx="32" cy="44" r="3.2" fill="white"/>',
             "pause": '<path d="M26 24v18M38 24v18" stroke="white" stroke-width="5.5" stroke-linecap="round"/>'}
    svg = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1">'
           f'<stop offset="0" stop-color="{color}" stop-opacity="1"/><stop offset="1" stop-color="{color}" stop-opacity=".72"/></linearGradient></defs>'
           f'<path d="M32 4 9 12v17c0 15 10 26 23 31 13-5 23-16 23-31V12z" fill="url(#g)" stroke="white" stroke-opacity=".35" stroke-width="1.5"/>'
           f'{marks[mark]}</svg>')
    r = QSvgRenderer(QByteArray(svg.encode()))
    pm = QPixmap(size, size)
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    r.render(p, QRectF(0, 0, size, size))
    p.end()
    return QIcon(pm)


PAGES = [
    ("overview", tr('Přehled'), "home", OverviewPage),
    ("scan", tr('Kontrola počítače'), "scan", ScanPage),
    ("protection", tr('Ochrana'), "shield", ProtectionPage),
    ("firewall", tr('Firewall a síť'), "firewall", FirewallPage),
    ("privacy", tr('Soukromí'), "eye", PrivacyPage),
    ("security", tr('Zabezpečení'), "score", SecurityPage),
    ("update", tr('Aktualizace'), "update", UpdatePage),
    ("quarantine", tr('Karanténa'), "box", QuarantinePage),
    ("tools", tr('Nástroje'), "tools", ToolsPage),
    ("logs", tr('Protokoly'), "log", LogsPage),
    ("settings", tr('Nastavení'), "settings", SettingsPage),
]


class MainWindow(QMainWindow):
    def __init__(self, core: Core, start_hidden=False):
        super().__init__()
        self.core = core
        self.quitting = False
        self.setWindowTitle(f"{APP_NAME} – antivirus")
        self.setWindowIcon(shield_icon(T["accent"], 128))
        self.resize(1240, 820)
        self.setMinimumSize(1000, 660)
        self._build()
        self._tray()
        core.status_ready.connect(self._status)
        core.status_ready.connect(self._maybe_setup)
        self._setup_checked = False
        core.toast.connect(self.show_toast)
        core.realtime_threat.connect(self._rt_threat)
        core.navigate.connect(self.go)
        self.usb_known = set(system.removable_mounts())
        self.usb_timer = QTimer(self)
        self.usb_timer.timeout.connect(self._usb_poll)
        self.usb_timer.start(3000)
        core.start_realtime()
        core.start_privacy()
        core.refresh()
        QTimer.singleShot(2500, core.refresh_security)
        self.net_timer = QTimer(self)
        self.net_timer.timeout.connect(self._net_poll)
        self.net_timer.start(8000)
        self._net_dialog_open = False
        QTimer.singleShot(4000, self._startup_checks)
        if not start_hidden:
            self.show()

    # ------------------------------------------------------------ stavba UI
    def _build(self):
        root = QWidget()
        root.setObjectName("Root")
        h = QHBoxLayout(root)
        h.setContentsMargins(0, 0, 0, 0)
        h.setSpacing(0)
        side = QWidget()
        side.setObjectName("Sidebar")
        side.setFixedWidth(250)
        sl = QVBoxLayout(side)
        sl.setContentsMargins(14, 20, 14, 16)
        sl.setSpacing(2)
        brand = QHBoxLayout()
        self.mini_shield = ShieldWidget(46)
        brand.addWidget(self.mini_shield)
        bc = QVBoxLayout()
        bc.setSpacing(0)
        bc.addWidget(label(APP_NAME, "Brand"))
        bc.addWidget(label(tr('Internet Security pro Linux'), "BrandSub"))
        brand.addLayout(bc, 1)
        sl.addLayout(brand)
        sl.addSpacing(18)
        self.nav = {}
        self.stack = QStackedWidget()
        self.pages = {}
        for key, title, ic, cls in PAGES:
            b = NavButton(title, ic)
            b.clicked.connect(lambda _=False, k=key: self.go(k))
            sl.addWidget(b)
            self.nav[key] = b
            page = cls(self.core, self)
            self.pages[key] = page
            self.stack.addWidget(page)
            if key == "overview":
                self.overview = page
            if key == "tools":
                self.tools = page
        sl.addStretch()
        self.side_status = label("", "BrandSub", wrap=True)
        sl.addWidget(self.side_status)
        sl.addWidget(label(tr('Verze {VERSION} · jádro ClamAV').format(VERSION=VERSION), "BrandSub"))
        h.addWidget(side)
        h.addWidget(self.stack, 1)
        self.setCentralWidget(root)
        self.go("overview")

    def go(self, key):
        if key not in self.pages:
            return
        for k, b in self.nav.items():
            b.setChecked(k == key)
        self.stack.setCurrentWidget(self.pages[key])
        self.pages[key].on_show()
        if self.core.status:
            self.pages[key].on_status(self.core.status)

    def set_badge(self, key, n):
        if key in getattr(self, "nav", {}):
            self.nav[key].set_badge(n)

    def show_toast(self, text, kind="info"):
        Toast(self.centralWidget(), text, kind)

    # ------------------------------------------------------------ tray
    def _tray(self):
        self.tray = QSystemTrayIcon(shield_icon(T["ok"]), self)
        self.tray.setToolTip(APP_NAME)
        m = QMenu()
        m.addAction(icon("home"), tr('Otevřít Strážce'), self.bring_up)
        m.addSeparator()
        m.addAction(icon("bolt"), tr('Chytrá kontrola'), lambda: self.quick_scan("smart"))
        m.addAction(icon("update"), tr('Aktualizovat databázi'), self.update_db)
        pm = m.addMenu(icon("pause"), tr('Pozastavit ochranu'))
        pm.addAction("Na 10 minut", lambda: self.core.pause_protection(10))
        pm.addAction("Na 1 hodinu", lambda: self.core.pause_protection(60))
        pm.addAction(tr('Do restartu'), lambda: self.core.pause_protection(0))
        m.addAction(icon("play"), tr('Obnovit ochranu'), self.core.resume_protection)
        m.addSeparator()
        m.addAction(icon("power"), tr('Ukončit'), self.quit_app)
        self.tray_menu = m
        self.tray.setContextMenu(m)
        self.tray.activated.connect(lambda r: self.bring_up() if r in (
            QSystemTrayIcon.ActivationReason.Trigger, QSystemTrayIcon.ActivationReason.DoubleClick) else None)
        if QSystemTrayIcon.isSystemTrayAvailable():
            self.tray.show()

    def tray_progress(self, frac):
        if frac is None:
            self.tray.setToolTip(APP_NAME)
        else:
            self.tray.setToolTip(f"{APP_NAME} – kontrola {int(frac * 100)} %")

    def bring_up(self):
        self.show()
        self.setWindowState(self.windowState() & ~Qt.WindowState.WindowMinimized)
        self.raise_()
        self.activateWindow()

    def closeEvent(self, e):
        if not self.quitting and self.core.c.get("start_minimized_tray") and QSystemTrayIcon.isSystemTrayAvailable():
            e.ignore()
            self.hide()
            if not getattr(self, "_hint_shown", False):
                self._hint_shown = True
                self.tray.showMessage(APP_NAME, tr('Strážce dál chrání počítač na pozadí.'), shield_icon(T["ok"]), 3000)
        else:
            self.quit_app()

    def quit_app(self):
        if self.core.scanning() and not confirm(self, tr('Ukončit Strážce?'), tr('Probíhá kontrola – bude zastavena.'), tr('Ukončit')):
            return
        self.quitting = True
        if self.core.scan_thread and self.core.scan_thread.job:
            self.core.scan_thread.job.cancel()
            self.core.scan_thread.wait(3000)
        self.core.guard.stop()
        if self.core.privacy_mon:
            self.core.privacy_mon.stop()
        self.tray.hide()
        QApplication.quit()

    # ------------------------------------------------------------ stav
    def _status(self, st):
        state, title, sub, problems = self.core.overall(st)
        self.mini_shield.set_state(state if state != "busy" else "ok")
        mark = {"ok": "check", "warn": "warn", "danger": "x"}.get(state, "check")
        col = {"ok": T["ok"], "warn": T["warn"], "danger": T["danger"]}.get(state, T["accent"])
        if self.core.paused_until:
            mark, col = "pause", T["warn"]
        self.tray.setIcon(shield_icon(col, 64, mark))
        self.tray.setToolTip(f"{APP_NAME} – {title}")
        daily = next((i for i in st["db"]["items"] if i["name"] == "daily"), None)
        self.side_status.setText(tr('Databáze: {v0}\nAktualizováno: {v1}').format(v0=(tr('verze ') + str(daily['version'])) if daily else '—', v1=time.strftime(tr('%d. %m. %H:%M'), time.localtime(st['db']['newest_ts'])) if st['db']['newest_ts'] else tr('nikdy')))
        self.set_badge("quarantine", st["quarantine"])
        self.set_badge("overview", len([p for p in problems if p[0] == "danger"]))
        cur = self.stack.currentWidget()
        for p in self.pages.values():
            if p is cur or p is self.overview:
                p.on_status(st)

    # ------------------------------------------------------------ akce
    def quick_scan(self, kind, use_root=False, targets=None):
        if not clamav.which("clamscan"):
            self.fix("install")
            return
        self.core.start_scan(kind, targets, use_root)

    def update_db(self):
        dlg = HelperDialog(self, tr('Aktualizace virové databáze'), ["update"], updater.parse_freshclam_line,
                           tr('Databáze je aktuální'), tr('Aktualizace se nezdařila'))
        dlg.exec()
        database.log("update", "success" if dlg.ok else "warning",
                     tr('Virová databáze aktualizována') if dlg.ok else tr('Aktualizace databáze selhala'))
        self.core.refresh()

    def _clear_caches(self):
        clamav.engine_version.cache_clear()
        clamav.supported_options.cache_clear()
        clamav.unit_files.cache_clear()

    def fix(self, key):
        c = self.core.c
        if key == "install":
            from .setup_wizard import SetupWizard
            SetupWizard(self, self.core, True).exec()
            self._clear_caches()
        elif key == "update":
            self.update_db()
        elif key == "clamd":
            dlg = HelperDialog(self, tr('Nastavení služby clamd'), ["setup-clamd"], updater.parse_freshclam_line,
                               tr('Služba clamd běží'), tr('Nastavení clamd se nezdařilo'))
            dlg.exec()
            self._clear_caches()
            self.core.start_realtime()
        elif key == "freshclam":
            ok, msg = system.run_helper(["freshclam-enable"])
            self.show_toast(tr('Automatické aktualizace zapnuty.') if ok else tr('Nepodařilo se: ') + msg[-150:],
                            "ok" if ok else "danger")
        elif key == "realtime":
            c.set("realtime_enabled", True)
            self.core.paused_until = None
            self.core.start_realtime()
        elif key == "apply":
            self.core.apply_clamd_config(quiet=False)
        elif key == "fw_setup":
            self.go("firewall")
            self.pages["firewall"].tabs.setCurrentIndex(0)
            QTimer.singleShot(400, self.pages["firewall"].setup_firewall)
        elif key == "fw_profile":
            self.go("firewall")
            self.pages["firewall"].tabs.setCurrentIndex(0)
        elif key == "resume":
            self.core.resume_protection()
        elif key == "fullscan":
            self.quick_scan("full")
        elif key == "threats":
            self.go("scan")
            self.pages["scan"].stack.setCurrentIndex(2)
        self.core.refresh()

    def fix_all(self, problems):
        keys = {p[4] for p in problems}
        if keys & {"install", "clamd", "update", "freshclam"}:
            # vše systémové najednou, jedním ověřením
            from .setup_wizard import SetupWizard
            SetupWizard(self, self.core, True).exec()
            self._clear_caches()
            if "resume" in keys:
                self.core.resume_protection()
            self.core.refresh()
            return
        order = ["install", "clamd", "update", "freshclam", "realtime", "resume"]
        keys = [p[4] for p in problems]
        for k in order:
            if k in keys:
                if k == "update" and "clamd" in keys:
                    continue  # setup-clamd stáhne databázi sám
                self.fix(k)

    def notify_scan_done(self, job):
        if self.isVisible() and self.isActiveWindow():
            return
        n = len({p for p, _ in job.threats})
        if n:
            system.notify(tr('Strážce: nalezeny hrozby'), tr('Nalezeno {n} hrozeb. Klikněte pro podrobnosti.').format(n=n), "critical", "security-low")
        elif self.core.c.get("notify") and job.status == "done":
            system.notify(tr('Strážce: kontrola dokončena'), tr('Bez hrozeb · {files_done} souborů.').format(files_done=job.files_done))

    def _rt_threat(self, path, sig, quarantined, msg):
        name = os.path.basename(path)
        desc = clamav.describe_signature(sig)
        if quarantined:
            title, body = tr('Hrozba zablokována'), tr('{name}\n{desc}\nSoubor byl přesunut do karantény.').format(name=name, desc=desc)
        else:
            title, body = tr('Nalezena hrozba'), f"{name}\n{desc}\n{msg}"
        system.notify(tr('Strážce: {title}').format(title=title), body, "critical", "security-low")
        self.show_toast(f"<b>{title}:</b> {name}<br>{desc}", "danger")
        self.pages["quarantine"].reload()
        if self.core.c.get("detection_action") == "ask" and not quarantined:
            self.core.pending_threats.append((path, sig))
        self.core.refresh()

    def offer_app_update(self, inf):
        txt = tr('K dispozici je {APP_NAME} {version} (máte {VERSION}).').format(APP_NAME=APP_NAME, version=inf['version'], VERSION=VERSION)
        if inf.get("notes"):
            txt += "<br><br><small>" + inf["notes"][:600].replace("\n", "<br>") + "</small>"
        if inf.get("asset_url"):
            if confirm(self, tr('Nová verze Strážce'), txt, tr('Stáhnout a nainstalovat')):
                self.show_toast(tr('Stahuji aktualizaci…'), "info")
                run_async(updater.download_and_install, inf,
                          on_done=lambda r: (info(self, tr('Aktualizace nainstalována') if r[0] else tr('Aktualizace selhala'),
                                                  tr('Restartujte Strážce.') if r[0] else r[1][-400:],
                                                  "ok" if r[0] else "danger")))
        else:
            if confirm(self, tr('Nová verze Strážce'), txt, tr('Otevřít stránku vydání')):
                system.open_path(inf["url"])

    def set_theme(self, name):
        self.core.c.set("theme", name)
        if confirm(self, tr('Změna vzhledu'), tr('Vzhled se použije po restartu Strážce. Restartovat nyní?'), tr('Restartovat')):
            self.restart_app()

    def set_language(self, code):
        self.core.c.set("language", code)
        if confirm(self, "Jazyk / Language",
                   "Jazyk se změní po restartu Strážce. Restartovat nyní?<br><br>"
                   "The language will change after Strážce restarts. Restart now?",
                   "Restartovat / Restart"):
            self.restart_app()

    def restart_app(self):
        self.quitting = True
        self.core.guard.stop()
        args = [a for a in sys.argv[1:] if a != "--tray"]
        QProcess.startDetached(sys.executable, [os.path.abspath(sys.argv[0])] + args)
        QApplication.quit()

    # ------------------------------------------------------------ USB
    def _usb_poll(self):
        now = set(system.removable_mounts())
        new = now - self.usb_known
        self.usb_known = now
        mode = self.core.c.get("usb_autoscan")
        if not new or mode == "off":
            return
        for mp in sorted(new):
            database.log("usb", "info", tr('Připojeno médium: {v0}').format(v0=os.path.basename(mp)), mp)
            if mode == "scan" and not self.core.scanning():
                system.notify("Strážce", tr('Kontroluji nové médium {v0}…').format(v0=os.path.basename(mp)))
                self.quick_scan("usb", targets=[mp])
            elif mode == "ask":
                self.bring_up()
                if confirm(self, tr('Připojeno nové médium'), tr('Zkontrolovat <b>{v0}</b> na viry?').format(v0=os.path.basename(mp)),
                           tr('Zkontrolovat')):
                    self.quick_scan("usb", targets=[mp])

    # ------------------------------------------------------------ zabezpečení
    def fix_security(self, key, batch=False):
        c = self.core.c
        if key == "overview":
            self.go("overview")
        elif key in ("fw_setup", "fw_profile"):
            self.fix(key)
        elif key == "dns":
            self.go("firewall")
            self.pages["firewall"].tabs.setCurrentIndex(2)
        elif key == "sec_updates":
            dlg = HelperDialog(self, tr('Bezpečnostní aktualizace'), ["sec-updates"], success_text=tr('Aktualizace nainstalovány'),
                               fail_text=tr('Aktualizace se nezdařily'))
            dlg.exec()
            database.log("update", "success" if dlg.ok else "warning", tr('Bezpečnostní aktualizace systému'))
        elif key == "auto_updates":
            dlg = HelperDialog(self, tr('Automatické aktualizace systému'), ["auto-updates"],
                               success_text=tr('Automatické aktualizace zapnuty'))
            dlg.exec()
        elif key == "ssh_disable":
            if batch or confirm(self, tr('Vypnout SSH server?'), tr('Pokud se k tomuto počítači nepřipojujete na dálku přes SSH, nic se nezmění. Jde kdykoli znovu zapnout.'), tr('Vypnout')):
                ok, msg = system.run_helper(["ssh-disable"])
                self.show_toast(tr('SSH server vypnut.') if ok else msg[-150:], "ok" if ok else "danger")
        elif key == "screen_lock":
            ok = secmod.enable_screen_lock()
            self.show_toast(tr('Automatické zamykání zapnuto.') if ok else tr('Nepodařilo se – nastavte ho v Nastavení systému.'),
                            "ok" if ok else "warn")
        elif key == "privacy_on":
            c.set("privacy_guard", True)
            self.core.start_privacy()
        elif key == "spy_scan":
            self.go("security")
            self.pages["security"].spy_scan(False)
        if not batch:
            QTimer.singleShot(500, self.core.refresh_security)

    def _net_poll(self):
        """Nová síť bez profilu → zeptat se (jen když je firewall nastavený Strážcem)."""
        if self._net_dialog_open or not self.core.c.get("fw_setup_done"):
            return
        run_async(fwmod.active_connections, on_done=self._net_check)

    def _net_check(self, conns):
        asked = set(self.core.c.get("net_asked") or [])
        for cn in conns:
            if not cn["zone"] and cn["uuid"] not in asked and not self._net_dialog_open:
                self._net_dialog_open = True
                asked.add(cn["uuid"])
                self.core.c.set("net_asked", sorted(asked))
                self.bring_up()
                dlg = NetworkDialog(self, cn)
                dlg.exec()
                self._net_dialog_open = False
                if dlg.choice:
                    ok, msg = system.run_helper(["fw-zone", cn["uuid"], fwmod.PROFILES[dlg.choice]["zone"], cn["device"]])
                    self.show_toast(tr('Síť „{name}“: {label}.').format(name=cn['name'], label=fwmod.PROFILES[dlg.choice]['label']) if ok else msg[-150:],
                                    "ok" if ok else "danger")
                    database.log("system", "info", tr('Nová síť {name}: {label}').format(name=cn['name'], label=fwmod.PROFILES[dlg.choice]['label']))
                    self.core.refresh_security()
                break

    # ------------------------------------------------------------ první spuštění / oprava
    @staticmethod
    def needs_setup(st, c):
        inst = st["installed"]
        no_db = not any(i["official"] for i in st["db"]["items"])
        broken = not inst["clamscan"] or no_db
        clamd_bad = not st["clamd"]["alive"] and not c.get("eco_mode")
        incomplete = clamd_bad or (st["freshclam"]["unit"] and not st["freshclam"]["enabled"])
        if not c.get("setup_done"):
            return broken or incomplete, False
        return broken, True

    def _maybe_setup(self, st):
        if self._setup_checked:
            return
        self._setup_checked = True
        need, repair = self.needs_setup(st, self.core.c)
        if not need:
            if not self.core.c.get("setup_done"):
                self.core.c.set("setup_done", True)
            return
        if not system.helper_path():
            return
        from .setup_wizard import SetupWizard
        self.bring_up()
        SetupWizard(self, self.core, repair).exec()
        self.core.refresh()

    # ------------------------------------------------------------ start
    def _startup_checks(self):
        c = self.core.c
        if not c.get("first_run_done"):
            c.set("first_run_done", True)
            if c.get("autostart"):
                system.set_autostart(True)
            if c.get("schedule") != "off":
                system.set_schedule(c.get("schedule"), c.get("schedule_time"), c.get("schedule_day"), c.get("schedule_type"))
            database.log("system", "info", tr('{APP_NAME} {VERSION} – první spuštění').format(APP_NAME=APP_NAME, VERSION=VERSION))
        if c.get("check_app_updates"):
            run_async(updater.check_app_update, on_done=lambda i: i and self.offer_app_update(i))

    # ------------------------------------------------------------ příkazy (Dolphin, druhá instance)
    def handle_args(self, args):
        if args.scan_path:
            self.bring_up()
            self.quick_scan("file", targets=args.scan_path)
        elif args.quarantine:
            self.bring_up()
            files = [p for p in args.quarantine if os.path.isfile(p)]
            if files and confirm(self, tr('Přesunout do karantény?'), "<br>".join(os.path.basename(f) for f in files[:10]),
                                 tr('Přesunout')):
                for f in files:
                    ok, msg = quarantine.quarantine(f, "Strazce.Uzivatel.Rucne", tr('ručně'))
                    self.show_toast((tr('V karanténě: ') if ok else "Chyba: ") + os.path.basename(f), "ok" if ok else "danger")
                self.pages["quarantine"].reload()
        elif args.allow:
            self.bring_up()
            files = [p for p in args.allow if os.path.isfile(p)]
            if files and confirm(self, tr('Povolit soubory?'), tr('Strážce tyto soubory přestane hlásit jako hrozbu:<br>')
                                 + "<br>".join(os.path.basename(f) for f in files[:10]), tr('Povolit')):
                for f in files:
                    signatures.allow_file(f)
                self.show_toast(tr('Povoleno souborů: {n}').format(n=len(files)), "ok")
                self.core.schedule_apply()
        elif args.block:
            self.bring_up()
            files = [p for p in args.block if os.path.isfile(p)]
            if files and confirm(self, tr('Označit jako škodlivé?'), "<br>".join(os.path.basename(f) for f in files[:10])
                                 + tr('<br><br>Strážce je bude hledat a izolovat všude.'), tr('Označit'), True):
                for f in files:
                    signatures.block_file(f)
                self.core.schedule_apply()
                self.quick_scan("file", targets=files)
        elif args.scan:
            self.bring_up()
            self.quick_scan(args.scan)
        elif args.update:
            self.bring_up()
            self.update_db()
        elif not args.tray:
            self.bring_up()
