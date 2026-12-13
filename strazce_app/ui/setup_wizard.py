"""Průvodce prvním spuštěním: vše potřebné stáhne a nastaví sám, uživatel jen zadá heslo."""
import os
import tempfile
import time

from PyQt6.QtCore import Qt, QThread, pyqtSignal, QTimer
from PyQt6.QtWidgets import (QDialog, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QPlainTextEdit,
                             QWidget, QFrame)

from .theme import T, pixmap
from .widgets import RingProgress, label
from .. import system, clamav, database, updater
from ..i18n import tr

EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

STEPS = [
    ("install", tr('Antivirové jádro ClamAV'), tr('Stažení a instalace jádra')),
    ("db", tr('Virová databáze'), tr('Miliony signatur známých hrozeb')),
    ("clamd", tr('Rychlá kontrola (clamd)'), tr('Databáze trvale v paměti – okamžitá kontrola')),
    ("fresh", tr('Automatické aktualizace'), tr('Nové signatury několikrát denně')),
    ("rt", tr('Ochrana v reálném čase'), tr('Hlídání stažených souborů a plochy')),
    ("test", tr('Ověření funkčnosti'), tr('Test neškodným souborem EICAR')),
]


class _Worker(QThread):
    line = pyqtSignal(str)
    step = pyqtSignal(int)
    finished_rc = pyqtSignal(int)

    def run(self):
        try:
            p = system.helper_popen(["first-setup"])
        except (OSError, FileNotFoundError) as e:
            self.line.emit(f"CHYBA: {e}")
            self.finished_rc.emit(-1)
            return
        for ln in p.stdout:
            ln = ln.rstrip()
            if ln.startswith("@@KROK "):
                self.step.emit(int(ln.split()[1]) - 1)
            elif ln == "@@HOTOVO":
                self.step.emit(4)
            elif ln.strip():
                self.line.emit(ln)
        self.finished_rc.emit(p.wait())


class _Test(QThread):
    result = pyqtSignal(bool, str)

    def run(self):
        d = tempfile.mkdtemp(prefix="strazce-test-")
        p = os.path.join(d, "eicar.com")
        with open(p, "wb") as f:
            f.write(EICAR)
        ok, sig = False, ""
        try:
            cl = clamav.Clamd(timeout=30)
            for _ in range(60):          # po restartu clamd načítá databázi
                if cl.ping():
                    break
                time.sleep(1)
            if cl.ping():
                st, sig = cl.scan_file(p)
                ok = st == "FOUND"
            if not ok:
                rc, out, _ = clamav.run([clamav.which("clamscan") or "clamscan", "--no-summary", "--stdout", p], 180)
                ok = "FOUND" in out
                sig = out.strip().rsplit(": ", 1)[-1].replace(" FOUND", "") if ok else out.strip()[-200:]
        finally:
            try:
                os.remove(p)
                os.rmdir(d)
            except OSError:
                pass
        self.result.emit(ok, sig)


class StepRow(QWidget):
    def __init__(self, title, desc):
        super().__init__()
        l = QHBoxLayout(self)
        l.setContentsMargins(4, 6, 4, 6)
        l.setSpacing(12)
        self.ic = QLabel()
        self.ic.setFixedSize(26, 26)
        self.ic.setAlignment(Qt.AlignmentFlag.AlignCenter)
        l.addWidget(self.ic)
        c = QVBoxLayout()
        c.setSpacing(0)
        self.t = label(title, "H3")
        c.addWidget(self.t)
        c.addWidget(label(desc, "Muted"))
        l.addLayout(c, 1)
        self.state = label("", "Muted")
        l.addWidget(self.state)
        self.set("wait")

    def set(self, state):
        icons = {"wait": ("clock", T["muted"], tr('čeká')), "run": ("update", T["accent"], tr('probíhá…')),
                 "ok": ("check", T["ok"], tr('hotovo')), "err": ("x", T["danger"], tr('chyba')),
                 "warn": ("alert", T["warn"], tr('omezeně'))}
        ic, col, txt = icons[state]
        self.ic.setPixmap(pixmap(ic, col, 20, 2.2))
        self.state.setText(txt)
        self.state.setStyleSheet(f"color:{col};font-weight:600;")


class SetupWizard(QDialog):
    def __init__(self, parent, core, repair=False):
        super().__init__(parent)
        self.core = core
        self.setWindowTitle(tr('Strážce – nastavení ochrany'))
        self.setMinimumSize(640, 640)
        self.ok = False
        lay = QVBoxLayout(self)
        lay.setContentsMargins(30, 26, 30, 22)
        lay.setSpacing(12)
        top = QHBoxLayout()
        self.ring = RingProgress(96)
        self.ring.center_text = " "
        top.addWidget(self.ring)
        col = QVBoxLayout()
        col.addStretch()
        self.h = label(tr('Opravuji ochranu počítače') if repair else tr('Vítejte ve Strážci'), "H1")
        self.s = label(tr('Vše potřebné stáhnu a nastavím sám. Stačí jednou potvrdit heslo správce.'), "Muted", wrap=True)
        col.addWidget(self.h)
        col.addWidget(self.s)
        col.addStretch()
        top.addLayout(col, 1)
        lay.addLayout(top)
        box = QFrame()
        box.setObjectName("Card")
        bl = QVBoxLayout(box)
        bl.setContentsMargins(14, 10, 14, 10)
        self.rows = []
        for _, t, d in STEPS:
            r = StepRow(t, d)
            self.rows.append(r)
            bl.addWidget(r)
        lay.addWidget(box)
        self.now = label("", "Muted", wrap=True)
        lay.addWidget(self.now)
        self.console = QPlainTextEdit()
        self.console.setObjectName("Console")
        self.console.setReadOnly(True)
        self.console.setMaximumHeight(130)
        self.console.hide()
        lay.addWidget(self.console)
        b = QHBoxLayout()
        self.det = QPushButton(tr('Podrobnosti'))
        self.det.setObjectName("Ghost")
        self.det.clicked.connect(lambda: self.console.setVisible(not self.console.isVisible()))
        b.addWidget(self.det)
        b.addStretch()
        self.retry = QPushButton(tr('Zkusit znovu'))
        self.retry.clicked.connect(self.start)
        self.retry.hide()
        b.addWidget(self.retry)
        self.close_btn = QPushButton(tr('Pokračovat'))
        self.close_btn.setObjectName("Primary")
        self.close_btn.setEnabled(False)
        self.close_btn.clicked.connect(self.accept)
        b.addWidget(self.close_btn)
        lay.addLayout(b)
        self.cur = -1
        QTimer.singleShot(300, self.start)

    def start(self):
        self.retry.hide()
        self.close_btn.setEnabled(False)
        for r in self.rows:
            r.set("wait")
        self.cur = -1
        self.ring.set_value(None)
        self.ring.center_text = " "
        self.now.setText(tr('Potvrďte prosím heslo správce v systémovém okně…'))
        self.w = _Worker()
        self.w.line.connect(self._line)
        self.w.step.connect(self._step)
        self.w.finished_rc.connect(self._done)
        self.w.start()

    def _step(self, i):
        for j in range(self.cur if self.cur >= 0 else 0, i):
            self.rows[j].set("ok")
        if i < len(self.rows):
            self.rows[i].set("run")
        self.cur = i
        self.ring.set_value(i / len(self.rows))

    def _line(self, s):
        hs = updater.parse_freshclam_line(s)
        self.console.appendPlainText(hs)
        if not hs.startswith("⚠") and len(hs) < 200:
            self.now.setText(hs.lstrip("> "))

    def _done(self, rc):
        if rc != 0:
            if 0 <= self.cur < len(self.rows):
                self.rows[self.cur].set("err")
            self.ring.center_text = "!"
            self.h.setText(tr('Nastavení se nedokončilo'))
            self.s.setText(tr('Nic se nepoškodilo – můžete to zkusit znovu.'))
            self.now.setText(tr('Ověření bylo zrušeno.') if rc in (126, 127) else
                             tr('Něco se nepovedlo – podrobnosti níže. Zkontrolujte připojení k internetu a zkuste to znovu.'))
            if rc not in (126, 127):
                self.console.show()
            self.retry.show()
            self.close_btn.setText(tr('Přeskočit'))
            self.close_btn.setEnabled(True)
            database.log("system", "warning", tr('Úvodní nastavení selhalo'), self.console.toPlainText()[-3000:])
            return
        for j in range(4):
            self.rows[j].set("ok")
        # ochrana v reálném čase (uživatelská část)
        clamav.engine_version.cache_clear()
        clamav.supported_options.cache_clear()
        clamav.unit_files.cache_clear()
        self.rows[4].set("run")
        self.core.c.set("realtime_enabled", True)
        self.core.start_realtime()
        self.rows[4].set("ok")
        self.rows[5].set("run")
        self.ring.set_value(5 / 6)
        self.now.setText(tr('Předávám nastavení ochrany rychlému jádru…'))
        self.core.refresh()
        QTimer.singleShot(1500, lambda: self.core.apply_clamd_config(on_done=lambda ok: self._run_test()))

    def _run_test(self):
        self.now.setText(tr('Ověřuji, že ochrana opravdu funguje…'))
        self.t = _Test()
        self.t.result.connect(self._tested)
        self.t.start()

    def _tested(self, ok, sig):
        self.rows[5].set("ok" if ok else "warn")
        self.ring.set_value(1.0)
        self.ring.center_text = "✓"
        self.ok = True
        self.core.c.set("setup_done", True)
        self.h.setText(tr('Hotovo – jste chráněni'))
        self.s.setText(tr('Ochrana je aktivní a databáze se bude aktualizovat sama.'))
        self.now.setText(tr('Test zachycen jako {sig}. Strážce teď běží na pozadí a o nic se nemusíte starat.').format(sig=sig)
                         if ok else tr('Ochrana je nastavená, jen test nebyl potvrzen. Zkuste později Nástroje → Test ochrany.'))
        database.log("system", "success", tr('Úvodní nastavení dokončeno'), f"Test: {sig}")
        self.close_btn.setText(tr('Pokračovat'))
        self.close_btn.setEnabled(True)
        self.core.refresh()

    def closeEvent(self, e):
        if hasattr(self, "w") and self.w.isRunning():
            e.ignore()
        else:
            super().closeEvent(e)
