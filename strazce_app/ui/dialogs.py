"""Dialogy: průběh operací s právy správce, potvrzení, výběr akce."""
from PyQt6.QtCore import Qt, QThread, pyqtSignal
from PyQt6.QtWidgets import (QDialog, QVBoxLayout, QHBoxLayout, QPushButton, QPlainTextEdit, QLabel,
                             QMessageBox)

from .theme import T, pixmap
from .widgets import RingProgress, label
from .. import system
from ..i18n import tr


class _HelperThread(QThread):
    line = pyqtSignal(str)
    finished_rc = pyqtSignal(int)

    def __init__(self, args):
        super().__init__()
        self.args = args

    def run(self):
        try:
            p = system.helper_popen(self.args)
        except (OSError, FileNotFoundError) as e:
            self.line.emit(f"CHYBA: {e}")
            self.finished_rc.emit(-1)
            return
        for ln in p.stdout:
            self.line.emit(ln.rstrip())
        self.finished_rc.emit(p.wait())


class HelperDialog(QDialog):
    """Spustí strazce-helper s právy správce a srozumitelně ukáže průběh."""

    def __init__(self, parent, title, args, humanize=None, success_text=tr('Hotovo'),
                 fail_text=tr('Operace se nezdařila')):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setMinimumSize(560, 400)
        self.humanize = humanize or (lambda s: s)
        self.success_text, self.fail_text = success_text, fail_text
        self.ok = False
        lay = QVBoxLayout(self)
        lay.setContentsMargins(26, 24, 26, 20)
        lay.setSpacing(12)
        top = QHBoxLayout()
        self.ring = RingProgress(78)
        self.ring.center_text = " "
        top.addWidget(self.ring)
        col = QVBoxLayout()
        self.h = label(title, "H2")
        self.s = label(tr('Potvrďte prosím oprávnění správce v systémovém okně…'), "Muted", wrap=True)
        col.addStretch()
        col.addWidget(self.h)
        col.addWidget(self.s)
        col.addStretch()
        top.addLayout(col, 1)
        lay.addLayout(top)
        self.console = QPlainTextEdit()
        self.console.setObjectName("Console")
        self.console.setReadOnly(True)
        lay.addWidget(self.console, 1)
        bl = QHBoxLayout()
        bl.addStretch()
        self.btn = QPushButton(tr('Zavřít'))
        self.btn.setObjectName("Primary")
        self.btn.setEnabled(False)
        self.btn.clicked.connect(self.accept)
        bl.addWidget(self.btn)
        lay.addLayout(bl)
        self.th = _HelperThread(args)
        self.th.line.connect(self._line)
        self.th.finished_rc.connect(self._done)
        self.th.start()

    def _line(self, s):
        if not s.strip():
            return
        hs = self.humanize(s)
        self.console.appendPlainText(hs)
        if not hs.startswith("⚠"):
            self.s.setText(hs[:140])

    def _done(self, rc):
        self.ok = rc == 0
        self.ring.set_value(1.0)
        self.ring.center_text = "✓" if self.ok else "!"
        if self.ok:
            self.h.setText(self.success_text)
            self.s.setText(tr('Vše proběhlo v pořádku.'))
        else:
            self.h.setText(self.fail_text)
            self.s.setText(tr('Ověření bylo zrušeno.') if rc in (126, 127) else tr('Podrobnosti najdete níže.'))
        self.btn.setEnabled(True)

    def closeEvent(self, e):
        if self.th.isRunning():
            e.ignore()
        else:
            super().closeEvent(e)


def confirm(parent, title, text, ok_text=tr('Ano'), danger=False):
    box = QMessageBox(parent)
    box.setWindowTitle(title)
    box.setText(f"<b>{title}</b>")
    box.setInformativeText(text)
    box.setIconPixmap(pixmap("alert" if danger else "info", T["danger"] if danger else T["accent"], 40))
    yes = box.addButton(ok_text, QMessageBox.ButtonRole.AcceptRole)
    yes.setObjectName("Danger" if danger else "Primary")
    box.addButton(tr('Zrušit'), QMessageBox.ButtonRole.RejectRole)
    box.exec()
    return box.clickedButton() is yes


def info(parent, title, text, kind="info"):
    box = QMessageBox(parent)
    box.setWindowTitle(title)
    box.setText(f"<b>{title}</b>")
    box.setInformativeText(text)
    col = {"info": T["accent"], "ok": T["ok"], "warn": T["warn"], "danger": T["danger"]}[kind]
    box.setIconPixmap(pixmap({"ok": "check"}.get(kind, "info" if kind == "info" else "alert"), col, 40))
    box.addButton("OK", QMessageBox.ButtonRole.AcceptRole)
    box.exec()
