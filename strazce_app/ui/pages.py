"""Stránky hlavního okna."""
import os
import shutil
import subprocess
import tempfile
import time

from PyQt6.QtCore import Qt, QTimer, QTime
from PyQt6.QtGui import QFontMetrics, QGuiApplication
from PyQt6.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout, QGridLayout, QLabel, QPushButton,
                             QScrollArea, QStackedWidget, QTableWidget, QTableWidgetItem, QHeaderView,
                             QAbstractItemView, QFileDialog, QCheckBox, QComboBox, QListWidget,
                             QListWidgetItem, QSpinBox, QTimeEdit, QLineEdit, QPlainTextEdit, QTabWidget,
                             QRadioButton, QButtonGroup, QMenu, QInputDialog, QFrame, QSizePolicy)

from ..config import PROTECTION_LEVELS, VERSION, APP_NAME, DOWNLOADS, HOME
from .. import clamav, database, quarantine, signatures, system, updater, scanner
from .theme import T, pixmap, icon, qc
from .widgets import (Card, ShieldWidget, RingProgress, Toggle, SettingRow, Tile, StatCard, BarChart,
                      DropZone, ProblemRow, label, hline, shadow)
from .dialogs import HelperDialog, confirm, info
from .core import run_async, human_size, human_ago, plural
from ..i18n import tr
from .. import i18n

EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
SEV_LABEL = {"high": (tr('Vysoká'), "danger"), "medium": (tr('Střední'), "warn"), "low": (tr('Nízká'), "info")}


def btn(text, icon_name=None, obj=None, slot=None, color=None):
    b = QPushButton(text)
    if obj:
        b.setObjectName(obj)
    if icon_name:
        b.setIcon(icon(icon_name, color or ("white" if obj in ("Primary", "Danger") else T["text"]), 17))
    b.setCursor(Qt.CursorShape.PointingHandCursor)
    if slot:
        b.clicked.connect(slot)
    return b


def table(headers, stretch_col=0):
    t = QTableWidget(0, len(headers))
    t.setHorizontalHeaderLabels(headers)
    t.verticalHeader().setVisible(False)
    t.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    t.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    t.setAlternatingRowColors(True)
    t.setShowGrid(False)
    t.setWordWrap(False)
    t.verticalHeader().setDefaultSectionSize(38)
    h = t.horizontalHeader()
    h.setHighlightSections(False)
    h.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
    for i in range(len(headers)):
        h.setSectionResizeMode(i, QHeaderView.ResizeMode.Stretch if i == stretch_col
                               else QHeaderView.ResizeMode.ResizeToContents)
    return t


def item(text, data=None, tip=None, color=None):
    it = QTableWidgetItem(str(text))
    if data is not None:
        it.setData(Qt.ItemDataRole.UserRole, data)
    it.setToolTip(tip or str(text))
    if color:
        it.setForeground(qc(color))
    return it


class Page(QWidget):
    title = ""
    subtitle = ""

    def __init__(self, core, win):
        super().__init__()
        self.core, self.win = core, win
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.scroll.setFrameShape(QFrame.Shape.NoFrame)
        inner = QWidget()
        self.lay = QVBoxLayout(inner)
        self.lay.setContentsMargins(36, 30, 36, 30)
        self.lay.setSpacing(18)
        if self.title:
            self.lay.addWidget(label(self.title, "H1"))
            if self.subtitle:
                self.lay.addWidget(label(self.subtitle, "Muted", wrap=True))
        self.scroll.setWidget(inner)
        outer.addWidget(self.scroll)

    def toast(self, text, kind="info"):
        self.core.toast.emit(text, kind)

    def on_show(self):
        pass

    def on_status(self, st):
        pass


# =================================================================== PŘEHLED

class OverviewPage(Page):
    def __init__(self, core, win):
        super().__init__(core, win)
        self.hero = QFrame()
        self.hero.setObjectName("Hero")
        hl = QHBoxLayout(self.hero)
        hl.setContentsMargins(30, 26, 30, 26)
        hl.setSpacing(26)
        self.shield = ShieldWidget(160)
        hl.addWidget(self.shield)
        col = QVBoxLayout()
        col.addStretch()
        self.h_title = label(tr('Zjišťuji stav ochrany…'), "H1")
        self.h_sub = label("", "Muted", wrap=True)
        col.addWidget(self.h_title)
        col.addWidget(self.h_sub)
        col.addSpacing(10)
        self.scan_bar = QWidget()
        sbl = QHBoxLayout(self.scan_bar)
        sbl.setContentsMargins(0, 0, 0, 0)
        from PyQt6.QtWidgets import QProgressBar
        self.scan_prog = QProgressBar()
        self.scan_prog.setMaximumWidth(380)
        sbl.addWidget(self.scan_prog)
        self.scan_lbl = label("", "Muted")
        sbl.addWidget(self.scan_lbl)
        sbl.addStretch()
        self.scan_bar.hide()
        col.addWidget(self.scan_bar)
        bl = QHBoxLayout()
        bl.setSpacing(10)
        self.b_scan = btn(tr('Chytrá kontrola'), "bolt", "Primary", lambda: self.win.quick_scan("smart"))
        self.b_upd = btn(tr('Aktualizovat'), "update", None, self.win.update_db)
        bl.addWidget(self.b_scan)
        bl.addWidget(self.b_upd)
        bl.addStretch()
        col.addLayout(bl)
        col.addStretch()
        hl.addLayout(col, 1)
        sc = QVBoxLayout()
        sc.setSpacing(2)
        self.score_ring = RingProgress(118)
        self.score_ring.sub_text = tr('zabezpečení')
        self.score_ring.setCursor(Qt.CursorShape.PointingHandCursor)
        self.score_ring.mouseReleaseEvent = lambda e: self.win.go("security")
        sc.addWidget(self.score_ring, 0, Qt.AlignmentFlag.AlignHCenter)
        self.score_lbl = label("", "Muted")
        self.score_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        sc.addWidget(self.score_lbl)
        hl.addLayout(sc)
        self.lay.addWidget(self.hero)
        core.security_ready.connect(self._score)

        self.problems_box = QWidget()
        self.problems_lay = QVBoxLayout(self.problems_box)
        self.problems_lay.setContentsMargins(0, 0, 0, 0)
        self.problems_lay.setSpacing(8)
        self.lay.addWidget(self.problems_box)

        grid = QGridLayout()
        grid.setSpacing(14)
        self.c_rt = StatCard("shield", tr('Ochrana v reálném čase'))
        self.c_db = StatCard("database", tr('Virová databáze'))
        self.c_scan = StatCard("scan", tr('Poslední kontrola'))
        self.c_q = StatCard("box", tr('Karanténa'))
        self.c_rt.clicked.connect(lambda: self.win.go("protection"))
        self.c_db.clicked.connect(lambda: self.win.go("update"))
        self.c_scan.clicked.connect(lambda: self.win.go("scan"))
        self.c_q.clicked.connect(lambda: self.win.go("quarantine"))
        for i, c in enumerate((self.c_rt, self.c_db, self.c_scan, self.c_q)):
            grid.addWidget(c, 0, i)
        self.lay.addLayout(grid)

        row = QHBoxLayout()
        row.setSpacing(14)
        ch = Card()
        ch.lay.addWidget(label(tr('Zachycené hrozby – posledních 14 dní'), "H3"))
        self.chart = BarChart()
        ch.lay.addWidget(self.chart)
        row.addWidget(ch, 3)
        sc = Card()
        sc.lay.addWidget(label(tr('Statistiky'), "H3"))
        self.stats_lbl = QLabel()
        self.stats_lbl.setTextFormat(Qt.TextFormat.RichText)
        self.stats_lbl.setWordWrap(True)
        sc.lay.addWidget(self.stats_lbl)
        sc.lay.addStretch()
        row.addWidget(sc, 2)
        self.lay.addLayout(row)
        self.lay.addStretch()

    def _score(self, res):
        self.score_ring.set_value(res["score"] / 100)
        self.score_ring.center_text = str(res["score"])
        self.score_lbl.setText(tr('Klikněte pro podrobnosti'))

    def set_scanning(self, on, pct=None, text=""):
        self.scan_bar.setVisible(on)
        if on:
            self.scan_prog.setRange(0, 0 if pct is None else 100)
            if pct is not None:
                self.scan_prog.setValue(int(pct))
            self.scan_lbl.setText(text)
        self.refresh_hero()

    def refresh_hero(self):
        state, title, sub, problems = self.core.overall()
        scanning = self.core.scanning()
        self.shield.set_state("busy" if (scanning and state == "ok") or state == "busy" else state, scanning)
        col = {"ok": T["ok"], "warn": T["warn"], "danger": T["danger"], "busy": T["accent"]}[state]
        c = qc(col)
        mid = ("stop:0.45 #f6f1fb, stop:0.75 #eef3fb, stop:1 #f8f0f6" if T.get("nacre")
               else f"stop:0.6 {T['surface']}, stop:1 {T['surface']}")
        self.hero.setStyleSheet(
            f"#Hero{{background:qlineargradient(x1:0,y1:0,x2:1,y2:1,"
            f"stop:0 rgba({c.red()},{c.green()},{c.blue()},46), {mid});"
            f"border:1px solid rgba({c.red()},{c.green()},{c.blue()},90);}}")
        self.h_title.setText(tr('Probíhá kontrola…') if scanning and state == "ok" else title)
        self.h_sub.setText(sub)
        while self.problems_lay.count():
            w = self.problems_lay.takeAt(0).widget()
            if w:
                w.deleteLater()
        if problems:
            fixable = [p for p in problems if p[0] in ("danger", "warn")]
            top = QWidget()
            tl = QHBoxLayout(top)
            tl.setContentsMargins(0, 0, 0, 0)
            tl.addWidget(label(tr('Doporučené kroky'), "H2"))
            tl.addStretch()
            if len(fixable) > 1:
                tl.addWidget(btn(tr('Opravit vše'), "wrench", "Primary", lambda: self.win.fix_all(fixable)))
            self.problems_lay.addWidget(top)
            for lvl, t, d, ft, key in problems:
                self.problems_lay.addWidget(ProblemRow(lvl, t, d, ft, lambda _=False, k=key: self.win.fix(k)))

    def on_status(self, st):
        self.refresh_hero()
        c = self.core.c
        # real-time
        if not c.get("realtime_enabled"):
            self.c_rt.set(tr('Vypnuto'), tr('Doporučujeme zapnout'), "danger")
        elif self.core.paused_until:
            self.c_rt.set(tr('Pozastaveno'), tr('Obnoví se automaticky'), "warn")
        elif self.core.rt_mode == "clamd":
            extra = tr(' + systémová') if st["onaccess"] else ""
            self.c_rt.set(tr('Aktivní'), tr('Okamžitá kontrola{extra}').format(extra=extra), "ok")
        elif self.core.rt_mode == "limited" and c.get("eco_mode"):
            self.c_rt.set(tr('Aktivní · úsporně'), tr('Kontrola v dávkách, šetří paměť'), "ok")
        elif self.core.rt_mode == "limited":
            self.c_rt.set(tr('Omezený režim'), tr('Spusťte službu clamd'), "warn")
        else:
            self.c_rt.set(tr('Spouští se…'), self.core.rt_text, "info")
        # databáze
        if st["db_age"] is None:
            self.c_db.set(tr('Chybí'), tr('Stáhněte databázi'), "danger")
        else:
            daily = next((i for i in st["db"]["items"] if i["name"] == "daily"), None)
            ver = tr('verze {version}').format(version=daily['version']) + " · " if daily else ""
            state = "ok" if st["db_age"] <= c.get("db_warn_days") else "warn"
            self.c_db.set(human_ago(st["db"]["newest_ts"]).capitalize(), ver + tr('{total} signatur').format(total=i18n.number(st['db']['total'])), state)
        # kontrola
        last = st["stats"]["last"]
        if last:
            thr = last["threats"]
            self.c_scan.set(human_ago(last["finished"]).capitalize(),
                            f"{scanner.SCAN_KINDS.get(last['kind'], last['kind'])} · "
                            + (plural(thr, "hrozba", "hrozby", "hrozeb") if thr else tr('bez hrozeb')), "danger" if thr else "ok")
        else:
            self.c_scan.set(tr('Zatím neproběhla'), tr('Spusťte první kontrolu'), "info")
        q = st["quarantine"]
        self.c_q.set(plural(q, "soubor", "soubory", "souborů"), tr('Bezpečně izolováno') if q else tr('Prázdná'),
                     "warn" if q else "ok")
        days = 14
        vals = database.threats_per_day(days)
        labels = [time.strftime(tr('%d.%m'), time.localtime(time.time() - (days - 1 - i) * 86400)) for i in range(days)]
        self.chart.set_data(vals, labels)
        s = st["stats"]
        mu = T["muted"]
        rows = [(tr('Provedené kontroly'), f"{s['scans']}"),
                (tr('Zkontrolované soubory'), f"{s['files']:,}".replace(",", i18n.thousands())),
                (tr('Nalezené hrozby celkem'), f"{s['threats'] + s['realtime_threats']}"),
                (tr('Jádro ClamAV'), st["engine"] or tr('nenainstalováno')),
                (tr('Plánovaná kontrola'), st["next_scheduled"] or tr('vypnuto'))]
        self.stats_lbl.setText("<table width='100%' cellspacing='0' cellpadding='5'>" + "".join(
            f"<tr><td style='color:{mu}'>{a}</td><td align='right'><b>{b}</b></td></tr>" for a, b in rows)
            + "</table>")


# =================================================================== KONTROLA

class ScanPage(Page):
    title = tr('Kontrola počítače')
    subtitle = tr('Vyberte, co chcete zkontrolovat. Kontrola využívá všechny schopnosti jádra ClamAV podle zvolené úrovně ochrany.')

    def __init__(self, core, win):
        super().__init__(core, win)
        self.stack = QStackedWidget()
        self.lay.addWidget(self.stack, 1)
        self._build_chooser()
        self._build_running()
        self._build_results()
        self.job_started = 0
        core.scan_started.connect(self._started)
        core.scan_done.connect(self._finished)

    # ---- výběr
    def _build_chooser(self):
        w = QWidget()
        l = QVBoxLayout(w)
        l.setContentsMargins(0, 0, 0, 0)
        l.setSpacing(16)
        g = QGridLayout()
        g.setSpacing(14)
        tiles = [
            ("bolt", tr('Chytrá kontrola'), tr('Stažené soubory, plocha, dokumenty, prohlížeče, e-mail, autostart a dočasné složky. Za pár minut.'), "accent", lambda: self.win.quick_scan("smart")),
            ("monitor", tr('Úplná kontrola'), tr('Celý počítač včetně systému. Trvá déle – můžete u ní dál pracovat.'), "accent2", lambda: self.win.quick_scan("full", self.root_cb.isChecked())),
            ("folder", tr('Vlastní kontrola'), tr('Vyberte konkrétní složku nebo disk.'), "ok", self._custom),
            ("usb", tr('Výměnná média'), tr('Flash disky, SD karty a externí disky.'), "warn", self._usb),
        ]
        for i, (ic, t, d, ck, fn) in enumerate(tiles):
            tile = Tile(ic, t, d, ck)
            tile.clicked.connect(fn)
            g.addWidget(tile, i // 2, i % 2)
        l.addLayout(g)
        self.root_cb = QCheckBox(tr('Úplnou kontrolu spustit s právy správce (zkontroluje i soubory jiných uživatelů a systému)'))
        self.root_cb.setChecked(self.core.c.get("use_root_for_full"))
        self.root_cb.toggled.connect(lambda v: self.core.c.set("use_root_for_full", v))
        l.addWidget(self.root_cb)
        dz = DropZone()
        dz.dropped.connect(lambda p: self.win.quick_scan("file", targets=p))
        l.addWidget(dz)
        l.addStretch()
        self.stack.addWidget(w)

    def _custom(self):
        from PyQt6.QtGui import QCursor
        m = QMenu(self)
        m.addAction(icon("folder"), tr('Vybrat složku nebo disk…'), self._custom_dir)
        m.addAction(icon("file"), tr('Vybrat soubory…'), self._custom_files)
        mounts = scanner.local_mounts()
        if mounts:
            m.addSeparator()
            for mp in mounts:
                m.addAction(icon("usb"), f"Disk {os.path.basename(mp)}", lambda mp=mp: self.win.quick_scan("custom", targets=[mp]))
        m.exec(QCursor.pos())

    def _custom_dir(self):
        d = QFileDialog.getExistingDirectory(self, tr('Vyberte složku ke kontrole'), HOME)
        if d:
            self.win.quick_scan("custom", targets=[d])

    def _custom_files(self):
        files, _ = QFileDialog.getOpenFileNames(self, tr('Vyberte soubory ke kontrole'), HOME)
        if files:
            self.win.quick_scan("file", targets=files)

    def _usb(self):
        m = sorted(set(system.removable_mounts()) | set(scanner.local_mounts()))
        if not m:
            self.toast(tr('Není připojené žádné výměnné médium.'), "warn")
            return
        self.win.quick_scan("usb", targets=m)

    # ---- průběh
    def _build_running(self):
        w = QWidget()
        l = QVBoxLayout(w)
        l.setContentsMargins(0, 0, 0, 0)
        card = Card(pad=30)
        top = QHBoxLayout()
        top.setSpacing(34)
        self.ring = RingProgress(220)
        top.addWidget(self.ring)
        col = QVBoxLayout()
        col.setSpacing(8)
        self.r_title = label(tr('Kontrola'), "H2")
        self.r_phase = label("", "Muted")
        col.addWidget(self.r_title)
        col.addWidget(self.r_phase)
        col.addSpacing(10)
        sg = QGridLayout()
        sg.setHorizontalSpacing(30)
        sg.setVerticalSpacing(4)
        self.st = {}
        for i, (k, t) in enumerate([("files", tr('Zkontrolováno')), ("threats", tr('Nalezené hrozby')),
                                    ("speed", tr('Rychlost')), ("elapsed", tr('Uplynulo')), ("eta", tr('Zbývá')),
                                    ("data", "Data")]):
            sg.addWidget(label(t, "Muted"), (i // 3) * 2, i % 3)
            v = label("—", "H2")
            self.st[k] = v
            sg.addWidget(v, (i // 3) * 2 + 1, i % 3)
        col.addLayout(sg)
        col.addSpacing(10)
        self.r_file = label("", "Muted")
        self.r_file.setMinimumWidth(200)
        col.addWidget(self.r_file)
        col.addStretch()
        bl = QHBoxLayout()
        self.b_pause = btn(tr('Pozastavit'), "pause", None, self._pause)
        self.b_stop = btn(tr('Zastavit'), "stop", None, self._stop)
        self.b_bg = btn(tr('Pokračovat na pozadí'), None, "Ghost", lambda: self.win.go("overview"))
        bl.addWidget(self.b_pause)
        bl.addWidget(self.b_stop)
        bl.addStretch()
        bl.addWidget(self.b_bg)
        col.addLayout(bl)
        top.addLayout(col, 1)
        card.lay.addLayout(top)
        l.addWidget(card)
        self.live = table([tr('Nalezená hrozba'), tr('Detekce')], 0)
        self.live.setMinimumHeight(160)
        self.live.hide()
        l.addWidget(self.live)
        l.addStretch()
        self.stack.addWidget(w)
        self.tick = QTimer(self)
        self.tick.timeout.connect(self._tick)

    def _started(self, kind):
        self.win.go("scan")
        self.stack.setCurrentIndex(1)
        self.r_title.setText(scanner.SCAN_KINDS.get(kind, tr('Kontrola')))
        self.r_phase.setText(tr('Připravuji…'))
        self.ring.set_value(None)
        self.ring.sub_text = tr('připravuji')
        self.live.setRowCount(0)
        self.live.hide()
        for v in self.st.values():
            v.setText("—")
        self.st["threats"].setText("0")
        self.b_pause.setText(tr('Pozastavit'))
        self.b_pause.setIcon(icon("pause", T["text"], 17))
        self.job_started = time.time()
        self.last_progress = (0, 0, 0, 0)
        self.tick.start(500)
        th = self.core.scan_thread
        th.progress.connect(self._progress)
        th.phase.connect(self._phase)
        th.threat.connect(self._threat)

    def _phase(self, ph, n, path):
        if ph == "collect":
            self.r_phase.setText(tr('Vyhledávám soubory… {n:,}').format(n=n).replace(",", i18n.thousands()))
            self.ring.sub_text = tr('{n:,} souborů').format(n=n).replace(",", i18n.thousands())
            self._set_file(path)
        elif ph == "loading":
            self.r_phase.setText(tr('Načítám virovou databázi (několik sekund)…'))
            self.ring.sub_text = tr('načítám databázi')
        elif ph == "scan":
            self.r_phase.setText(tr('Kontroluji soubory přes rychlé jádro clamd…') if path == "clamd"
                                 else tr('Kontroluji soubory…'))
        self.win.overview.set_scanning(True, None, self.r_phase.text())

    def _progress(self, done, total, bd, bt, path, nthr):
        self.last_progress = (done, total, bd, bt)
        frac = (bd / bt) if bt else (done / total if total else 0)
        frac = max(frac, done / total * 0.98 if total else 0) if bt else frac
        self.ring.set_value(frac)
        self.ring.sub_text = f"{done:,} / {total:,}".replace(",", i18n.thousands())
        self.st["files"].setText(f"{done:,}".replace(",", i18n.thousands()))
        self.st["data"].setText(human_size(bd))
        self._set_file(path)
        self.win.overview.set_scanning(True, frac * 100, f"{int(frac * 100)} %")
        self.win.tray_progress(frac)

    def _set_file(self, path):
        fm = QFontMetrics(self.r_file.font())
        self.r_file.setText(fm.elidedText(path or "", Qt.TextElideMode.ElideMiddle, max(200, self.r_file.width())))

    def _tick(self):
        el = time.time() - self.job_started
        self.st["elapsed"].setText(_dur(el))
        done, total, bd, bt = self.last_progress
        if done and el > 2:
            self.st["speed"].setText(tr('{v0:.0f} souborů/s · {v1}/s').format(v0=done / el, v1=human_size(bd / el)))
            frac = bd / bt if bt else done / max(total, 1)
            if frac > 0.02:
                self.st["eta"].setText(_dur(el / frac - el))

    def _threat(self, path, sig):
        self.live.show()
        r = self.live.rowCount()
        self.live.insertRow(r)
        self.live.setItem(r, 0, item(path, path))
        self.live.setItem(r, 1, item(clamav.describe_signature(sig), tip=sig, color="danger"))
        self.st["threats"].setText(str(r + 1))
        self.st["threats"].setStyleSheet(f"color:{T['danger']};")

    def _pause(self):
        job = self.core.scan_thread.job if self.core.scan_thread else None
        if not job:
            return
        if job.paused:
            job.resume()
            self.b_pause.setText(tr('Pozastavit'))
            self.b_pause.setIcon(icon("pause", T["text"], 17))
            self.tick.start(500)
        else:
            job.pause()
            self.b_pause.setText(tr('Pokračovat'))
            self.b_pause.setIcon(icon("play", T["text"], 17))
            self.tick.stop()
            self.r_phase.setText(tr('Pozastaveno'))

    def _stop(self):
        job = self.core.scan_thread.job if self.core.scan_thread else None
        if job:
            job.cancel()

    # ---- výsledky
    def _build_results(self):
        w = QWidget()
        l = QVBoxLayout(w)
        l.setContentsMargins(0, 0, 0, 0)
        l.setSpacing(14)
        card = Card(pad=26)
        top = QHBoxLayout()
        top.setSpacing(20)
        self.res_icon = ShieldWidget(110)
        top.addWidget(self.res_icon)
        col = QVBoxLayout()
        col.addStretch()
        self.res_title = label("", "H1")
        self.res_sub = label("", "Muted", wrap=True)
        col.addWidget(self.res_title)
        col.addWidget(self.res_sub)
        col.addStretch()
        top.addLayout(col, 1)
        top.addWidget(btn(tr('Hotovo'), "check", "Primary", lambda: self.stack.setCurrentIndex(0)))
        card.lay.addLayout(top)
        l.addWidget(card)
        self.res_box = Card()
        self.res_box.lay.addWidget(label(tr('Nalezené hrozby'), "H2"))
        self.res_table = table([tr('Soubor'), tr('Co to je'), tr('Závažnost'), tr('Stav')], 0)
        self.res_table.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.res_table.setMinimumHeight(260)
        self.res_table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.res_table.customContextMenuRequested.connect(self._ctx)
        self.res_box.lay.addWidget(self.res_table)
        bl = QHBoxLayout()
        bl.addWidget(btn(tr('Do karantény'), "box", "Primary", lambda: self._act("q")))
        bl.addWidget(btn(tr('Smazat'), "trash", None, lambda: self._act("del")))
        bl.addWidget(btn(tr('Je to falešný poplach'), "check", None, lambda: self._act("allow")))
        bl.addWidget(btn(tr('Ignorovat tento typ'), "eye", None, lambda: self._act("ignore")))
        bl.addStretch()
        bl.addWidget(btn(tr('Otevřít složku'), "folder", None, lambda: self._act("open")))
        self.res_box.lay.addLayout(bl)
        l.addWidget(self.res_box)
        self.err_lbl = label("", "Muted", wrap=True)
        l.addWidget(self.err_lbl)
        l.addStretch()
        self.stack.addWidget(w)
        self.core.quarantine_changed.connect(self._mark_auto_q)

    def _finished(self, job):
        self.tick.stop()
        self.win.overview.set_scanning(False)
        self.win.tray_progress(None)
        self.stack.setCurrentIndex(2)
        n = len({p for p, _ in job.threats})
        dur = _dur((job.finished or time.time()) - (job.started or time.time()))
        files = f"{job.files_done:,}".replace(",", i18n.thousands())
        if job.status == "cancelled":
            self.res_icon.set_state("warn")
            self.res_title.setText(tr('Kontrola byla zastavena'))
            self.res_sub.setText(tr('Stihli jsme zkontrolovat {files} souborů za {dur}.').format(files=files, dur=dur))
        elif job.status == "error" and not job.files_done:
            self.res_icon.set_state("danger")
            self.res_title.setText(tr('Kontrolu se nepodařilo spustit'))
            self.res_sub.setText("\n".join(job.errors[:3]))
        elif job.files_total == 0:
            self.res_icon.set_state("warn")
            self.res_title.setText(tr('Nebylo co kontrolovat'))
            excl = [e for e in getattr(job, "excluded_used", []) if any(t == e or t.startswith(e + "/") for t in job.targets)]
            self.res_sub.setText((tr('Vybrané místo je ve vyloučených složkách: ') + ", ".join(excl) + tr(' (Nastavení → Vyloučené složky).'))
                                 if excl else tr('Ve vybraném místě nejsou žádné soubory, nebo k nim nemáte přístup.'))
        elif n:
            self.res_icon.set_state("danger")
            self.res_title.setText(tr('Nalezeno hrozeb: {n}').format(n=n))
            act = self.core.c.get("detection_action")
            self.res_sub.setText(tr('Zkontrolováno {files} souborů za {dur}. ').format(files=files, dur=dur) +
                                 (tr('Hrozby jsou automaticky přesouvány do karantény.') if act == "quarantine"
                                  else tr('Vyberte, co s nimi udělat.')))
        else:
            self.res_icon.set_state("ok")
            self.res_title.setText(tr('Žádné hrozby nenalezeny'))
            self.res_sub.setText(tr('Zkontrolováno {files} souborů ({v0}) za {dur}.').format(files=files, v0=human_size(job.bytes_done), dur=dur))
        self.res_box.setVisible(bool(n))
        self.res_table.setRowCount(0)
        seen = set()
        for p, s in job.threats:
            if p in seen:
                continue
            seen.add(p)
            r = self.res_table.rowCount()
            self.res_table.insertRow(r)
            self.res_table.setItem(r, 0, item(p, (p, s)))
            self.res_table.setItem(r, 1, item(clamav.describe_signature(s), tip=s))
            sl, sc = SEV_LABEL[clamav.severity(s)]
            self.res_table.setItem(r, 2, item(sl, color=sc))
            self.res_table.setItem(r, 3, item(tr('Čeká') if os.path.exists(p) else tr('Odstraněno')))
        err = [e for e in job.errors if "Access denied" in e or "Permission" in e]
        self.err_lbl.setText(tr('{n} souborů nešlo otevřít kvůli oprávněním – pro jejich kontrolu spusťte úplnou kontrolu s právy správce.').format(n=len(err))
                             if err else "")
        self.win.notify_scan_done(job)

    def _mark_auto_q(self):
        res = getattr(self.core, "last_quarantine_results", [])
        ok = {p for p, _, o, _ in res if o}
        for r in range(self.res_table.rowCount()):
            p, _ = self.res_table.item(r, 0).data(Qt.ItemDataRole.UserRole)
            if p in ok:
                self.res_table.setItem(r, 3, item(tr('V karanténě'), color="ok"))

    def _selected(self):
        rows = sorted({i.row() for i in self.res_table.selectedIndexes()})
        if not rows and self.res_table.rowCount():
            rows = list(range(self.res_table.rowCount()))
        return [(r, self.res_table.item(r, 0).data(Qt.ItemDataRole.UserRole)) for r in rows]

    def _ctx(self, pos):
        m = QMenu(self)
        m.addAction(icon("box"), tr('Do karantény'), lambda: self._act("q"))
        m.addAction(icon("trash"), tr('Smazat'), lambda: self._act("del"))
        m.addAction(icon("check"), tr('Je to falešný poplach (povolit)'), lambda: self._act("allow"))
        m.addAction(icon("eye"), tr('Ignorovat tento typ detekce'), lambda: self._act("ignore"))
        m.addSeparator()
        m.addAction(icon("folder"), tr('Otevřít složku'), lambda: self._act("open"))
        m.addAction(icon("send"), tr('Odeslat analytikům Cisco Talos'), lambda: self._act("submit"))
        m.exec(self.res_table.viewport().mapToGlobal(pos))

    def _act(self, what):
        sel = self._selected()
        if not sel:
            return
        if what == "open":
            system.show_in_folder(sel[0][1][0])
            return
        if what == "submit":
            self.win.go("tools")
            self.win.tools.prefill_submit(sel[0][1][0], sel[0][1][1])
            return
        if what == "del" and not confirm(self, tr('Trvale smazat soubory?'),
                                         tr('Smazat {n} souborů? Tuto akci nelze vrátit.').format(n=len(sel)), tr('Smazat'), True):
            return
        for r, (p, s) in sel:
            status = None
            if what == "q":
                ok, msg = quarantine.quarantine(p, s, "scan")
                status = (tr('V karanténě'), "ok") if ok else (msg, "danger")
            elif what == "del":
                try:
                    os.remove(p)
                    ok = True
                except PermissionError:
                    ok, _ = system.run_helper(["remove", p])
                except OSError:
                    ok = False
                if ok:
                    database.add_threat(p, s, "scan", tr('smazáno'))
                    database.log("threat", "warning", tr('Smazáno: {v0}').format(v0=os.path.basename(p)), f"{p}\n{s}")
                status = (tr('Smazáno'), "ok") if ok else (tr('Nelze smazat'), "danger")
            elif what == "allow":
                if os.path.exists(p):
                    signatures.allow_file(p)
                    status = (tr('Povoleno'), "info")
            elif what == "ignore":
                signatures.ignore_signature(s)
                status = (tr('Detekce ignorována'), "info")
            if status:
                self.res_table.setItem(r, 3, item(status[0], color=status[1]))
                self.core.resolve_pending(p)
        if what in ("allow", "ignore"):
            self.core.schedule_apply()
        self.core.quarantine_changed.emit()
        self.core.refresh()

    def on_show(self):
        if not self.core.scanning() and self.stack.currentIndex() == 1:
            self.stack.setCurrentIndex(0)


def _dur(s):
    s = int(max(0, s))
    if s < 60:
        return f"{s} s"
    if s < 3600:
        return f"{s // 60} min {s % 60:02d} s"
    return f"{s // 3600} h {(s % 3600) // 60:02d} min"


# =================================================================== AKTUALIZACE

class UpdatePage(Page):
    title = tr('Aktualizace')
    subtitle = tr('Virová databáze ClamAV se aktualizuje automaticky několikrát denně. Nové hrozby tak poznáte do pár hodin od objevení.')

    def __init__(self, core, win):
        super().__init__(core, win)
        hero = Card(pad=24)
        hl = QHBoxLayout()
        self.db_icon = QLabel()
        self.db_icon.setFixedSize(64, 64)
        self.db_icon.setAlignment(Qt.AlignmentFlag.AlignCenter)
        hl.addWidget(self.db_icon)
        hl.addSpacing(10)
        col = QVBoxLayout()
        self.db_title = label("", "H2")
        self.db_sub = label("", "Muted", wrap=True)
        col.addWidget(self.db_title)
        col.addWidget(self.db_sub)
        hl.addLayout(col, 1)
        hl.addWidget(btn(tr('Aktualizovat nyní'), "update", "Primary", self.win.update_db))
        hero.lay.addLayout(hl)
        hero.lay.addWidget(hline())
        self.auto_t = Toggle()
        self.auto_t.toggled.connect(self._auto)
        self.auto_row = SettingRow(tr('Automatické aktualizace databáze'),
                                   tr('Služba freshclam kontroluje nové signatury 12× denně, i když je Strážce zavřený.'),
                                   self.auto_t, "clock")
        hero.lay.addWidget(self.auto_row)
        self.lay.addWidget(hero)

        dbc = Card()
        dbc.lay.addWidget(label(tr('Načtené databáze signatur'), "H3"))
        self.db_table = table([tr('Databáze'), tr('Verze'), tr('Signatur'), tr('Sestaveno')], 0)
        self.db_table.setMinimumHeight(170)
        dbc.lay.addWidget(self.db_table)
        self.db_dir = label("", "Muted")
        dbc.lay.addWidget(self.db_dir)
        self.lay.addWidget(dbc)

        lg = Card()
        lg.lay.addWidget(label(tr('Poslední záznamy aktualizační služby'), "H3"))
        self.log_box = QPlainTextEdit()
        self.log_box.setObjectName("Console")
        self.log_box.setReadOnly(True)
        self.log_box.setMaximumHeight(150)
        lg.lay.addWidget(self.log_box)
        self.lay.addWidget(lg)

        app = Card()
        al = QHBoxLayout()
        ic = QLabel()
        ic.setPixmap(pixmap("shieldcheck", T["accent"], 40))
        al.addWidget(ic)
        c2 = QVBoxLayout()
        c2.addWidget(label(f"{APP_NAME} {VERSION}", "H3"))
        self.app_lbl = label(tr('Jádro ClamAV: —'), "Muted")
        c2.addWidget(self.app_lbl)
        al.addLayout(c2, 1)
        self.app_btn = btn(tr('Zkontrolovat aktualizace programu'), "external", None, self._check_app)
        al.addWidget(self.app_btn)
        app.lay.addLayout(al)
        t = Toggle(core.c.get("check_app_updates"))
        t.toggled.connect(lambda v: core.c.set("check_app_updates", v))
        app.lay.addWidget(SettingRow(tr('Hlídat nové verze Strážce'), tr('Při spuštění zkontroluje GitHub a nabídne instalaci jedním klikem.'), t))
        self.lay.addWidget(app)
        self.lay.addStretch()

    def _auto(self, on):
        if not self.core.status or not self.core.status["freshclam"]["unit"]:
            self.toast(tr('Služba freshclam není nainstalována – nainstalujte ClamAV.'), "warn")
            self.auto_t.setCheckedSilently(False)
            return
        ok, msg = system.run_helper(["freshclam-enable" if on else "freshclam-disable"])
        if not ok:
            self.auto_t.setCheckedSilently(not on)
            self.toast(tr('Nepodařilo se změnit nastavení: ') + msg[-200:], "danger")
        else:
            self.toast(tr('Automatické aktualizace zapnuty.') if on else tr('Automatické aktualizace vypnuty.'), "ok" if on else "warn")
        self.core.refresh()

    def on_status(self, st):
        age = st["db_age"]
        if age is None:
            col, t, s = T["danger"], tr('Virová databáze chybí'), tr('Bez databáze nelze rozpoznat žádné hrozby. Klikněte na Aktualizovat nyní.')
        elif age > self.core.c.get("db_warn_days"):
            col, t, s = T["warn"], tr('Databáze je zastaralá'), tr('Poslední aktualizace {v0}.').format(v0=human_ago(st['db']['newest_ts']))
        else:
            col, t, s = T["ok"], tr('Databáze je aktuální'), tr('Poslední aktualizace {v0} · celkem {total:,} signatur').format(v0=human_ago(st['db']['newest_ts']), total=st['db']['total']).replace(",", i18n.thousands())
        self.db_icon.setPixmap(pixmap("database", col, 34))
        c = qc(col, 40)
        self.db_icon.setStyleSheet(f"background:rgba({c.red()},{c.green()},{c.blue()},40);border-radius:16px;")
        self.db_title.setText(t)
        self.db_sub.setText(s)
        fc = st["freshclam"]
        self.auto_t.setCheckedSilently(fc["enabled"])
        self.auto_t.setEnabled(bool(fc["unit"]))
        self.db_table.setRowCount(0)
        for i in st["db"]["items"]:
            r = self.db_table.rowCount()
            self.db_table.insertRow(r)
            self.db_table.setItem(r, 0, item(i["label"], tip=i["file"]))
            self.db_table.setItem(r, 1, item(i["version"] or "—"))
            self.db_table.setItem(r, 2, item(f"{i['signatures']:,}".replace(",", i18n.thousands())))
            self.db_table.setItem(r, 3, item(time.strftime(tr('%d. %m. %Y %H:%M'), time.localtime(i["ts"]))))
        self.db_dir.setText(tr('Složka databáze: {dir}').format(dir=st['db']['dir']))
        self.app_lbl.setText(tr('Jádro ClamAV: {v0} · služba clamd: ').format(v0=st['engine'] or tr('nenainstalováno'))
                             + (tr('běží') if st["clamd"]["alive"] else tr('neběží')))
        run_async(updater.freshclam_last_log, 12,
                  on_done=lambda ls: self.log_box.setPlainText("\n".join(updater.parse_freshclam_line(l) for l in ls)))

    def _check_app(self):
        self.app_btn.setEnabled(False)
        self.app_btn.setText(tr('Kontroluji…'))

        def done(info_):
            self.app_btn.setEnabled(True)
            self.app_btn.setText(tr('Zkontrolovat aktualizace programu'))
            if info_:
                self.win.offer_app_update(info_)
            else:
                self.toast(tr('Máte nejnovější verzi {VERSION}.').format(VERSION=VERSION), "ok")
        run_async(updater.check_app_update, on_done=done)


# =================================================================== OCHRANA

class ProtectionPage(Page):
    title = tr('Ochrana')
    subtitle = tr('Strážce hlídá soubory ve chvíli, kdy se objeví – ještě než je stihnete otevřít.')

    def __init__(self, core, win):
        super().__init__(core, win)
        c = core.c
        # real-time
        rt = Card()
        self.rt_t = Toggle(c.get("realtime_enabled"))
        self.rt_t.toggled.connect(self._rt)
        self.rt_row = SettingRow(tr('Ochrana v reálném čase'), "", self.rt_t, "shield")
        rt.lay.addWidget(self.rt_row)
        pr = QHBoxLayout()
        pb = btn(tr('Pozastavit ochranu'), "pause")
        m = QMenu(pb)
        m.addAction("Na 10 minut", lambda: core.pause_protection(10))
        m.addAction("Na 1 hodinu", lambda: core.pause_protection(60))
        m.addAction("Na 4 hodiny", lambda: core.pause_protection(240))
        m.addAction(tr('Do restartu'), lambda: core.pause_protection(0))
        pb.setMenu(m)
        pr.addWidget(pb)
        pr.addWidget(btn(tr('Obnovit'), "play", None, core.resume_protection))
        pr.addStretch()
        rt.lay.addLayout(pr)
        rt.lay.addWidget(hline())
        rt.lay.addWidget(label(tr('Sledované složky'), "H3"))
        self.paths = QListWidget()
        self.paths.setMaximumHeight(150)
        rt.lay.addWidget(self.paths)
        bl = QHBoxLayout()
        bl.addWidget(btn(tr('Přidat složku'), "plus", None, self._add_path))
        bl.addWidget(btn(tr('Odebrat'), "minus", None, self._rm_path))
        bl.addWidget(btn(tr('Celá domovská složka'), "home", None, self._add_home))
        bl.addStretch()
        rt.lay.addLayout(bl)
        self.lay.addWidget(rt)

        # clamd
        cd = Card()
        self.clamd_btn = btn(tr('Nastavit automaticky'), "wrench", "Primary", lambda: win.fix("clamd"))
        self.clamd_row = SettingRow(tr('Služba clamd (rychlé jádro)'), "", self.clamd_btn, "cpu")
        cd.lay.addWidget(self.clamd_row)
        self.lay.addWidget(cd)

        # úsporný režim
        ec = Card()
        self.eco_t = Toggle(c.get("eco_mode"))
        self.eco_t.toggled.connect(self._eco)
        self.eco_row = SettingRow(
            tr('Úsporný režim paměti'),
            tr('Vypne službu clamd a ušetří přes 1 GB RAM. Ochrana v reálném čase pak kontroluje soubory v dávkách (se zpožděním několika sekund) a každá kontrola začíná načtením databáze (20–40 s). Vhodné pro slabší počítače.'),
            self.eco_t, "cpu")
        ec.lay.addWidget(self.eco_row)
        self.lay.addWidget(ec)

        # on-access
        oa = Card()
        self.oa_t = Toggle()
        self.oa_t.toggled.connect(self._oa)
        oa.lay.addWidget(SettingRow(
            tr('Systémová ochrana při přístupu (clamonacc)'),
            tr('Blokuje otevření infikovaného souboru ještě před jeho spuštěním – pro všechny programy a uživatele. Využívá jádro Linuxu (fanotify). Doporučeno pro pokročilé, vyžaduje službu clamd.'),
            self.oa_t, "lock"))
        self.lay.addWidget(oa)

        # USB
        us = Card()
        self.usb_cb = QComboBox()
        for k, t in (("ask", tr('Zeptat se')), ("scan", tr('Zkontrolovat automaticky')), ("off", tr('Nic nedělat'))):
            self.usb_cb.addItem(t, k)
        self.usb_cb.setCurrentIndex(max(0, self.usb_cb.findData(c.get("usb_autoscan"))))
        self.usb_cb.currentIndexChanged.connect(lambda: c.set("usb_autoscan", self.usb_cb.currentData()))
        us.lay.addWidget(SettingRow(tr('Po připojení flashky nebo disku'), tr('Výměnná média jsou častým zdrojem nákazy.'), self.usb_cb, "usb"))
        self.lay.addWidget(us)

        # plánovač
        sc = Card()
        sc.lay.addWidget(SettingRow(tr('Plánovaná kontrola'), tr('Běží na pozadí přes systemd, i když je okno zavřené. Zmeškaný termín se dožene.'), None, "clock"))
        g = QHBoxLayout()
        self.s_mode = QComboBox()
        for k, t in (("off", tr('Vypnuto')), ("daily", tr('Denně')), ("weekly", tr('Týdně'))):
            self.s_mode.addItem(t, k)
        self.s_day = QComboBox()
        for i, d in enumerate([tr('pondělí'), tr('úterý'), tr('středa'), tr('čtvrtek'), tr('pátek'), tr('sobota'), tr('neděle')], 1):
            self.s_day.addItem(d, i)
        self.s_time = QTimeEdit()
        self.s_time.setDisplayFormat("HH:mm")
        self.s_type = QComboBox()
        self.s_type.addItem(tr('Chytrá kontrola'), "smart")
        self.s_type.addItem(tr('Úplná kontrola'), "full")
        self.s_mode.setCurrentIndex(max(0, self.s_mode.findData(c.get("schedule"))))
        self.s_day.setCurrentIndex(max(0, self.s_day.findData(c.get("schedule_day"))))
        hh, mm = (c.get("schedule_time") or "12:30").split(":")
        self.s_time.setTime(QTime(int(hh), int(mm)))
        self.s_type.setCurrentIndex(max(0, self.s_type.findData(c.get("schedule_type"))))
        for w_, lbl in ((self.s_mode, tr('Jak často')), (self.s_day, tr('Den')), (self.s_time, tr('Čas')), (self.s_type, tr('Typ'))):
            v = QVBoxLayout()
            v.addWidget(label(lbl, "Muted"))
            v.addWidget(w_)
            g.addLayout(v)
        g.addStretch()
        sv = QVBoxLayout()
        sv.addWidget(QLabel(" "))
        sv.addWidget(btn(tr('Uložit plán'), "check", "Primary", self._save_schedule))
        g.addLayout(sv)
        sc.lay.addLayout(g)
        self.next_lbl = label("", "Muted")
        sc.lay.addWidget(self.next_lbl)
        self.s_mode.currentIndexChanged.connect(self._sched_ui)
        self._sched_ui()
        self.lay.addWidget(sc)
        self.lay.addStretch()
        self._fill_paths()
        core.realtime_state.connect(lambda m, t: self._rt_desc())

    def _sched_ui(self):
        m = self.s_mode.currentData()
        self.s_day.setEnabled(m == "weekly")
        self.s_time.setEnabled(m != "off")
        self.s_type.setEnabled(m != "off")

    def _save_schedule(self):
        c = self.core.c
        c.set("schedule", self.s_mode.currentData(), False)
        c.set("schedule_day", self.s_day.currentData(), False)
        c.set("schedule_time", self.s_time.time().toString("HH:mm"), False)
        c.set("schedule_type", self.s_type.currentData())
        ok = system.set_schedule(c.get("schedule"), c.get("schedule_time"), c.get("schedule_day"), c.get("schedule_type"))
        self.toast(tr('Plán kontrol uložen.') if ok else tr('Plán se nepodařilo nastavit (systemd --user).'), "ok" if ok else "danger")
        self.core.refresh()

    def _fill_paths(self):
        self.paths.clear()
        for p in self.core.c.get("realtime_paths"):
            it = QListWidgetItem(icon("folder", T["muted"], 18), p)
            if not os.path.isdir(p):
                it.setForeground(qc("muted"))
                it.setToolTip(tr('Složka neexistuje'))
            self.paths.addItem(it)

    def _save_paths(self, paths):
        self.core.c.set("realtime_paths", paths)
        self._fill_paths()
        self.core.start_realtime()

    def _add_path(self):
        d = QFileDialog.getExistingDirectory(self, tr('Sledovat složku'), HOME)
        if d and d not in self.core.c.get("realtime_paths"):
            self._save_paths(self.core.c.get("realtime_paths") + [d])

    def _add_home(self):
        if HOME not in self.core.c.get("realtime_paths"):
            self._save_paths([p for p in self.core.c.get("realtime_paths") if not p.startswith(HOME + "/")] + [HOME])
            self.toast(tr('Sleduje se celá domovská složka (kromě mezipaměti).'), "ok")

    def _rm_path(self):
        it = self.paths.currentItem()
        if it:
            self._save_paths([p for p in self.core.c.get("realtime_paths") if p != it.text()])

    def _rt(self, on):
        self.core.c.set("realtime_enabled", on)
        if on:
            self.core.paused_until = None
        self.core.start_realtime()
        self.core.refresh()

    def _rt_desc(self):
        m = self.core.rt_mode
        if not self.core.c.get("realtime_enabled"):
            d = tr('Vypnuto – nově stažené soubory se nekontrolují.')
        elif self.core.paused_until:
            d = tr('Pozastaveno do {t}').format(t=time.strftime("%H:%M", time.localtime(self.core.paused_until)))
        elif m == "clamd":
            d = tr('Aktivní · zkontrolováno {scanned} souborů, zablokováno {detected}').format(scanned=self.core.guard.scanned, detected=self.core.guard.detected)
        elif m == "limited" and self.core.c.get("eco_mode"):
            d = tr('Aktivní v úsporném režimu · soubory se kontrolují v dávkách · zkontrolováno {scanned}, zablokováno {detected}').format(scanned=self.core.guard.scanned, detected=self.core.guard.detected)
        elif m == "limited":
            d = tr('Omezený režim – bez služby clamd se soubory kontrolují v dávkách a pomaleji.')
        else:
            d = self.core.rt_text
        self.rt_row.desc.setText(d)
        self.rt_row.desc.show()

    def _eco(self, on):
        if on and not confirm(self, tr('Zapnout úsporný režim?'),
                              tr('Služba clamd se vypne a uvolní přes 1 GB paměti.<br>Ochrana zůstane zapnutá, jen bude pomalejší. Systémová ochrana při přístupu se vypne.'), tr('Zapnout')):
            self.eco_t.setCheckedSilently(False)
            return
        self.eco_t.setEnabled(False)
        self.eco_row.desc.setText(tr('Přepínám… (') + (tr('vypínám clamd') if on else tr('spouštím clamd a načítám databázi')) + ")")

        def done(ok, msg):
            self.eco_t.setEnabled(True)
            if not ok:
                self.eco_t.setCheckedSilently(not on)
                self.toast(tr('Nepodařilo se přepnout: ') + msg[-150:], "danger")
            else:
                self.toast(tr('Úsporný režim zapnut.') if on else tr('Úsporný režim vypnut – clamd běží.'), "ok")
        self.core.set_eco(on, done)

    def _oa(self, on):
        if on:
            if not (self.core.status and self.core.status["clamd"]["alive"]):
                self.toast(tr('Nejprve nastavte službu clamd.'), "warn")
                self.oa_t.setCheckedSilently(False)
                return
            dlg = HelperDialog(self, tr('Zapínám systémovou ochranu'), ["onaccess-enable"] + [
                p for p in self.core.c.get("realtime_paths") if os.path.isdir(p)],
                success_text=tr('Systémová ochrana zapnuta'))
        else:
            dlg = HelperDialog(self, tr('Vypínám systémovou ochranu'), ["onaccess-disable"],
                               success_text=tr('Systémová ochrana vypnuta'))
        dlg.exec()
        if not dlg.ok:
            self.oa_t.setCheckedSilently(not on)
        self.core.refresh()

    def on_status(self, st):
        self._rt_desc()
        self.rt_t.setCheckedSilently(self.core.c.get("realtime_enabled"))
        self.oa_t.setCheckedSilently(st["onaccess"])
        cd = st["clamd"]
        eco = self.core.c.get("eco_mode")
        self.eco_t.setCheckedSilently(eco)
        self.oa_t.setEnabled(not eco)
        self.clamd_btn.setEnabled(not eco)
        mem = tr(' · paměť {v0}').format(v0=human_size(st['clamd_mem'])) if st.get("clamd_mem") else ""
        if eco:
            self.clamd_row.desc.show()
            self.clamd_row.desc.setText(tr('Vypnuto úsporným režimem – kontroly používají clamscan.'))
            self.clamd_btn.setText(tr('Nastavit automaticky'))
        elif cd["alive"]:
            self.clamd_row.desc.show()
            self.clamd_row.desc.setText(tr('Běží ({v0}){mem} – databáze je jednou v paměti, kontroly i ochrana ji sdílejí a začínají okamžitě.').format(v0=cd['unit'] or 'clamd', mem=mem)
                                        + ("" if st.get("clamd_synced") else tr(' Nastavení ochrany ještě nebylo předáno.')))
            self.clamd_btn.setText(tr('Znovu nastavit'))
            self.clamd_btn.setObjectName("")
        else:
            self.clamd_row.desc.show()
            self.clamd_row.desc.setText(tr('Neběží. Bez ní je ochrana v reálném čase pomalejší. Strážce ji nastaví za vás (instalace, konfigurace, SELinux, spuštění).'))
            self.clamd_btn.setText(tr('Nastavit automaticky'))
            self.clamd_btn.setObjectName("Primary")
        self.clamd_btn.style().unpolish(self.clamd_btn)
        self.clamd_btn.style().polish(self.clamd_btn)
        self.next_lbl.setText(tr('Příští kontrola: {next_scheduled}').format(next_scheduled=st['next_scheduled']) if st["next_scheduled"] else tr('Plánovaná kontrola není aktivní.'))


# =================================================================== KARANTÉNA

class QuarantinePage(Page):
    title = tr('Karanténa')
    subtitle = tr('Soubory v karanténě jsou zašifrované a nemohou nic provést. Můžete je obnovit, odeslat k analýze nebo trvale smazat.')

    def __init__(self, core, win):
        super().__init__(core, win)
        card = Card()
        top = QHBoxLayout()
        self.sum_lbl = label("", "H3")
        top.addWidget(self.sum_lbl)
        top.addStretch()
        top.addWidget(btn(tr('Smazat vše'), "trash", None, self._del_all))
        card.lay.addLayout(top)
        self.t = table([tr('Soubor'), tr('Detekce'), tr('Původní umístění'), tr('Datum'), tr('Velikost')], 2)
        self.t.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.t.setMinimumHeight(380)
        self.t.doubleClicked.connect(lambda: self._detail())
        card.lay.addWidget(self.t)
        bl = QHBoxLayout()
        bl.addWidget(btn(tr('Obnovit'), "restore", None, lambda: self._restore(False)))
        bl.addWidget(btn(tr('Obnovit a povolit'), "check", None, lambda: self._restore(True)))
        bl.addWidget(btn(tr('Obnovit jinam…'), "folder", None, self._restore_to))
        bl.addWidget(btn(tr('Odeslat k analýze'), "send", None, self._submit))
        bl.addStretch()
        bl.addWidget(btn(tr('Smazat'), "trash", "Danger", self._delete))
        card.lay.addLayout(bl)
        self.lay.addWidget(card)
        self.empty = Card(pad=40)
        ic = QLabel()
        ic.setPixmap(pixmap("box", T["muted"], 48))
        ic.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.empty.lay.addWidget(ic)
        e = label(tr('Karanténa je prázdná'), "H2")
        e.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.empty.lay.addWidget(e)
        self.lay.addWidget(self.empty)
        self.card = card
        self.lay.addStretch()
        core.quarantine_changed.connect(self.reload)
        self.reload()

    def reload(self):
        items = quarantine.items()
        self.card.setVisible(bool(items))
        self.empty.setVisible(not items)
        self.sum_lbl.setText(f"{plural(len(items), 'položka', 'položky', 'položek')} · {human_size(sum(i['size'] for i in items))}")
        self.t.setRowCount(0)
        for m in items:
            r = self.t.rowCount()
            self.t.insertRow(r)
            self.t.setItem(r, 0, item(m["name"], m["id"]))
            sev = clamav.severity(m["signature"])
            self.t.setItem(r, 1, item(clamav.describe_signature(m["signature"]), tip=m["signature"],
                                      color=SEV_LABEL[sev][1]))
            self.t.setItem(r, 2, item(os.path.dirname(m["path"])))
            self.t.setItem(r, 3, item(time.strftime(tr('%d. %m. %Y %H:%M'), time.localtime(m["ts"]))))
            self.t.setItem(r, 4, item(human_size(m["size"])))
        self.win.set_badge("quarantine", len(items))

    def _ids(self):
        rows = sorted({i.row() for i in self.t.selectedIndexes()})
        return [self.t.item(r, 0).data(Qt.ItemDataRole.UserRole) for r in rows]

    def _detail(self):
        ids = self._ids()
        if not ids:
            return
        m = quarantine.get(ids[0])
        info(self, m["name"], tr('Detekce: {signature}<br>{v0}<br><br>Původně: {path}<br>SHA-256: <small>{sha256}</small><br>Zdroj: {source}').format(signature=m['signature'], v0=clamav.describe_signature(m['signature']), path=m['path'], sha256=m['sha256'], source=m['source']))

    def _restore(self, allow):
        ids = self._ids()
        if not ids:
            return
        if not confirm(self, tr('Obnovit soubory?'), tr('Obnovujte jen soubory, kterým opravdu věříte.')
                       + (tr(' Soubory budou zároveň přidány mezi povolené, takže už nebudou hlášeny.') if allow else ""),
                       tr('Obnovit'), not allow):
            return
        for qid in ids:
            m = quarantine.get(qid)
            self.core.guard.skip(m["path"], 15)
            if allow:
                signatures.allow_hash(m["sha256"], m["size"], m["name"])
            ok, msg = quarantine.restore(qid)
            self.toast(("Obnoveno: " if ok else "Chyba: ") + msg, "ok" if ok else "danger")
        if allow:
            self.core.schedule_apply()
        self.reload()
        self.core.refresh()

    def _restore_to(self):
        ids = self._ids()
        if not ids:
            return
        d = QFileDialog.getExistingDirectory(self, tr('Obnovit do složky'), HOME)
        if not d:
            return
        for qid in ids:
            m = quarantine.get(qid)
            dest = os.path.join(d, m["name"])
            self.core.guard.skip(dest, 15)
            ok, msg = quarantine.restore(qid, dest)
            self.toast(("Obnoveno: " if ok else "Chyba: ") + msg, "ok" if ok else "danger")
        self.reload()

    def _submit(self):
        ids = self._ids()
        if ids:
            m = quarantine.get(ids[0])
            self.win.go("tools")
            self.win.tools.prefill_submit(None, m["signature"], qid=ids[0], fp=True)

    def _delete(self):
        ids = self._ids()
        if ids and confirm(self, tr('Trvale smazat?'), tr('Smazat {n} položek z karantény? Nelze vrátit.').format(n=len(ids)), tr('Smazat'), True):
            for qid in ids:
                quarantine.delete(qid)
            self.reload()
            self.core.refresh()

    def _del_all(self):
        if quarantine.items() and confirm(self, tr('Vyprázdnit karanténu?'), tr('Všechny soubory budou trvale smazány.'), tr('Smazat vše'), True):
            for m in quarantine.items():
                quarantine.delete(m["id"])
            self.reload()
            self.core.refresh()


# =================================================================== NÁSTROJE

class ToolsPage(Page):
    title = tr('Nástroje')
    subtitle = tr('Pokročilé funkce ClamAV v jednoduché podobě.')

    def __init__(self, core, win):
        super().__init__(core, win)
        self.tabs = QTabWidget()
        self.tabs.addTab(self._test_tab(), icon("flask", T["muted"], 16), tr('Test ochrany'))
        self.tabs.addTab(self._except_tab(), icon("check", T["muted"], 16), tr('Výjimky'))
        self.tabs.addTab(self._custom_tab(), icon("database", T["muted"], 16), tr('Vlastní detekce'))
        self.tabs.addTab(self._submit_tab(), icon("send", T["muted"], 16), tr('Odeslat vzorek'))
        self.tabs.addTab(self._diag_tab(), icon("cpu", T["muted"], 16), tr('Diagnostika'))
        self.lay.addWidget(self.tabs, 1)
        self.submit_qid = None
        self.rt_wait = None
        core.realtime_threat.connect(self._rt_hit)

    # ---- test
    def _test_tab(self):
        w = QWidget()
        l = QVBoxLayout(w)
        l.setContentsMargins(0, 16, 0, 0)
        l.setSpacing(14)
        c = Card()
        c.lay.addWidget(label(tr('Ověřte, že ochrana opravdu funguje'), "H2"))
        c.lay.addWidget(label(tr('Test používá mezinárodní testovací soubor EICAR. Je zcela neškodný – jen ho všechny antiviry záměrně rozpoznávají jako hrozbu.'), "Muted", wrap=True))
        row = QHBoxLayout()
        row.addWidget(btn(tr('Otestovat kontrolu souborů'), "scan", "Primary", self._test_scan))
        row.addWidget(btn(tr('Otestovat ochranu v reálném čase'), "shield", None, self._test_rt))
        row.addStretch()
        c.lay.addLayout(row)
        self.test_out = label("", "H3", wrap=True)
        c.lay.addWidget(self.test_out)
        l.addWidget(c)
        l.addStretch()
        return w

    def _test_scan(self):
        self.test_out.setText(tr('Testuji…'))
        d = tempfile.mkdtemp(prefix="strazce-test-")
        p = os.path.join(d, "eicar-test.com")
        with open(p, "wb") as f:
            f.write(EICAR)

        def work():
            # jen oficiální databáze – vlastní výjimky (např. povolený EICAR) nesmí test zkreslit
            exe = clamav.which("clamscan")
            args = [a for a in clamav.build_clamscan_args(self.core.c) if not a.startswith("--database=")]
            rc, out, err = clamav.run([exe, *args, *clamav.official_db_args(), "--no-summary", "--stdout", p], 300)
            shutil.rmtree(d, ignore_errors=True)
            found = [ln.rsplit(": ", 1)[1][:-6] for ln in out.splitlines() if ln.endswith(" FOUND") and ": " in ln]
            return found

        def done(found):
            if found:
                self.test_out.setText(tr('✅ Funguje! Testovací soubor rozpoznán jako {v0}.').format(v0=found[0]))
                self.test_out.setStyleSheet(f"color:{T['ok']};")
            else:
                self.test_out.setText(tr('❌ Testovací soubor nebyl rozpoznán. Zkontrolujte virovou databázi.'))
                self.test_out.setStyleSheet(f"color:{T['danger']};")
        run_async(work, on_done=done)

    def _test_rt(self):
        paths = [p for p in self.core.c.get("realtime_paths") if os.path.isdir(p) and os.access(p, os.W_OK)]
        if not self.core.c.get("realtime_enabled") or not paths:
            self.test_out.setText(tr('Ochrana v reálném čase je vypnutá.'))
            return
        import hashlib
        if any(a["hash"] == hashlib.sha256(EICAR).hexdigest() for a in signatures.allowed()):
            self.test_out.setStyleSheet(f"color:{T['warn']};")
            self.test_out.setText(tr('Testovací soubor EICAR máte v povolených souborech (Výjimky) – ochrana ho proto záměrně propustí. Odeberte ho z výjimek a test zopakujte.'))
            return
        g = self.core.guard
        if not g.running:
            self.core.start_realtime()
        if not g.running:
            from .. import realtime as rtm
            why = tr('chybí knihovna python3-watchdog') if not rtm.HAVE_WATCHDOG else (self.core.rt_text or tr('neznámý důvod'))
            self.test_out.setStyleSheet(f"color:{T['danger']};")
            self.test_out.setText(tr('❌ Ochrana v reálném čase neběží: {why}.').format(why=why))
            return
        watched = [p for p in g.paths if os.access(p, os.W_OK)]
        target = DOWNLOADS if DOWNLOADS in watched else (watched[0] if watched else paths[0])
        p = os.path.join(target, "strazce-test-eicar.com")
        self._rt_events_before = g.events
        with open(p, "wb") as f:
            f.write(EICAR)
        self.rt_wait = p
        self.test_out.setStyleSheet("")
        limit = 20 if g.mode == "clamd" else 75   # bez clamd se nejdřív načítá databáze
        self._rt_limit = limit
        self.test_out.setText(tr('Vytvořen testovací soubor v {target} – čekám na zásah ochrany (max. {limit} s)…').format(target=target, limit=limit))
        QTimer.singleShot(limit * 1000, lambda p=p: self._rt_timeout() if self.rt_wait == p else None)

    def _rt_hit(self, path, sig, q, msg):
        if self.rt_wait and path == self.rt_wait:
            self.rt_wait = None
            self.test_out.setText(tr('✅ Ochrana v reálném čase zasáhla během pár sekund ({sig}).').format(sig=sig))
            self.test_out.setStyleSheet(f"color:{T['ok']};")

    def _rt_timeout(self):
        if self.rt_wait:
            try:
                os.remove(self.rt_wait)
            except OSError:
                pass
            g = self.core.guard
            seen = g.events > getattr(self, "_rt_events_before", 0)
            info_lines = [
                tr('Sledování: {v0} · režim: {mode}').format(v0=tr('běží') if g.running else tr('neběží'), mode=g.mode)
                + (f" ({g.transport})" if g.transport else ""),
                tr('Sledované složky: {v0}').format(v0=', '.join(g.paths) or '—'),
                (tr('Událost o novém souboru dorazila') if seen else tr('Událost o novém souboru NEDORAZILA (problém se sledováním složky)')),
                tr('Zkontrolováno souborů: {scanned}, zablokováno: {detected}').format(scanned=g.scanned, detected=g.detected),
            ]
            if g.last_error:
                info_lines.append(tr('Poslední chyba: {last_error}').format(last_error=g.last_error))
            if clamav._TRANSPORT.get("error"):
                info_lines.append(tr('Test clamd: {error}').format(error=clamav._TRANSPORT['error']))
            self.rt_wait = None
            self.test_out.setText(tr('❌ Ochrana nezasáhla do {v0} s.\n').format(v0=getattr(self, '_rt_limit', 20)) + "\n".join(info_lines))
            self.test_out.setStyleSheet(f"color:{T['danger']};")
            database.log("realtime", "warning", tr('Test ochrany v reálném čase selhal'), "\n".join(info_lines))

    # ---- výjimky
    def _except_tab(self):
        w = QWidget()
        l = QVBoxLayout(w)
        l.setContentsMargins(0, 16, 0, 0)
        c1 = Card()
        c1.lay.addWidget(label(tr('Povolené soubory'), "H3"))
        c1.lay.addWidget(label(tr('Soubory, které ClamAV hlásil omylem (falešný poplach). Povolení platí jen pro přesně tento obsah souboru – pokud se změní, bude znovu kontrolován.'), "Muted", wrap=True))
        self.allow_t = table([tr('Název'), "SHA-256", tr('Velikost')], 1)
        self.allow_t.setMinimumHeight(150)
        c1.lay.addWidget(self.allow_t)
        b = QHBoxLayout()
        b.addWidget(btn(tr('Povolit soubor…'), "plus", None, self._allow_add))
        b.addWidget(btn(tr('Odebrat'), "minus", None, self._allow_rm))
        b.addStretch()
        c1.lay.addLayout(b)
        l.addWidget(c1)
        c2 = Card()
        c2.lay.addWidget(label(tr('Ignorované typy detekcí'), "H3"))
        c2.lay.addWidget(label(tr('Názvy signatur ClamAV, které se nebudou hlásit nikde.'), "Muted", wrap=True))
        self.ign_l = QListWidget()
        self.ign_l.setMaximumHeight(130)
        c2.lay.addWidget(self.ign_l)
        b2 = QHBoxLayout()
        b2.addWidget(btn(tr('Přidat…'), "plus", None, self._ign_add))
        b2.addWidget(btn(tr('Odebrat'), "minus", None, self._ign_rm))
        b2.addStretch()
        c2.lay.addLayout(b2)
        l.addWidget(c2)
        l.addStretch()
        return w

    def _fill_except(self):
        self.allow_t.setRowCount(0)
        for a in signatures.allowed():
            r = self.allow_t.rowCount()
            self.allow_t.insertRow(r)
            self.allow_t.setItem(r, 0, item(a["name"], a["line"]))
            self.allow_t.setItem(r, 1, item(a["hash"]))
            self.allow_t.setItem(r, 2, item(human_size(int(a["size"])) if a["size"].isdigit() else a["size"]))
        self.ign_l.clear()
        self.ign_l.addItems(signatures.ignored())

    def _allow_add(self):
        files, _ = QFileDialog.getOpenFileNames(self, tr('Povolit soubory'), HOME)
        for f in files:
            signatures.allow_file(f)
        self._changed()
        self._fill_except()

    def _allow_rm(self):
        r = self.allow_t.currentRow()
        if r >= 0:
            signatures.remove_allowed(self.allow_t.item(r, 0).data(Qt.ItemDataRole.UserRole))
            self._changed()
            self._fill_except()

    def _ign_add(self):
        s, ok = QInputDialog.getText(self, tr('Ignorovat detekci'), tr('Název signatury (např. PUA.Win.Tool.Agent-1):'))
        if ok and s.strip():
            signatures.ignore_signature(s.strip())
            self._changed()
            self._fill_except()

    def _ign_rm(self):
        it = self.ign_l.currentItem()
        if it:
            signatures.remove_ignored(it.text())
            self._changed()
            self._fill_except()

    # ---- vlastní detekce
    def _custom_tab(self):
        w = QWidget()
        l = QVBoxLayout(w)
        l.setContentsMargins(0, 16, 0, 0)
        c1 = Card()
        c1.lay.addWidget(label(tr('Soubory označené jako škodlivé'), "H3"))
        c1.lay.addWidget(label(tr('Víte o souboru, který je nebezpečný, ale ClamAV ho nepozná? Označte ho a Strážce ho bude hledat všude (podle otisku SHA-256).'), "Muted", wrap=True))
        self.block_t = table([tr('Detekce'), "SHA-256"], 1)
        self.block_t.setMinimumHeight(120)
        c1.lay.addWidget(self.block_t)
        b = QHBoxLayout()
        b.addWidget(btn(tr('Označit soubor…'), "plus", None, self._block_add))
        b.addWidget(btn(tr('Odebrat'), "minus", None, self._block_rm))
        b.addStretch()
        c1.lay.addLayout(b)
        l.addWidget(c1)
        c2 = Card()
        c2.lay.addWidget(label(tr('Další databáze signatur a pravidla YARA'), "H3"))
        c2.lay.addWidget(label(tr('Importujte databáze třetích stran (.ndb, .hdb, .ldb, .cdb, …) nebo pravidla YARA (.yar). ClamAV je před importem ověří.'), "Muted", wrap=True))
        self.imp_l = QListWidget()
        self.imp_l.setMaximumHeight(120)
        c2.lay.addWidget(self.imp_l)
        b2 = QHBoxLayout()
        b2.addWidget(btn(tr('Importovat…'), "plus", None, self._imp_add))
        b2.addWidget(btn(tr('Odebrat'), "minus", None, self._imp_rm))
        b2.addStretch()
        b2.addWidget(btn(tr('Použít i pro systémovou ochranu'), "lock", "Primary", self._sync))
        c2.lay.addLayout(b2)
        c2.lay.addWidget(label(tr('Výjimky a vlastní detekce platí okamžitě. Rychlému jádru clamd a ochraně při přístupu se předají automaticky (případně potvrďte heslo).'), "Muted", wrap=True))
        l.addWidget(c2)
        l.addStretch()
        return w

    def _fill_custom(self):
        self.block_t.setRowCount(0)
        for b in signatures.blocked():
            r = self.block_t.rowCount()
            self.block_t.insertRow(r)
            self.block_t.setItem(r, 0, item(b["name"], b["line"]))
            self.block_t.setItem(r, 1, item(b["hash"]))
        self.imp_l.clear()
        for i in signatures.imported():
            self.imp_l.addItem(QListWidgetItem(icon("database", T["muted"], 16), f"{i['file']}  ({human_size(i['size'])})"))

    def _block_add(self):
        files, _ = QFileDialog.getOpenFileNames(self, tr('Označit jako škodlivé'), HOME)
        for f in files:
            if not signatures.block_file(f):
                self.toast(tr('{v0}: příliš malý soubor (ClamAV kontroluje až od 6 bajtů).').format(v0=os.path.basename(f)), "warn")
        self._changed()
        self._fill_custom()

    def _block_rm(self):
        r = self.block_t.currentRow()
        if r >= 0:
            signatures.remove_blocked(self.block_t.item(r, 0).data(Qt.ItemDataRole.UserRole))
            self._changed()
            self._fill_custom()

    def _imp_add(self):
        files, _ = QFileDialog.getOpenFileNames(self, tr('Importovat signatury'), HOME,
                                                tr('Signatury ClamAV/YARA (*.ndb *.hdb *.hsb *.ldb *.cdb *.mdb *.msb *.yar *.yara *.ign2 *.fp *.sfp *.cvd *.cld *.wdb *.pdb *.ftm *.cbc)'))
        for f in files:
            ok, msg = signatures.import_file(f)
            self.toast((tr('Importováno: ') + os.path.basename(f)) if ok else msg, "ok" if ok else "danger")
        self._changed()
        self._fill_custom()

    def _imp_rm(self):
        it = self.imp_l.currentItem()
        if it:
            signatures.remove_imported(it.text().split("  (")[0])
            self._changed()
            self._fill_custom()

    def _changed(self):
        self.core.schedule_apply()

    def _sync(self):
        self.core.apply_clamd_config(quiet=False)

    # ---- odeslání vzorku
    def _submit_tab(self):
        w = QWidget()
        l = QVBoxLayout(w)
        l.setContentsMargins(0, 16, 0, 0)
        c = Card()
        c.lay.addWidget(label(tr('Pomozte zlepšit ClamAV'), "H2"))
        c.lay.addWidget(label(tr('Odešlete soubor analytikům Cisco Talos, kteří ClamAV vyvíjejí. Nahlaste virus, který nebyl rozpoznán, nebo neškodný soubor, který byl označen omylem.'), "Muted", wrap=True))
        g = QGridLayout()
        g.setVerticalSpacing(10)
        self.sub_kind = QComboBox()
        self.sub_kind.addItem(tr('Nerozpoznaný virus (soubor JE škodlivý)'), "fn")
        self.sub_kind.addItem(tr('Falešný poplach (soubor NENÍ škodlivý)'), "fp")
        self.sub_file = QLineEdit()
        self.sub_file.setPlaceholderText(tr('Cesta k souboru'))
        fb = btn(tr('Vybrat…'), "folder", None, self._sub_pick)
        self.sub_name = QLineEdit()
        self.sub_name.setPlaceholderText(tr('Název detekce nebo krátký popis'))
        self.sub_mail = QLineEdit(self.core.c.get("submit_email"))
        self.sub_mail.setPlaceholderText(tr('váš@email.cz (vyžaduje Talos)'))
        g.addWidget(label(tr('Typ hlášení'), "Muted"), 0, 0)
        g.addWidget(self.sub_kind, 0, 1, 1, 2)
        g.addWidget(label(tr('Soubor'), "Muted"), 1, 0)
        g.addWidget(self.sub_file, 1, 1)
        g.addWidget(fb, 1, 2)
        g.addWidget(label(tr('Název / popis'), "Muted"), 2, 0)
        g.addWidget(self.sub_name, 2, 1, 1, 2)
        g.addWidget(label("E-mail", "Muted"), 3, 0)
        g.addWidget(self.sub_mail, 3, 1, 1, 2)
        c.lay.addLayout(g)
        r = QHBoxLayout()
        r.addStretch()
        self.sub_btn = btn(tr('Odeslat'), "send", "Primary", self._sub_send)
        r.addWidget(self.sub_btn)
        c.lay.addLayout(r)
        self.sub_out = label("", "Muted", wrap=True)
        c.lay.addWidget(self.sub_out)
        l.addWidget(c)
        l.addStretch()
        return w

    def prefill_submit(self, path, sig, qid=None, fp=False):
        self.tabs.setCurrentIndex(3)
        self.submit_qid = qid
        self.sub_kind.setCurrentIndex(1 if fp else 0)
        self.sub_file.setText(path or (tr('(z karantény) {name}').format(name=quarantine.get(qid)['name']) if qid else ""))
        self.sub_name.setText(sig or "")

    def _sub_pick(self):
        f, _ = QFileDialog.getOpenFileName(self, tr('Soubor k odeslání'), HOME)
        if f:
            self.submit_qid = None
            self.sub_file.setText(f)

    def _sub_send(self):
        exe = clamav.which("clamsubmit")
        if not exe:
            self.sub_out.setText(tr('Nástroj clamsubmit není nainstalován (součást balíčku ClamAV).'))
            return
        mail = self.sub_mail.text().strip()
        name = self.sub_name.text().strip() or "Strazce report"
        if "@" not in mail:
            self.sub_out.setText(tr('Zadejte platný e-mail.'))
            return
        self.core.c.set("submit_email", mail)
        tmp = None
        path = self.sub_file.text().strip()
        if self.submit_qid:
            tmp = quarantine.export_temp(self.submit_qid)
            path = tmp
        if not path or not os.path.isfile(path):
            self.sub_out.setText(tr('Vyberte existující soubor.'))
            return
        flag = "-p" if self.sub_kind.currentData() == "fp" else "-n"
        self.sub_btn.setEnabled(False)
        self.sub_out.setText(tr('Odesílám…'))

        def work():
            r = subprocess.run([exe, "-e", mail, "-N", name, flag, path], capture_output=True, text=True, timeout=300)
            if tmp:
                os.remove(tmp)
            return r.returncode, (r.stdout + r.stderr).strip()

        def done(res):
            rc, out = res
            self.sub_btn.setEnabled(True)
            self.sub_out.setText(tr('✅ Odesláno, děkujeme.') if rc == 0 else tr('Odeslání selhalo: ') + out[-300:])
            database.log("system", "info" if rc == 0 else "warning", tr('Vzorek odeslán Cisco Talos') if rc == 0 else tr('Odeslání vzorku selhalo'), name)
        run_async(work, on_done=done, on_error=lambda e: (self.sub_btn.setEnabled(True), self.sub_out.setText(e)))

    # ---- diagnostika
    def _diag_tab(self):
        w = QWidget()
        l = QVBoxLayout(w)
        l.setContentsMargins(0, 16, 0, 0)
        b = QHBoxLayout()
        b.addWidget(btn(tr('Obnovit'), "update", None, self._diag))
        b.addWidget(btn(tr('Kopírovat'), "file", None, lambda: QGuiApplication.clipboard().setText(self.diag.toPlainText())))
        b.addStretch()
        l.addLayout(b)
        self.diag = QPlainTextEdit()
        self.diag.setObjectName("Console")
        self.diag.setReadOnly(True)
        self.diag.setMinimumHeight(420)
        l.addWidget(self.diag)
        return w

    def _diag(self):
        def work():
            out = [f"{APP_NAME} {VERSION}", f"Distribuce: {clamav.os_release().get('PRETTY_NAME', '?')}", ""]
            for k, v in clamav.installed().items():
                out.append(f"{k:12s} {v or '— nenalezeno'}")
            cs = clamav.clamd_status()
            out += ["", tr('clamd adresa: {address}').format(address=cs['address']), tr('clamd běží: {alive}').format(alive=cs['alive']), tr('clamd verze: {version}').format(version=cs['version'])]
            if cs["alive"]:
                try:
                    st = clamav.Clamd(timeout=5).stats()
                    if st:
                        out += ["", "== clamd STATS ==", st.strip()]
                except clamav.ClamdError:
                    pass
            out += ["", tr('== Parametry kontroly =='), " ".join(clamav.build_clamscan_args(self.core.c))]
            exe = clamav.which("clamconf")
            if exe:
                rc, o, e = clamav.run([exe, "-n"], 30)
                out += ["", "== clamconf ==", (o or e).strip()]
            return "\n".join(out)
        self.diag.setPlainText(tr('Načítám…'))
        run_async(work, on_done=self.diag.setPlainText)

    def on_show(self):
        self._fill_except()
        self._fill_custom()
        if not self.diag.toPlainText():
            self._diag()


# =================================================================== PROTOKOLY

class LogsPage(Page):
    title = tr('Protokoly')

    def __init__(self, core, win):
        super().__init__(core, win)
        top = QHBoxLayout()
        self.kind = QComboBox()
        for k, t in ((None, tr('Všechny události')), ("scan", tr('Kontroly')), ("realtime", tr('Ochrana v reálném čase')),
                     ("quarantine", tr('Karanténa')), ("threat", tr('Hrozby')), ("update", tr('Aktualizace')), ("system", tr('Systém'))):
            self.kind.addItem(t, k)
        self.kind.currentIndexChanged.connect(self.reload)
        self.search = QLineEdit()
        self.search.setPlaceholderText(tr('Hledat…'))
        self.search.textChanged.connect(lambda: self._deb.start(250))
        self._deb = QTimer(self)
        self._deb.setSingleShot(True)
        self._deb.timeout.connect(self.reload)
        top.addWidget(self.kind)
        top.addWidget(self.search, 1)
        top.addWidget(btn(tr('Exportovat…'), "external", None, self._export))
        top.addWidget(btn(tr('Vymazat'), "trash", None, self._clear))
        self.lay.addLayout(top)
        self.t = table(["", tr('Čas'), tr('Událost')], 2)
        self.t.setMinimumHeight(380)
        self.t.itemSelectionChanged.connect(self._sel)
        self.lay.addWidget(self.t, 1)
        self.detail = QPlainTextEdit()
        self.detail.setObjectName("Console")
        self.detail.setReadOnly(True)
        self.detail.setMaximumHeight(140)
        self.lay.addWidget(self.detail)

    def reload(self):
        self.rows = database.events(self.kind.currentData(), 1000, self.search.text().strip() or None)
        self.t.setRowCount(0)
        icons = {"info": ("info", "info"), "success": ("check", "ok"), "warning": ("alert", "warn"), "danger": ("alert", "danger")}
        for e in self.rows:
            r = self.t.rowCount()
            self.t.insertRow(r)
            ic, col = icons.get(e["level"], ("info", "info"))
            it = QTableWidgetItem()
            it.setIcon(icon(ic, T[col], 16))
            self.t.setItem(r, 0, it)
            self.t.setItem(r, 1, item(time.strftime(tr('%d. %m. %Y %H:%M:%S'), time.localtime(e["ts"]))))
            self.t.setItem(r, 2, item(e["title"]))

    def _sel(self):
        r = self.t.currentRow()
        if 0 <= r < len(self.rows):
            self.detail.setPlainText(self.rows[r]["detail"] or "")

    def _export(self):
        f, _ = QFileDialog.getSaveFileName(self, tr('Exportovat protokol'), os.path.join(HOME, "strazce-protokol.txt"))
        if f:
            with open(f, "w", encoding="utf-8") as fh:
                for e in self.rows:
                    fh.write(f"{time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(e['ts']))}\t{e['kind']}\t{e['level']}\t{e['title']}\n")
                    if e["detail"]:
                        fh.write("\t" + e["detail"].replace("\n", "\n\t") + "\n")
            self.toast(tr('Protokol uložen.'), "ok")

    def _clear(self):
        if confirm(self, tr('Vymazat protokol?'), tr('Statistiky kontrol zůstanou zachovány.'), tr('Vymazat'), True):
            database.clear()
            self.reload()

    def on_show(self):
        self.reload()


# =================================================================== NASTAVENÍ

ENGINE_FLAGS = [
    ("detect_pua", tr('Hledat potenciálně nechtěné aplikace (PUA)'), tr('Adware, toolbary, nástroje pro vzdálený přístup, crackery.')),
    ("heuristic_alerts", tr('Heuristická detekce'), tr('Hlásí podezřelé vlastnosti souborů i bez konkrétní signatury.')),
    ("alert_macros", tr('Upozornit na dokumenty s makry'), tr('Office dokumenty s VBA makry – častý způsob šíření.')),
    ("alert_encrypted", tr('Upozornit na šifrované archivy a dokumenty'), tr('Obsah nelze zkontrolovat – útočníci toho zneužívají.')),
    ("alert_broken", tr('Upozornit na poškozené spustitelné soubory'), tr('Poškozené programy (PE/ELF) bývají upravené malwarem.')),
    ("alert_exceeds_max", tr('Upozornit na soubory přesahující limity'), tr('Soubor se nepodařilo zkontrolovat celý.')),
    ("phishing_ssl", tr('Phishing: nesoulad SSL odkazů v e-mailech'), ""),
    ("phishing_cloak", tr('Phishing: maskované odkazy v e-mailech'), ""),
    ("scan_image_fuzzy", tr('Rozpoznávat obrázky podle podobnosti'), tr('Odhalí známé podvodné obrázky i po drobných úpravách.')),
]
SCAN_FLAGS = [
    ("scan_archives", "Archivy (ZIP, RAR, 7z, tar, ISO…)"), ("scan_mail", tr('E-maily a poštovní schránky')),
    ("scan_pdf", tr('PDF dokumenty')), ("scan_office", tr('Office dokumenty (Word, Excel, OneNote…)')),
    ("scan_html", "HTML, JavaScript a Flash"), ("scan_pe", tr('Programy pro Windows (PE)')),
    ("scan_elf", tr('Programy pro Linux (ELF)')), ("scan_images", tr('Obrázky')),
    ("bytecode", tr('Chytré detekce (bytecode signatury)')), ("allmatch", tr('Hledat všechny shody v souboru (pomalejší)')),
]


class SettingsPage(Page):
    title = tr('Nastavení')

    def __init__(self, core, win):
        super().__init__(core, win)
        c = core.c
        # úroveň ochrany
        lv = Card()
        lv.lay.addWidget(label(tr('Úroveň ochrany'), "H2"))
        row = QHBoxLayout()
        row.setSpacing(12)
        self.level_group = QButtonGroup(self)
        self.level_cards = {}
        for key, d in PROTECTION_LEVELS.items():
            f = QFrame()
            f.setObjectName("Card2")
            fl = QVBoxLayout(f)
            fl.setContentsMargins(16, 14, 16, 14)
            rb = QRadioButton(d["label"])
            rb.setStyleSheet("font-weight:700;font-size:14px;")
            self.level_group.addButton(rb)
            rb.toggled.connect(lambda on, k=key: on and self._level(k))
            fl.addWidget(rb)
            fl.addWidget(label(d["desc"], "Muted", wrap=True))
            row.addWidget(f, 1)
            self.level_cards[key] = (f, rb)
        lv.lay.addLayout(row)
        self.custom_lbl = label(tr('Používáte vlastní nastavení jádra.'), "Muted")
        lv.lay.addWidget(self.custom_lbl)
        self.adv_btn = btn(tr('Zobrazit pokročilá nastavení jádra ClamAV'), "settings", "Ghost", self._toggle_adv)
        lv.lay.addWidget(self.adv_btn, 0, Qt.AlignmentFlag.AlignLeft)
        self.adv = QWidget()
        al = QVBoxLayout(self.adv)
        al.setContentsMargins(0, 0, 0, 0)
        al.addWidget(hline())
        al.addWidget(label(tr('Detekce'), "H3"))
        self.eng_cb = {}
        for k, t, d in ENGINE_FLAGS:
            cb = QCheckBox(t)
            cb.setToolTip(d)
            cb.toggled.connect(lambda v, k=k: self._eng(k, v))
            self.eng_cb[k] = cb
            al.addWidget(cb)
        al.addWidget(label(tr('Kontrolované typy souborů'), "H3"))
        g = QGridLayout()
        self.scan_cb = {}
        for i, (k, t) in enumerate(SCAN_FLAGS):
            cb = QCheckBox(t)
            cb.setChecked(bool(c.get(k)))
            cb.toggled.connect(lambda v, k=k: (c.set(k, v), self.core.schedule_apply()))
            self.scan_cb[k] = cb
            g.addWidget(cb, i // 2, i % 2)
        al.addLayout(g)
        al.addWidget(label(tr('Limity'), "H3"))
        lg = QGridLayout()
        self.limits = {}
        for i, (k, t, mn, mx, suf) in enumerate([("max_filesize_mb", tr('Max. velikost souboru'), 1, 4000, " MB"),
                                                 ("max_scansize_mb", "Max. data z archivu", 1, 8000, " MB"),
                                                 ("max_recursion", tr('Max. vnoření archivů'), 1, 64, ""),
                                                 ("max_files", tr('Max. souborů v archivu'), 10, 1000000, "")]):
            sb = QSpinBox()
            sb.setRange(mn, mx)
            sb.setSuffix(suf)
            sb.setValue(int(c.get(k)))
            sb.valueChanged.connect(lambda v, k=k: (c.set(k, v), self.core.schedule_apply(4000)))
            lg.addWidget(label(t, "Muted"), i // 2, (i % 2) * 2)
            lg.addWidget(sb, i // 2, (i % 2) * 2 + 1)
        al.addLayout(lg)
        self.adv.hide()
        lv.lay.addWidget(self.adv)
        self.lay.addWidget(lv)

        # akce při nálezu
        ac = Card()
        ac.lay.addWidget(label(tr('Když najdu hrozbu'), "H2"))
        self.act_group = QButtonGroup(self)
        for k, t, d in (("quarantine", tr('Automaticky přesunout do karantény (doporučeno)'), tr('Nejbezpečnější. Soubor jde kdykoli obnovit.')),
                        ("ask", tr('Zeptat se mě'), tr('Ochrana v reálném čase přesto hrozbu okamžitě izoluje.')),
                        ("log", tr('Pouze zaznamenat'), tr('Nic se nepřesouvá – jen pro pokročilé.'))):
            rb = QRadioButton(t)
            rb.setChecked(c.get("detection_action") == k)
            rb.toggled.connect(lambda on, k=k: on and c.set("detection_action", k))
            self.act_group.addButton(rb)
            ac.lay.addWidget(rb)
            ac.lay.addWidget(label("      " + d, "Muted"))
        self.lay.addWidget(ac)

        # výjimky
        ex = Card()
        ex.lay.addWidget(label(tr('Vyloučené složky'), "H2"))
        ex.lay.addWidget(label(tr('Tyto složky se nikdy nekontrolují (kontrola ani ochrana v reálném čase).'), "Muted", wrap=True))
        self.ex_l = QListWidget()
        self.ex_l.setMaximumHeight(150)
        ex.lay.addWidget(self.ex_l)
        b = QHBoxLayout()
        b.addWidget(btn(tr('Přidat…'), "plus", None, self._ex_add))
        b.addWidget(btn(tr('Odebrat'), "minus", None, self._ex_rm))
        b.addStretch()
        ex.lay.addLayout(b)
        self.ext = QLineEdit(", ".join(c.get("exclude_ext") or []))
        self.ext.setPlaceholderText(tr('Vyloučené přípony, např. iso, vmdk, qcow2'))
        self.ext.editingFinished.connect(
            lambda: c.set("exclude_ext", [x.strip().lstrip(".") for x in self.ext.text().split(",") if x.strip()]))
        ex.lay.addWidget(self.ext)
        self.lay.addWidget(ex)

        # obecné
        gn = Card()
        gn.lay.addWidget(label(tr('Obecné'), "H2"))
        self.theme = QComboBox()
        self.theme.addItem(tr('Tmavý'), "dark")
        self.theme.addItem(tr('Světlý'), "light")
        self.theme.addItem(tr('Světlý – Mušle'), "mussel")
        self.theme.setCurrentIndex(max(0, self.theme.findData(c.get("theme"))))
        self.theme.currentIndexChanged.connect(lambda: self.win.set_theme(self.theme.currentData()))
        gn.lay.addWidget(SettingRow(tr('Vzhled'), "", self.theme))
        self.lang = QComboBox()
        self.lang.addItem(tr('Podle systému'), "auto")
        self.lang.addItem("Čeština", "cs")
        self.lang.addItem("English", "en")
        self.lang.setCurrentIndex(max(0, self.lang.findData(c.get("language") or "auto")))
        self.lang.currentIndexChanged.connect(lambda: self.win.set_language(self.lang.currentData()))
        gn.lay.addWidget(SettingRow("Jazyk / Language", "", self.lang))
        for k, t, d, fn in (("autostart", tr('Spouštět po přihlášení'), tr('Ochrana v reálném čase běží od startu systému.'), system.set_autostart),
                            ("start_minimized_tray", tr('Zavřením okna jen skrýt do lišty'), tr('Strážce dál chrání na pozadí.'), None),
                            ("notify", tr('Oznámení na ploše'), tr('Upozornění na nálezy a dokončené kontroly.'), None)):
            tg = Toggle(bool(c.get(k)))
            tg.toggled.connect(lambda v, k=k, fn=fn: (c.set(k, v), fn and fn(v)))
            gn.lay.addWidget(SettingRow(t, d, tg))
        self.lay.addWidget(gn)
        self.lay.addStretch()
        self._fill()

    def _fill(self):
        c = self.core.c
        lvl = c.get("protection_level")
        custom = c.get("custom_level")
        for k, (f, rb) in self.level_cards.items():
            rb.blockSignals(True)
            rb.setChecked(k == lvl and not custom)
            rb.blockSignals(False)
            f.setStyleSheet(f"#Card2{{border:1px solid {T['accent']};}}" if k == lvl and not custom else "")
        self.custom_lbl.setVisible(bool(custom))
        eo = c.get("engine_opts")
        for k, cb in self.eng_cb.items():
            cb.blockSignals(True)
            cb.setChecked(bool(eo.get(k)))
            cb.blockSignals(False)
        self.ex_l.clear()
        for p in c.get("exclusions"):
            self.ex_l.addItem(QListWidgetItem(icon("folder", T["muted"], 16), p))

    def _level(self, k):
        self.core.c.set_level(k)
        self.core.schedule_apply()
        self._fill()
        self.toast(tr('Úroveň ochrany: {label}').format(label=PROTECTION_LEVELS[k]['label']), "ok")

    def _eng(self, k, v):
        c = self.core.c
        eo = dict(c.get("engine_opts"))
        eo[k] = v
        c.data["engine_opts"] = eo
        c.data["custom_level"] = not any(eo == d["opts"] for d in PROTECTION_LEVELS.values())
        if not c.data["custom_level"]:
            c.data["protection_level"] = next(k2 for k2, d in PROTECTION_LEVELS.items() if d["opts"] == eo)
        c.save()
        self.core.schedule_apply()
        self._fill()

    def _toggle_adv(self):
        self.adv.setVisible(not self.adv.isVisible())
        self.adv_btn.setText(tr('Skrýt pokročilá nastavení jádra ClamAV') if self.adv.isVisible() else tr('Zobrazit pokročilá nastavení jádra ClamAV'))

    def _ex_add(self):
        d = QFileDialog.getExistingDirectory(self, tr('Vyloučit složku'), HOME)
        if d:
            self.core.c.set("exclusions", self.core.c.get("exclusions") + [d])
            self._fill()
            self.core.start_realtime()

    def _ex_rm(self):
        it = self.ex_l.currentItem()
        if it:
            self.core.c.set("exclusions", [p for p in self.core.c.get("exclusions") if p != it.text()])
            self._fill()
            self.core.start_realtime()
