"""GUI smoke test: projde všechny stránky a spustí hlavní akce (offscreen). Spuštění: python3 tests/gui_smoke.py"""
import os, sys, tempfile, time, traceback, shutil, argparse
home = tempfile.mkdtemp(prefix="strazce-gui-")
os.environ.update(HOME=home, XDG_CONFIG_HOME=home + "/.config", XDG_DATA_HOME=home + "/.local/share",
                  QT_QPA_PLATFORM="offscreen")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
errors = []
sys.excepthook = lambda t, v, tb: errors.append("".join(traceback.format_exception(t, v, tb)))

from PyQt6.QtWidgets import QApplication, QFileDialog, QInputDialog
from PyQt6.QtCore import QTimer, QEventLoop
app = QApplication(sys.argv)
from strazce_app.config import cfg
c = cfg(); c.set("setup_done", True); c.set("first_run_done", True); c.set("check_app_updates", False)
c.set("autostart", False); c.set("schedule", "off")
from strazce_app.ui import theme
theme.set_theme(sys.argv[1] if len(sys.argv) > 1 else "dark"); app.setStyleSheet(theme.stylesheet())
from strazce_app.ui import dialogs, pages, main_window
for m in (dialogs, pages, main_window):
    if hasattr(m, "confirm"): m.confirm = lambda *a, **k: True
    if hasattr(m, "info"): m.info = lambda *a, **k: None
EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
from strazce_app.config import DOWNLOADS
os.makedirs(DOWNLOADS, exist_ok=True)
c.set("realtime_paths", [DOWNLOADS])
from strazce_app.ui import pages_sec
for m in (pages_sec,):
    m.confirm = lambda *a, **k: True
class AutoHD(dialogs.HelperDialog):
    def _done(self, rc):
        super()._done(rc); QTimer.singleShot(200, self.accept)
for m in (pages_sec, main_window, pages):
    if hasattr(m, "HelperDialog"): m.HelperDialog = AutoHD
from strazce_app.ui.core import Core
from strazce_app.ui.main_window import MainWindow
MainWindow.needs_setup = staticmethod(lambda st, c: (False, False))  # testovací prostředí nemá oficiální databázi
from strazce_app import quarantine, signatures, database

def wait(ms):
    l = QEventLoop(); QTimer.singleShot(ms, l.quit); l.exec()

def until(cond, timeout=60000):
    t = time.time()
    while not cond() and (time.time() - t) * 1000 < timeout:
        wait(100)
    return cond()

core = Core(); win = MainWindow(core); win.resize(1280, 860); win.net_timer.stop()
results = []
def check(name, ok):
    results.append((name, bool(ok))); print(("OK   " if ok else "FAIL ") + name)

until(lambda: core.status is not None, 20000)
check("stav načten", core.status)
for key in win.pages:
    win.go(key); wait(200)
check("všechny stránky otevřeny", True)

# kontrola se dvěma hrozbami
d = os.path.join(home, "test"); os.makedirs(d + "/x")
open(d + "/x/e.com", "wb").write(EICAR); open(d + "/ok.txt", "w").write("čistý soubor ok")
c.set("detection_action", "ask")
win.quick_scan("custom", targets=[d])
until(lambda: core.scan_thread and core.scan_thread.isFinished(), 60000); wait(300)
sp = win.pages["scan"]
check("výsledek kontroly zobrazen", sp.stack.currentIndex() == 2 and sp.res_table.rowCount() == 1)
check("nevyřešená hrozba v přehledu", core.pending_threats)
sp.res_table.selectRow(0); sp._act("q"); wait(200)
check("ruční karanténa z výsledků", not os.path.exists(d + "/x/e.com") and len(quarantine.items()) == 1)
check("pending vyřešeno", not core.pending_threats)

# automatická karanténa
c.set("detection_action", "quarantine")
open(d + "/x/e2.com", "wb").write(EICAR)
win.quick_scan("file", targets=[d + "/x/e2.com"])
until(lambda: core.scan_thread.isFinished(), 60000); until(lambda: len(quarantine.items()) == 2, 10000)
check("automatická karanténa", len(quarantine.items()) == 2)

# karanténa – obnovit a povolit
qp = win.pages["quarantine"]; win.go("quarantine"); qp.reload(); wait(100)
qp.t.selectRow(0); qp._restore(True); wait(200)
check("obnovení + povolení", len(quarantine.items()) == 1 and len(signatures.allowed()) == 1)
signatures.remove_allowed(signatures.allowed()[0]["line"])   # EICAR už dál nepovolovat (kvůli dalším testům)
core.apply_timer.stop()
if os.geteuid() == 0 and core.c.get("clamd_applied") is None:
    pass
qp.reload(); qp.t.selectRow(0); qp._delete(); wait(100)
check("smazání z karantény", len(quarantine.items()) == 0)

# real-time
core.start_realtime(); wait(1500)
hit = []
core.realtime_threat.connect(lambda p, s, q, m: hit.append(p))
open(os.path.join(DOWNLOADS, "stazeny.com"), "wb").write(EICAR)
until(lambda: hit, 15000)
check("ochrana v reálném čase zablokovala soubor", hit and not os.path.exists(os.path.join(DOWNLOADS, "stazeny.com")))
core.pause_protection(10); wait(200)
check("pozastavení", core.paused_until and core.guard.mode == "off")
core.resume_protection(); wait(1500)
check("obnovení ochrany", core.paused_until is None and core.guard.running)

# nástroje
tp = win.pages["tools"]; win.go("tools")
tp._test_scan(); until(lambda: "Funguje" in tp.test_out.text() or "❌" in tp.test_out.text(), 30000)
check("test EICAR – kontrola", "Funguje" in tp.test_out.text())
tp._test_rt(); until(lambda: "zasáhla" in tp.test_out.text() or "nezasáhla" in tp.test_out.text(), 25000)
check("test EICAR – real-time", "zasáhla" in tp.test_out.text() and "nezasáhla" not in tp.test_out.text())
QInputDialog.getText = staticmethod(lambda *a, **k: ("PUA.Test.X", True))
tp._ign_add(); check("přidání ignorované detekce", "PUA.Test.X" in signatures.ignored())
f = os.path.join(home, "zly.bin"); open(f, "wb").write(b"neco zleho 12345")
QFileDialog.getOpenFileNames = staticmethod(lambda *a, **k: ([f], ""))
tp._block_add(); check("označení jako škodlivé", len(signatures.blocked()) == 1)
tp._diag(); until(lambda: "clamd" in tp.diag.toPlainText(), 20000)
check("diagnostika", "clamscan" in tp.diag.toPlainText())

# nastavení
st = win.pages["settings"]; win.go("settings")
st._level("max"); check("úroveň Maximální", c.get("engine_opts")["alert_broken"])
st.eng_cb["alert_broken"].setChecked(False); check("vlastní úroveň", c.get("custom_level"))
st.eng_cb["alert_broken"].setChecked(True); check("návrat na předvolbu", not c.get("custom_level") and c.get("protection_level") == "max")
st._level("standard")

# ochrana – plán
pp = win.pages["protection"]; win.go("protection")
pp.s_mode.setCurrentIndex(2); pp._save_schedule()
check("plánovaná kontrola uložena", os.path.exists(os.path.join(home, ".config/systemd/user/strazce-kontrola.timer")))

# protokoly + export
lp = win.pages["logs"]; win.go("logs"); lp.reload()
check("protokol obsahuje události", lp.t.rowCount() > 3)
QFileDialog.getSaveFileName = staticmethod(lambda *a, **k: (os.path.join(home, "log.txt"), ""))
lp._export(); check("export protokolu", os.path.getsize(os.path.join(home, "log.txt")) > 100)

# rychlé jádro: předání nastavení, kontrola přes clamd, úsporný režim
from strazce_app import clamav
if clamav.Clamd(timeout=3).ping() and os.geteuid() == 0:
    r = []
    until(lambda: not core.helper_busy, 60000)
    core.apply_clamd_config(on_done=lambda ok: r.append(ok)); until(lambda: r, 90000); wait(2500)
    until(lambda: not core.helper_busy and not core.apply_timer.isActive(), 60000)
    check("předání nastavení do clamd", r and r[0] and c.get("clamd_applied") == clamav.config_hash(c))
    win.quick_scan("custom", targets=[d]); until(lambda: core.scan_thread.isFinished(), 60000)
    check("kontrola přes sdílenou databázi clamd", core.scan_thread.job.engine == "clamd")
    r = []
    core.set_eco(True, lambda ok, m: r.append(ok)); until(lambda: r, 60000); wait(2500)
    check("úsporný režim: clamd vypnut", r[0] and not clamav.Clamd(timeout=2).ping() and core.guard.mode == "limited")
    win.quick_scan("custom", targets=[d]); until(lambda: core.scan_thread.isFinished(), 60000)
    check("úsporný režim: kontrola přes clamscan", core.scan_thread.job.engine == "clamscan")
    win.go("protection"); wait(300); win.go("overview"); wait(300)
    r = []
    core.set_eco(False, lambda ok, m: r.append(ok)); until(lambda: r, 180000); wait(3000)
    check("úsporný režim vypnut: clamd běží", r[0] and clamav.Clamd(timeout=2).ping() and not c.get("eco_mode"))

# firewall, soukromí, zabezpečení (jen v testovacím prostředí se simulovaným firewall-cmd/nmcli)
import json as _json
if os.path.isdir("/tmp/fakefw") and os.geteuid() == 0:
    for fn in ("state.json", "nm.json"):
        try: os.remove("/tmp/fakefw/" + fn)
        except OSError: pass
    fp = win.pages["firewall"]; win.go("firewall"); until(lambda: fp.snap is not None, 20000)
    fp.setup_firewall(); until(lambda: c.get("fw_setup_done"), 30000); until(lambda: fp.snap and fp.snap["running"], 20000)
    st = _json.load(open("/tmp/fakefw/state.json"))
    check("firewall nastaven (veřejná výchozí, domácí síť)", st["default"] == "public" and "wlp3s0" in st["ifaces"])
    from strazce_app.ui.widgets import Toggle as _T
    fp.app_prof.setCurrentIndex(fp.app_prof.findData("home")); fp._toggle_app("syncthing", True, _T())
    check("povolení služby v profilu", "syncthing" in _json.load(open("/tmp/fakefw/state.json"))["zones"]["home"]["services"])
    fp._choose_profile("public"); wait(500)
    check("změna profilu sítě", _json.load(open("/tmp/fakefw/nm.json"))["conns"][0]["zone"] == "public")
    fp.shelter.setChecked(True); wait(500)
    check("režim úkrytu", _json.load(open("/tmp/fakefw/state.json"))["ifaces"]["wlp3s0"] == "drop")
    fp.shelter.setChecked(False); wait(500)
    open("/tmp/fakefw/mic", "w").close()
    seen = []
    core.privacy_mon.started_use.connect(lambda d, n: seen.append((d, n)))
    until(lambda: seen, 8000)
    check("upozornění na mikrofon (Firefox)", ("mic", "Firefox") in seen)
    os.remove("/tmp/fakefw/mic")
    sp = win.pages["security"]; win.go("security"); sp.spy_scan(False); until(lambda: c.get("spy_last"), 30000)
    check("kontrola spywaru doběhla", c.get("spy_last") is not None)
    core.refresh_security(); until(lambda: core.security and core.security.get("fw", {}).get("running"), 60000)
    check("skóre zabezpečení spočítáno", core.security and 0 <= core.security["score"] <= 100)
    win.go("privacy"); wait(500); win.go("firewall"); wait(800)

# příkazy z Dolphinu
import strazce
f2 = os.path.join(home, "dolphin.com"); open(f2, "wb").write(EICAR)
win.handle_args(strazce.parse(["--quarantine", f2])); wait(200)
check("Dolphin: do karantény", not os.path.exists(f2))
f3 = os.path.join(home, "pratelsky.bin"); open(f3, "wb").write(b"pratelsky soubor 123")
win.handle_args(strazce.parse(["--allow", f3])); check("Dolphin: povolit", any(a["name"] == "pratelsky.bin" for a in signatures.allowed()))
win.handle_args(strazce.parse(["--scan-path", d])); until(lambda: core.scan_thread.isFinished(), 30000)
check("Dolphin: zkontrolovat", core.scan_thread.job.kind == "file")

# USB
import strazce_app.system as sysm
usb = os.path.join(home, "usb"); os.makedirs(usb); open(usb + "/virus.bin", "wb").write(b"neco zleho 12345")  # EICAR je už povolený, použijeme vlastní detekci
c.set("usb_autoscan", "scan"); wait(3500)
main_window.system.removable_mounts = lambda: [usb]
wait(3500); until(lambda: core.scan_thread.isFinished() and core.scan_thread.job.kind == "usb", 30000)
check("USB: automatická kontrola", core.scan_thread.job.kind == "usb" and core.scan_thread.job.threats)

win.quitting = True; core.guard.stop(); core.refresh_timer.stop(); wait(1500)
print()
fails = [n for n, ok in results if not ok]
print(f"{len(results) - len(fails)}/{len(results)} OK")
if errors:
    print("VÝJIMKY:"); [print(e) for e in errors]
shutil.rmtree(home, ignore_errors=True)
sys.exit(1 if fails or errors else 0)
