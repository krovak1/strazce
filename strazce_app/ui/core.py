"""Stav aplikace sdílený všemi stránkami: kontrola, ochrana v reálném čase, stav systému."""
import os
import time
import traceback

from PyQt6.QtCore import QObject, pyqtSignal, QThread, QRunnable, QThreadPool, QTimer

from ..config import cfg, QUARANTINE_DIR, SIGNATURES_DIR
from .. import clamav, database, quarantine, realtime, scanner, system, updater, privacy, security


class _Sig(QObject):
    done = pyqtSignal(object)
    error = pyqtSignal(str)


class _Task(QRunnable):
    def __init__(self, fn, args, kwargs):
        super().__init__()
        self.fn, self.args, self.kwargs = fn, args, kwargs
        self.sig = _Sig()

    def run(self):
        try:
            r = self.fn(*self.args, **self.kwargs)
        except Exception as e:  # noqa
            traceback.print_exc()
            self.sig.error.emit(str(e))
            return
        self.sig.done.emit(r)


_alive = set()


def run_async(fn, *args, on_done=None, on_error=None, **kwargs):
    t = _Task(fn, args, kwargs)
    _alive.add(t.sig)
    if on_done:
        t.sig.done.connect(on_done)
    if on_error:
        t.sig.error.connect(on_error)
    t.sig.done.connect(lambda *_: _alive.discard(t.sig))
    t.sig.error.connect(lambda *_: _alive.discard(t.sig))
    QThreadPool.globalInstance().start(t)
    return t


def human_size(n):
    n = float(n or 0)
    for u in ("B", "kB", "MB", "GB", "TB"):
        if n < 1024 or u == "TB":
            return f"{n:.0f} {u}" if u == "B" else f"{n:.1f} {u}".replace(".", ",")
        n /= 1024


def plural(n, one, few, many):
    """Česká množná čísla: 1 hrozba, 2 hrozby, 5 hrozeb."""
    n = int(n)
    w = one if n == 1 else few if 2 <= n % 100 <= 4 and not 12 <= n % 100 <= 14 else many
    return f"{n:,} {w}".replace(",", "\u00a0")


def human_ago(ts):
    if not ts:
        return "nikdy"
    d = time.time() - ts
    if d < 90:
        return "právě teď"
    if d < 3600:
        return f"před {int(d // 60)} min"
    if d < 86400:
        h = int(d // 3600)
        return f"před {h} h"
    days = int(d // 86400)
    if days == 1:
        return "včera"
    if days < 5:
        return f"před {days} dny"
    return f"před {days} dny" if days < 30 else time.strftime("%d. %m. %Y", time.localtime(ts))


def collect_status():
    """Zjistí kompletní stav ochrany (běží ve vlákně – volá systemctl apod.)."""
    c = cfg()
    inst = clamav.installed()
    dbi = clamav.database_info()
    age = (time.time() - dbi["newest_ts"]) / 86400 if dbi["newest_ts"] else None
    cd = clamav.clamd_status()
    fc = updater.freshclam_status()
    oa_unit_state = clamav.systemctl_state("strazce-onaccess.service")
    return {
        "installed": inst,
        "engine": clamav.engine_version(),
        "db": dbi,
        "db_age": age,
        "clamd": cd,
        "freshclam": fc,
        "onaccess": oa_unit_state[0] == "active",
        "onaccess_enabled": oa_unit_state[1] == "enabled",
        "quarantine": len(quarantine.items()),
        "stats": database.stats(),
        "distro": clamav.distro_family(),
        "last_scan": c.get("last_scan"),
        "last_full_scan": c.get("last_full_scan"),
        "next_scheduled": system.next_scheduled(),
        "clamd_mem": clamav.clamd_memory(),
        "clamd_synced": c.get("clamd_applied") == clamav.config_hash(c),
        "ts": time.time(),
    }


class ScanThread(QThread):
    progress = pyqtSignal(int, int, object, object, str, int)   # done, total, bytes_done, bytes_total, path, threats
    phase = pyqtSignal(str, int, str)
    threat = pyqtSignal(str, str)
    finished_job = pyqtSignal(object)

    def __init__(self, job_args):
        super().__init__()
        self.job_args = job_args
        self.job = None
        self._last = 0

    def run(self):
        def prog(done, total, bd, bt, path, nthr):
            now = time.monotonic()
            if now - self._last > 0.08 or done == total:
                self._last = now
                self.progress.emit(done, total, bd, bt, path, nthr)

        self.job = scanner.ScanJob(**self.job_args, on_progress=prog,
                                   on_threat=lambda p, s: self.threat.emit(p, s),
                                   on_phase=lambda ph, n, p: self.phase.emit(ph, n, p))
        self.job.run()
        self.finished_job.emit(self.job)


class PrivacyMonitor(QThread):
    """Každé 2 s zjistí, kdo používá kameru a mikrofon. Hlásí změny."""
    changed = pyqtSignal(dict)
    started_use = pyqtSignal(str, str)      # zařízení ("camera"/"mic"), název aplikace
    stopped_use = pyqtSignal(str, str)

    def __init__(self):
        super().__init__()
        self._run = True
        self.last = {"camera": {}, "mic": {}}
        self.snap = None

    def stop(self):
        self._run = False

    def run(self):
        tick = 0
        while self._run:
            try:
                snap = privacy.snapshot() if tick % 5 == 0 or self.snap is None else dict(
                    self.snap, camera=privacy.camera_users(), mic=privacy.mic_users())
                tick += 1
                for dev in ("camera", "mic"):
                    now = {u["name"]: u for u in snap[dev]}
                    for n in now.keys() - self.last[dev].keys():
                        self.started_use.emit(dev, n)
                    for n in self.last[dev].keys() - now.keys():
                        self.stopped_use.emit(dev, n)
                    self.last[dev] = now
                if snap != self.snap:
                    self.snap = snap
                    self.changed.emit(snap)
            except Exception:
                traceback.print_exc()
            for _ in range(20):
                if not self._run:
                    return
                self.msleep(100)


class Core(QObject):
    status_ready = pyqtSignal(dict)
    security_ready = pyqtSignal(dict)
    realtime_threat = pyqtSignal(str, str, bool, str)   # path, sig, quarantined, msg
    realtime_state = pyqtSignal(str, str)
    scan_started = pyqtSignal(str)
    scan_done = pyqtSignal(object)
    navigate = pyqtSignal(str)
    toast = pyqtSignal(str, str)
    quarantine_changed = pyqtSignal()

    def __init__(self):
        super().__init__()
        self.c = cfg()
        database.init()
        self.status = None
        self.scan_thread = None
        self.pending_threats = []   # nálezy čekající na rozhodnutí (režim "zeptat se")
        self.rt_mode = "off"
        self.rt_text = "Vypnuto"
        self.paused_until = None
        self.guard = realtime.RealtimeGuard(self.c, self._rt_threat,
                                            lambda m, t: self.realtime_state.emit(m, t),
                                            exclusions=self.c.get("exclusions"))
        self.realtime_state.connect(self._on_rt_state)
        self.refresh_timer = QTimer(self)
        self.refresh_timer.timeout.connect(self.refresh)
        self.refresh_timer.start(30000)
        self.helper_busy = False      # operace se clamd se nesmí překrývat (restart během restartu)
        self.apply_timer = QTimer(self)
        self.apply_timer.setSingleShot(True)
        self.apply_timer.timeout.connect(lambda: self.apply_clamd_config())
        self.security = None
        self.sec_timer = QTimer(self)
        self.sec_timer.timeout.connect(self.refresh_security)
        self.sec_timer.start(30 * 60 * 1000)
        self.privacy_mon = None
        self.pause_timer = QTimer(self)
        self.pause_timer.setSingleShot(True)
        self.pause_timer.timeout.connect(self.resume_protection)

    # ------------------------------------------------------------ stav
    def refresh(self):
        run_async(collect_status, on_done=self._got_status)

    def _got_status(self, st):
        self.status = st
        self.status_ready.emit(st)

    def overall(self, st=None):
        """Vrátí (stav, nadpis, podnadpis, problémy)."""
        st = st or self.status
        problems = []
        if not st:
            return "busy", "Zjišťuji stav ochrany…", "", problems
        inst = st["installed"]
        if not inst["clamscan"]:
            problems.append(("danger", "Antivirové jádro ClamAV není nainstalováno",
                             "Bez něj Strážce nemůže kontrolovat soubory.", "Nainstalovat", "install"))
        if not st["db"]["items"] or not any(i["official"] for i in st["db"]["items"]):
            problems.append(("danger", "Chybí virová databáze",
                             "Stáhněte aktuální databázi signatur.", "Stáhnout", "update"))
        elif st["db_age"] is not None and st["db_age"] > self.c.get("db_warn_days"):
            problems.append(("warn", f"Virová databáze je {int(st['db_age'])} dní stará",
                             "Nové hrozby nemusí být rozpoznány.", "Aktualizovat", "update"))
        if self.pending_threats:
            problems.insert(0, ("danger", f"Čeká {len(self.pending_threats)} neošetřených hrozeb",
                                "Rozhodněte, co s nalezenými soubory udělat.", "Vyřešit", "threats"))
        if not self.c.get("realtime_enabled"):
            problems.append(("danger", "Ochrana v reálném čase je vypnutá",
                             "Nově stažené soubory se nekontrolují.", "Zapnout", "realtime"))
        elif self.paused_until:
            problems.append(("warn", "Ochrana je dočasně pozastavená",
                             f"Obnoví se automaticky v {time.strftime('%H:%M', time.localtime(self.paused_until))}.",
                             "Obnovit hned", "resume"))
        eco = self.c.get("eco_mode")
        if eco:
            pass
        elif inst["clamscan"] and st["clamd"].get("denied"):
            problems.append(("warn", "Ke službě clamd nemáte přístup",
                             "Služba běží, ale její soket je uzamčený. Jedním klikem to opravíme.",
                             "Opravit", "clamd"))
        elif inst["clamscan"] and not st["clamd"]["alive"]:
            problems.append(("warn", "Služba clamd neběží",
                             "Ochrana v reálném čase běží v omezeném režimu. Jedním klikem ji nastavíme.",
                             "Nastavit", "clamd"))
        sec = self.security
        if sec:
            fw = sec.get("fw") or {}
            if not fw.get("running"):
                problems.append(("warn", "Firewall je vypnutý",
                                 "Počítač není chráněný před nevyžádanými spojeními ze sítě.", "Zapnout", "fw_setup"))
            elif any(not cn["zone"] for cn in fw.get("connections", [])):
                problems.append(("info", "Nová síť bez určeného profilu",
                                 "Řekněte Strážci, jestli jde o domácí nebo veřejnou síť.", "Nastavit", "fw_profile"))
        if not eco and st["clamd"]["alive"] and not st.get("clamd_synced"):
            problems.append(("info", "Rychlé jádro nepoužívá vaše aktuální nastavení",
                             "Kontroly zatím běží přes clamscan (pomaleji a s vyšší spotřebou paměti).",
                             "Použít", "apply"))
        if inst["freshclam"] and st["freshclam"]["unit"] and not st["freshclam"]["enabled"]:
            problems.append(("warn", "Automatické aktualizace jsou vypnuté",
                             "Databáze se nebude sama aktualizovat.", "Zapnout", "freshclam"))
        if inst["clamscan"] and not st.get("last_full_scan"):
            problems.append(("info", "Ještě neproběhla úplná kontrola počítače",
                             "Doporučujeme ji spustit alespoň jednou.", "Spustit", "fullscan"))
        levels = [p[0] for p in problems]
        if "danger" in levels:
            title = "Počítač je ohrožen" if self.pending_threats else "Ochrana není kompletní"
            return "danger", title, "Vyřešte prosím níže uvedené problémy.", problems
        if "warn" in levels:
            return "warn", "Vyžaduje pozornost", "Ochrana funguje, ale něco by šlo vylepšit.", problems
        return "ok", "Jste chráněni", "Vše funguje, jak má. Nemusíte nic dělat.", problems

    # ------------------------------------------------------------ real-time
    def start_realtime(self):
        if self.c.get("realtime_enabled") and not self.paused_until:
            self.guard.exclusions = list(self.c.get("exclusions"))
            self.guard.start()
        else:
            self.guard.stop()

    def _on_rt_state(self, mode, text):
        self.rt_mode, self.rt_text = mode, text

    def _rt_threat(self, path, sig):
        # voláno z pracovního vlákna
        action = self.c.get("detection_action")
        if action == "log":
            database.add_threat(path, sig, "realtime", "jen zaznamenáno")
            database.log("realtime", "danger", f"Hrozba nalezena: {os.path.basename(path)}", f"{path}\n{sig}")
            self.realtime_threat.emit(path, sig, False, "zaznamenáno")
            return
        try:
            ok, msg = quarantine.quarantine(path, sig, "realtime")
        except Exception as e:      # i při selhání karantény musí uživatel o hrozbě vědět
            ok, msg = False, str(e)
        database.log("realtime", "danger", f"Hrozba {'zablokována' if ok else 'nalezena'}: {os.path.basename(path)}",
                     f"{path}\n{sig}\n{'' if ok else msg}")
        self.realtime_threat.emit(path, sig, ok, msg)

    def pause_protection(self, minutes):
        self.guard.stop()
        if minutes:
            self.paused_until = time.time() + minutes * 60
            self.pause_timer.start(minutes * 60 * 1000)
        else:
            self.paused_until = time.time() + 10 * 365 * 86400
        database.log("realtime", "warning",
                     "Ochrana pozastavena" + (f" na {minutes} min" if minutes else " do restartu"))
        self.refresh()

    def resume_protection(self):
        self.paused_until = None
        self.pause_timer.stop()
        self.start_realtime()
        database.log("realtime", "info", "Ochrana obnovena")
        self.refresh()

    # ------------------------------------------------------------ zabezpečení a soukromí
    def refresh_security(self):
        st = self.status
        state = self.overall(st)[0] if st else "busy"
        run_async(security.collect, self.c, st, None, state, on_done=self._got_security)

    def _got_security(self, res):
        self.security = res
        self.security_ready.emit(res)
        if self.status:
            self.status_ready.emit(self.status)

    def start_privacy(self):
        if self.c.get("privacy_guard"):
            if not self.privacy_mon or not self.privacy_mon.isRunning():
                self.privacy_mon = PrivacyMonitor()
                self.privacy_mon.started_use.connect(self._privacy_started)
                self.privacy_mon.start()
        elif self.privacy_mon:
            self.privacy_mon.stop()
            self.privacy_mon.wait(3000)
            self.privacy_mon = None

    def _privacy_started(self, dev, name):
        what = "kameru" if dev == "camera" else "mikrofon"
        database.log("privacy", "info", f"{name} zapnul(a) {what}", dev)
        if name not in (self.c.get("privacy_trusted") or []):
            system.notify(f"{'Kamera' if dev == 'camera' else 'Mikrofon'} je zapnutý",
                          f"Používá ho: {name}", "normal", "camera-web" if dev == "camera" else "audio-input-microphone")
            self.toast.emit(f"<b>{name}</b> právě používá {what}.", "warn")

    # ------------------------------------------------------------ nastavení clamd
    def apply_clamd_config(self, on_done=None, quiet=True):
        """Zapíše úroveň ochrany, limity a vlastní signatury do clamd (jedno ověření, pak se pamatuje)."""
        if self.c.get("eco_mode") or not clamav.clamd_unit():
            if on_done:
                on_done(False)
            return
        if self.helper_busy:
            QTimer.singleShot(2000, lambda: self.apply_clamd_config(on_done, quiet))
            return
        self.apply_timer.stop()
        self.helper_busy = True
        h = clamav.config_hash(self.c)
        args = ["apply-config", SIGNATURES_DIR] + clamav.clamd_options(self.c)

        def work():
            return system.run_helper(args, timeout=600)

        def done(res):
            self.helper_busy = False
            ok, msg = res
            if ok:
                self.c.set("clamd_applied", h)
                database.log("system", "success", "Nastavení použito i pro rychlé jádro clamd")
                if not quiet:
                    self.toast.emit("Nastavení použito i pro rychlé jádro.", "ok")
            else:
                database.log("system", "warning", "Nastavení clamd se nepodařilo použít", msg[-2000:])
                if not quiet or "zrušeno" not in msg:
                    self.toast.emit("Rychlé jádro zatím používá předchozí nastavení.", "warn")
            QTimer.singleShot(2500, self.start_realtime)
            self.refresh()
            if on_done:
                on_done(ok)
        run_async(work, on_done=done, on_error=lambda e: (setattr(self, "helper_busy", False),
                                                          on_done and on_done(False)))

    def schedule_apply(self, ms=2500):
        """Po změně nastavení/signatur (s malým zpožděním, aby se změny sloučily)."""
        if not self.c.get("eco_mode"):
            self.apply_timer.start(ms)

    def set_eco(self, on, on_done=None):
        self.apply_timer.stop()
        if self.helper_busy:
            QTimer.singleShot(2000, lambda: self.set_eco(on, on_done))
            return
        self.helper_busy = True

        def work():
            if on:
                return system.run_helper(["clamd-disable"])
            ok, msg = system.run_helper(["setup-clamd"], timeout=900)
            if ok:
                ok2, msg2 = system.run_helper(["apply-config", SIGNATURES_DIR] + clamav.clamd_options(self.c), timeout=600)
                if ok2:
                    self.c.set("clamd_applied", clamav.config_hash(self.c))
            return ok, msg

        def done(res):
            self.helper_busy = False
            ok, msg = res
            if ok:
                self.c.set("eco_mode", on)
                database.log("system", "info", "Úsporný režim " + ("zapnut" if on else "vypnut"))
            self.start_realtime()
            self.refresh()
            if on_done:
                on_done(ok, msg)
        run_async(work, on_done=done, on_error=lambda e: (setattr(self, "helper_busy", False),
                                                          on_done and on_done(False, e)))

    # ------------------------------------------------------------ kontrola
    def scanning(self):
        return self.scan_thread is not None and self.scan_thread.isRunning()

    def start_scan(self, kind, targets=None, use_root=False):
        if self.scanning():
            self.toast.emit("Kontrola už běží.", "warn")
            return None
        if kind == "smart":
            targets = scanner.smart_targets()
        elif kind == "full":
            targets = scanner.full_targets()
            use_root = use_root or self.c.get("use_root_for_full")
        targets = [t for t in (targets or []) if os.path.exists(t)]
        if not targets:
            self.toast.emit("Není co kontrolovat.", "warn")
            return None
        self.scan_thread = ScanThread({"targets": targets, "kind": kind, "c": self.c, "use_root": use_root})
        self.scan_thread.finished_job.connect(self._scan_finished)
        self.scan_started.emit(kind)
        self.scan_thread.start()
        return self.scan_thread

    def _scan_finished(self, job):
        self.c.set("last_scan", time.time())
        if job.kind == "full" and job.status == "done":
            self.c.set("last_full_scan", time.time())
        action = self.c.get("detection_action")
        if job.threats and action == "quarantine":
            run_async(scanner.apply_quarantine, job.threats, job.kind, on_done=self._auto_q_done)
        elif job.threats and action == "ask":
            known = {p for p, _ in self.pending_threats}
            self.pending_threats += [(p, s) for p, s in job.threats if p not in known]
        self.scan_done.emit(job)
        self.refresh()

    def _auto_q_done(self, results):
        self.last_quarantine_results = results
        self.quarantine_changed.emit()
        self.refresh()

    def resolve_pending(self, path):
        self.pending_threats = [(p, s) for p, s in self.pending_threats if p != path]
        self.refresh()
