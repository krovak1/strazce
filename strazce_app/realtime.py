"""Ochrana v reálném čase na úrovni uživatele: sleduje složky (inotify) a nové/změněné soubory
okamžitě posílá do clamd. Bez clamd přepne do omezeného režimu (dávky přes clamscan)."""
import os
import queue
import subprocess
import tempfile
import threading
import time

from . import clamav, database
from .i18n import tr

try:
    from watchdog.observers import Observer
    from watchdog.events import FileSystemEventHandler
    HAVE_WATCHDOG = True
except ImportError:  # pragma: no cover
    HAVE_WATCHDOG = False
    FileSystemEventHandler = object

PARTIAL = (".part", ".crdownload", ".download", ".partial", ".tmp", ".swp", ".~lock", ".kate-swp",
           ".!qB", ".aria2")
DEBOUNCE = 1.2


class _Handler(FileSystemEventHandler):
    def __init__(self, guard):
        super().__init__()
        self.guard = guard

    def on_closed(self, event):
        if not event.is_directory:
            self.guard.enqueue(event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            self.guard.enqueue(event.dest_path)

    def on_created(self, event):
        # u některých FS (FUSE) nechodí close_write – created + debounce to pokryje
        if not event.is_directory:
            self.guard.enqueue(event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self.guard.enqueue(event.src_path)


class RealtimeGuard:
    def __init__(self, c, on_threat, on_status=None, exclusions=()):
        self.c = c
        self.on_threat = on_threat
        self.on_status = on_status or (lambda *a: None)
        self.observer = None
        self.pending = {}
        self.lock = threading.Lock()
        self.q = queue.Queue()
        self.running = False
        self.mode = "off"          # off | clamd | limited
        self.scanned = 0
        self.detected = 0
        self.exclusions = list(exclusions)
        self.paths = []
        self.skip_until = {}
        self._excl = None
        # diagnostika (zobrazuje se v testu ochrany a v Nástrojích)
        self.events = 0
        self.last_error = None
        self.last_event = None
        self.transport = None

    def skip(self, path, seconds=10):
        """Dočasně neskenovat (např. soubor právě obnovený z karantény)."""
        self.skip_until[path] = time.monotonic() + seconds

    # ---------------------------------------------------------------
    def start(self):
        if not HAVE_WATCHDOG:
            self.mode = "off"
            self.on_status("off", tr('Chybí knihovna watchdog (python3-watchdog)'))
            return False
        self.stop()
        self.paths = [p for p in self.c.get("realtime_paths") if os.path.isdir(p)]
        self._excl = None
        if not self.paths:
            self.on_status("off", tr('Nejsou nastavené žádné sledované složky'))
            return False
        self.observer = Observer()
        h = _Handler(self)
        for p in self.paths:
            try:
                self.observer.schedule(h, p, recursive=(p not in ("/tmp", "/var/tmp")))
            except OSError as e:
                database.log("realtime", "warning", tr('Nelze sledovat {p}').format(p=p), str(e))
        self.observer.daemon = True
        self.observer.start()
        self.running = True
        threading.Thread(target=self._debouncer, daemon=True).start()
        threading.Thread(target=self._worker, daemon=True).start()
        self._detect_mode()
        return True

    def _detect_mode(self, force=False):
        transport = None if self.c.get("eco_mode") else clamav.clamd_selftest(force)
        self.transport = transport
        if transport:
            self.mode = "clamd"
            self.on_status("clamd", tr('Aktivní – okamžitá kontrola přes clamd'))
        else:
            self.mode = "limited"
            if not self.c.get("eco_mode") and clamav._TRANSPORT.get("error") not in (None, tr('clamd neodpovídá')):
                self.last_error = tr('clamd odmítá soubory: ') + clamav._TRANSPORT["error"]
                database.log("realtime", "warning", tr('clamd nedokáže kontrolovat soubory – používám clamscan'),
                             clamav._TRANSPORT["error"])
            self.on_status("limited", tr('Omezený režim – služba clamd neběží'))

    def stop(self):
        self.running = False
        if self.observer:
            try:
                self.observer.stop()
                self.observer.join(timeout=3)
            except Exception:
                pass
            self.observer = None
        self.mode = "off"
        self.on_status("off", tr('Vypnuto'))

    # ---------------------------------------------------------------
    def enqueue(self, path):
        if isinstance(path, bytes):
            path = os.fsdecode(path)
        self.events += 1
        self.last_event = path
        name = os.path.basename(path)
        if self.skip_until.get(path, 0) > time.monotonic():
            return
        if name.endswith(PARTIAL) or name.startswith(".goutputstream") or "/.cache/" in path:
            return
        if self._excl is None:
            from .scanner import make_excluder
            self._excl = make_excluder(self.exclusions, self.paths)
        if self._excl(path):
            return
        with self.lock:
            self.pending[path] = time.monotonic()

    def _debouncer(self):
        while self.running:
            try:
                self._debounce_step()
            except Exception as e:
                self.last_error = f"{type(e).__name__}: {e}"
                time.sleep(1)

    def _debounce_step(self):
        if True:
            time.sleep(0.4)
            now = time.monotonic()
            ready = []
            with self.lock:
                for p, t in list(self.pending.items()):
                    if now - t >= DEBOUNCE:
                        ready.append(p)
                        del self.pending[p]
            for p in ready:
                self.q.put(p)

    def _worker(self):
        while self.running:
            try:
                self._worker_step()
            except Exception as e:          # vlákno ochrany nesmí nikdy tiše skončit
                self.last_error = f"{type(e).__name__}: {e}"
                database.log("realtime", "warning", tr('Chyba ochrany v reálném čase'), self.last_error)
                time.sleep(1)

    def _worker_step(self):
        if not hasattr(self, "_last_mode_check"):
            self._last_mode_check = time.monotonic()
        last_mode_check = self._last_mode_check
        try:
            path = self.q.get(timeout=1)
        except queue.Empty:
            if time.monotonic() - last_mode_check > 30:
                self._last_mode_check = time.monotonic()
                old = self.mode
                self._detect_mode()
                if old != self.mode:
                    database.log("realtime", "info", tr('Ochrana v reálném čase: režim {mode}').format(mode=self.mode))
            return
        batch = [path]
        if self.mode == "limited":
            # bez clamd sbíráme dávku, protože každé spuštění clamscan načítá celou databázi
            deadline = time.monotonic() + 4
            while time.monotonic() < deadline:
                try:
                    batch.append(self.q.get(timeout=0.5))
                except queue.Empty:
                    pass
        batch = [p for p in dict.fromkeys(batch) if os.path.isfile(p) and not os.path.islink(p)]
        if not batch:
            return
        max_b = int(self.c.get("max_filesize_mb")) * 1024 * 1024
        batch = [p for p in batch if self._size(p) <= max_b]
        if self.mode == "clamd":
            self._scan_clamd(batch)
        else:
            self._scan_clamscan(batch)

    @staticmethod
    def _size(p):
        try:
            return os.path.getsize(p)
        except OSError:
            return 1 << 62

    def _hit(self, p, sig):
        self.detected += 1
        try:
            self.on_threat(p, sig)
        except Exception as e:
            self.last_error = tr('Zpracování nálezu selhalo: {e}').format(e=e)
            database.log("realtime", "warning", tr('Zpracování nálezu selhalo'), f"{p}\n{e}")

    def _scan_clamd(self, batch):
        cl = clamav.Clamd(timeout=120, transport=self.transport)
        fallback = []
        for p in batch:
            try:
                state, sig = cl.scan_file(p)
            except clamav.ClamdError as e:
                state, sig = "ERROR", str(e)
            if state == "ERROR":
                # clamd soubor nezkontroloval (restart, oprávnění, SELinux) → nespoléhat se, zkontrolovat clamscanem
                if os.path.exists(p):
                    self.last_error = f"clamd: {sig}"
                    fallback.append(p)
                continue
            self.scanned += 1
            if state == "FOUND":
                self._hit(p, sig)
        if fallback:
            self._scan_clamscan(fallback)
            self._detect_mode(force=True)

    def _scan_clamscan(self, batch):
        exe = clamav.which("clamscan")
        if not exe:
            return
        with tempfile.NamedTemporaryFile("w", delete=False, suffix=".txt", encoding="utf-8") as f:
            f.write("\n".join(batch) + "\n")
            lst = f.name
        try:
            r = subprocess.run([exe] + clamav.build_clamscan_args(self.c) +
                               ["--no-summary", "--stdout", "--infected", "--file-list=" + lst],
                               capture_output=True, text=True, timeout=600)
            if r.returncode not in (0, 1):
                self.last_error = tr('clamscan skončil s kódem {returncode}: {v0}').format(returncode=r.returncode, v0=(r.stderr or r.stdout).strip()[-300:])
            for line in r.stdout.splitlines():
                if line.endswith(" FOUND") and ": " in line:
                    p, res = line.rsplit(": ", 1)
                    self._hit(p, res[:-6].strip())
            self.scanned += len(batch)
        except (OSError, subprocess.TimeoutExpired):
            pass
        finally:
            os.unlink(lst)
