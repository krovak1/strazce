"""Kontrola souborů přes clamscan (plné využití všech přepínačů) s průběhem, pauzou a zrušením."""
import os
import signal
import stat
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from .config import HOME, DOWNLOADS, DESKTOP, DOCUMENTS, QUARANTINE_DIR, SIGNATURES_DIR, DATA_DIR
from . import clamav, database, system
from .i18n import tr

NETWORK_FS = {"cifs", "smb3", "smbfs", "nfs", "nfs4", "fuse.sshfs", "fuse.rclone", "davfs",
              "fuse.gvfsd-fuse", "9p", "afs", "ceph", "glusterfs", "fuse.pcloud", "fuse.s3fs"}
VIRTUAL_FS = {"proc", "sysfs", "devtmpfs", "devpts", "cgroup", "cgroup2", "securityfs", "pstore",
              "debugfs", "tracefs", "bpf", "mqueue", "hugetlbfs", "configfs", "fusectl", "autofs",
              "binfmt_misc", "efivarfs", "rpc_pipefs", "nsfs", "squashfs", "overlay", "fuse.portal"}


def under(p, base):
    return p == base or p.startswith(base.rstrip("/") + "/")


def make_excluder(exclusions, explicit):
    """Vrátí funkci, která rozhodne, zda je cesta vyloučená. Výslovně zvolené cíle (vybraná složka,
    flashka v /run/media, sledovaná složka) mají přednost před obecnými výjimkami, které je obsahují."""
    excl = [e.rstrip("/") for e in exclusions if e and e.rstrip("/")]     # "/" by vyloučilo vše → ignorovat
    allow = [t.rstrip("/") or "/" for t in explicit if any(under(t, e) and t.rstrip("/") != e for e in excl)]

    def is_excl(p):
        if not any(under(p, e) for e in excl):
            return False
        # vyloučené jen tehdy, pokud nejde o výslovně zvolený cíl, nebo pokud je výjimka ještě hlouběji v cíli
        for a in allow:
            if under(p, a) and not any(under(p, e) and under(e, a) and e != a for e in excl):
                return False
        return True
    return is_excl

SCAN_KINDS = {
    "smart": tr('Chytrá kontrola'),
    "full": tr('Úplná kontrola počítače'),
    "custom": tr('Vlastní kontrola'),
    "usb": tr('Kontrola výměnného média'),
    "file": tr('Kontrola souborů'),
}


def smart_targets():
    cands = [DOWNLOADS, DESKTOP, DOCUMENTS, "/tmp", "/var/tmp", "/dev/shm",
             os.path.join(HOME, ".local", "bin"), os.path.join(HOME, ".local", "share", "applications"),
             os.path.join(HOME, ".config", "autostart"), os.path.join(HOME, ".mozilla"),
             os.path.join(HOME, ".thunderbird"), os.path.join(HOME, ".wine", "drive_c"),
             os.path.join(HOME, "bin"), os.path.join(HOME, ".ssh"),
             os.path.join(HOME, ".config", "google-chrome", "Default", "Extensions"),
             os.path.join(HOME, ".config", "chromium", "Default", "Extensions")]
    return [p for p in cands if os.path.isdir(p)]


def full_targets():
    # celý systém + připojené místní disky a flashky (/run/media, /media); síťové disky se vynechají
    return ["/"] + local_mounts()


def local_mounts():
    out = []
    for mp, fs in mount_table():
        if (mp.startswith("/run/media/") or mp.startswith("/media/")) and fs not in NETWORK_FS \
                and fs not in VIRTUAL_FS:
            out.append(mp)
    return sorted(set(out))


def mount_table():
    out = []
    try:
        with open("/proc/mounts", encoding="utf-8") as f:
            for line in f:
                p = line.split()
                if len(p) >= 3:
                    out.append((p[1].replace("\\040", " "), p[2]))
    except OSError:
        pass
    return out


class ScanJob:
    """Spustitelné i bez GUI. Callbacky volá z pracovního vlákna."""

    def __init__(self, targets, kind, c, on_progress=None, on_threat=None, on_phase=None,
                 action=None, use_root=False, include_network=False):
        self.targets = [os.path.abspath(t) for t in targets]
        self.kind = kind
        self.c = c
        self.on_progress = on_progress or (lambda *a: None)
        self.on_threat = on_threat or (lambda *a: None)
        self.on_phase = on_phase or (lambda *a: None)
        self.action = action or c.get("detection_action")
        self.use_root = use_root
        self.include_network = include_network
        self.proc = None
        self._cancel = threading.Event()
        self._paused = False
        self.threats = []          # [(path, signature)]
        self.errors = []
        self.files_total = 0
        self.files_done = 0
        self.bytes_total = 0
        self.bytes_done = 0
        self.started = None
        self.finished = None
        self.status = "pending"
        self.current = ""
        self.engine = None
        self._gate = None

    # ------------------------------------------------------------ řízení
    def cancel(self):
        self._cancel.set()
        if getattr(self, "_gate", None) is not None:
            self._gate.set()
        if self.proc and self.proc.poll() is None:
            try:
                if self._paused:
                    self.proc.send_signal(signal.SIGCONT)
                self.proc.terminate()
            except OSError:
                pass

    def pause(self):
        if getattr(self, "_gate", None) is not None and not self._paused:
            self._gate.clear()
            self._paused = True
            return
        if self.proc and self.proc.poll() is None and not self._paused:
            self.proc.send_signal(signal.SIGSTOP)
            self._paused = True

    def resume(self):
        if getattr(self, "_gate", None) is not None and self._paused:
            self._gate.set()
            self._paused = False
            return
        if self.proc and self._paused:
            self.proc.send_signal(signal.SIGCONT)
            self._paused = False

    @property
    def paused(self):
        return self._paused

    # ------------------------------------------------------------ sběr souborů
    def _excluded_prefixes(self):
        ex = list(self.c.get("exclusions") or [])
        ex += [QUARANTINE_DIR, SIGNATURES_DIR, DATA_DIR, clamav.db_dir()]
        for mp, fs in mount_table():
            if fs in VIRTUAL_FS or (fs in NETWORK_FS and not self.include_network):
                if mp != "/" and not any(t == mp or t.startswith(mp + "/") for t in self.targets):
                    ex.append(mp)
        return [e.rstrip("/") for e in ex if e and e.rstrip("/")]

    def _collect(self, listfile):
        excl = self._excluded_prefixes()
        self.excluded_used = excl
        exts = tuple(e.lower() if e.startswith(".") else "." + e.lower()
                     for e in (self.c.get("exclude_ext") or []))
        max_size = int(self.c.get("max_filesize_mb")) * 1024 * 1024
        seen_dirs = set()
        sizes = []
        last_emit = 0

        is_excl = make_excluder(excl, self.targets)

        def add(path, st):
            nonlocal last_emit
            if "\n" in path:
                return
            listfile.write(path + "\n")
            sizes.append(min(st.st_size, max_size))
            if time.monotonic() - last_emit > 0.15:
                last_emit = time.monotonic()
                self.on_phase("collect", len(sizes), path)

        for t in self.targets:
            if self._cancel.is_set():
                break
            try:
                st = os.lstat(t)
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode):
                if not is_excl(t):
                    add(t, st)
                continue
            stack = [t]
            while stack and not self._cancel.is_set():
                d = stack.pop()
                if is_excl(d):
                    continue
                try:
                    dst = os.stat(d)
                    key = (dst.st_dev, dst.st_ino)
                    if key in seen_dirs:
                        continue
                    seen_dirs.add(key)
                    with os.scandir(d) as it:
                        for e in it:
                            try:
                                if e.is_symlink():
                                    continue
                                if e.is_dir(follow_symlinks=False):
                                    stack.append(e.path)
                                elif e.is_file(follow_symlinks=False):
                                    if exts and e.name.lower().endswith(exts):
                                        continue
                                    if not is_excl(e.path):
                                        add(e.path, e.stat(follow_symlinks=False))
                            except OSError:
                                continue
                except OSError:
                    continue
        return sizes

    # ------------------------------------------------------------ hlavní běh
    def run(self):
        self.started = time.time()
        self.status = "running"
        exe = clamav.which("clamscan")
        if not exe:
            self.status = "error"
            self.errors.append(tr('ClamAV (clamscan) není nainstalován'))
            self._finish()
            return self
        self.on_phase("collect", 0, "")
        with tempfile.NamedTemporaryFile("w", prefix="strazce-seznam-", suffix=".txt",
                                         delete=False, encoding="utf-8", errors="surrogateescape") as lf:
            listname = lf.name
            sizes = self._collect(lf)
        os.chmod(listname, 0o644)
        self.files_total = len(sizes)
        self.bytes_total = sum(sizes)
        if self._cancel.is_set():
            os.unlink(listname)
            self.status = "cancelled"
            self._finish()
            return self
        if not sizes:
            os.unlink(listname)
            self.status = "done"
            self._finish()
            return self

        if self.engine_mode() == "clamd":
            self.engine = "clamd"
            self._run_clamd(listname, sizes)
            try:
                os.unlink(listname)
            except OSError:
                pass
            self.status = "cancelled" if self._cancel.is_set() else "done"
            self._finish()
            return self

        self.engine = "clamscan"
        args = clamav.build_clamscan_args(self.c) + ["--no-summary", "--stdout", "--file-list=" + listname]
        self.on_phase("loading", self.files_total, "")
        try:
            if self.use_root:
                self.proc = system.helper_popen(["scan"] + args)
            else:
                self.proc = subprocess.Popen([exe] + args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                             text=True, bufsize=1, errors="surrogateescape",
                                             preexec_fn=lambda: os.nice(10))
        except OSError as e:
            self.errors.append(str(e))
            self.status = "error"
            os.unlink(listname)
            self._finish()
            return self

        loaded = False
        last_path = None
        for raw in self.proc.stdout:
            line = raw.rstrip("\n")
            if not line or line.startswith("LibClamAV") or line.startswith("WARNING"):
                if "ERROR" in line or "Error" in line:
                    self.errors.append(line)
                continue
            if ": " not in line:
                continue
            path, res = line.rsplit(": ", 1)
            if not loaded:
                loaded = True
                self.on_phase("scan", self.files_total, "")
            if path != last_path:
                if self.files_done < len(sizes):
                    self.bytes_done += sizes[self.files_done]
                self.files_done += 1
                last_path = path
            self.current = path
            if res.endswith(" FOUND"):
                sig = res[:-6].strip()
                self.threats.append((path, sig))
                self.on_threat(path, sig)
            elif res.endswith("ERROR") or "Access denied" in res or "Can't" in res:
                self.errors.append(f"{path}: {res}")
            self.on_progress(self.files_done, self.files_total, self.bytes_done, self.bytes_total, path,
                             len(self.threats))
        rc = self.proc.wait()
        try:
            os.unlink(listname)
        except OSError:
            pass
        if self._cancel.is_set():
            self.status = "cancelled"
        elif rc in (0, 1):
            self.status = "done"
        else:
            self.status = "done" if self.files_done else "error"
            if not self.files_done:
                self.errors.append(tr('clamscan skončil s chybou {rc}').format(rc=rc))
        self._finish()
        return self

    # ------------------------------------------------------------ přes clamd (bez druhé kopie databáze v RAM)
    def engine_mode(self):
        """clamd, pokud běží a má aktuální nastavení i vlastní signatury; jinak clamscan."""
        c = self.c
        if self.use_root or c.get("eco_mode") or c.get("allmatch"):
            return "clamscan"
        if c.get("clamd_applied") != clamav.config_hash(c):
            return "clamscan"
        self.transport = clamav.clamd_selftest()
        return "clamd" if self.transport else "clamscan"

    def _run_clamd(self, listname, sizes):
        self.on_phase("scan", self.files_total, "clamd")
        lock = threading.Lock()
        gate = threading.Event()
        gate.set()
        self._gate = gate
        fallback = []

        def work(item):
            n, path = item
            while not gate.wait(0.3):
                if self._cancel.is_set():
                    return
            if self._cancel.is_set():
                return
            try:
                state, sig = clamav.Clamd(timeout=600, transport=getattr(self, "transport", None)).scan_file(path)
            except clamav.ClamdError as e:
                state, sig = "ERROR", str(e)
            if state == "ERROR" and "Errno" not in sig and os.path.exists(path):
                with lock:
                    fallback.append(path)      # clamd soubor nezkontroloval → dokontroluje clamscan
                return
            with lock:
                self.files_done += 1
                self.bytes_done += sizes[n] if n < len(sizes) else 0
                self.current = path
                if state == "FOUND":
                    self.threats.append((path, sig))
                    self.on_threat(path, sig)
                elif state == "ERROR" and "No such file" not in sig:
                    self.errors.append(f"{path}: {sig}")
                self.on_progress(self.files_done, self.files_total, self.bytes_done, self.bytes_total, path,
                                 len(self.threats))

        def items():
            with open(listname, encoding="utf-8", errors="surrogateescape") as f:
                for n, line in enumerate(f):
                    if self._cancel.is_set():
                        return
                    yield n, line.rstrip("\n")

        with ThreadPoolExecutor(max_workers=4) as ex:
            pending = set()
            for it in items():
                pending.add(ex.submit(work, it))
                if len(pending) >= 64:          # neplnit frontu milionem úloh
                    done = {f for f in pending if f.done()}
                    while not done:
                        time.sleep(0.01)
                        done = {f for f in pending if f.done()}
                    pending -= done
            for f in pending:
                f.result()
        if fallback and not self._cancel.is_set():
            self._rescan_clamscan(fallback)

    def _rescan_clamscan(self, paths):
        exe = clamav.which("clamscan")
        if not exe:
            self.errors += [tr('{p}: clamd ani clamscan soubor nezkontroloval').format(p=p) for p in paths]
            return
        with tempfile.NamedTemporaryFile("w", delete=False, suffix=".txt", encoding="utf-8",
                                         errors="surrogateescape") as f:
            f.write("\n".join(paths) + "\n")
            lst = f.name
        try:
            r = subprocess.run([exe] + clamav.build_clamscan_args(self.c) +
                               ["--no-summary", "--stdout", "--file-list=" + lst],
                               capture_output=True, text=True, errors="surrogateescape", timeout=3600)
            for line in r.stdout.splitlines():
                if ": " not in line:
                    continue
                p, res = line.rsplit(": ", 1)
                if p not in paths:
                    continue
                self.files_done += 1
                if res.endswith(" FOUND"):
                    self.threats.append((p, res[:-6].strip()))
                    self.on_threat(p, res[:-6].strip())
                self.on_progress(self.files_done, self.files_total, self.bytes_done, self.bytes_total, p,
                                 len(self.threats))
        finally:
            os.unlink(lst)

    def _finish(self):
        self.finished = time.time()
        kind_label = SCAN_KINDS.get(self.kind, self.kind)
        database.add_scan(self.started, self.finished, self.kind, "\n".join(self.targets), self.files_done,
                          len(self.threats), len(self.errors), self.bytes_done, self.status)
        dur = int(self.finished - (self.started or self.finished))
        if self.status == "cancelled":
            database.log("scan", "info", tr('{kind_label} zrušena').format(kind_label=kind_label), tr('Zkontrolováno {files_done} souborů').format(files_done=self.files_done))
        elif self.threats:
            database.log("scan", "danger", tr('{kind_label}: nalezeno hrozeb {n}').format(kind_label=kind_label, n=len(self.threats)),
                         "\n".join(f"{p} → {s}" for p, s in self.threats[:50]))
        elif self.status == "error":
            database.log("scan", "warning", f"{kind_label} selhala", "\n".join(self.errors[:10]))
        else:
            database.log("scan", "success", tr('{kind_label}: bez hrozeb').format(kind_label=kind_label),
                         tr('Zkontrolováno {files_done} souborů za {v0} min {v1} s').format(files_done=self.files_done, v0=dur // 60, v1=dur % 60))
        for p, s in self.threats:
            if self.action == "log":
                database.add_threat(p, s, self.kind, tr('jen zaznamenáno'))


def apply_quarantine(threats, source):
    from . import quarantine
    results = []
    done = set()
    for path, sig in threats:
        if path in done:
            continue
        done.add(path)
        ok, msg = quarantine.quarantine(path, sig, source)
        results.append((path, sig, ok, msg))
    return results


def run_headless(kind, targets=None):
    """Plánovaná/CLI kontrola bez okna – výsledek do protokolu a oznámení."""
    from .config import cfg
    c = cfg()
    database.init()
    if kind == "smart":
        targets = smart_targets()
    elif kind == "full":
        targets = full_targets()
    targets = targets or smart_targets()
    job = ScanJob(targets, kind, c)
    job.run()
    c.set("last_scan", time.time())
    if kind == "full":
        c.set("last_full_scan", time.time())
    if job.threats:
        if c.get("detection_action") in ("quarantine", "ask"):
            res = apply_quarantine(job.threats, kind)
            n = sum(1 for r in res if r[2])
            system.notify(tr('Strážce: nalezeny hrozby'), tr('{n} nálezů, {n2} přesunuto do karantény.').format(n=len(job.threats), n2=n),
                          "critical", "security-low")
        else:
            system.notify(tr('Strážce: nalezeny hrozby'), tr('{n} nálezů – otevřete Strážce.').format(n=len(job.threats)),
                          "critical", "security-low")
    elif c.get("notify"):
        system.notify(tr('Strážce: kontrola dokončena'), tr('Bez hrozeb ({files_done} souborů).').format(files_done=job.files_done))
    for p, s in job.threats:
        print(f"NALEZENO: {p}: {s}")
    print(tr('Zkontrolováno: {files_done}, hrozby: {n}, stav: {status}').format(files_done=job.files_done, n=len(job.threats), status=job.status))
    return 1 if job.threats else 0
