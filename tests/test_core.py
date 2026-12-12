"""Automatické testy jádra Strážce (vyžadují clamscan; clamd testy se přeskočí, pokud neběží)."""
import hashlib, os, shutil, tempfile, threading, time
import pytest

from strazce_app.config import cfg, PROTECTION_LEVELS, QUARANTINE_DIR
from strazce_app import clamav, scanner, quarantine, signatures, database, updater, system, realtime

EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
HAVE_CLAMSCAN = bool(clamav.which("clamscan"))
needs_clam = pytest.mark.skipif(not HAVE_CLAMSCAN, reason="clamscan není k dispozici")
database.init()


@pytest.fixture
def tree():
    d = tempfile.mkdtemp(prefix="strazce-t-")
    os.makedirs(os.path.join(d, "a", "b", "c"))
    open(os.path.join(d, "clean.txt"), "w").write("ahoj světe, tohle je čistý soubor")
    open(os.path.join(d, "empty"), "w").close()
    open(os.path.join(d, "a", "b", "c", "eicar.com"), "wb").write(EICAR)
    open(os.path.join(d, "a", "jméno s mezerou: a dvojtečkou.com"), "wb").write(EICAR)
    open(os.path.join(d, "a", "žluťoučký kůň.txt"), "w").write("čisté")
    os.symlink("/etc/passwd", os.path.join(d, "odkaz"))
    yield d
    shutil.rmtree(d, ignore_errors=True)


# ------------------------------------------------------------ konfigurace
def test_levels():
    c = cfg()
    c.set_level("max")
    assert c.get("engine_opts")["alert_encrypted"] is True
    c.set_level("standard")
    assert c.get("engine_opts") == PROTECTION_LEVELS["standard"]["opts"]
    assert not c.get("custom_level")


def test_config_persist():
    c = cfg()
    c.set("max_filesize_mb", 123)
    c2 = type(c)()
    assert c2.get("max_filesize_mb") == 123
    c.set("max_filesize_mb", 100)


# ------------------------------------------------------------ clamav vrstva
def test_cvd_header(tmp_path):
    p = tmp_path / "daily.cvd"
    p.write_bytes(b"ClamAV-VDB:12 Dec 2026 07-27 -0500:28209:2081544:90:md5:sig:raynman:1765542420".ljust(512, b" "))
    h = clamav.read_cvd_header(str(p))
    assert h["version"] == 28209 and h["signatures"] == 2081544 and h["build_ts"] == 1765542420
    assert clamav.read_cvd_header(__file__) is None


def test_args_by_level():
    c = cfg()
    c.set_level("high")
    a = clamav.build_clamscan_args(c)
    if HAVE_CLAMSCAN:
        assert "--detect-pua=yes" in a and "--alert-macros=yes" in a
        assert any(x.startswith("--max-filesize=") for x in a)
    assert a[-1].startswith("--database=")
    c.set_level("standard")


def test_describe():
    assert "Trojský" in clamav.describe_signature("Win.Trojan.Agent-1")
    assert "nechtěná" in clamav.describe_signature("PUA.Win.Tool.X")
    assert "EICAR" in clamav.describe_signature("Win.Test.EICAR_HDB-1")
    assert clamav.severity("Win.Trojan.X") == "high"
    assert clamav.severity("PUA.Win.X") == "low"
    assert clamav.severity("Heuristics.OLE2.ContainsMacros") == "medium"


def test_parse_conf(tmp_path):
    p = tmp_path / "c.conf"
    p.write_text("# komentář\nExample\nLocalSocket /run/x.sock\n#TCPSocket 1\nUser clamav\n")
    c = clamav.parse_conf(str(p))
    assert c["LocalSocket"] == "/run/x.sock" and "TCPSocket" not in c and "Example" in c


# ------------------------------------------------------------ skener
@needs_clam
def test_scan_finds(tree):
    j = scanner.ScanJob([tree], "custom", cfg(), action="log").run()
    found = {os.path.basename(p) for p, _ in j.threats}
    assert found == {"eicar.com", "jméno s mezerou: a dvojtečkou.com"}
    assert j.status == "done"
    assert j.files_done == j.files_total == 5   # symlink se nesleduje


@needs_clam
def test_scan_exclusions(tree):
    c = cfg()
    old = list(c.get("exclusions"))
    c.set("exclusions", old + [os.path.join(tree, "a", "b")])
    j = scanner.ScanJob([tree], "custom", c, action="log").run()
    c.set("exclusions", old)
    assert [os.path.basename(p) for p, _ in j.threats] == ["jméno s mezerou: a dvojtečkou.com"]


@needs_clam
def test_scan_ext_exclude(tree):
    c = cfg()
    c.set("exclude_ext", ["com"])
    j = scanner.ScanJob([tree], "custom", c, action="log").run()
    c.set("exclude_ext", [])
    assert not j.threats


@needs_clam
def test_scan_single_file_and_progress(tree):
    prog = []
    f = os.path.join(tree, "a", "b", "c", "eicar.com")
    j = scanner.ScanJob([f], "file", cfg(), on_progress=lambda *a: prog.append(a), action="log").run()
    assert j.threats and prog and prog[-1][0] == 1


@needs_clam
def test_scan_cancel():
    d = "/usr/share"
    j = scanner.ScanJob([d], "custom", cfg(), action="log")
    t = threading.Thread(target=j.run)
    t.start()
    time.sleep(4)
    j.pause()
    time.sleep(0.5)
    n = j.files_done
    time.sleep(1)
    assert j.files_done == n          # pauza opravdu stojí
    j.resume()
    j.cancel()
    t.join(30)
    assert j.status == "cancelled"


def test_scan_missing_target():
    j = scanner.ScanJob(["/neexistuje/xyz"], "custom", cfg(), action="log").run()
    assert j.status == "done" and j.files_total == 0


# ------------------------------------------------------------ karanténa
def test_quarantine_roundtrip(tmp_path):
    p = tmp_path / "data.bin"
    data = os.urandom(3 * 1024 * 1024 + 17)
    p.write_bytes(data)
    os.chmod(p, 0o750)
    ok, qid = quarantine.quarantine(str(p), "Test.Sig", "test")
    assert ok and not p.exists()
    blob = open(os.path.join(QUARANTINE_DIR, qid + ".bin"), "rb").read()
    assert data[:1000] not in blob          # obsah je zašifrovaný
    m = quarantine.get(qid)
    assert m["sha256"] == hashlib.sha256(data).hexdigest()
    tmp = quarantine.export_temp(qid)
    assert open(tmp, "rb").read() == data
    os.remove(tmp)
    p.write_bytes(b"jiny soubor")             # konflikt názvu
    ok, dest = quarantine.restore(qid)
    assert ok and dest.endswith("data (obnoveno).bin")
    assert open(dest, "rb").read() == data and (os.stat(dest).st_mode & 0o777) == 0o750
    assert quarantine.get(qid) is None


def test_quarantine_delete(tmp_path):
    p = tmp_path / "x"
    p.write_bytes(b"x")
    ok, qid = quarantine.quarantine(str(p), "S", "test")
    assert ok
    quarantine.delete(qid)
    assert not os.path.exists(os.path.join(QUARANTINE_DIR, qid + ".bin"))


def test_block_tiny(tmp_path):
    p = tmp_path / "m"
    p.write_bytes(b"abc")
    assert signatures.block_file(str(p)) is None


def test_quarantine_missing():
    assert quarantine.quarantine("/neexistuje", "S")[0] is False


# ------------------------------------------------------------ signatury
@needs_clam
def test_allow_ignore_block(tree):
    e = os.path.join(tree, "a", "b", "c", "eicar.com")
    signatures.allow_file(e)
    j = scanner.ScanJob([e], "file", cfg(), action="log").run()
    assert not j.threats
    signatures.remove_allowed(signatures.allowed()[0]["line"])
    j = scanner.ScanJob([e], "file", cfg(), action="log").run()
    sig = j.threats[0][1]
    signatures.ignore_signature(sig)
    assert not scanner.ScanJob([e], "file", cfg(), action="log").run().threats
    signatures.remove_ignored(signatures.clean_sig(sig))
    clean = os.path.join(tree, "clean.txt")
    name = signatures.block_file(clean)
    j = scanner.ScanJob([clean], "file", cfg(), action="log").run()
    assert j.threats and name in j.threats[0][1]
    signatures.remove_blocked(signatures.blocked()[0]["line"])
    assert not scanner.ScanJob([clean], "file", cfg(), action="log").run().threats


@needs_clam
def test_import(tmp_path):
    good = tmp_path / "moje.ndb"
    good.write_text("Test.Strazce.Ndb:0:*:" + b"strazcetest42".hex() + "\n")
    ok, _ = signatures.import_file(str(good))
    assert ok
    f = tmp_path / "vzorek.txt"
    f.write_bytes(b"xx strazcetest42 xx")
    j = scanner.ScanJob([str(f)], "file", cfg(), action="log").run()
    assert j.threats and "Test.Strazce.Ndb" in j.threats[0][1]
    signatures.remove_imported("moje.ndb")
    bad = tmp_path / "spatne.ndb"
    bad.write_text("tohle neni signatura\n")
    assert signatures.import_file(str(bad))[0] is False
    yar = tmp_path / "pravidlo.yar"
    yar.write_text('rule StrazceYara { strings: $a = "yaratest123" condition: $a }\n')
    assert signatures.import_file(str(yar))[0]
    f.write_bytes(b"... yaratest123 ...")
    j = scanner.ScanJob([str(f)], "file", cfg(), action="log").run()
    signatures.remove_imported("pravidlo.yar")
    assert j.threats and "StrazceYara" in j.threats[0][1]


# ------------------------------------------------------------ clamd + real-time
CLAMD = clamav.Clamd(timeout=5).ping()
needs_clamd = pytest.mark.skipif(not CLAMD, reason="clamd neběží")


@needs_clamd
def test_clamd_fildes_and_instream(tree):
    c = clamav.Clamd()
    e = os.path.join(tree, "a", "b", "c", "eicar.com")
    assert c.scan_file(e)[0] == "FOUND"
    assert c.scan_file(os.path.join(tree, "clean.txt")) == ("OK", "")
    fd = os.open(e, os.O_RDONLY)
    try:
        assert c._parse(c._instream(fd))[0] == "FOUND"
    finally:
        os.close(fd)
    assert c.scan_file("/neexistuje")[0] == "ERROR"


@needs_clamd
def test_realtime(tmp_path):
    c = cfg()
    c.data["realtime_paths"] = [str(tmp_path)]
    hits = []
    g = realtime.RealtimeGuard(c, lambda p, s: hits.append(p))
    assert g.start()
    time.sleep(1)
    (tmp_path / "stahuje.com.part").write_bytes(EICAR)       # nedokončené stahování se ignoruje
    time.sleep(3)
    assert not hits
    os.rename(tmp_path / "stahuje.com.part", tmp_path / "hotovo.com")
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "v.com").write_bytes(EICAR)
    g.skip(str(tmp_path / "preskoc.com"))
    (tmp_path / "preskoc.com").write_bytes(EICAR)
    time.sleep(4)
    g.stop()
    names = sorted(os.path.basename(h) for h in set(hits))
    assert names == ["hotovo.com", "v.com"]


# ------------------------------------------------------------ ostatní
def test_database_stats():
    database.add_threat("/x", "S", "realtime", "karanténa")
    s = database.stats()
    assert s["realtime_threats"] >= 1
    assert sum(database.threats_per_day(3)) >= 1


def test_updater_helpers():
    assert updater._ver("1.0.10") > updater._ver("1.0.9")
    assert "aktuální" in updater.parse_freshclam_line("daily.cld database is up-to-date (version: 28209, sigs: 2081544)")
    assert "28209" in updater.parse_freshclam_line("daily.cvd updated (version: 28209, sigs: 2081544, f-level: 90, builder: x)")


def test_schedule_units():
    system.set_schedule("weekly", "08:15", 2, "full")
    tmr = open(os.path.join(system.USER_UNITS, "strazce-kontrola.timer")).read()
    svc = open(os.path.join(system.USER_UNITS, "strazce-kontrola.service")).read()
    assert "OnCalendar=Tue *-*-* 08:15:00" in tmr and "--headless --scan full" in svc
    system.set_schedule("off")
    assert not os.path.exists(os.path.join(system.USER_UNITS, "strazce-kontrola.timer"))


def test_autostart():
    system.set_autostart(True)
    assert "--tray" in open(system.AUTOSTART).read()
    system.set_autostart(False)
    assert not os.path.exists(system.AUTOSTART)


@needs_clam
def test_headless(tree):
    from strazce_app.scanner import run_headless
    cfg().set("detection_action", "quarantine")
    rc = run_headless("custom", [tree])
    assert rc == 1
    assert not os.path.exists(os.path.join(tree, "a", "b", "c", "eicar.com"))
    assert os.path.exists(os.path.join(tree, "clean.txt"))


# ------------------------------------------------------------ kontrola přes clamd (sdílená databáze)
def test_engine_mode_hash(tree):
    c = cfg()
    c.set("clamd_applied", None)
    assert scanner.ScanJob([tree], "custom", c).engine_mode() == "clamscan"
    c.set("eco_mode", True)
    c.set("clamd_applied", clamav.config_hash(c))
    assert scanner.ScanJob([tree], "custom", c).engine_mode() == "clamscan"
    c.set("eco_mode", False)
    c.set("clamd_applied", None)


def test_clamd_options_map():
    c = cfg()
    c.set_level("max")
    o = clamav.clamd_options(c)
    assert "ConcurrentDatabaseReload=no" in o and "AlertBrokenExecutables=yes" in o and "DetectPUA=yes" in o
    h1 = clamav.config_hash(c)
    c.set_level("standard")
    assert clamav.config_hash(c) != h1


@needs_clamd
def test_scan_via_clamd(tree):
    c = cfg()
    c.set("clamd_applied", clamav.config_hash(c))
    j = scanner.ScanJob([tree], "custom", c, action="log")
    assert j.engine_mode() == "clamd"
    j.run()
    c.set("clamd_applied", None)
    assert j.engine == "clamd" and j.status == "done" and j.files_done == 5
    assert {os.path.basename(p) for p, _ in j.threats} == {"eicar.com", "jméno s mezerou: a dvojtečkou.com"}


# ------------------------------------------------------------ odolnost: clamd odmítá předání deskriptoru (SELinux)
@needs_clamd
def test_selftest_falls_back_to_stream(monkeypatch, tree):
    import socket as sk
    def deny(*a, **k):
        raise PermissionError(13, "Permission denied (SELinux)")
    monkeypatch.setattr(sk, "send_fds", deny)
    assert clamav.clamd_selftest(force=True) == "stream"
    st, sig = clamav.Clamd(transport="stream").scan_file(os.path.join(tree, "a", "b", "c", "eicar.com"))
    assert st == "FOUND"


@needs_clamd
def test_realtime_survives_fildes_denied(monkeypatch, tmp_path):
    import socket as sk
    monkeypatch.setattr(sk, "send_fds", lambda *a, **k: (_ for _ in ()).throw(PermissionError(13, "denied")))
    clamav._TRANSPORT["ts"] = 0
    c = cfg()
    c.data["realtime_paths"] = [str(tmp_path)]
    hits = []
    g = realtime.RealtimeGuard(c, lambda p, s: hits.append(p))
    g.start()
    time.sleep(1)
    (tmp_path / "v.com").write_bytes(EICAR)
    time.sleep(4)
    g.stop()
    assert g.transport == "stream" and hits


@needs_clamd
def test_scan_falls_back_when_clamd_errors(monkeypatch, tree):
    c = cfg()
    c.set("clamd_applied", clamav.config_hash(c))
    clamav._TRANSPORT.update(mode="fildes", ts=time.time())
    monkeypatch.setattr(clamav.Clamd, "scan_file", lambda self, p: ("ERROR", "Access denied. ERROR"))
    j = scanner.ScanJob([tree], "custom", c, action="log")
    j.run()
    c.set("clamd_applied", None)
    clamav._TRANSPORT["ts"] = 0
    assert j.engine == "clamd" and len(j.threats) == 2     # nálezy dohledal záložní clamscan


def test_realtime_threat_handler_crash_is_contained(tmp_path):
    c = cfg()
    c.data["realtime_paths"] = [str(tmp_path)]
    g = realtime.RealtimeGuard(c, lambda p, s: 1 / 0)
    g._hit("/x", "Sig")
    assert g.detected == 1 and "Zpracování" in g.last_error


# ------------------------------------------------------------ výslovně zvolené cíle mají přednost před výjimkami
@needs_clam
def test_scan_external_disk_under_run(tmp_path):
    base = "/run/media/strazce-test/Disk"
    try:
        os.makedirs(base + "/slozka", exist_ok=True)
    except PermissionError:
        pytest.skip("nelze vytvořit /run/media")
    open(base + "/slozka/e.com", "wb").write(EICAR)
    open(base + "/a.txt", "w").write("čistý obsah souboru")
    try:
        for kind in ("custom", "usb"):
            j = scanner.ScanJob([base], kind, cfg(), action="log").run()
            assert j.files_total == 2 and len(j.threats) == 1, kind
    finally:
        shutil.rmtree("/run/media/strazce-test", ignore_errors=True)


def test_excluder_rules():
    from strazce_app.scanner import make_excluder
    ex = ["/proc", "/run", "/home/m/.local/share/strazce", "/"]
    f = make_excluder(ex, ["/run/media/x"])
    assert not f("/run/media/x/a") and f("/run/user/1/a") and f("/proc/1") and not f("/etc/passwd")
    f = make_excluder(["/home/m/.local/share/strazce"], ["/home/m"])
    assert f("/home/m/.local/share/strazce/karantena/x") and not f("/home/m/doc")
