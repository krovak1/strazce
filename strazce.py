#!/usr/bin/env python3
"""Strážce – antivirus pro Linux postavený na ClamAV."""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from strazce_app.i18n import tr  # noqa: E402


def parse(argv):
    p = argparse.ArgumentParser(prog="strazce", description=tr('Strážce – antivirus pro Linux (ClamAV)'))
    p.add_argument("--tray", action="store_true", help=tr('spustit skrytě v systémové liště'))
    p.add_argument("--scan", choices=["smart", "full"], help=tr('spustit kontrolu'))
    p.add_argument("--scan-path", nargs="+", metavar="CESTA", help=tr('zkontrolovat soubory/složky'))
    p.add_argument("--quarantine", nargs="+", metavar="SOUBOR", help=tr('přesunout soubory do karantény'))
    p.add_argument("--allow", nargs="+", metavar="SOUBOR", help=tr('povolit soubory (falešný poplach)'))
    p.add_argument("--block", nargs="+", metavar="SOUBOR", help=tr('označit soubory jako škodlivé'))
    p.add_argument("--update", action="store_true", help=tr('aktualizovat virovou databázi'))
    p.add_argument("--headless", action="store_true", help=tr('bez okna (pro plánovač): kontrola a konec'))
    p.add_argument("--version", action="store_true")
    a = p.parse_args(argv)
    for k in ("scan_path", "quarantine", "allow", "block"):
        v = getattr(a, k)
        if v:
            setattr(a, k, [os.path.abspath(x) for x in v])
    return a


DEPS = {
    "fedora": "dnf install -y python3-pyqt6 qt6-qtsvg python3-watchdog libnotify",
    "debian": "apt-get update && apt-get install -y python3-pyqt6 python3-pyqt6.qtsvg python3-watchdog libnotify-bin",
    "arch": "pacman -S --needed --noconfirm python-pyqt6 qt6-svg python-watchdog libnotify",
}


def _missing():
    m = []
    try:
        import PyQt6.QtWidgets, PyQt6.QtSvg, PyQt6.QtNetwork  # noqa
    except ImportError:
        m.append("PyQt6")
    try:
        import watchdog  # noqa
    except ImportError:
        m.append("watchdog")
    return m


def _say(text):
    import shutil
    import subprocess
    for cmd in (["kdialog", "--passivepopup", text, "6"], ["notify-send", "Strážce", text]):
        if shutil.which(cmd[0]):
            subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            break
    print(text)


def ensure_deps():
    """Při spuštění ze zdrojáků doinstaluje chybějící knihovny (PyQt6, watchdog) a program restartuje."""
    import shutil
    import subprocess
    missing = _missing()
    if not missing or os.environ.get("STRAZCE_DEPS_TRIED"):
        return not missing or "PyQt6" not in missing
    from strazce_app.clamav import distro_family
    cmd = DEPS.get(distro_family())
    _say(tr('Strážce doinstalovává potřebné součásti (') + ", ".join(missing) + ")…")
    ok = False
    if cmd and shutil.which("pkexec"):
        ok = subprocess.call(["pkexec", "/bin/sh", "-c", cmd]) == 0
    if not ok or _missing():
        subprocess.call([sys.executable, "-m", "pip", "install", "--user", "--break-system-packages", "PyQt6", "watchdog"])
    os.environ["STRAZCE_DEPS_TRIED"] = "1"
    os.execv(sys.executable, [sys.executable] + sys.argv)


def main():
    args = parse(sys.argv[1:])
    if not args.headless and not args.version and not ensure_deps():
        print(tr('Chybí PyQt6 – nainstalujte balíček python3-pyqt6.'))
        return 1
    if args.version:
        from strazce_app.config import VERSION
        print(VERSION)
        return 0
    if args.headless:
        from strazce_app import scanner
        if args.scan_path:
            return scanner.run_headless("custom", args.scan_path)
        return scanner.run_headless(args.scan or "smart")

    from PyQt6.QtCore import Qt
    from PyQt6.QtGui import QFont
    from PyQt6.QtNetwork import QLocalServer, QLocalSocket
    from PyQt6.QtWidgets import QApplication

    name = f"strazce-{os.getuid()}"
    sock = QLocalSocket()
    sock.connectToServer(name)
    if sock.waitForConnected(400):
        # běží jiná instance → předáme jí příkaz (např. z kontextové nabídky Dolphinu)
        sock.write(json.dumps(sys.argv[1:]).encode())
        sock.flush()
        sock.waitForBytesWritten(1000)
        sock.disconnectFromServer()
        return 0

    QApplication.setHighDpiScaleFactorRoundingPolicy(Qt.HighDpiScaleFactorRoundingPolicy.PassThrough)
    app = QApplication(sys.argv)
    app.setApplicationName("Strážce")
    app.setDesktopFileName("strazce")
    app.setQuitOnLastWindowClosed(False)
    from strazce_app import i18n
    from PyQt6.QtCore import QTranslator, QLibraryInfo
    if i18n.LANG == "cs":   # standardní dialogy Qt (výběr souborů, tlačítka) v češtině
        qt_tr = QTranslator(app)
        if qt_tr.load("qtbase_cs", QLibraryInfo.path(QLibraryInfo.LibraryPath.TranslationsPath)):
            app.installTranslator(qt_tr)

    from strazce_app.config import cfg
    from strazce_app.ui import theme
    theme.set_theme(cfg().get("theme"))
    app.setStyleSheet(theme.stylesheet())
    f = QFont()
    f.setPointSizeF(10)
    app.setFont(f)

    from strazce_app.ui.core import Core
    from strazce_app.ui.main_window import MainWindow
    core = Core()
    win = MainWindow(core, start_hidden=args.tray)
    server = QLocalServer()
    QLocalServer.removeServer(name)
    server.listen(name)

    def incoming():
        c = server.nextPendingConnection()

        def read():
            try:
                win.handle_args(parse(json.loads(bytes(c.readAll()).decode() or "[]")))
            except (ValueError, SystemExit):
                win.bring_up()
        c.readyRead.connect(read)
    server.newConnection.connect(incoming)
    win.handle_args(args)
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
