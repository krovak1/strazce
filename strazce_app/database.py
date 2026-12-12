"""Protokol událostí a statistiky (SQLite, bezpečné pro více vláken)."""
import sqlite3
import threading
import time

from .config import DB_FILE

_lock = threading.Lock()

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    kind TEXT NOT NULL,       -- scan | threat | update | realtime | quarantine | system | usb
    level TEXT NOT NULL,      -- info | warning | danger | success
    title TEXT NOT NULL,
    detail TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started REAL, finished REAL, kind TEXT, targets TEXT,
    files INTEGER, threats INTEGER, errors INTEGER, bytes INTEGER, status TEXT
);
CREATE TABLE IF NOT EXISTS threats (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL, path TEXT, signature TEXT, source TEXT, action TEXT
);
CREATE INDEX IF NOT EXISTS ix_events_ts ON events(ts);
"""


def _conn():
    c = sqlite3.connect(DB_FILE, timeout=10)
    c.row_factory = sqlite3.Row
    return c


def init():
    import os
    os.makedirs(os.path.dirname(DB_FILE), exist_ok=True)
    with _lock, _conn() as c:
        c.executescript(SCHEMA)


def log(kind, level, title, detail=""):
    with _lock, _conn() as c:
        c.execute("INSERT INTO events(ts,kind,level,title,detail) VALUES(?,?,?,?,?)",
                  (time.time(), kind, level, title, detail))


def add_threat(path, signature, source, action):
    with _lock, _conn() as c:
        c.execute("INSERT INTO threats(ts,path,signature,source,action) VALUES(?,?,?,?,?)",
                  (time.time(), path, signature, source, action))


def add_scan(started, finished, kind, targets, files, threats, errors, nbytes, status):
    with _lock, _conn() as c:
        c.execute("INSERT INTO scans(started,finished,kind,targets,files,threats,errors,bytes,status)"
                  " VALUES(?,?,?,?,?,?,?,?,?)",
                  (started, finished, kind, targets, files, threats, errors, nbytes, status))


def events(kind=None, limit=500, search=None):
    q = "SELECT * FROM events"
    cond, par = [], []
    if kind:
        cond.append("kind=?")
        par.append(kind)
    if search:
        cond.append("(title LIKE ? OR detail LIKE ?)")
        par += [f"%{search}%", f"%{search}%"]
    if cond:
        q += " WHERE " + " AND ".join(cond)
    q += " ORDER BY ts DESC LIMIT ?"
    par.append(limit)
    with _lock, _conn() as c:
        return [dict(r) for r in c.execute(q, par)]


def stats():
    with _lock, _conn() as c:
        r = c.execute("SELECT COUNT(*) n, COALESCE(SUM(files),0) f, COALESCE(SUM(threats),0) t "
                      "FROM scans").fetchone()
        rt = c.execute("SELECT COUNT(*) FROM threats WHERE source='realtime'").fetchone()[0]
        last = c.execute("SELECT * FROM scans ORDER BY finished DESC LIMIT 1").fetchone()
        week = c.execute("SELECT COUNT(*) FROM threats WHERE ts>?", (time.time() - 7 * 86400,)).fetchone()[0]
        return {"scans": r["n"], "files": r["f"], "threats": r["t"], "realtime_threats": rt,
                "last": dict(last) if last else None, "threats_week": week}


def threats_per_day(days=14):
    now = time.time()
    out = [0] * days
    with _lock, _conn() as c:
        for (ts,) in c.execute("SELECT ts FROM threats WHERE ts>?", (now - days * 86400,)):
            idx = days - 1 - int((now - ts) // 86400)
            if 0 <= idx < days:
                out[idx] += 1
    return out


def clear():
    with _lock, _conn() as c:
        c.execute("DELETE FROM events")
