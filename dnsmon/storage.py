"""SQLite storage: every run, every record of every run, and the changes found."""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    domain TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    status TEXT NOT NULL,            -- ok | partial | failed
    n_records INTEGER DEFAULT 0,
    n_errors INTEGER DEFAULT 0,
    n_changes INTEGER DEFAULT 0,
    is_baseline INTEGER DEFAULT 0,
    meta TEXT                        -- JSON: subdomains, wildcard, sources, axfr, notify results
);
CREATE TABLE IF NOT EXISTS records (
    run_id INTEGER NOT NULL REFERENCES runs(id),
    name TEXT NOT NULL, rtype TEXT NOT NULL, value TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_records_run ON records(run_id);
CREATE TABLE IF NOT EXISTS errors (
    run_id INTEGER NOT NULL REFERENCES runs(id),
    name TEXT NOT NULL, rtype TEXT NOT NULL, message TEXT
);
CREATE TABLE IF NOT EXISTS changes (
    run_id INTEGER NOT NULL REFERENCES runs(id),
    change TEXT NOT NULL,            -- added | removed | discovered
    name TEXT NOT NULL, rtype TEXT NOT NULL, value TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_changes_run ON changes(run_id);
"""


def now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


class Store:
    def __init__(self, path: str):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path, timeout=30, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)

    def close(self):
        self.db.close()

    def last_good_run(self, domain: str):
        return self.db.execute(
            "SELECT * FROM runs WHERE domain=? AND status IN ('ok','partial') ORDER BY id DESC LIMIT 1",
            (domain,)).fetchone()

    def records(self, run_id: int) -> set[tuple]:
        return {(r["name"], r["rtype"], r["value"]) for r in self.db.execute(
            "SELECT name, rtype, value FROM records WHERE run_id=?", (run_id,))}

    def save_run(self, snap, started_at, status, changes, is_baseline, meta) -> int:
        with self.db:
            cur = self.db.execute(
                "INSERT INTO runs(domain, started_at, finished_at, status, n_records, n_errors,"
                " n_changes, is_baseline, meta) VALUES (?,?,?,?,?,?,?,?,?)",
                (snap.domain, started_at, now(), status, len(snap.records), len(snap.errors),
                 len(changes), int(is_baseline), json.dumps(meta)))
            rid = cur.lastrowid
            self.db.executemany("INSERT INTO records VALUES (?,?,?,?)",
                                [(rid, *r) for r in sorted(snap.records)])
            self.db.executemany("INSERT INTO errors VALUES (?,?,?,?)",
                                [(rid, *e) for e in snap.errors])
            self.db.executemany("INSERT INTO changes VALUES (?,?,?,?,?)",
                                [(rid, c, *r) for c, r in changes])
        return rid

    def update_meta(self, run_id: int, meta: dict):
        with self.db:
            self.db.execute("UPDATE runs SET meta=? WHERE id=?", (json.dumps(meta), run_id))

    def runs(self, domain: str | None = None, limit: int = 100):
        if domain:
            return self.db.execute("SELECT * FROM runs WHERE domain=? ORDER BY id DESC LIMIT ?",
                                   (domain, limit)).fetchall()
        return self.db.execute("SELECT * FROM runs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()

    def run(self, run_id: int):
        return self.db.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone()

    def changes(self, run_id: int):
        return self.db.execute(
            "SELECT change, name, rtype, value FROM changes WHERE run_id=? ORDER BY name, rtype, change",
            (run_id,)).fetchall()

    def errors(self, run_id: int):
        return self.db.execute("SELECT name, rtype, message FROM errors WHERE run_id=?",
                               (run_id,)).fetchall()

    def record_rows(self, run_id: int):
        return self.db.execute(
            "SELECT name, rtype, value FROM records WHERE run_id=? ORDER BY name, rtype, value",
            (run_id,)).fetchall()

    def domains(self):
        return [r[0] for r in self.db.execute("SELECT DISTINCT domain FROM runs ORDER BY domain")]
