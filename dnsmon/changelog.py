"""Append-only change log: data/changes.jsonl, one JSON object per line.

One line per changed record set, i.e. per (domain, name, type) that changed in a run:

  {"ts": "2026-12-11T07:00:42+00:00", "domain": "umb.ch", "run_id": 7,
   "name": "www.umb.ch", "type": "A", "kind": "changed",
   "old": ["192.0.2.1"], "new": ["192.0.2.2"],
   "added": ["192.0.2.2"], "removed": ["192.0.2.1"]}

kind: "added" (record set is new), "removed" (record set is gone), "changed"
(values differ), "discovered" (first seen via certificate logs, not alerted).
The SQLite files stay the source of truth; this file is the readable,
git-diffable audit trail. `dnsmon changelog --rebuild` regenerates it from SQLite.
"""
from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path


def entries(domain: str, run_id: int, ts: str, changes, prev_records: set, cur_records: set) -> list[dict]:
    """Group set-level changes [(change, (name, rtype, value))] into one entry per (name, rtype)."""
    groups: dict[tuple, dict] = defaultdict(lambda: {"added": [], "removed": [], "discovered": False})
    for change, (name, rtype, value) in changes:
        g = groups[(name, rtype)]
        if change == "removed":
            g["removed"].append(value)
        else:
            g["added"].append(value)
            g["discovered"] |= change == "discovered"
    out = []
    for (name, rtype), g in sorted(groups.items()):
        old = sorted(v for n, t, v in prev_records if n == name and t == rtype)
        new = sorted(v for n, t, v in cur_records if n == name and t == rtype)
        if g["discovered"]:
            kind = "discovered"
        elif not old:
            kind = "added"
        elif not new:
            kind = "removed"
        else:
            kind = "changed"
        out.append({"ts": ts, "domain": domain, "run_id": run_id, "name": name, "type": rtype,
                    "kind": kind, "old": old, "new": new,
                    "added": sorted(g["added"]), "removed": sorted(g["removed"])})
    return out


def append(path: str | Path, lines: list[dict]) -> None:
    if not lines:
        return
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "a", encoding="utf-8") as f:
        for e in lines:
            f.write(json.dumps(e, ensure_ascii=False, sort_keys=False) + "\n")


def read(path: str | Path, domain: str | None = None) -> list[dict]:
    p = Path(path)
    if not p.exists():
        return []
    out = []
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if domain is None or e.get("domain") == domain:
            out.append(e)
    return out


def rebuild(data_dir: str, path: str | Path) -> int:
    """Regenerate the whole log from every data/<domain>.sqlite3 (for backfill or repair)."""
    from .storage import Store
    all_lines = []
    for db in sorted(Path(data_dir).glob("*.sqlite3")):
        domain = db.name[: -len(".sqlite3")]
        s = Store(str(db))
        try:
            runs = list(reversed(s.runs(domain, 100000)))
            prev = set()
            for r in runs:
                if r["status"] not in ("ok", "partial"):
                    continue
                cur = s.records(r["id"])
                ch = [(c["change"], (c["name"], c["rtype"], c["value"])) for c in s.changes(r["id"])]
                cnamed = {n for n, t, _ in prev if t == "CNAME"}
                prev_clean = {x for x in prev if x[0] not in cnamed or x[1] == "CNAME"}
                all_lines += entries(domain, r["id"], r["finished_at"], ch, prev_clean, cur)
                prev = cur
        finally:
            s.close()
    all_lines.sort(key=lambda e: (e["ts"], e["domain"], e["name"], e["type"]))
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("".join(json.dumps(e, ensure_ascii=False) + "\n" for e in all_lines), encoding="utf-8")
    return len(all_lines)
