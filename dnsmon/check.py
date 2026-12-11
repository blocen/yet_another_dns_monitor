"""One check: collect, compare with the last good snapshot, store, notify."""
from __future__ import annotations

import json
import logging

from . import changelog
from .collect import collect
from .notify import format_changes, notify
from .storage import Store, now

log = logging.getLogger("dnsmon")


def _ignored(cfg, name: str, rtype: str) -> bool:
    if cfg is None:
        return False
    types = {t.strip().upper() for t in cfg.ignore_types.split(",") if t.strip()}
    names = {n.strip().lower() for n in cfg.ignore_names.split(",") if n.strip()}
    return rtype in types or name in names or name.split(".")[0] in names


def diff(prev: set[tuple], cur: set[tuple], skip_keys: set[tuple], cfg=None) -> list[tuple[str, tuple]]:
    """Return [(added|removed, (name, rtype, value))], ignoring (name, rtype) keys in
    skip_keys (failed lookups) and names/types the config says to ignore."""
    out = []
    for r in sorted(cur - prev):
        if (r[0], r[1]) not in skip_keys and not _ignored(cfg, r[0], r[1]):
            out.append(("added", r))
    for r in sorted(prev - cur):
        if (r[0], r[1]) not in skip_keys and not _ignored(cfg, r[0], r[1]):
            out.append(("removed", r))
    out.sort(key=lambda c: (c[1][0], c[1][1], c[0]))
    return out


def format_errors(errors: list[tuple], max_lines: int = 20) -> str:
    lines = [f"{n} {t}: {m}" for n, t, m in errors[:max_lines]]
    if len(errors) > max_lines:
        lines.append(f"... and {len(errors) - max_lines} more")
    return "\n".join(lines)


def partial_note(errors: list[tuple], carried: int) -> str:
    return (f"Run was PARTIAL: {len(errors)} lookup{'s' if len(errors) != 1 else ''} failed "
            f"({carried} record{'s' if carried != 1 else ''} kept from the previous run, not compared):\n"
            + format_errors(errors))


def run_check(cfg, send: bool = True) -> dict:
    if not cfg.domain:
        raise ValueError("no domain configured (set domain in config.toml, DNSMON_DOMAIN or --domain)")
    store = Store(cfg.db)
    try:
        started = now()
        prev_run = store.last_good_run(cfg.domain)
        prev_records = store.records(prev_run["id"]) if prev_run else set()
        # same rule as collect: for names with a CNAME only the CNAME counts
        # (also cleans snapshots stored by older versions)
        prev_cnamed = {n for n, t, _ in prev_records if t == "CNAME"}
        prev_records = {r for r in prev_records if r[0] not in prev_cnamed or r[1] == "CNAME"}
        prev_meta = json.loads(prev_run["meta"] or "{}") if prev_run else {}
        prev_subs = prev_meta.get("subdomains", [])

        snap = collect(cfg, previous_subdomains=prev_subs)
        error_keys = {(n, t) for n, t, _ in snap.errors}

        # the apex NS/SOA must answer, otherwise the whole run is unreliable
        if (cfg.domain, "NS") in error_keys or (cfg.domain, "SOA") in error_keys:
            status = "failed"
        else:
            status = "partial" if snap.errors else "ok"

        # carry over previous values for lookups that failed this time, so the
        # stored snapshot stays complete and the next run compares correctly
        carried = 0
        if status != "failed":
            for r in prev_records:
                if (r[0], r[1]) in error_keys:
                    snap.records.add(r)
                    carried += 1

        changes = [] if (status == "failed" or not prev_run) else diff(prev_records, snap.records, error_keys, cfg)

        # crt.sh is often down. The first time it answers after never having
        # answered, its names are not news: mark them "discovered", do not alert.
        ct_ok_now = isinstance(snap.sources.get("crt.sh"), int)
        ct_ok_before = prev_meta.get("crtsh_ok_ever", False)
        if ct_ok_now and not ct_ok_before and prev_run:
            new_subs = set(snap.subdomains) - set(prev_subs)
            changes = [("discovered", r) if (c == "added" and r[0] in new_subs) else (c, r)
                       for c, r in changes]
        alert = [c for c in changes if c[0] in ("added", "removed")]
        meta = {
            "subdomains": snap.subdomains, "wildcard": snap.wildcard, "sources": snap.sources,
            "axfr": snap.axfr, "carried_over": carried, "resolver": cfg.resolver,
            "previous_run": prev_run["id"] if prev_run else None,
            "crtsh_ok_ever": ct_ok_before or ct_ok_now,
        }
        is_baseline = prev_run is None and status != "failed"
        rid = store.save_run(snap, started, status, changes, is_baseline, meta)
        if changes:
            changelog.append(cfg.changelog,
                             changelog.entries(cfg.domain, rid, now(), changes, prev_records, snap.records))

        results = []
        if send and alert:
            title = f"DNS change: {cfg.domain} ({len(alert)} change{'s' if len(alert) != 1 else ''})"
            body = format_changes(cfg.domain, alert)
            if status == "partial":
                body += "\n\n" + partial_note(snap.errors, carried)
            results = notify(cfg, title, body)
        elif send and is_baseline:
            title = f"DNS monitor started for {cfg.domain}"
            body = (f"Baseline stored: {len(snap.records)} records, {len(snap.subdomains)} subdomains. "
                    "From now on you get a message here when something changes or a run is incomplete.")
            if status == "partial":
                body += "\n\n" + partial_note(snap.errors, carried)
            results = notify(cfg, title, body, priority="default")
        elif send and status == "failed":
            title = f"DNS monitor FAILED for {cfg.domain}"
            body = format_errors(snap.errors)
            results = notify(cfg, title, body)
        elif send and status == "partial":
            title = f"DNS monitor PARTIAL run for {cfg.domain} (no DNS changes)"
            body = ("No DNS changes in the lookups that worked.\n\n"
                    + partial_note(snap.errors, carried))
            results = notify(cfg, title, body, priority="default")
        if results:
            meta["notify"] = results
            store.update_meta(rid, meta)

        return {
            "run_id": rid, "domain": cfg.domain, "status": status, "baseline": is_baseline,
            "records": len(snap.records), "subdomains": len(snap.subdomains),
            "errors": len(snap.errors), "changes": changes, "alerted": len(alert), "notify": results,
            "wildcard": snap.wildcard, "axfr": snap.axfr, "sources": snap.sources,
        }
    finally:
        store.close()
