"""Static HTML report (for GitHub Pages or any static host).

  python3 -m dnsmon report --out site

Writes site/index.html (all domains) and site/<domain>.html (latest records,
change history, runs). Contains only public DNS data; no ntfy topic, no secrets.
"""
from __future__ import annotations

import html
import json
from pathlib import Path

from .storage import Store, now
from .timefmt import local
from .web import CSS

e = html.escape
SIGN = {"added": "+", "removed": "-", "discovered": "~"}


def _page(title: str, body: str) -> str:
    return (f"<!doctype html><html><head><meta charset=utf-8><meta name=viewport content='width=device-width'>"
            f"<title>{e(title)}</title><style>{CSS}</style></head><body>"
            f"<h1><a href='index.html' style='color:inherit;text-decoration:none'>DNS monitor</a></h1>{body}"
            f"<p class=muted>Generated {e(local(now()))} by dnsmon.</p></body></html>")


def _domain_page(store: Store, domain: str, log: list[dict], history_runs: int = 365) -> tuple[str, dict]:
    runs = store.runs(domain, history_runs)
    if not runs:
        return _page(domain, f"<p>No runs for {e(domain)} yet.</p>"), {}
    last = runs[0]
    meta = json.loads(last["meta"] or "{}")
    out = [f"<h2>{e(domain)}</h2>",
           f"<p>Latest run {e(local(last['finished_at']))}: <b class={e(last['status'])}>{e(last['status'])}</b>, "
           f"{last['n_records']} records, {len(meta.get('subdomains', []))} subdomains. "
           f"Subdomain sources: {e(json.dumps(meta.get('sources', {})))}. "
           f"Wildcard: {e(', '.join(meta.get('wildcard', [])) or 'none')}.</p>"]

    # change history
    out.append("<h3>Change history</h3>")
    out.append(_history_table([x for x in log if x.get("domain") == domain], show_domain=False))

    # current records
    recs = store.record_rows(last["id"])
    out.append(f"<h3>Current records ({len(recs)})</h3><table><tr><th>name</th><th>type</th><th>value</th></tr>")
    for x in recs:
        out.append(f"<tr><td>{e(x['name'])}</td><td>{e(x['rtype'])}</td><td class=v>{e(x['value'])}</td></tr>")
    out.append("</table>")

    errs = store.errors(last["id"])
    if errs:
        out.append(f"<h3>Lookup errors in latest run ({len(errs)})</h3><table>")
        for x in errs:
            out.append(f"<tr><td>{e(x['name'])}</td><td>{e(x['rtype'])}</td><td class=v>{e(x['message'] or '')}</td></tr>")
        out.append("</table>")

    out.append("<h3>Runs</h3><table><tr><th>#</th><th>finished</th><th>status</th><th>records</th><th>errors</th><th>changes</th></tr>")
    for r in runs:
        out.append(f"<tr><td>{r['id']}</td><td>{e(local(r['finished_at']))}</td>"
                   f"<td class={e(r['status'])}>{e(r['status'])}{' (baseline)' if r['is_baseline'] else ''}</td>"
                   f"<td>{r['n_records']}</td><td>{r['n_errors']}</td><td>{r['n_changes']}</td></tr>")
    out.append("</table>")
    summary = {"status": last["status"], "finished": last["finished_at"], "records": last["n_records"],
               "subdomains": len(meta.get("subdomains", [])),
               "last_change": next((r["finished_at"] for r in runs if r["n_changes"]), None)}
    return _page(f"DNS monitor: {domain}", "".join(out)), summary


def _vals(vs: list[str]) -> str:
    return "<br>".join(e(v) for v in vs) or "<span class=muted>none</span>"


def _history_table(log: list[dict], show_domain: bool, limit: int = 1000) -> str:
    if not log:
        return "<p>No changes recorded yet.</p>"
    rows = sorted(log, key=lambda x: x.get("ts", ""), reverse=True)[:limit]
    h = ["<table><tr><th>time</th>" + ("<th>domain</th>" if show_domain else "")
         + "<th>change</th><th>name</th><th>type</th><th>old</th><th>new</th></tr>"]
    for x in rows:
        kind = x.get("kind", "")
        cls = {"added": "added", "removed": "removed", "discovered": "discovered"}.get(kind, "")
        h.append(f"<tr class='{cls}'><td>{e(local(x.get('ts', '')))}</td>"
                 + (f"<td><a href='{e(x.get('domain', ''))}.html'>{e(x.get('domain', ''))}</a></td>" if show_domain else "")
                 + f"<td>{e(kind)}</td><td>{e(x.get('name', ''))}</td><td>{e(x.get('type', ''))}</td>"
                 f"<td class=v>{_vals(x.get('old', []))}</td><td class=v>{_vals(x.get('new', []))}</td></tr>")
    h.append("</table><p class=muted>discovered = first seen via certificate logs, not alerted. "
             "Raw data: <code>data/changes.jsonl</code> in the repository.</p>")
    return "".join(h)


def build(data_dir: str, out_dir: str, changelog_path: str | None = None) -> list[str]:
    from .changelog import read
    log = read(changelog_path or Path(data_dir) / "changes.jsonl")
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / ".nojekyll").write_text("")
    domains = sorted(p.name[: -len(".sqlite3")] for p in Path(data_dir).glob("*.sqlite3"))
    rows = []
    for d in domains:
        s = Store(str(Path(data_dir) / f"{d}.sqlite3"))
        try:
            page, summary = _domain_page(s, d, log)
        finally:
            s.close()
        (out / f"{d}.html").write_text(page, encoding="utf-8")
        rows.append((d, summary))
    body = ["<table><tr><th>domain</th><th>latest run</th><th>status</th><th>records</th>"
            "<th>subdomains</th><th>last change</th></tr>"]
    for d, sm in rows:
        body.append(f"<tr><td><a href='{e(d)}.html'>{e(d)}</a></td><td>{e(local(sm.get('finished')))}</td>"
                    f"<td class={e(sm.get('status', ''))}>{e(sm.get('status', ''))}</td><td>{sm.get('records', '')}</td>"
                    f"<td>{sm.get('subdomains', '')}</td><td>{e(local(sm.get('last_change')) if sm.get('last_change') else 'none')}</td></tr>")
    body.append("</table>")
    if not rows:
        body = ["<p>No domains checked yet.</p>"]
    body.append("<h2>Change history (all domains)</h2>")
    body.append(_history_table(log, show_domain=True, limit=200))
    (out / "index.html").write_text(_page("DNS monitor", "".join(body)), encoding="utf-8")
    return domains
