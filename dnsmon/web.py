"""Small local web UI (standard library only). Binds to 127.0.0.1 by default, no login."""
from __future__ import annotations

import html
import json
import logging
import threading
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from .check import run_check
from .config import Config, normalize_domain
from .storage import Store
from .timefmt import local

log = logging.getLogger("dnsmon")
e = html.escape

CSS = """
body{font-family:system-ui,sans-serif;max-width:1100px;margin:2em auto;padding:0 1em;color:#222}
table{border-collapse:collapse;width:100%;font-size:14px}td,th{border-bottom:1px solid #ddd;padding:4px 6px;text-align:left;vertical-align:top}
td.v{font-family:ui-monospace,monospace;word-break:break-all}
.added{background:#e6ffed}.discovered{background:#eef4ff}.removed{background:#ffeef0}.ok{color:#1a7f37}.failed{color:#cf222e}.partial{color:#9a6700}
input[type=text]{padding:6px;width:280px}button{padding:6px 14px}a{color:#0969da}.muted{color:#666;font-size:13px}
"""


class State:
    running: dict[str, str] = {}
    lock = threading.Lock()


def page(title, body):
    return f"<!doctype html><html><head><meta charset=utf-8><title>{e(title)}</title><style>{CSS}</style></head><body><h1><a href='/' style='color:inherit;text-decoration:none'>DNS monitor</a></h1>{body}</body></html>"


def make_handler(cfg: Config):
    class H(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            log.info("web: " + fmt, *args)

        def send(self, code, body, ctype="text/html; charset=utf-8", headers=None):
            b = body.encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(b)))
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(b)

        def store(self, domain):
            return Store(cfg.for_domain(domain).db) if not cfg.db_path else Store(cfg.db_path)

        def known_domains(self):
            if cfg.db_path:
                s = Store(cfg.db_path); d = s.domains(); s.close(); return d
            return sorted(p.name[:-len(".sqlite3")] for p in Path(cfg.data_dir).glob("*.sqlite3"))

        def do_GET(self):
            u = urlparse(self.path)
            qs = parse_qs(u.query)
            if u.path == "/":
                return self.index(qs.get("domain", [cfg.domain])[0])
            if u.path.startswith("/run/"):
                dom = qs.get("domain", [cfg.domain])[0]
                return self.run_page(dom, int(u.path.split("/")[2]))
            if u.path == "/api/runs" and qs.get("domain"):
                s = self.store(qs["domain"][0])
                rows = [dict(r) for r in s.runs(qs["domain"][0])]
                s.close()
                return self.send(200, json.dumps(rows, indent=1), "application/json")
            self.send(404, page("Not found", "<p>Not found</p>"))

        def do_POST(self):
            if self.path != "/check":
                return self.send(404, "not found", "text/plain")
            n = int(self.headers.get("Content-Length", 0))
            form = parse_qs(self.rfile.read(n).decode())
            try:
                domain = normalize_domain(form.get("domain", [""])[0])
            except ValueError as ex:
                return self.send(400, page("Error", f"<p class=failed>{e(str(ex))}</p><a href='/'>back</a>"))
            with State.lock:
                if State.running.get(domain) != "running":
                    State.running[domain] = "running"
                    threading.Thread(target=_bg_check, args=(cfg, domain), daemon=True).start()
            self.send(303, "", headers={"Location": f"/?domain={domain}"})

        def index(self, domain):
            running = State.running.get(domain)
            refresh = "<meta http-equiv=refresh content=5>" if running == "running" else ""
            out = [refresh, f"""<form method=post action=/check>
              <input type=text name=domain value="{e(domain or '')}" placeholder="example.com" required>
              <button>Check now</button></form>"""]
            if running:
                out.append(f"<p class=muted>Last web-triggered check: {e(running)}</p>")
            doms = self.known_domains()
            if doms:
                out.append("<p class=muted>Domains in database: " + ", ".join(
                    f"<a href='/?domain={e(d)}'>{e(d)}</a>" for d in doms) + "</p>")
            if domain:
                s = self.store(domain)
                runs = s.runs(domain, 60)
                if runs:
                    last = runs[0]
                    meta = json.loads(last["meta"] or "{}")
                    out.append(f"<h2>{e(domain)}</h2><p>Latest run <a href='/run/{last['id']}?domain={e(domain)}'>#{last['id']}</a> "
                               f"at {e(local(last['finished_at']))}: <b class={e(last['status'])}>{e(last['status'])}</b>, "
                               f"{last['n_records']} records, {len(meta.get('subdomains', []))} subdomains, "
                               f"{last['n_changes']} changes.</p>")
                    out.append("<h3>Runs</h3><table><tr><th>#</th><th>finished</th><th>status</th><th>records</th><th>errors</th><th>changes</th></tr>")
                    for r in runs:
                        tag = " (baseline)" if r["is_baseline"] else ""
                        out.append(f"<tr><td><a href='/run/{r['id']}?domain={e(domain)}'>{r['id']}</a></td><td>{e(local(r['finished_at']))}</td>"
                                   f"<td class={e(r['status'])}>{e(r['status'])}{tag}</td><td>{r['n_records']}</td>"
                                   f"<td>{r['n_errors']}</td><td>{'<b>' if r['n_changes'] else ''}{r['n_changes']}</td></tr>")
                    out.append("</table>")
                else:
                    out.append(f"<p>No runs yet for {e(domain)}. Press <i>Check now</i>.</p>")
                s.close()
            self.send(200, page("DNS monitor", "".join(out)))

        def run_page(self, domain, rid):
            if not domain:
                return self.send(400, page("Error", "<p>domain missing</p>"))
            s = self.store(domain)
            r = s.run(rid)
            if not r:
                s.close()
                return self.send(404, page("Not found", "<p>No such run</p>"))
            meta = json.loads(r["meta"] or "{}")
            out = [f"<h2>Run #{rid}: {e(r['domain'])}</h2><p>{e(local(r['started_at']))} to {e(local(r['finished_at']))}, "
                   f"status <b class={e(r['status'])}>{e(r['status'])}</b>{' (baseline)' if r['is_baseline'] else ''}</p>",
                   f"<p class=muted>Subdomain sources: {e(json.dumps(meta.get('sources', {})))}; "
                   f"AXFR: {e(meta.get('axfr', ''))}; wildcard: {e(', '.join(meta.get('wildcard', [])) or 'none')}; "
                   f"notifications: {e('; '.join(meta.get('notify', [])) or 'none sent')}</p>"]
            ch = s.changes(rid)
            out.append(f"<h3>Changes ({len(ch)})</h3>")
            if ch:
                out.append("<table><tr><th></th><th>name</th><th>type</th><th>value</th></tr>")
                for c in ch:
                    out.append(f"<tr class={c['change']}><td>{ {'added': '+', 'removed': '-'}.get(c['change'], '~') }</td><td>{e(c['name'])}</td>"
                               f"<td>{e(c['rtype'])}</td><td class=v>{e(c['value'])}</td></tr>")
                out.append("</table>")
            recs = s.record_rows(rid)
            out.append(f"<h3>Records ({len(recs)})</h3><table><tr><th>name</th><th>type</th><th>value</th></tr>")
            for x in recs:
                out.append(f"<tr><td>{e(x['name'])}</td><td>{e(x['rtype'])}</td><td class=v>{e(x['value'])}</td></tr>")
            out.append("</table>")
            errs = s.errors(rid)
            if errs:
                out.append(f"<h3>Lookup errors ({len(errs)})</h3><table>")
                for x in errs:
                    out.append(f"<tr><td>{e(x['name'])}</td><td>{e(x['rtype'])}</td><td class=v>{e(x['message'] or '')}</td></tr>")
                out.append("</table>")
            s.close()
            self.send(200, page(f"Run {rid}", "".join(out)))

    return H


def _bg_check(cfg: Config, domain: str):
    c = cfg.for_domain(domain)
    try:
        res = run_check(c)
        State.running[domain] = f"run #{res['run_id']} {res['status']}, {len(res['changes'])} changes"
    except Exception as ex:  # noqa: BLE001
        log.exception("check failed")
        State.running[domain] = f"error: {ex}"


def serve(cfg: Config, host=None, port=None):
    host = host or cfg.web_host
    port = port or cfg.web_port
    srv = ThreadingHTTPServer((host, port), make_handler(cfg))
    print(f"Web UI on http://{host}:{port}/  (Ctrl+C to stop)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
