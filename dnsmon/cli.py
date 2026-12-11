"""Command line interface.

  python -m dnsmon check  [--domain example.com] [--no-notify] [--json]
  python -m dnsmon runs   [--domain example.com]
  python -m dnsmon show   [RUN_ID]          records of a run (default: latest)
  python -m dnsmon changes [RUN_ID]         changes of a run (default: latest run with changes)
  python -m dnsmon web    [--host 127.0.0.1] [--port 8080]
  python -m dnsmon daemon [--at 06:00] [--web]   built-in daily scheduler
  python -m dnsmon changelog [--rebuild]   change log data/changes.jsonl
  python -m dnsmon report [--out site]      static HTML report (GitHub Pages)
  python -m dnsmon test-notify              send a test ntfy push (and e-mail if configured)
  python -m dnsmon config                   print effective configuration
"""
from __future__ import annotations

import argparse
import json
import logging
import sys

from .check import run_check
from .config import default_topic, load_config
from .notify import notify
from .storage import Store


SIGN = {"added": "+", "removed": "-", "discovered": "~"}


def _print_result(res, as_json):
    if as_json:
        print(json.dumps(res, indent=2, default=list))
        return
    print(f"Run #{res['run_id']} {res['domain']}: {res['status']}"
          f"{' (baseline, first run)' if res['baseline'] else ''}")
    print(f"  records: {res['records']}  subdomains: {res['subdomains']}  lookup errors: {res['errors']}")
    print(f"  subdomain sources: {res['sources']}  AXFR: {res['axfr']}")
    if res["wildcard"]:
        print(f"  wildcard DNS detected: {', '.join(res['wildcard'])}")
    if res["changes"]:
        print(f"  CHANGES ({len(res['changes'])}, '~' = first seen via crt.sh, not alerted):")
        for c, (n, t, v) in res["changes"]:
            print(f"    {SIGN[c]} {n} {t} {v}")
    else:
        print("  no changes" if not res["baseline"] else "  baseline stored, changes are reported from the next run on")
    for n in res["notify"]:
        print(f"  notify: {n}")


def main(argv=None):
    # global options work before or after the subcommand:
    # `dnsmon --domain x runs` and `dnsmon runs --domain x`
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--config", default=argparse.SUPPRESS, help="path to config.toml")
    common.add_argument("--domain", default=argparse.SUPPRESS, help="domain to monitor (overrides config)")
    common.add_argument("--db", dest="db_path", default=argparse.SUPPRESS, help="SQLite file (overrides config)")
    common.add_argument("-v", "--verbose", action="store_true", default=argparse.SUPPRESS)
    p = argparse.ArgumentParser(prog="dnsmon", description="DNS change monitor", parents=[common])
    _sub = p.add_subparsers(dest="cmd", required=True)

    class _Sub:
        def add_parser(self, *a, **k):
            return _sub.add_parser(*a, parents=[common], **k)
    sub = _Sub()
    c = sub.add_parser("check", help="run one check now")
    c.add_argument("target", nargs="?", metavar="DOMAIN", help="domain (same as --domain)")
    c.add_argument("--no-notify", action="store_true")
    c.add_argument("--json", action="store_true")
    r = sub.add_parser("runs", help="list runs")
    r.add_argument("-n", type=int, default=20)
    s = sub.add_parser("show", help="records of a run")
    s.add_argument("run_id", nargs="?", type=int)
    ch = sub.add_parser("changes", help="changes of a run")
    ch.add_argument("run_id", nargs="?", type=int)
    w = sub.add_parser("web", help="start local web UI")
    w.add_argument("--host")
    w.add_argument("--port", type=int)
    d = sub.add_parser("daemon", help="run checks daily (built-in scheduler)")
    d.add_argument("--at", help="local time HH:MM (default from config: daily_at)")
    d.add_argument("--web", action="store_true", help="also serve the web UI")
    d.add_argument("--now", action="store_true", help="run one check immediately at start")
    cl = sub.add_parser("changelog", help="show data/changes.jsonl (all domains unless --domain)")
    cl.add_argument("--rebuild", action="store_true", help="regenerate the file from the SQLite files")
    cl.add_argument("-n", type=int, default=50, help="last N entries")
    rp = sub.add_parser("report", help="write static HTML report for all domains in data_dir")
    rp.add_argument("--out", default="site")
    sub.add_parser("test-notify", help="send a test notification")
    sub.add_parser("config", help="show effective config")
    a = p.parse_args(argv)
    for k, v in (("config", None), ("domain", None), ("db_path", None), ("verbose", False)):
        if not hasattr(a, k):
            setattr(a, k, v)

    logging.basicConfig(level=logging.INFO if a.verbose else logging.WARNING,
                        format="%(asctime)s %(levelname)s %(message)s")
    try:
        cfg = load_config(a.config, domain=getattr(a, "target", None) or a.domain, db_path=a.db_path)
    except ValueError as ex:
        p.error(str(ex))

    if a.cmd == "config":
        print(json.dumps({**cfg.as_dict(), "effective_ntfy_topic": (cfg.topic if not cfg.ntfy_topic_suffix else default_topic(cfg.domain, "***")) if cfg.domain else None,
                          "effective_db": cfg.db if (cfg.domain or cfg.db_path) else None}, indent=2))
        return 0

    if a.cmd == "check":
        res = run_check(cfg, send=not a.no_notify)
        _print_result(res, a.json)
        return 2 if res["status"] == "failed" else (1 if res["alerted"] else 0)

    if a.cmd == "test-notify":
        if not cfg.domain:
            p.error("set a domain first (--domain), the ntfy topic is derived from it")
        for line in notify(cfg, f"DNS monitor test for {cfg.domain}",
                           "This is a test notification from dnsmon. If you see this, notifications work."):
            print(line)
        return 0

    if a.cmd == "changelog":
        from . import changelog
        if a.rebuild:
            n = changelog.rebuild(cfg.data_dir, cfg.changelog)
            print(f"rebuilt {cfg.changelog}: {n} entries")
            return 0
        for e in changelog.read(cfg.changelog, cfg.domain or None)[-a.n:]:
            print(f"{e['ts']}  {e['domain']}  {e['kind']:<10} {e['name']} {e['type']}: "
                  f"{', '.join(e['old']) or '-'}  ->  {', '.join(e['new']) or '-'}")
        return 0

    if a.cmd == "report":
        from .report import build
        doms = build(cfg.data_dir, a.out, cfg.changelog)
        print(f"report for {len(doms)} domain(s) written to {a.out}/")
        return 0

    if a.cmd == "web":
        from .web import serve
        serve(cfg, a.host, a.port)
        return 0

    if a.cmd == "daemon":
        from .scheduler import daemon
        daemon(cfg, a.at or cfg.daily_at, with_web=a.web, run_now=a.now)
        return 0

    if not cfg.domain and not cfg.db_path:
        p.error("which domain? use --domain example.com")
    store = Store(cfg.db)
    try:
        if a.cmd == "runs":
            for r in store.runs(cfg.domain or None, a.n):
                print(f"#{r['id']:<5} {r['domain']:<30} {r['finished_at']}  {r['status']:<8}"
                      f" records={r['n_records']:<5} errors={r['n_errors']:<4} changes={r['n_changes']}"
                      f"{'  baseline' if r['is_baseline'] else ''}")
        elif a.cmd == "show":
            rid = a.run_id or (store.runs(cfg.domain or None, 1) or [{"id": None}])[0]["id"]
            if not rid:
                print("no runs yet"); return 0
            for x in store.record_rows(rid):
                print(f"{x['name']}\t{x['rtype']}\t{x['value']}")
        elif a.cmd == "changes":
            rid = a.run_id
            if not rid:
                for r in store.runs(cfg.domain or None, 1000):
                    if r["n_changes"]:
                        rid = r["id"]; break
            if not rid:
                print("no changes recorded yet"); return 0
            run = store.run(rid)
            print(f"Run #{rid} {run['domain']} {run['finished_at']}")
            for x in store.changes(rid):
                print(f"{SIGN[x['change']]} {x['name']} {x['rtype']} {x['value']}")
    finally:
        store.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
