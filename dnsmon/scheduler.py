"""Built-in daily scheduler (for hosts where the process can stay running:
a laptop, a VPS (virtual private server), a container). In Claude Code cloud,
use a scheduled task instead, see README."""
from __future__ import annotations

import logging
import threading
import time
from datetime import datetime, timedelta

from .check import run_check

log = logging.getLogger("dnsmon")


def next_run(at: str, now: datetime | None = None) -> datetime:
    hh, mm = (int(x) for x in at.split(":"))
    now = now or datetime.now()
    t = now.replace(hour=hh, minute=mm, second=0, microsecond=0)
    return t if t > now else t + timedelta(days=1)


def daemon(cfg, at: str, with_web: bool = False, run_now: bool = False):
    if with_web:
        from .web import serve
        threading.Thread(target=serve, args=(cfg,), daemon=True).start()
    if not cfg.domain:
        raise SystemExit("daemon needs a domain (config domain, DNSMON_DOMAIN or --domain)")

    def once():
        try:
            res = run_check(cfg)
            print(f"{datetime.now():%Y-%m-%d %H:%M} run #{res['run_id']} {res['status']}, "
                  f"{len(res['changes'])} changes, notify: {res['notify'] or '-'}", flush=True)
        except Exception:  # noqa: BLE001
            log.exception("scheduled check failed")

    if run_now:
        once()
    while True:
        t = next_run(at)
        print(f"next check for {cfg.domain} at {t:%Y-%m-%d %H:%M} (local time)", flush=True)
        while (remaining := (t - datetime.now()).total_seconds()) > 0:
            time.sleep(min(remaining, 300))  # wake periodically so clock changes/sleep are handled
        once()
