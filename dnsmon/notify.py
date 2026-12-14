"""Notifications: ntfy (push) and e-mail (forwarded by ntfy, or via SMTP)."""
from __future__ import annotations

import logging
import smtplib
import ssl
from email.message import EmailMessage

import requests

from .timefmt import local

log = logging.getLogger("dnsmon")


def format_changes(domain: str, changes: list[tuple[str, tuple]], max_lines: int = 60) -> str:
    lines = []
    for change, (name, rtype, value) in changes[:max_lines]:
        sign = "+" if change == "added" else "-"
        lines.append(f"{sign} {name} {rtype} {value}")
    if len(changes) > max_lines:
        lines.append(f"... and {len(changes) - max_lines} more (see web UI or `dnsmon changes`)")
    return "\n".join(lines)


def _header_safe(s: str) -> str:
    # HTTP headers must be latin-1; keep them simple ASCII
    return s.encode("ascii", "replace").decode()


def send_ntfy(cfg, title: str, body: str, email: str | None = None, priority: str = "high") -> str:
    url = f"{cfg.ntfy_server.rstrip('/')}/{cfg.topic}"
    headers = {"Title": _header_safe(title), "Priority": priority, "Tags": "globe_with_meridians,warning"}
    if cfg.ntfy_token:
        headers["Authorization"] = f"Bearer {cfg.ntfy_token}"
    if email:
        headers["Email"] = email
    r = requests.post(url, data=body.encode("utf-8"), headers=headers, timeout=20)
    if r.status_code >= 400:
        raise RuntimeError(f"ntfy HTTP {r.status_code}: {r.text[:200]}")
    # topic deliberately not logged: run metadata may end up in a public repo
    return f"ntfy ok{' (with e-mail)' if email else ''}"


def send_smtp(cfg, subject: str, body: str) -> str:
    to = [a.strip() for a in cfg.email_to.split(",") if a.strip()]
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = cfg.smtp_from or cfg.smtp_user
    msg["To"] = ", ".join(to)
    msg.set_content(body)
    ctx = ssl.create_default_context()
    if cfg.smtp_ssl:
        s = smtplib.SMTP_SSL(cfg.smtp_host, cfg.smtp_port, context=ctx, timeout=30)
    else:
        s = smtplib.SMTP(cfg.smtp_host, cfg.smtp_port, timeout=30)
        if cfg.smtp_starttls:
            s.starttls(context=ctx)
    with s:
        if cfg.smtp_user:
            s.login(cfg.smtp_user, cfg.smtp_password)
        s.send_message(msg)
    return f"smtp ok ({len(to)} recipient(s))"


def notify(cfg, title: str, body: str, priority: str = "high") -> list[str]:
    """Send everything configured. Never raises; returns a list of result strings."""
    results = []
    # ntfy desktop app shows only the date of receipt, so put the full local time in the text
    body = f"{local()}\n{body}"
    emails = [a.strip() for a in cfg.email_to.split(",") if a.strip()]
    use_ntfy_mail = emails and cfg.email_via == "ntfy"
    try:
        # ntfy forwards to one address per message
        results.append(send_ntfy(cfg, title, body, emails[0] if use_ntfy_mail else None, priority))
        for extra in (emails[1:] if use_ntfy_mail else []):
            results.append(send_ntfy(cfg, title, body, extra, priority))
    except Exception as e:  # noqa: BLE001
        log.error("ntfy failed: %s", e)
        results.append(f"ntfy FAILED: {e}")
    if emails and cfg.email_via == "smtp":
        if not cfg.smtp_host:
            results.append("smtp SKIPPED: smtp_host not set")
        else:
            try:
                results.append(send_smtp(cfg, title, body))
            except Exception as e:  # noqa: BLE001
                log.error("smtp failed: %s", e)
                results.append(f"smtp FAILED: {e}")
    return results
