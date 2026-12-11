"""Configuration: config.toml in the app directory, overridable by environment variables.

Every key can be set as an environment variable DNSMON_<KEY> (upper case),
e.g. DNSMON_DOMAIN=example.com. Secrets (SMTP password) should come from the
environment, not from config.toml.
"""
from __future__ import annotations

import os
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

APP_DIR = Path(__file__).absolute().parent.parent

DEFAULTS = {
    "domain": "",
    # one SQLite file per domain: <data_dir>/<domain>.sqlite3 (db_path overrides)
    "data_dir": str(APP_DIR / "data"),
    "db_path": "",
    "changelog_path": "",       # default: <data_dir>/changes.jsonl
    # DNS backend: "doh" (DNS over HTTPS via doh_url, works behind HTTP proxies)
    # or "udp" (classic DNS via dnspython, needs port 53 and `pip install dnspython`).
    "resolver": "doh",
    "doh_url": "https://dns.google/resolve",
    "nameservers": "",          # comma separated, only for resolver=udp
    "workers": 8,
    "timeout": 10.0,
    "retries": 3,
    # subdomain discovery
    "discover_subdomains": True,
    "use_crtsh": True,
    "try_axfr": True,
    "wordlist": str(APP_DIR / "dnsmon" / "wordlist.txt"),
    "max_candidates": 3000,     # cap on names probed per run (crt.sh can return thousands)
    "extra_subdomains": "",     # comma separated labels you know exist, e.g. "vpn,shop"
    "dkim_selectors": "",       # comma separated extra DKIM selectors
    # change detection
    "ignore_soa_serial": True,  # SOA serial changes on every zone edit; ignore by default
    # names (first label or full name) and record types excluded from change alerts
    # (still stored). _acme-challenge TXT records change at every certificate renewal.
    "ignore_names": "_acme-challenge",
    "ignore_types": "",         # e.g. "DNSKEY,RRSIG" if key rollovers are too noisy
    # notifications
    "ntfy_server": "https://ntfy.sh",
    "ntfy_topic": "",           # default: dns_<domain>_monitor<ntfy_topic_suffix>
    # secret suffix so the topic cannot be guessed from the domain, e.g. "_k3j9x2"
    # (on public ntfy.sh anyone who knows a topic can read and post to it)
    "ntfy_topic_suffix": "",
    "ntfy_token": "",           # optional, for protected topics
    "email_to": "",             # recipient address(es), comma separated
    "email_via": "ntfy",        # "ntfy" (ntfy.sh forwards the e-mail) or "smtp"
    "smtp_host": "",
    "smtp_port": 587,
    "smtp_user": "",
    "smtp_password": "",
    "smtp_from": "",
    "smtp_starttls": True,
    "smtp_ssl": False,
    # web ui
    "web_host": "127.0.0.1",
    "web_port": 8080,
    # built-in scheduler
    "daily_at": "06:00",        # local time HH:MM for --daemon mode
}


@dataclass
class Config:
    values: dict = field(default_factory=dict)

    def __getattr__(self, name):
        try:
            return self.__dict__["values"][name]
        except KeyError as e:
            raise AttributeError(name) from e

    @property
    def db(self) -> str:
        if self.db_path:
            return self.db_path
        if not self.domain:
            raise ValueError("no domain configured")
        return str(Path(self.data_dir) / f"{self.domain}.sqlite3")

    @property
    def changelog(self) -> str:
        return self.changelog_path or str(Path(self.data_dir) / "changes.jsonl")

    def for_domain(self, domain: str) -> "Config":
        return Config(values={**self.values, "domain": normalize_domain(domain)})

    @property
    def topic(self) -> str:
        if self.ntfy_topic:
            return self.ntfy_topic
        return default_topic(self.domain, self.ntfy_topic_suffix)

    def as_dict(self, redact: bool = True) -> dict:
        d = dict(self.values)
        if redact:
            for k in ("smtp_password", "ntfy_token", "ntfy_topic_suffix"):
                if d.get(k):
                    d[k] = "***"
        return d


def default_topic(domain: str, suffix: str = "") -> str:
    # ntfy topics allow only [A-Za-z0-9_-], max 64 chars
    safe = re.sub(r"[^A-Za-z0-9_-]", "_", domain.strip().rstrip(".").lower())
    suffix = re.sub(r"[^A-Za-z0-9_-]", "_", suffix or "")
    return f"dns_{safe}_monitor{suffix}"[:64]


def _coerce(default, raw):
    if isinstance(default, bool):
        if isinstance(raw, bool):
            return raw
        return str(raw).strip().lower() in ("1", "true", "yes", "on")
    if isinstance(default, int) and not isinstance(default, bool):
        return int(raw)
    if isinstance(default, float):
        return float(raw)
    return str(raw)


def load_config(path: str | None = None, **overrides) -> Config:
    vals = dict(DEFAULTS)
    cfg_path = Path(path or os.environ.get("DNSMON_CONFIG", APP_DIR / "config.toml"))
    if cfg_path.exists():
        with open(cfg_path, "rb") as f:
            data = tomllib.load(f)
        for k, v in data.items():
            if k in DEFAULTS:
                vals[k] = _coerce(DEFAULTS[k], v)
    for k in DEFAULTS:
        env = os.environ.get(f"DNSMON_{k.upper()}")
        if env is not None and env != "":
            vals[k] = _coerce(DEFAULTS[k], env)
    for k, v in overrides.items():
        if v is not None and k in DEFAULTS:
            vals[k] = _coerce(DEFAULTS[k], v)
    vals["domain"] = normalize_domain(vals["domain"]) if vals["domain"] else ""
    return Config(values=vals)


_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$")


def normalize_domain(d: str) -> str:
    d = d.strip().lower()
    d = re.sub(r"^[a-z]+://", "", d).split("/")[0].rstrip(".")
    try:
        d = d.encode("idna").decode("ascii")
    except UnicodeError:
        pass
    if not _DOMAIN_RE.match(d):
        raise ValueError(f"not a valid domain name: {d!r}")
    return d
