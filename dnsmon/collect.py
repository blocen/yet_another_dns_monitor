"""Collect a full DNS snapshot of a domain.

A snapshot is a set of (name, rtype, value) tuples plus a list of lookup
errors. Names whose lookup failed are reported as errors and excluded from
change detection, so a flaky network does not cause false "removed" alerts.

Subdomain discovery is best effort. DNS has no "list all names" query:
  1. AXFR (zone transfer) - almost always refused, tried anyway (udp resolver only)
  2. Certificate Transparency logs via crt.sh - names that ever had a public TLS certificate
  3. A wordlist of common names (www, mail, vpn, ...)
  4. Every subdomain seen in earlier snapshots (so names stay tracked)
Names that only exist in DNS, never had a certificate and are not guessable
cannot be found from outside.
"""
from __future__ import annotations

import logging
import secrets
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

import requests

from .resolver import LookupFailed, make_resolver

log = logging.getLogger("dnsmon")

APEX_TYPES = ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA", "DNSKEY", "DS",
              "HTTPS", "SVCB", "NAPTR"]
SUB_TYPES = ["A", "AAAA", "CNAME", "MX", "TXT", "CAA", "HTTPS"]
# names probed to decide if a subdomain exists at all
EXIST_TYPES = ["A", "AAAA", "CNAME", "TXT", "MX"]

# fixed, well-known names below the domain (TXT unless noted)
SPECIAL_TXT = [
    "_dmarc",            # DMARC policy
    "_mta-sts",          # MTA-STS (Mail Transfer Agent Strict Transport Security)
    "_smtp._tls",        # TLS-RPT (TLS Reporting)
    "default._bimi",     # BIMI (Brand Indicators for Message Identification)
    "_domainkey",        # DKIM (DomainKeys Identified Mail) policy, legacy
    "_acme-challenge",   # ACME (Automatic Certificate Management Environment) validation
    "_github-challenge",
    "_amazonses",
]
SRV_NAMES = [
    "_sip._tcp", "_sip._udp", "_sips._tcp", "_sipfederationtls._tcp", "_sip._tls",
    "_xmpp-client._tcp", "_xmpp-server._tcp",
    "_autodiscover._tcp", "_submission._tcp", "_submissions._tcp",
    "_imap._tcp", "_imaps._tcp", "_pop3._tcp", "_pop3s._tcp",
    "_caldav._tcp", "_caldavs._tcp", "_carddav._tcp", "_carddavs._tcp",
    "_ldap._tcp", "_kerberos._tcp", "_kerberos._udp", "_matrix._tcp",
    "_minecraft._tcp", "_h323cs._tcp", "_vlmcs._tcp",
]
DKIM_SELECTORS = [
    "default", "dkim", "mail", "selector1", "selector2", "google", "k1", "k2", "k3",
    "s1", "s2", "smtp", "mx", "mandrill", "mailjet", "sendgrid", "sg", "em", "pm",
    "zoho", "zmail", "protonmail", "protonmail2", "protonmail3", "fm1", "fm2", "fm3",
    "everlytickey1", "everlytickey2", "mxvault", "key1", "key2", "dkim1", "dkim2",
    "amazonses", "cm", "mailchimp", "hs1", "hs2", "ovh", "titan1",
]


@dataclass
class Snapshot:
    domain: str
    records: set = field(default_factory=set)       # {(name, rtype, value)}
    errors: list = field(default_factory=list)      # [(name, rtype, message)]
    subdomains: list = field(default_factory=list)  # discovered names below the domain
    wildcard: list = field(default_factory=list)    # values a random name resolves to
    sources: dict = field(default_factory=dict)     # discovery stats
    axfr: str = "not tried"


def _crtsh_names(domain: str, timeout: float) -> set[str]:
    url = "https://crt.sh/"
    names: set[str] = set()
    for attempt in range(3):
        try:
            r = requests.get(url, params={"q": f"%.{domain}", "output": "json"},
                             timeout=max(timeout, 60))
            r.raise_for_status()
            for row in r.json():
                for n in str(row.get("name_value", "")).split("\n"):
                    n = n.strip().lower().rstrip(".")
                    if n.startswith("*."):
                        n = n[2:]
                    if n.endswith("." + domain) and " " not in n and "@" not in n:
                        names.add(n)
            return names
        except (requests.RequestException, ValueError) as e:
            log.warning("crt.sh lookup failed (attempt %d): %s", attempt + 1, e)
            time.sleep(5 * (attempt + 1) ** 2)  # crt.sh is often overloaded
    raise LookupFailed("crt.sh unavailable")


def _try_axfr(domain: str, resolver) -> tuple[str, set[tuple]]:
    """Attempt a zone transfer from every NS. Returns (status, records)."""
    try:
        import dns.query
        import dns.zone
    except ImportError:
        return "skipped (dnspython not installed)", set()
    try:
        ns_names = resolver.query(domain, "NS")
    except LookupFailed as e:
        return f"failed: {e}", set()
    import socket
    for ns in ns_names:
        try:
            ip = socket.gethostbyname(ns)
            z = dns.zone.from_xfr(dns.query.xfr(ip, domain, lifetime=10))
            recs = set()
            for name, node in z.nodes.items():
                fq = domain if str(name) == "@" else f"{name}.{domain}"
                for rds in node.rdatasets:
                    for rd in rds:
                        recs.add((fq.lower(), dns.rdatatype.to_text(rds.rdtype), rd.to_text()))
            return f"ALLOWED by {ns} (zone is publicly transferable!)", recs
        except Exception:  # refused / timeout / blocked port: expected
            continue
    return "refused by all nameservers (normal)", set()


def collect(cfg, previous_subdomains: list[str] | None = None) -> Snapshot:
    domain = cfg.domain
    res = make_resolver(cfg)
    snap = Snapshot(domain=domain)

    def q(name, rtype):
        try:
            return name, rtype, res.query(name, rtype), None
        except LookupFailed as e:
            return name, rtype, None, str(e)

    def run(jobs):
        with ThreadPoolExecutor(max_workers=cfg.workers) as ex:
            return list(ex.map(lambda j: q(*j), jobs))

    def add(results):
        for name, rtype, vals, err in results:
            if err:
                snap.errors.append((name, rtype, err))
            else:
                for v in vals:
                    snap.records.add((name, rtype, v))

    # 1. apex + well-known names
    jobs = [(domain, t) for t in APEX_TYPES]
    jobs += [(f"{s}.{domain}", "TXT") for s in SPECIAL_TXT]
    jobs += [(f"{s}.{domain}", "SRV") for s in SRV_NAMES]
    sels = DKIM_SELECTORS + [s.strip() for s in cfg.dkim_selectors.split(",") if s.strip()]
    jobs += [(f"{s}._domainkey.{domain}", "TXT") for s in dict.fromkeys(sels)]
    jobs += [(f"{s}._domainkey.{domain}", "CNAME") for s in dict.fromkeys(sels)]
    add(run(jobs))

    if not cfg.discover_subdomains:
        _drop_cname_followed(snap)
        return snap

    # 2. subdomain discovery
    candidates: set[str] = set()
    if cfg.try_axfr and cfg.resolver == "udp":
        snap.axfr, axfr_recs = _try_axfr(domain, res)
        candidates |= {n for n, _, _ in axfr_recs if n != domain}
    elif cfg.try_axfr:
        snap.axfr = "skipped (needs resolver=udp and open port 53)"
    ct: set[str] = set()
    if cfg.use_crtsh:
        try:
            ct = _crtsh_names(domain, cfg.timeout)
            snap.sources["crt.sh"] = len(ct)
            candidates |= ct
        except LookupFailed as e:
            snap.sources["crt.sh"] = "unavailable"
            snap.errors.append(("crt.sh", "-", str(e)))
    words = []
    wl = Path(cfg.wordlist)
    if wl.exists():
        words = [w.strip().lower() for w in wl.read_text().splitlines()
                 if w.strip() and not w.startswith("#")]
    words += [w.strip().lower() for w in cfg.extra_subdomains.split(",") if w.strip()]
    snap.sources["wordlist"] = len(words)
    candidates |= {f"{w}.{domain}" for w in words}
    prev = set(previous_subdomains or [])
    snap.sources["previous"] = len(prev)
    candidates |= prev
    candidates.discard(domain)
    if len(candidates) > cfg.max_candidates:
        # keep previously known names first, then the rest alphabetically
        keep = sorted(prev & candidates) + sorted(candidates - prev)
        candidates = set(keep[: cfg.max_candidates])
        snap.sources["truncated_to"] = cfg.max_candidates

    # wildcard detection: a random label that resolves means *.domain exists
    rnd = f"dnsmon-{secrets.token_hex(6)}.{domain}"
    wc = run([(rnd, t) for t in ("A", "AAAA", "CNAME")])
    wild = {(t, v) for _, t, vals, _ in wc if vals for v in vals}
    snap.wildcard = sorted(f"{t} {v}" for t, v in wild)

    # existence probe
    probe = run([(n, t) for n in sorted(candidates) for t in EXIST_TYPES])
    found: dict[str, set] = {}
    probe_err: set[str] = set()
    for name, rtype, vals, err in probe:
        if err:
            probe_err.add(name)
            snap.errors.append((name, rtype, err))
        elif vals:
            found.setdefault(name, set()).update((rtype, v) for v in vals)
    subs = set()
    for name, rv in found.items():
        # a wordlist guess that only matches the wildcard is not a real name,
        # unless crt.sh / earlier runs know it
        if wild and rv <= wild and name not in prev and name not in ct:
            continue
        subs.add(name)
    # keep previously known names whose lookup errored, so they are not reported as removed
    subs |= (probe_err & prev)
    snap.subdomains = sorted(subs)

    # 3. full record set for each subdomain (reuse probe results, add remaining types)
    for name, rtype, vals, err in probe:
        if name in subs and not err:
            for v in vals:
                snap.records.add((name, rtype, v))
    extra = [t for t in SUB_TYPES if t not in EXIST_TYPES]
    add(run([(n, t) for n in sorted(subs) for t in extra]))
    _drop_cname_followed(snap)
    return snap


def _drop_cname_followed(snap: Snapshot) -> None:
    """A name with a CNAME cannot have other records of its own; what the resolver
    returns for A/AAAA/TXT/... there belongs to the CNAME target (often a provider
    such as Microsoft 365 or a CDN (content delivery network) rotating IPs daily).
    Track only the CNAME itself, otherwise every run reports noise."""
    cnamed = {n for n, t, _ in snap.records if t == "CNAME"}
    snap.records = {r for r in snap.records if r[0] not in cnamed or r[1] == "CNAME"}
    snap.errors = [e for e in snap.errors if e[0] not in cnamed or e[1] == "CNAME"]
