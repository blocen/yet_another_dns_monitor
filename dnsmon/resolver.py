"""DNS lookups. Two backends:

* DoH (DNS over HTTPS, JSON API as offered by dns.google): needs only HTTPS,
  so it works in sandboxes that block port 53 (e.g. Claude Code cloud).
* UDP/TCP via dnspython: classic DNS, needed for AXFR (zone transfer) attempts.

Each lookup returns a sorted list of normalised record strings, or raises
LookupFailed when the answer could not be obtained (network error, SERVFAIL).
NXDOMAIN / NODATA return an empty list: "no records" is a valid observation.
"""
from __future__ import annotations

import time

import requests

TYPE_CODES = {
    "A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16,
    "AAAA": 28, "SRV": 33, "NAPTR": 35, "DS": 43, "SSHFP": 44, "RRSIG": 46,
    "DNSKEY": 48, "TLSA": 52, "SVCB": 64, "HTTPS": 65, "CAA": 257,
}


class LookupFailed(Exception):
    pass


def _norm_name(s: str) -> str:
    s = s.strip()
    if s == ".":
        return "."  # root, e.g. null MX "0 ."
    return s.lower().rstrip(".") if s else s


def normalize(rtype: str, data: str, ignore_soa_serial: bool = True) -> str:
    data = data.strip()
    if rtype in ("CNAME", "NS", "PTR"):
        return _norm_name(data)
    if rtype == "MX":
        parts = data.split()
        if len(parts) == 2:
            return f"{parts[0]} {_norm_name(parts[1])}"
    if rtype == "SRV":
        parts = data.split()
        if len(parts) == 4:
            return " ".join(parts[:3] + [_norm_name(parts[3])])
    if rtype == "SOA":
        parts = data.split()
        if len(parts) == 7:
            mname, rname = _norm_name(parts[0]), _norm_name(parts[1])
            serial = "<serial>" if ignore_soa_serial else parts[2]
            return " ".join([mname, rname, serial] + parts[3:])
    if rtype == "TXT":
        # DoH returns chunks either quoted or concatenated; normalise to one string
        if data.startswith('"'):
            chunks, cur, inq, esc = [], "", False, False
            for ch in data:
                if esc:
                    cur += ch; esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    if inq:
                        chunks.append(cur); cur = ""
                    inq = not inq
                elif inq:
                    cur += ch
            data = "".join(chunks)
        return data
    if rtype == "AAAA":
        import ipaddress
        try:
            return str(ipaddress.ip_address(data))
        except ValueError:
            return data.lower()
    if rtype in ("DS", "TLSA", "SSHFP"):
        return " ".join(data.split()).lower()
    if rtype == "DNSKEY":
        return " ".join(data.split())
    return data


class DohResolver:
    def __init__(self, url: str = "https://dns.google/resolve", timeout: float = 10.0,
                 retries: int = 3, ignore_soa_serial: bool = True):
        self.url = url
        self.timeout = timeout
        self.retries = retries
        self.ignore_soa_serial = ignore_soa_serial
        self.session = requests.Session()
        self.session.headers["accept"] = "application/dns-json"

    def query(self, name: str, rtype: str) -> list[str]:
        code = TYPE_CODES[rtype]
        last = None
        for attempt in range(self.retries):
            try:
                r = self.session.get(self.url, params={"name": name, "type": rtype},
                                     timeout=self.timeout)
                if r.status_code == 429 or r.status_code >= 500:
                    raise LookupFailed(f"HTTP {r.status_code}")
                r.raise_for_status()
                j = r.json()
                status = j.get("Status")
                if status in (0, 3):  # NOERROR, NXDOMAIN
                    out = {normalize(rtype, a.get("data", ""), self.ignore_soa_serial)
                           for a in j.get("Answer", []) or [] if a.get("type") == code}
                    return sorted(out)
                raise LookupFailed(f"rcode {status} for {name} {rtype}")
            except (requests.RequestException, ValueError, LookupFailed) as e:
                last = e
                time.sleep(0.5 * (2 ** attempt))
        raise LookupFailed(f"{name} {rtype}: {last}")


class UdpResolver:
    def __init__(self, nameservers: list[str] | None = None, timeout: float = 10.0,
                 retries: int = 3, ignore_soa_serial: bool = True):
        import dns.resolver  # noqa: F401  (optional dependency)
        self.r = dns.resolver.Resolver(configure=not nameservers)
        if nameservers:
            self.r.nameservers = nameservers
        self.r.lifetime = timeout
        self.retries = retries
        self.ignore_soa_serial = ignore_soa_serial

    def query(self, name: str, rtype: str) -> list[str]:
        import dns.exception
        import dns.resolver
        last = None
        for attempt in range(self.retries):
            try:
                ans = self.r.resolve(name, rtype, raise_on_no_answer=False)
                if ans.rrset is None:
                    return []
                return sorted({normalize(rtype, rd.to_text(), self.ignore_soa_serial) for rd in ans.rrset})
            except dns.resolver.NXDOMAIN:
                return []
            except (dns.resolver.NoNameservers, dns.exception.Timeout) as e:
                last = e
                time.sleep(0.5 * (2 ** attempt))
        raise LookupFailed(f"{name} {rtype}: {last}")


def make_resolver(cfg):
    if cfg.resolver == "udp":
        ns = [s.strip() for s in cfg.nameservers.split(",") if s.strip()]
        return UdpResolver(ns or None, cfg.timeout, cfg.retries, cfg.ignore_soa_serial)
    return DohResolver(cfg.doh_url, cfg.timeout, cfg.retries, cfg.ignore_soa_serial)
