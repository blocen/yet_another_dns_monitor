[![dns-monitor](https://github.com/blocen/yet_another_dns_monitor/actions/workflows/dnsmon.yml/badge.svg)](https://github.com/blocen/yet_another_dns_monitor/actions/workflows/dnsmon.yml)

# dnsmon: DNS change monitor

Give it a domain. It collects every DNS record it can find (apex, mail
authentication records, SRV services, and subdomains), stores each run in
SQLite (one file per domain, full history), compares each run with the
previous one, and alerts via [ntfy](https://ntfy.sh) push and e-mail when
something changed.

Python 3.11+, one dependency (`requests`). CLI and a small local web UI.

## Quick start

```bash
pip install -r requirements.txt
python3 -m dnsmon check example.com          # first run stores the baseline
python3 -m dnsmon check example.com          # later runs report changes
python3 -m dnsmon test-notify --domain example.com
python3 -m dnsmon web                        # http://127.0.0.1:8080
```

Subscribe to alerts in the ntfy app (or `https://ntfy.sh/<topic>` in a browser).
The topic is `dns_<domain>_monitor<suffix>`, dots replaced by `_` (ntfy topics
may only contain letters, digits, `_` and `-`). On public ntfy.sh anyone who
knows a topic can read it and post fake alerts to it, and `dns_<domain>_monitor`
is easy to guess. So set a random `ntfy_topic_suffix` (GitHub: secret
`NTFY_TOPIC_SUFFIX`), e.g. `_x7k2p9q4` gives `dns_umb_ch_monitor_x7k2p9q4`.

## CLI

| command | what it does |
|---|---|
| `check DOMAIN [--no-notify] [--json]` | one full check; exit code 0 = no change, 1 = changes, 2 = check failed |
| `runs --domain D` | list runs |
| `show [RUN_ID] --domain D` | records of a run (default latest) |
| `changes [RUN_ID] --domain D` | changes of a run (default latest with changes) |
| `web [--host H] [--port P]` | local web UI (no login, binds to 127.0.0.1) |
| `daemon --domain D [--at 06:00] [--web] [--now]` | built-in daily scheduler, keeps running |
| `report [--out site]` | static HTML report of all domains (used for GitHub Pages) |
| `test-notify --domain D` | send a test push / e-mail |
| `config --domain D` | print effective configuration |

Configuration: `config.toml` (copy `config.example.toml`) or environment
variables `DNSMON_<KEY>`, e.g. `DNSMON_EMAIL_TO=you@example.com`.

## What is collected

* Apex: A, AAAA, CNAME, MX, NS, TXT (incl. SPF (Sender Policy Framework)), SOA,
  CAA, DNSKEY, DS, HTTPS, SVCB, NAPTR
* Mail and verification names: `_dmarc` (DMARC (Domain-based Message
  Authentication, Reporting and Conformance)), `_mta-sts`, `_smtp._tls`,
  `default._bimi`, `_domainkey`, `_acme-challenge` and others
* DKIM (DomainKeys Identified Mail): about 40 common selectors (TXT and CNAME),
  plus your own via `dkim_selectors`
* SRV (service) records for about 25 common services (SIP, XMPP, autodiscover, IMAP, CalDAV, ...)
* Subdomains: A, AAAA, CNAME, MX, TXT, CAA, HTTPS

### Subdomains: honest limits

DNS has no query that lists all names of a zone. dnsmon combines:

1. **AXFR (zone transfer)**: almost always refused; only tried with
   `resolver = "udp"` (needs `dnspython` and outbound port 53).
2. **Certificate Transparency** via crt.sh: every name that ever had a public
   TLS (Transport Layer Security) certificate. crt.sh is often slow or returns
   errors; the run then continues without it.
3. **Wordlist** (`dnsmon/wordlist.txt`, about 95 common names, editable) and
   `extra_subdomains`.
4. **All subdomains seen in earlier runs**, so a name once found stays tracked.

A name that exists only in DNS, never had a certificate, and is not guessable
cannot be discovered from outside. If you own the zone, list such names in
`extra_subdomains`. Wildcard DNS is detected, and wordlist guesses that only
hit the wildcard are dropped.

### Avoiding false alerts

* A failed lookup is never reported as "removed": the previous value is carried
  over and the error is listed in the run.
* If the apex NS or SOA lookup fails, the run is marked `failed`, nothing is
  compared, and a failure alert is sent.
* If only some lookups fail (for example crt.sh is down), the run is `partial`.
  You get a normal-priority "PARTIAL run" notification listing what failed, even
  when there are no DNS changes. Change alerts from a partial run include the same list.
* The SOA serial is ignored by default (`ignore_soa_serial`).
* `_acme-challenge` changes at each certificate renewal, so it is stored but not
  alerted (`ignore_names`). Add `ignore_types = "DNSKEY"` if key rollovers are noise.
* TTL (time to live) values are not compared (resolver caches change them).
* For a name with a CNAME, only the CNAME is tracked. The A/AAAA/TXT values the
  resolver returns there belong to the target (Microsoft 365, CDNs (content
  delivery networks) etc. rotate those IPs constantly).
* crt.sh is often down. The first run in which crt.sh answers marks its new
  names as `discovered` (shown with `~`) and does not alert. Once a name is known
  it stays tracked even when crt.sh is down again.

## DNS resolver

Default is DoH (DNS over HTTPS) to `https://dns.google/resolve`, because some
hosts (including Claude Code cloud) block plain DNS on port 53. Set
`resolver = "udp"` and `pip install dnspython` to use your system resolver or
`nameservers = "1.1.1.1,9.9.9.9"`.

## Notifications

* **ntfy**: always on, no account needed.
* **E-mail**, set `email_to`:
  * `email_via = "ntfy"` (default): ntfy.sh forwards the alert as e-mail, no
    mail account or password needed. ntfy.sh limits how many e-mails an
    anonymous sender may trigger; check its current limits. Fine for occasional alerts.
  * `email_via = "smtp"`: your own mail server; set `smtp_host`, `smtp_port`,
    `smtp_user`, `smtp_from`, and `DNSMON_SMTP_PASSWORD` as environment variable.
    Note: Claude Code cloud only allows HTTPS out, so SMTP will not work there.

## Running daily

### GitHub Actions + GitHub Pages (current setup)

`.github/workflows/dnsmon.yml` runs daily at 07:00 UTC (08:00 CET, 09:00 in
summer time), one matrix entry per domain, commits `data/<domain>.sqlite3` back
to the repo, then builds the static report (`dnsmon report`) and deploys it to
GitHub Pages. Start a run by hand under Actions > dns-monitor > Run workflow.

One-time setup:
1. Settings > Secrets and variables > Actions > New repository secret
   `NTFY_TOPIC_SUFFIX` (random, e.g. `_x7k2p9q4`). Subscribe to
   `dns_<domain>_monitor<suffix>` in the ntfy app.
2. Settings > Pages > Build and deployment > Source: **GitHub Actions**
   (free for public repos; private repos need a paid GitHub plan for Pages).
3. Optional e-mail: repository variable `DNSMON_EMAIL_TO`.
4. More domains: add a line under `matrix.domain`.
5. Check your ntfy subscription: Actions > dns-monitor > Run workflow, tick
   "Also send a test ntfy notification".

Notifications are sent when monitoring starts (baseline), when records change,
and when a check fails. A run without changes sends nothing.

The Pages report is static: it shows records, change history and runs, but the
"enter a domain, Check now" form needs the live web UI below.

### Live web UI (later)

`python3 -m dnsmon daemon --web --domain umb.ch --at 08:00` runs checks and the
web UI in one process. Hosting options: a small VPS (virtual private server),
Fly.io with a volume, or locally after `git pull` (`python3 -m dnsmon web`).
The web UI has no login: put it behind a reverse proxy with authentication or a
private network (e.g. Tailscale) before exposing it.

### Other

* Claude Code scheduled task: `python3 -m dnsmon check <domain>`; the cloud
  environment must allow `dns.google`, `crt.sh` and `ntfy.sh`.
* cron on any machine: `0 8 * * * cd /path/to/repo && python3 -m dnsmon check umb.ch`.

## Data

* `data/<domain>.sqlite3`: tables `runs`, `records`, `errors`, `changes`. Every
  run stores the full record set, so any two runs can be compared later.
* `data/changes.jsonl`: append-only change log, all domains, one JSON line per
  changed record set: `ts`, `domain`, `run_id`, `name`, `type`, `kind`
  (`added`, `removed`, `changed`, `discovered`), `old`, `new`, `added`, `removed`.
  Committed on every run, so git history is a second audit trail. Shown as
  "Change history" in the Pages report. `dnsmon changelog` prints it,
  `dnsmon changelog --rebuild` regenerates it from the SQLite files.

## Tests

```bash
python3 -m unittest discover -s tests
```
