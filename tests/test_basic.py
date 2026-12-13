import unittest
from datetime import datetime

from dnsmon.check import diff
from dnsmon.config import default_topic, load_config, normalize_domain
from dnsmon.resolver import normalize
from dnsmon.scheduler import next_run


class T(unittest.TestCase):
    def test_topic(self):
        self.assertEqual(default_topic("Example.COM."), "dns_example_com_monitor")

    def test_domain(self):
        self.assertEqual(normalize_domain("https://Example.com/x"), "example.com")
        with self.assertRaises(ValueError):
            normalize_domain("not a domain")

    def test_normalize(self):
        self.assertEqual(normalize("TXT", '"v=spf1 " "-all"'), "v=spf1 -all")
        self.assertEqual(normalize("MX", "10 MX.Example.com."), "10 mx.example.com")
        self.assertEqual(normalize("MX", "0 ."), "0 .")
        self.assertIn("<serial>", normalize("SOA", "a. b. 2024010101 1 2 3 4"))

    def test_diff(self):
        cfg = load_config("/nonexistent", domain="example.com")
        prev = {("example.com", "A", "1.1.1.1"), ("_acme-challenge.example.com", "TXT", "x")}
        cur = {("example.com", "A", "2.2.2.2"), ("_acme-challenge.example.com", "TXT", "y")}
        d = diff(prev, cur, set(), cfg)
        self.assertEqual(d, [("added", ("example.com", "A", "2.2.2.2")),
                             ("removed", ("example.com", "A", "1.1.1.1"))])
        # failed lookups are not reported as changes
        self.assertEqual(diff(prev, cur, {("example.com", "A")}, cfg), [])

    def test_cname_followed_dropped(self):
        from dnsmon.collect import Snapshot, _drop_cname_followed
        sn = Snapshot("example.com", records={
            ("autodiscover.example.com", "CNAME", "autodiscover.outlook.com"),
            ("autodiscover.example.com", "A", "52.96.1.1"),
            ("example.com", "A", "192.0.2.1")})
        _drop_cname_followed(sn)
        self.assertEqual(sn.records, {("autodiscover.example.com", "CNAME", "autodiscover.outlook.com"),
                                      ("example.com", "A", "192.0.2.1")})

    def test_topic_suffix(self):
        self.assertEqual(default_topic("umb.ch", "_abc"), "dns_umb_ch_monitor_abc")

    def test_cli_option_positions(self):
        import io
        from contextlib import redirect_stdout
        from dnsmon.cli import main
        for argv in (["--domain", "umb.ch", "config"], ["config", "--domain", "umb.ch"]):
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(main(["--config", "/nonexistent"] + argv), 0)
            self.assertIn('"domain": "umb.ch"', buf.getvalue())

    def test_partial_run_notifies_without_changes(self):
        import tempfile
        from unittest import mock
        from dnsmon import check
        from dnsmon.collect import Snapshot
        recs = {("example.com", "NS", "ns1.example.net"), ("example.com", "A", "192.0.2.1")}

        def fake_collect(errors):
            def f(cfg, previous_subdomains=None):
                return Snapshot("example.com", records=set(recs), errors=list(errors))
            return f

        with tempfile.TemporaryDirectory() as d:
            cfg = load_config("/nonexistent", domain="example.com")
            cfg.db_path = f"{d}/t.sqlite3"
            sent = []
            fake_notify = lambda cfg, title, body, priority="high": sent.append((title, body, priority)) or ["ok"]
            with mock.patch.object(check, "notify", fake_notify):
                with mock.patch.object(check, "collect", fake_collect([])):
                    check.run_check(cfg)  # baseline
                    sent.clear()
                    self.assertEqual(check.run_check(cfg)["status"], "ok")
                    self.assertEqual(sent, [])  # ok + no changes: silent
                with mock.patch.object(check, "collect", fake_collect([("crt.sh", "-", "HTTP 502")])):
                    r = check.run_check(cfg)
            self.assertEqual(r["status"], "partial")
            self.assertEqual(r["changes"], [])
            self.assertEqual(len(sent), 1)
            self.assertIn("PARTIAL", sent[0][0])
            self.assertIn("crt.sh -: HTTP 502", sent[0][1])
            self.assertEqual(sent[0][2], "default")

    def test_changelog_entries(self):
        from dnsmon.changelog import entries
        prev = {("a.x", "A", "1.1.1.1"), ("b.x", "TXT", "old")}
        cur = {("a.x", "A", "2.2.2.2"), ("c.x", "A", "3.3.3.3")}
        ch = [("added", ("a.x", "A", "2.2.2.2")), ("removed", ("a.x", "A", "1.1.1.1")),
              ("removed", ("b.x", "TXT", "old")), ("discovered", ("c.x", "A", "3.3.3.3"))]
        got = {(x["name"], x["kind"]): (x["old"], x["new"]) for x in entries("x", 1, "t", ch, prev, cur)}
        self.assertEqual(got, {("a.x", "changed"): (["1.1.1.1"], ["2.2.2.2"]),
                               ("b.x", "removed"): (["old"], []),
                               ("c.x", "discovered"): ([], ["3.3.3.3"])})

    def test_next_run(self):
        now = datetime(2026, 1, 1, 7, 0)
        self.assertEqual(next_run("06:00", now), datetime(2026, 1, 2, 6, 0))
        self.assertEqual(next_run("08:30", now), datetime(2026, 1, 1, 8, 30))


if __name__ == "__main__":
    unittest.main()


def test_local_time_format():
    from dnsmon.timefmt import local
    assert local("2026-12-11T00:12:08+00:00") == "11.12.2026 01:12:08 CET"
    assert local("2026-07-01T00:12:08+00:00") == "01.07.2026 02:12:08 CEST"
    assert local("2026-12-11T00:12:08") == "11.12.2026 01:12:08 CET"  # naive = UTC
    assert local("") == "" and local(None)
