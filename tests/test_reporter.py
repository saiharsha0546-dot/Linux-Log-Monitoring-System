import io
import json
import os
import sys
import unittest
import urllib.error
from datetime import datetime, timedelta

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))

from anomaly_detection import LineCounter  # noqa: E402
from remediation_engine import RemediationEngine  # noqa: E402
from sentinel_reporter import CpuSampler, Reporter  # noqa: E402


class FakeResponse:
    status = 200

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class FakeOpener:
    def __init__(self):
        self.requests = []
        self.fail_with = None

    def __call__(self, req, timeout):
        if self.fail_with:
            raise self.fail_with
        self.requests.append({"url": req.full_url, "headers": dict(req.header_items()), "body": json.loads(req.data)})
        return FakeResponse()


def make(**kw):
    opener = FakeOpener()
    r = Reporter("https://dash.example.com/", "secret-token-1234567", host="web 01", opener=opener,
                 cpu_sampler=False, **kw)
    return r, opener


class ReporterTests(unittest.TestCase):
    def test_batch_format_and_auth(self):
        r, op = make()
        r.add_event({"timestamp": "t", "category": "BRUTE_FORCE", "impact": "HIGH", "ip": "185.220.101.4",
                     "details": {"user": "root"}, "raw_log": "secret line"})
        r.add_block("185.220.101.4", "Automated response", datetime(2026, 12, 15, 12, 30))
        r.set_heartbeat(lines_per_minute=120.0, total_lines=999)
        self.assertTrue(r.flush())
        self.assertEqual(len(op.requests), 1)
        req = op.requests[0]
        self.assertEqual(req["url"], "https://dash.example.com/api/ingest")
        self.assertEqual(req["headers"]["Authorization"], "Bearer secret-token-1234567")
        body = req["body"]
        self.assertEqual(body["host"], "web-01")  # sanitised
        self.assertNotIn("raw_log", body["events"][0])  # raw log lines never leave the server
        self.assertEqual(body["blocks"][0]["action"], "block")
        self.assertEqual(body["heartbeat"]["linesPerMinute"], 120.0)
        self.assertEqual(body["heartbeat"]["totalLines"], 999)

    def test_min_impact_filter(self):
        r, _ = make(min_impact="MEDIUM")
        self.assertFalse(r.add_event({"impact": "LOW", "category": "SUSPICIOUS_IP"}))
        self.assertTrue(r.add_event({"impact": "MEDIUM", "category": "SUDO_VIOLATION"}))

    def test_retry_keeps_items_in_order(self):
        r, op = make()
        for i in range(3):
            r.add_event({"impact": "HIGH", "category": f"C{i}"})
        op.fail_with = urllib.error.URLError("connection refused")
        self.assertFalse(r.flush())
        self.assertEqual(r.failures, 1)
        op.fail_with = None
        self.assertTrue(r.flush())
        self.assertEqual([e["category"] for e in op.requests[0]["body"]["events"]], ["C0", "C1", "C2"])
        self.assertEqual(r.failures, 0)

    def test_rejected_batch_is_dropped(self):
        r, op = make()
        r.add_event({"impact": "HIGH", "category": "X"})
        op.fail_with = urllib.error.HTTPError("u", 401, "Unauthorized", {}, io.BytesIO(b'{"error":"bad token"}'))
        self.assertTrue(r.flush())
        self.assertEqual(len(r.events), 0)

    def test_https_required(self):
        with self.assertRaises(ValueError):
            Reporter("http://dash.example.com", "t", opener=FakeOpener(), cpu_sampler=False)
        Reporter("http://localhost:3000", "t", opener=FakeOpener(), cpu_sampler=False)

    def test_from_env_disabled_without_config(self):
        os.environ.pop("SENTINEL_API_URL", None)
        os.environ.pop("SENTINEL_API_TOKEN", None)
        self.assertIsNone(Reporter.from_env())

    def test_cpu_sampler(self):
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix="stat", delete=False) as f:
            f.write("cpu  100 0 100 800 0 0 0 0 0 0\n")
        s = CpuSampler(f.name)
        with open(f.name, "w") as g:
            g.write("cpu  150 0 150 900 0 0 0 0 0 0\n")  # +100 busy, +100 idle
        self.assertEqual(s.sample(), 50.0)
        os.unlink(f.name)


class IntegrationTests(unittest.TestCase):
    def test_engine_reports_events_blocks_and_heartbeats(self):
        r, op = make()
        now = datetime(2026, 12, 15, 12, 0)
        e = RemediationEngine(dry_run=True, reporter=r, clock=lambda: now)
        e.handle_event({"type": "heartbeat", "lines_per_minute": 30, "total_lines": 100})
        e.handle_event({"impact": "HIGH", "category": "BRUTE_FORCE", "ip": "185.220.101.4", "details": {}})
        e.handle_event({"impact": "HIGH", "category": "BRUTE_FORCE", "ip": "185.220.101.4", "details": {}})
        e.unblock_ip("185.220.101.4")
        r.flush()
        body = op.requests[0]["body"]
        self.assertEqual([b["action"] for b in body["blocks"]], ["block", "block", "unblock"])
        self.assertEqual([b.get("extended") for b in body["blocks"][:2]], [False, True])
        self.assertTrue(body["blocks"][0]["dryRun"])
        self.assertEqual(body["events"][0]["category"], "BRUTE_FORCE")
        self.assertEqual(body["heartbeat"]["totalLines"], 100)

    def test_line_counter_rate(self):
        t = [0.0]
        c = LineCounter(clock=lambda: t[0])
        for _ in range(30):
            c.increment()
        t[0] = 30.0
        hb = c.heartbeat()
        self.assertEqual(hb["lines_per_minute"], 60.0)
        self.assertEqual(hb["total_lines"], 30)


if __name__ == "__main__":
    unittest.main()
