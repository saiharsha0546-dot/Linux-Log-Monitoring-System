import os
import sys
import unittest
from datetime import datetime, timedelta

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))

from anomaly_detection import Detector  # noqa: E402
from remediation_engine import RemediationEngine, parse_whitelist  # noqa: E402

SSH_FAIL = "Dec 15 10:42:01 web sshd[2231]: Failed password for invalid user admin from 185.220.101.4 port 52211 ssh2"


class FakeClock:
    def __init__(self, t=0.0):
        self.t = t

    def __call__(self):
        return self.t


class DetectorTests(unittest.TestCase):
    def test_brute_force_threshold(self):
        clock = FakeClock()
        d = Detector(threshold=3, window=60, clock=clock)
        impacts = []
        for _ in range(3):
            ev = [e for e in d.analyze_line(SSH_FAIL) if e["category"] == "BRUTE_FORCE"][0]
            impacts.append(ev["impact"])
            clock.t += 1
        self.assertEqual(impacts, ["MEDIUM", "MEDIUM", "HIGH"])
        self.assertEqual(ev["ip"], "185.220.101.4")
        self.assertEqual(ev["details"]["user"], "admin")

    def test_brute_force_window_expires(self):
        clock = FakeClock()
        d = Detector(threshold=2, window=10, clock=clock)
        d.analyze_line(SSH_FAIL)
        clock.t = 100
        ev = [e for e in d.analyze_line(SSH_FAIL) if e["category"] == "BRUTE_FORCE"][0]
        self.assertEqual(ev["impact"], "MEDIUM")

    def test_sudo_violation(self):
        line = "Dec 15 10:44:17 web sudo:    guest : user NOT in sudoers ; TTY=pts/0 ; PWD=/home/guest ; USER=root ; COMMAND=/bin/cat /etc/shadow"
        ev = Detector().analyze_line(line)
        self.assertEqual(ev[0]["category"], "SUDO_VIOLATION")
        self.assertEqual(ev[0]["details"]["user"], "guest")
        self.assertEqual(ev[0]["details"]["command"], "/bin/cat /etc/shadow")

    def test_web_attack_and_status(self):
        line = '103.77.192.4 - - [15/Dec/2026:10:45:03 +0000] "GET /p.php?id=1%27%20OR%201=1-- HTTP/1.1" 403 162 "-" "sqlmap"'
        cats = {e["category"]: e for e in Detector().analyze_line(line)}
        self.assertEqual(cats["WEB_ATTACK"]["impact"], "HIGH")
        self.assertEqual(cats["WEB_ATTACK"]["ip"], "103.77.192.4")
        self.assertIn("SUSPICIOUS_IP", cats)

    def test_benign_line(self):
        self.assertEqual(Detector().analyze_line("systemd[1]: Started Session 4 of user deploy."), [])


class RemediationTests(unittest.TestCase):
    def make(self, **kw):
        self.calls = []
        self.now = datetime(2026, 12, 15, 12, 0, 0)

        def runner(cmd, check, capture_output):
            self.calls.append(cmd)
            if cmd[1] == "-C":  # rule doesn't exist yet
                import subprocess
                raise subprocess.CalledProcessError(1, cmd)

        return RemediationEngine(duration=timedelta(minutes=30), dry_run=False, runner=runner,
                                 clock=lambda: self.now, **kw)

    def test_blocks_high_impact_event_once(self):
        e = self.make()
        ev = {"impact": "HIGH", "category": "BRUTE_FORCE", "ip": "185.220.101.4"}
        self.assertTrue(e.handle_event(ev))
        self.assertTrue(e.handle_event(ev))  # second time only extends
        inserts = [c for c in self.calls if c[1] == "-I"]
        self.assertEqual(inserts, [["iptables", "-I", "INPUT", "-s", "185.220.101.4", "-j", "DROP"]])

    def test_ignores_low_impact_and_private(self):
        e = self.make()
        self.assertFalse(e.handle_event({"impact": "MEDIUM", "ip": "185.220.101.4"}))
        self.assertFalse(e.handle_event({"impact": "HIGH", "ip": "192.168.1.10"}))
        self.assertFalse(e.handle_event({"impact": "HIGH", "ip": "127.0.0.1"}))
        self.assertFalse(e.handle_event({"impact": "HIGH", "ip": "not-an-ip"}))
        self.assertEqual(self.calls, [])

    def test_whitelist(self):
        e = self.make(whitelist=parse_whitelist("203.0.113.0/24"))
        self.assertFalse(e.block_ip("203.0.113.9", "test"))

    def test_refresh_extends_and_expiry_unblocks(self):
        e = self.make()
        e.block_ip("185.220.101.4", "t")
        self.now += timedelta(minutes=20)
        e.block_ip("185.220.101.4", "t")  # extend to t+50
        self.now += timedelta(minutes=15)  # t+35: original expiry passed, but block was extended
        self.assertEqual(e.expire_blocks(), [])
        self.now += timedelta(minutes=16)  # t+51
        self.assertEqual(e.expire_blocks(), ["185.220.101.4"])
        self.assertIn(["iptables", "-D", "INPUT", "-s", "185.220.101.4", "-j", "DROP"], self.calls)

    def test_failed_iptables_is_not_recorded(self):
        def runner(cmd, check, capture_output):
            raise FileNotFoundError("iptables")
        e = RemediationEngine(dry_run=False, runner=runner)
        self.assertFalse(e.block_ip("185.220.101.4", "t"))
        self.assertEqual(e.active_blocks, {})

    def test_shutdown_removes_all_blocks(self):
        e = self.make()
        e.block_ip("185.220.101.4", "t")
        e.shutdown()
        self.assertEqual(e.active_blocks, {})


if __name__ == "__main__":
    unittest.main()
