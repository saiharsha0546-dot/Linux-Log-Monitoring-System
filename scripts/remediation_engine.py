#!/usr/bin/env python3
"""
SentinelLog Pro - Remediation & SOAR Engine
Automated threat mitigation: blocks offending IPs with iptables and removes
the block again after BLOCK_DURATION_MINUTES.

Reads JSON events (from anomaly_detection.py) on stdin. Only HIGH impact
events that carry an IP address trigger a block.

Environment variables:
  BLOCK_DURATION_MINUTES  how long a block lasts (default 30)
  DRY_RUN=1               log the firewall commands instead of running them
  SENTINEL_WHITELIST      comma-separated IPs/CIDRs that are never blocked
                          (loopback and private ranges are always protected
                          unless ALLOW_PRIVATE_BLOCKS=1)
  SENTINEL_SOAR_LOG       log file path (default remediation.log, "" to disable)
  SENTINEL_API_URL / SENTINEL_API_TOKEN
                          send detections, blocks and heartbeats to the web
                          dashboard (see sentinel_reporter.py)
"""

import ipaddress
import json
import logging
import os
import signal
import subprocess
import sys
import threading
from datetime import datetime, timedelta

try:
    from sentinel_reporter import Reporter
except ImportError:  # reporter is optional
    Reporter = None

BLOCK_DURATION_MINUTES = float(os.environ.get("BLOCK_DURATION_MINUTES", "30"))
DRY_RUN = os.environ.get("DRY_RUN", "0").lower() in ("1", "true", "yes")
ALLOW_PRIVATE_BLOCKS = os.environ.get("ALLOW_PRIVATE_BLOCKS", "0").lower() in ("1", "true", "yes")

logger = logging.getLogger("sentinel.soar")


def parse_whitelist(raw):
    nets = []
    for item in filter(None, (s.strip() for s in raw.split(","))):
        try:
            nets.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            logger.error("Ignoring invalid whitelist entry: %s", item)
    return nets


class RemediationEngine:
    def __init__(self, duration=timedelta(minutes=BLOCK_DURATION_MINUTES), dry_run=DRY_RUN,
                 whitelist=None, allow_private=ALLOW_PRIVATE_BLOCKS, runner=subprocess.run, clock=datetime.now,
                 reporter=None):
        self.duration = duration
        self.dry_run = dry_run
        self.whitelist = whitelist or []
        self.allow_private = allow_private
        self.runner = runner
        self.clock = clock
        self.reporter = reporter
        self.active_blocks = {}  # ip -> expiry datetime
        self.lock = threading.Lock()
        self.stop_event = threading.Event()
        self.sweeper = threading.Thread(target=self._sweep_loop, name="unblock-sweeper", daemon=True)

    # --- firewall helpers -------------------------------------------------

    def _iptables(self, ip, action):
        """action: -C (check), -I (insert), -D (delete). Returns True on success."""
        binary = "ip6tables" if ipaddress.ip_address(ip).version == 6 else "iptables"
        cmd = [binary, action, "INPUT", "-s", ip, "-j", "DROP"]
        if self.dry_run:
            logger.info("[DRY_RUN] %s", " ".join(cmd))
            return action != "-C"  # pretend no rule exists yet
        try:
            self.runner(cmd, check=True, capture_output=True)
            return True
        except FileNotFoundError:
            logger.error("%s not found. Install it or run with DRY_RUN=1.", binary)
        except subprocess.CalledProcessError as e:
            if action != "-C":
                stderr = (e.stderr or b"").decode(errors="replace").strip()
                logger.error("%s failed for %s: %s (are you root?)", " ".join(cmd), ip, stderr or e)
        return False

    # --- policy -----------------------------------------------------------

    def is_protected(self, ip):
        addr = ipaddress.ip_address(ip)
        if any(addr in net for net in self.whitelist):
            return True
        if not self.allow_private and (addr.is_loopback or addr.is_private or addr.is_link_local or addr.is_unspecified):
            return True
        return False

    def block_ip(self, ip, reason):
        """Block ip (or extend an existing block). Returns True if the ip is blocked afterwards."""
        try:
            ip = str(ipaddress.ip_address(ip))
        except ValueError:
            logger.error("Refusing to block invalid IP %r", ip)
            return False
        if self.is_protected(ip):
            logger.info("Not blocking protected/whitelisted IP %s (%s)", ip, reason)
            return False

        expiry = self.clock() + self.duration
        with self.lock:
            if ip in self.active_blocks:
                self.active_blocks[ip] = expiry
                logger.info("IP %s already blocked; extended until %s", ip, expiry.isoformat(timespec="seconds"))
                if self.reporter:
                    self.reporter.add_block(ip, reason, expiry, dry_run=self.dry_run, extended=True)
                return True
            if not self._iptables(ip, "-C") and not self._iptables(ip, "-I"):
                return False
            self.active_blocks[ip] = expiry
        logger.warning("BLOCKED IP: %s | Reason: %s | Until: %s", ip, reason, expiry.isoformat(timespec="seconds"))
        if self.reporter:
            self.reporter.add_block(ip, reason, expiry, dry_run=self.dry_run)
        return True

    def unblock_ip(self, ip):
        with self.lock:
            if ip not in self.active_blocks:
                return
            self._iptables(ip, "-D")
            del self.active_blocks[ip]
        logger.info("UNBLOCKED IP: %s", ip)
        if self.reporter:
            self.reporter.add_unblock(ip, dry_run=self.dry_run)

    def expire_blocks(self):
        """Remove every block whose expiry has passed."""
        now = self.clock()
        with self.lock:
            expired = [ip for ip, exp in self.active_blocks.items() if exp <= now]
        for ip in expired:
            self.unblock_ip(ip)
        return expired

    def _sweep_loop(self):
        while not self.stop_event.wait(5):
            self.expire_blocks()

    def shutdown(self):
        """Stop the sweeper and remove all rules this engine added."""
        self.stop_event.set()
        for ip in list(self.active_blocks):
            self.unblock_ip(ip)

    # --- event handling ---------------------------------------------------

    def handle_event(self, event):
        if event.get("type") == "heartbeat":
            if self.reporter:
                self.reporter.set_heartbeat(event.get("lines_per_minute"), event.get("total_lines"))
            return False
        if self.reporter:
            self.reporter.add_event(event)
        if event.get("impact") != "HIGH":
            return False
        ip = event.get("ip") or (event.get("details") or {}).get("ip")
        if not ip:
            return False
        return self.block_ip(ip, f"Automated response to {event.get('category', 'UNKNOWN')}")

    def listen(self, stream=sys.stdin):
        logger.info("SOAR Remediation Engine listening for events%s...", " (DRY_RUN)" if self.dry_run else "")
        self.sweeper.start()
        for line in stream:
            line = line.strip()
            if not line:
                continue
            try:
                self.handle_event(json.loads(line))
            except json.JSONDecodeError as e:
                logger.error("Error parsing event %r: %s", line[:200], e)


def main():
    handlers = [logging.StreamHandler(sys.stderr)]
    log_path = os.environ.get("SENTINEL_SOAR_LOG", "remediation.log")
    if log_path:
        try:
            handlers.append(logging.FileHandler(log_path))
        except OSError as e:
            print(f"[!] Cannot open {log_path}: {e}", file=sys.stderr)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] SOAR: %(message)s", handlers=handlers)

    reporter = Reporter.from_env(dry_run=DRY_RUN) if Reporter else None
    engine = RemediationEngine(whitelist=parse_whitelist(os.environ.get("SENTINEL_WHITELIST", "")), reporter=reporter)
    if reporter:
        reporter.start()
    if not engine.dry_run and hasattr(os, "geteuid") and os.geteuid() != 0:
        logger.warning("Not running as root: iptables changes will fail. Use sudo or DRY_RUN=1.")

    def on_term(signum, _frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, on_term)
    try:
        engine.listen()
    except KeyboardInterrupt:
        pass
    finally:
        engine.shutdown()
        if reporter:
            reporter.close()
        logger.info("Remediation engine stopped; all temporary blocks removed.")


if __name__ == "__main__":
    main()
