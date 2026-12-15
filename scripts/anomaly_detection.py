#!/usr/bin/env python3
"""
SentinelLog Pro - Anomaly Detection Engine
Regex and threshold-based threat detection for Linux logs.

Reads log lines on stdin and writes one JSON event per detection on stdout
(consumed by remediation_engine.py). Diagnostics go to stderr and a log file,
so stdout stays machine-readable.

Environment variables:
  BRUTE_FORCE_THRESHOLD  failed SSH logins from one IP before it is HIGH impact (default 5)
  BRUTE_FORCE_WINDOW     sliding window in seconds for the threshold (default 60)
  SENTINEL_DETECT_LOG    log file path (default sentinel_detect.log, "" to disable)
  HEARTBEAT_INTERVAL     seconds between heartbeat records (default 60, 0 disables)

Besides detections, a {"type": "heartbeat", ...} record with line counts is
written every HEARTBEAT_INTERVAL seconds so the dashboard knows the monitor is
alive even when nothing suspicious happens.
"""

import json
import logging
import os
import re
import sys
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timezone

BRUTE_FORCE_THRESHOLD = int(os.environ.get("BRUTE_FORCE_THRESHOLD", "5"))
BRUTE_FORCE_WINDOW = float(os.environ.get("BRUTE_FORCE_WINDOW", "60"))
HEARTBEAT_INTERVAL = float(os.environ.get("HEARTBEAT_INTERVAL", "60"))

IP = r"(?P<ip>(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]+:[0-9a-fA-F:]+)"

# category -> (compiled regex, base impact)
PATTERNS = {
    # sshd: "Failed password for [invalid user ]NAME from IP port N ssh2"
    "brute_force": (
        re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from " + IP + r" port \d+"),
        "MEDIUM",
    ),
    "invalid_user": (
        re.compile(r"Invalid user (?P<user>\S+) from " + IP),
        "LOW",
    ),
    # sudo: "sudo:    guest : user NOT in sudoers ; TTY=pts/0 ; PWD=/home/guest ; USER=root ; COMMAND=/bin/ls"
    "sudo_violation": (
        re.compile(r"sudo:\s+(?P<user>\S+) : (?:user NOT in sudoers|\d+ incorrect password attempts?) ; .*?COMMAND=(?P<command>.*)$"),
        "MEDIUM",
    ),
    # nginx/apache combined log: IP - - [date] "METHOD PATH PROTO" STATUS ...
    "web_attack": (
        re.compile(
            r"^" + IP + r" \S+ \S+ \[[^\]]+\] \"[A-Z]+ (?P<path>[^\"]*?"
            r"(?:union(?:\s|%20|\+)+select|%27(?:\s|%20|\+)*or|'(?:\s|%20|\+)*or(?:\s|%20|\+)+1=1|<script|%3cscript|\.\./|%2e%2e%2f|/etc/passwd)"
            r"[^\"]*)\"",
            re.IGNORECASE,
        ),
        "HIGH",
    ),
    "suspicious_ip": (
        re.compile(r"^" + IP + r" \S+ \S+ \[[^\]]+\] \"[^\"]*\" (?P<status>401|403|444) "),
        "LOW",
    ),
    "kernel_panic": (re.compile(r"Kernel panic - not syncing"), "HIGH"),
    "segmentation_fault": (re.compile(r"segfault at \S+ ip \S+ sp \S+ error"), "MEDIUM"),
    "oom_kill": (re.compile(r"Out of memory: Killed process (?P<pid>\d+) \((?P<process>[^)]+)\)"), "MEDIUM"),
}

logger = logging.getLogger("sentinel.detect")


class Detector:
    def __init__(self, threshold=BRUTE_FORCE_THRESHOLD, window=BRUTE_FORCE_WINDOW, clock=time.monotonic):
        self.threshold = threshold
        self.window = window
        self.clock = clock
        self.failures = defaultdict(deque)  # ip -> timestamps of failed logins

    def _count_failure(self, ip):
        now = self.clock()
        q = self.failures[ip]
        q.append(now)
        while q and now - q[0] > self.window:
            q.popleft()
        return len(q)

    def analyze_line(self, line):
        """Return a list of event dicts for one log line."""
        events = []
        for category, (pattern, impact) in PATTERNS.items():
            match = pattern.search(line)
            if not match:
                continue
            details = {k: v for k, v in match.groupdict().items() if v is not None}

            if category == "brute_force":
                count = self._count_failure(details["ip"])
                details["failures_in_window"] = count
                if count >= self.threshold:
                    impact = "HIGH"

            events.append({
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "category": category.upper(),
                "impact": impact,
                "ip": details.get("ip"),
                "details": details,
                "raw_log": line.strip(),
            })
        return events


class Output:
    """Thread-safe JSON-lines writer for stdout (detections + heartbeats)."""

    def __init__(self, stream=None):
        self.stream = stream or sys.stdout
        self.lock = threading.Lock()

    def write(self, record):
        with self.lock:
            self.stream.write(json.dumps(record) + "\n")
            self.stream.flush()


class LineCounter:
    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.total = 0
        self.lock = threading.Lock()
        self.last_total = 0
        self.last_time = clock()

    def increment(self):
        with self.lock:
            self.total += 1

    def heartbeat(self):
        with self.lock:
            now = self.clock()
            elapsed = max(now - self.last_time, 1e-6)
            rate = (self.total - self.last_total) * 60.0 / elapsed
            self.last_total, self.last_time = self.total, now
            return {"type": "heartbeat", "timestamp": datetime.now(timezone.utc).isoformat(),
                    "lines_per_minute": round(rate, 1), "total_lines": self.total}


def main():
    handlers = [logging.StreamHandler(sys.stderr)]
    log_path = os.environ.get("SENTINEL_DETECT_LOG", "sentinel_detect.log")
    if log_path:
        try:
            handlers.append(logging.FileHandler(log_path))
        except OSError as e:
            print(f"[!] Cannot open {log_path}: {e}", file=sys.stderr)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] DETECT: %(message)s", handlers=handlers)

    logger.info("Anomaly Detection Engine engaged (brute-force threshold %d in %ss)", BRUTE_FORCE_THRESHOLD, BRUTE_FORCE_WINDOW)
    detector = Detector()
    out = Output()
    counter = LineCounter()
    stop = threading.Event()

    def heartbeat_loop():
        while not stop.wait(HEARTBEAT_INTERVAL):
            try:
                out.write(counter.heartbeat())
            except (BrokenPipeError, ValueError):
                return

    if HEARTBEAT_INTERVAL > 0:
        threading.Thread(target=heartbeat_loop, name="heartbeat", daemon=True).start()
        out.write(counter.heartbeat())  # announce startup immediately

    try:
        for line in sys.stdin:
            if not line.strip():
                continue
            counter.increment()
            for event in detector.analyze_line(line):
                if event["impact"] != "LOW":
                    logger.warning("%s detected (%s): %s", event["category"], event["impact"], event["details"])
                out.write(event)
    except KeyboardInterrupt:
        pass
    except BrokenPipeError:
        # Downstream consumer went away
        sys.stderr.close()
    stop.set()
    logger.info("Detection engine disengaged.")


if __name__ == "__main__":
    main()
