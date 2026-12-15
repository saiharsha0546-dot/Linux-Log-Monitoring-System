#!/usr/bin/env python3
"""
SentinelLog Pro - Dashboard Reporter
Sends detections, IP blocks and heartbeats from a monitored server to the
SentinelLog web dashboard (POST <SENTINEL_API_URL>/api/ingest).

Used by remediation_engine.py; reporting is enabled when both variables are set:
  SENTINEL_API_URL    dashboard URL, e.g. https://linux-log-monitoring-system.vercel.app
  SENTINEL_API_TOKEN  must equal SENTINEL_INGEST_TOKEN configured on the dashboard
Optional:
  SENTINEL_HOST_NAME          name shown on the dashboard (default: hostname)
  SENTINEL_REPORT_MIN_IMPACT  LOW, MEDIUM (default) or HIGH - lowest impact sent

Delivery is batched and asynchronous: a slow or unreachable dashboard never
blocks detection or remediation. Failed batches are retried with backoff; at
most MAX_QUEUE items are buffered (oldest dropped first).
"""

import json
import logging
import os
import re
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from datetime import datetime, timezone

AGENT_VERSION = "1.0"
MAX_QUEUE = 2000
MAX_BATCH = 200
IMPACT_ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}

logger = logging.getLogger("sentinel.reporter")


def _now_iso():
    return datetime.now(timezone.utc).isoformat()


class CpuSampler:
    """CPU utilisation from /proc/stat deltas (Linux). Returns None elsewhere."""

    def __init__(self, path="/proc/stat"):
        self.path = path
        self.prev = self._read()

    def _read(self):
        try:
            with open(self.path) as f:
                parts = f.readline().split()
            values = [int(v) for v in parts[1:]]
            idle = values[3] + (values[4] if len(values) > 4 else 0)  # idle + iowait
            return sum(values), idle
        except (OSError, ValueError, IndexError):
            return None

    def sample(self):
        cur = self._read()
        if cur is None or self.prev is None:
            self.prev = cur
            return None
        total, idle = cur[0] - self.prev[0], cur[1] - self.prev[1]
        self.prev = cur
        if total <= 0:
            return None
        return round(100.0 * (total - idle) / total, 1)


class Reporter:
    def __init__(self, url, token, host=None, min_impact="MEDIUM", flush_interval=5.0,
                 dry_run=False, opener=None, cpu_sampler=None, start_time=None):
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError(f"Invalid SENTINEL_API_URL: {url!r}")
        if parsed.scheme == "http" and parsed.hostname not in ("localhost", "127.0.0.1", "::1"):
            raise ValueError("SENTINEL_API_URL must use https:// (http is only allowed for localhost)")
        self.endpoint = url.rstrip("/") + "/api/ingest"
        self.token = token
        self.host = re.sub(r"[^A-Za-z0-9._-]", "-", host or socket.gethostname())[:64] or "server"
        self.min_impact = IMPACT_ORDER.get(min_impact.upper(), 1)
        self.flush_interval = flush_interval
        self.dry_run = dry_run
        self.opener = opener or urllib.request.urlopen
        self.cpu = cpu_sampler if cpu_sampler is not None else CpuSampler()
        self.start_time = start_time or time.monotonic()

        self.events = deque(maxlen=MAX_QUEUE)
        self.blocks = deque(maxlen=MAX_QUEUE)
        self.heartbeat = None
        self.lock = threading.Lock()
        self.wake = threading.Event()
        self.stop_event = threading.Event()
        self.failures = 0
        self.next_attempt = 0.0
        self.sent_batches = 0
        self.thread = threading.Thread(target=self._loop, name="dashboard-reporter", daemon=True)

    @classmethod
    def from_env(cls, dry_run=False):
        url = os.environ.get("SENTINEL_API_URL", "").strip()
        token = os.environ.get("SENTINEL_API_TOKEN", "").strip()
        if not url and not token:
            return None
        if not url or not token:
            logger.error("Dashboard reporting needs both SENTINEL_API_URL and SENTINEL_API_TOKEN; reporting disabled.")
            return None
        try:
            return cls(url, token, host=os.environ.get("SENTINEL_HOST_NAME"),
                       min_impact=os.environ.get("SENTINEL_REPORT_MIN_IMPACT", "MEDIUM"), dry_run=dry_run)
        except ValueError as e:
            logger.error("%s; reporting disabled.", e)
            return None

    # --- producers (called from the remediation engine) -------------------

    def add_event(self, event):
        if IMPACT_ORDER.get(event.get("impact"), 0) < self.min_impact:
            return False
        item = {k: event.get(k) for k in ("timestamp", "category", "impact", "ip", "details")}
        with self.lock:
            self.events.append(item)
        if event.get("impact") == "HIGH":
            self.wake.set()
        return True

    def add_block(self, ip, reason, expiry, dry_run=None, extended=False):
        with self.lock:
            self.blocks.append({
                "action": "block", "ip": ip, "reason": reason, "timestamp": _now_iso(), "extended": extended,
                "expiry": expiry.astimezone(timezone.utc).isoformat(),  # naive = local time
                "dryRun": self.dry_run if dry_run is None else dry_run,
            })
        self.wake.set()

    def add_unblock(self, ip, dry_run=None):
        with self.lock:
            self.blocks.append({"action": "unblock", "ip": ip, "timestamp": _now_iso(),
                                "dryRun": self.dry_run if dry_run is None else dry_run})
        self.wake.set()

    def set_heartbeat(self, lines_per_minute=None, total_lines=None):
        hb = {
            "uptimeSeconds": int(time.monotonic() - self.start_time),
            "dryRun": self.dry_run,
            "agentVersion": AGENT_VERSION,
        }
        cpu = self.cpu.sample() if self.cpu else None
        if cpu is not None:
            hb["cpuPercent"] = cpu
        if lines_per_minute is not None:
            hb["linesPerMinute"] = lines_per_minute
        if total_lines is not None:
            hb["totalLines"] = total_lines
        with self.lock:
            self.heartbeat = hb
        self.wake.set()

    # --- delivery ---------------------------------------------------------

    def _take_batch(self):
        with self.lock:
            events = [self.events.popleft() for _ in range(min(MAX_BATCH, len(self.events)))]
            blocks = [self.blocks.popleft() for _ in range(min(MAX_BATCH, len(self.blocks)))]
            hb, self.heartbeat = self.heartbeat, None
        return events, blocks, hb

    def _requeue(self, events, blocks, hb):
        with self.lock:
            # Put items back at the front, preserving order; overflow drops the oldest.
            for e in reversed(events):
                if len(self.events) < MAX_QUEUE:
                    self.events.appendleft(e)
            for b in reversed(blocks):
                if len(self.blocks) < MAX_QUEUE:
                    self.blocks.appendleft(b)
            if self.heartbeat is None:
                self.heartbeat = hb

    def _post(self, payload):
        data = json.dumps(payload).encode()
        req = urllib.request.Request(self.endpoint, data=data, method="POST", headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.token}",
            "User-Agent": f"sentinellog-agent/{AGENT_VERSION}",
        })
        with self.opener(req, timeout=10) as resp:
            return resp.status

    def flush(self):
        """Send everything pending. Returns True when nothing is left to send."""
        while True:
            events, blocks, hb = self._take_batch()
            if not events and not blocks and hb is None:
                return True
            payload = {"host": self.host, "events": events, "blocks": blocks}
            if hb is not None:
                payload["heartbeat"] = hb
            try:
                self._post(payload)
            except urllib.error.HTTPError as e:
                body = e.read(300).decode(errors="replace") if hasattr(e, "read") else ""
                if e.code in (400, 401, 403, 413):
                    # Not retryable: wrong token or rejected payload. Drop it, but say why.
                    logger.error("Dashboard rejected batch (HTTP %s): %s", e.code, body)
                    self.failures = 0
                    continue
                self._on_failure(f"HTTP {e.code} {body}", events, blocks, hb)
                return False
            except (urllib.error.URLError, OSError, ValueError) as e:
                self._on_failure(str(e), events, blocks, hb)
                return False
            if self.failures:
                logger.info("Dashboard connection restored.")
            self.failures = 0
            self.sent_batches += 1

    def _on_failure(self, reason, events, blocks, hb):
        self._requeue(events, blocks, hb)
        self.failures += 1
        delay = min(300, 2 ** min(self.failures, 8))
        self.next_attempt = time.monotonic() + delay
        if self.failures in (1, 3) or self.failures % 10 == 0:
            logger.warning("Could not reach dashboard (%s); retrying in %ss", reason.strip(), delay)

    def _loop(self):
        while not self.stop_event.is_set():
            self.wake.wait(self.flush_interval)
            self.wake.clear()
            if self.stop_event.is_set():
                break
            if time.monotonic() < self.next_attempt:
                continue
            self.flush()

    def start(self):
        logger.info("Reporting to dashboard %s as host '%s'", self.endpoint, self.host)
        self.thread.start()

    def close(self, timeout=5.0):
        """Stop the background thread and try one final delivery."""
        self.stop_event.set()
        self.wake.set()
        if self.thread.is_alive():
            self.thread.join(timeout)
        self.next_attempt = 0
        self.flush()
