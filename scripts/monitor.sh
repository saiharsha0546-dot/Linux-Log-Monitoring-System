#!/usr/bin/env bash
# SentinelLog Pro - Real-time Log Monitor
# Tails system logs, prints/dispatches alerts, and feeds every line through
# the Python detection -> remediation (SOAR) pipeline.
#
# Environment variables:
#   LOG_FILES       space-separated list of log files (default: common syslog/auth/web logs)
#   ALERT_WEBHOOK   Slack-compatible incoming webhook URL (optional)
#   DRY_RUN=1       remediation engine only logs firewall commands
#   SENTINEL_API_URL / SENTINEL_API_TOKEN
#                   send detections, blocks and heartbeats to the web dashboard
# --------------------------------------------------
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HOSTNAME="$(hostname)"
ALERT_WEBHOOK="${ALERT_WEBHOOK:-}"

if [[ -n "${LOG_FILES:-}" ]]; then
    read -r -a CANDIDATES <<< "$LOG_FILES"
else
    CANDIDATES=(/var/log/syslog /var/log/messages /var/log/auth.log /var/log/secure \
                /var/log/apache2/access.log /var/log/nginx/access.log)
fi

# Only follow files we can actually read
READABLE=()
for log in "${CANDIDATES[@]}"; do
    if [[ -r "$log" ]]; then
        READABLE+=("$log")
    elif [[ -e "$log" ]]; then
        echo "[!] Warning: Cannot read $log. Run with sudo?" >&2
    fi
done

if [[ ${#READABLE[@]} -eq 0 ]]; then
    echo "[x] No readable log files found (checked: ${CANDIDATES[*]})." >&2
    echo "    Set LOG_FILES=\"/path/to/log ...\" or run with sudo." >&2
    exit 1
fi

for cmd in tail python3; do
    command -v "$cmd" >/dev/null 2>&1 || { echo "[x] Required command not found: $cmd" >&2; exit 1; }
done

echo "[*] SentinelLog Pro Monitoring Started on $HOSTNAME"
echo "[*] Monitoring: ${READABLE[*]}"
if [[ -n "${SENTINEL_API_URL:-}" && -n "${SENTINEL_API_TOKEN:-}" ]]; then
    echo "[*] Reporting to dashboard: $SENTINEL_API_URL (host: ${SENTINEL_HOST_NAME:-$HOSTNAME})"
else
    echo "[*] Dashboard reporting off (set SENTINEL_API_URL and SENTINEL_API_TOKEN to enable)"
fi

json_escape() {
    python3 -c 'import json,sys; print(json.dumps(sys.argv[1]))' "$1"
}

send_alert() {
    local source=$1 message=$2 priority=$3
    echo "[!] ALERT [$priority] $source: $message"
    if [[ -n "$ALERT_WEBHOOK" ]] && command -v curl >/dev/null 2>&1; then
        local text
        text=$(json_escape "*[$priority] $source on $HOSTNAME:* $message")
        curl -fsS -m 5 -X POST -H 'Content-Type: application/json' \
             --data "{\"text\": $text}" "$ALERT_WEBHOOK" >/dev/null 2>&1 \
             || echo "[!] Failed to deliver webhook alert" >&2
    fi
}

process_line() {
    local line=$1 ip user
    case "$line" in
        *"Failed password for"*)
            ip=$(grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' <<< "$line" | head -n1)
            send_alert "SSH" "Failed SSH login from ${ip:-unknown}" "WARNING"
            ;;
    esac
    case "$line" in
        *"user NOT in sudoers"*)
            # Format: "sudo:    guest : user NOT in sudoers ; TTY=..."
            user=$(sed -nE 's/.*sudo:[[:space:]]+([^[:space:]]+) : user NOT in sudoers.*/\1/p' <<< "$line")
            send_alert "Sudo" "Unauthorized sudo attempt by user: ${user:-unknown}" "HIGH"
            ;;
    esac
    case "$line" in
        *"No space left on device"*|*"disk space low"*)
            send_alert "System" "Disk space critical" "WARNING"
            ;;
    esac
}

# One long-lived pipeline:
#   tail -> tee -> (detection | remediation)   [stateful: thresholds, unblock timers]
#          \--> bash alert loop
# Running the Python engines once (instead of once per line) keeps brute-force
# counters and block timers alive and avoids blocking the loop.
#
# On SIGINT/SIGTERM only `tail` is stopped: the resulting EOF drains through the
# pipeline, and the remediation engine removes the firewall rules it added.
FIFO="$(mktemp -u "${TMPDIR:-/tmp}/sentinel.XXXXXX")"
mkfifo -m 600 "$FIFO"

tail -n 0 -q -F "${READABLE[@]}" > "$FIFO" 2>/dev/null &
TAIL_PID=$!

tee >(python3 -u "$SCRIPT_DIR/anomaly_detection.py" | python3 -u "$SCRIPT_DIR/remediation_engine.py") < "$FIFO" \
  | while IFS= read -r line; do
        process_line "$line"
    done &
PIPELINE_PID=$!

cleanup() {
    trap - INT TERM
    echo "[*] Stopping monitor..."
    kill "$TAIL_PID" 2>/dev/null
}
trap cleanup INT TERM

# `wait` returns early when a trapped signal arrives; loop until the pipeline is done.
while kill -0 "$PIPELINE_PID" 2>/dev/null; do
    wait "$PIPELINE_PID"
done
wait  # let the Python engines finish their shutdown
rm -f "$FIFO"
echo "[*] Monitor stopped."
