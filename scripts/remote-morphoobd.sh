#!/usr/bin/env bash
# Safe helper for running MorphOOB's Go canary listener (morphoobd) on a remote Linux host.
# Security model:
#   - Control API is ALWAYS locked to 127.0.0.1:9092 (reach it via SSH port forwarding).
#   - Only the OOB callback HTTP listener (default :9091) is exposed for authorized targets.
#
# Usage:
#   chmod +x remote-morphoobd.sh morphoobd-linux-amd64
#   ./remote-morphoobd.sh start http://<YOUR_SERVER_IP>:9091
#   ./remote-morphoobd.sh status
#   ./remote-morphoobd.sh stop

set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN="${MORPHOOB_BIN:-$DIR/morphoobd-linux-amd64}"
HTTP_LISTEN="${MORPHOOB_HTTP_LISTEN:-0.0.0.0:9091}"
DNS_LISTEN="${MORPHOOB_DNS_LISTEN:-}"
CONTROL_LISTEN="127.0.0.1:9092"
PID_FILE="$DIR/morphoobd.pid"
LOG_FILE="$DIR/morphoobd.log"

cmd="${1:-help}"
advertise="${2:-${MORPHOOB_ADVERTISE:-}}"

is_running() {
  [[ -f "$PID_FILE" ]] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null
}

case "$cmd" in
  start)
    if [[ ! -x "$BIN" ]]; then
      echo "ERROR: morphoobd binary not found or not executable: $BIN" >&2
      echo "Hint: chmod +x \"$BIN\" (or set MORPHOOB_BIN=/path/to/morphoobd)" >&2
      exit 1
    fi
    if [[ -z "$advertise" ]]; then
      echo "ERROR: missing public advertise URL." >&2
      echo "Usage: $0 start http://<YOUR_IP>:9091   (or https://oob.yourdomain.com)" >&2
      exit 1
    fi
    if is_running; then
      echo "morphoobd is already running (pid $(cat "$PID_FILE"))."
      exit 0
    fi
    nohup "$BIN" \
      --http-listen "$HTTP_LISTEN" \
      --dns-listen "$DNS_LISTEN" \
      --control-listen "$CONTROL_LISTEN" \
      --advertise "$advertise" \
      >"$LOG_FILE" 2>&1 &
    pid=$!
    echo "$pid" >"$PID_FILE"
    sleep 0.6
    if ! kill -0 "$pid" 2>/dev/null; then
      echo "ERROR: morphoobd failed to start. Log:" >&2
      cat "$LOG_FILE" >&2 || true
      rm -f "$PID_FILE"
      exit 1
    fi
    echo "morphoobd started (pid=$pid)"
    echo "  OOB HTTP listen : $HTTP_LISTEN"
    echo "  Advertise URL   : $advertise"
    echo "  Control API     : http://$CONTROL_LISTEN (loopback only; tunnel via ssh -N -L 9092:127.0.0.1:9092)"
    echo "  Ready log       : $(head -n 1 "$LOG_FILE" 2>/dev/null || true)"
    ;;

  stop)
    if is_running; then
      pid="$(cat "$PID_FILE")"
      kill "$pid" 2>/dev/null || true
      for _ in 1 2 3 4 5; do
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.3
      done
      kill -9 "$pid" 2>/dev/null || true
      rm -f "$PID_FILE"
      echo "morphoobd stopped (pid=$pid)."
    else
      rm -f "$PID_FILE"
      echo "morphoobd is not running."
    fi
    ;;

  status|health)
    if is_running; then
      echo "running (pid=$(cat "$PID_FILE"))"
      if command -v curl >/dev/null 2>&1; then
        curl -s "http://$CONTROL_LISTEN/healthz" && echo ""
      fi
    else
      echo "stopped"
      exit 1
    fi
    ;;

  logs)
    tail -n 50 "$LOG_FILE" 2>/dev/null || echo "(no log yet)"
    ;;

  *)
    cat <<EOF
Usage:
  $0 start <advertise_url>   # e.g. $0 start http://1.2.3.4:9091
  $0 status                  # check process + local /healthz
  $0 logs                    # show recent logs
  $0 stop                    # stop morphoobd cleanly

Optional env vars:
  MORPHOOB_BIN               # path to binary (default: ./morphoobd-linux-amd64)
  MORPHOOB_HTTP_LISTEN       # default: 0.0.0.0:9091 (use 127.0.0.1:9091 if behind Nginx/Caddy)
  MORPHOOB_DNS_LISTEN        # default: "" (disabled; set 0.0.0.0:53 if delegating DNS)
EOF
    ;;
esac
