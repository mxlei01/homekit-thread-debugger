#!/usr/bin/env bash
# Helper script to generate a self-contained HTML diagnostic report with inline SVG block diagram.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

usage() {
    cat <<'EOF'
Usage: ./generate_report.sh [options]

Generate a self-contained HTML diagnostic report (including Goodbye/TSR timelines,
Border Router TREL/SRPL state table, and inline SVG network & device block diagram).

Options:
  --pcap PATH         Build HTML report from an offline .pcap capture instead of live scan.
  -o, --output PATH   Output HTML path (default: ./reports/homekit_report_<UTC>.html).
  -i, --interface IF  Network interface for live scan (default: auto-detect).
  --duration SECS     Live mDNS scan duration in seconds (default: 10).
  --ping-limit N      Max Thread devices to ping in live scan (default: 12).
  --log-minutes N     macOS mDNSResponder log lookback in minutes (default: 15).
  --no-hub-ping       Skip per-hub IPv4/IPv6 reachability parity probes.
  --bucket-seconds N  Timeline bucket width for --pcap mode (default: 5).
  --title TEXT        Custom HTML page title.
  --open              Open the generated HTML report in the default browser.
  -h, --help          Show this help message.
EOF
}

PCAP_PATH=""
OUTPUT_PATH=""
IFACE=""
DURATION="10"
PING_LIMIT="12"
LOG_MINUTES="15"
CHECK_HUBS="1"
BUCKET_SECONDS="5"
TITLE=""
OPEN_BROWSER="0"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --pcap)
            PCAP_PATH="${2:-}"
            shift 2
            ;;
        -o|--output)
            OUTPUT_PATH="${2:-}"
            shift 2
            ;;
        -i|--interface)
            IFACE="${2:-}"
            shift 2
            ;;
        --duration)
            DURATION="${2:-}"
            shift 2
            ;;
        --ping-limit)
            PING_LIMIT="${2:-}"
            shift 2
            ;;
        --log-minutes)
            LOG_MINUTES="${2:-}"
            shift 2
            ;;
        --no-hub-ping)
            CHECK_HUBS="0"
            shift
            ;;
        --bucket-seconds)
            BUCKET_SECONDS="${2:-}"
            shift 2
            ;;
        --title)
            TITLE="${2:-}"
            shift 2
            ;;
        --open)
            OPEN_BROWSER="1"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            printf 'Unknown argument: %s\n\n' "$1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

run_debugger() {
    if command -v uv >/dev/null 2>&1 && [[ -f "${SCRIPT_DIR}/pyproject.toml" ]]; then
        uv run --project "${SCRIPT_DIR}" python -m homekit_thread_debugger "$@"
    else
        PYTHONPATH="${SCRIPT_DIR}${PYTHONPATH:+:${PYTHONPATH}}" python3 -m homekit_thread_debugger "$@"
    fi
}

mkdir -p "${SCRIPT_DIR}/reports"
if [[ -z "${OUTPUT_PATH}" ]]; then
    STAMP=""
    STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
    if [[ -n "${PCAP_PATH}" ]]; then
        BASE_NAME=""
        BASE_NAME="$(basename "${PCAP_PATH%.pcap}")"
        OUTPUT_PATH="${SCRIPT_DIR}/reports/${BASE_NAME}_report_${STAMP}.html"
    else
        OUTPUT_PATH="${SCRIPT_DIR}/reports/homekit_report_${STAMP}.html"
    fi
fi

ARGS=()
if [[ -n "${IFACE}" ]]; then
    ARGS+=("-i" "${IFACE}")
fi

if [[ -n "${PCAP_PATH}" ]]; then
    ARGS+=("analyze-pcap" "${PCAP_PATH}" "--bucket-seconds" "${BUCKET_SECONDS}" "--html" "${OUTPUT_PATH}")
    if [[ "${OPEN_BROWSER}" == "1" ]]; then
        ARGS+=("--open")
    fi
else
    ARGS+=("report" "--output" "${OUTPUT_PATH}" "--duration" "${DURATION}" "--ping-limit" "${PING_LIMIT}" "--log-minutes" "${LOG_MINUTES}")
    if [[ "${CHECK_HUBS}" == "1" ]]; then
        ARGS+=("--check-hubs")
    fi
    if [[ -n "${TITLE}" ]]; then
        ARGS+=("--title" "${TITLE}")
    fi
    if [[ "${OPEN_BROWSER}" == "1" ]]; then
        ARGS+=("--open")
    fi
fi

run_debugger "${ARGS[@]}"
