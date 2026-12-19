#!/usr/bin/env bash
# Interactive persistent launcher and CLI wrapper for homekit-thread-debugger.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

run_debugger() {
    if command -v uv >/dev/null 2>&1 && [[ -f "${SCRIPT_DIR}/pyproject.toml" ]]; then
        uv run --project "${SCRIPT_DIR}" python -m homekit_thread_debugger "$@"
    else
        PYTHONPATH="${SCRIPT_DIR}${PYTHONPATH:+:${PYTHONPATH}}" python3 -m homekit_thread_debugger "$@"
    fi
}

# Direct non-interactive passthrough when arguments are provided (e.g. ./debugger.sh health).
if [[ $# -gt 0 ]]; then
    exec_args=("$@")
    run_debugger "${exec_args[@]}"
    exit $?
fi

detect_interface() {
    local iface=""
    if [[ "$(uname -s)" == "Darwin" ]] && command -v route >/dev/null 2>&1; then
        iface="$(route -n get default 2>/dev/null | awk '/interface:/ {print $2; exit}' || true)"
    elif command -v ip >/dev/null 2>&1; then
        iface="$(ip route get 1.1.1.1 2>/dev/null | awk '{for (i=1; i<=NF; i++) if ($i=="dev") {print $(i+1); exit}}' || true)"
    fi
    printf '%s' "${iface}"
}

IFACE="$(detect_interface)"
SCAN_DURATION="8"
CAPTURE_DIR="${SCRIPT_DIR}/captures"
JSON_MODE="off"
LAST_PCAP=""

build_global_flags() {
    GLOBAL_FLAGS=()
    if [[ -n "${IFACE}" ]]; then
        GLOBAL_FLAGS+=("-i" "${IFACE}")
    fi
    if [[ "${JSON_MODE}" == "on" ]]; then
        GLOBAL_FLAGS+=("--json")
    fi
}

run_action() {
    local status=0
    set +e
    "$@"
    status=$?
    set -e
    if [[ ${status} -ne 0 && ${status} -ne 130 ]]; then
        printf '\n[Command exited with status %d]\n' "${status}"
    fi
}

run_with_flags() {
    build_global_flags
    if [[ ${#GLOBAL_FLAGS[@]} -gt 0 ]]; then
        run_action run_debugger "${GLOBAL_FLAGS[@]}" "$@"
    else
        run_action run_debugger "$@"
    fi
}

pause_for_menu() {
    printf '\n'
    read -r -p "Press Enter to return to menu..." _ || true
}

prompt_tcpdump() {
    mkdir -p "${CAPTURE_DIR}"
    local default_iface="${IFACE:-en0}"
    local chosen_iface=""
    local cap_secs=""
    read -r -p "Capture interface [${default_iface}]: " chosen_iface || return 0
    chosen_iface="${chosen_iface:-${default_iface}}"
    read -r -p "Duration in seconds (0 = manual Ctrl-C stop) [60]: " cap_secs || return 0
    cap_secs="${cap_secs:-60}"

    local ts
    ts="$(date -u +%Y%m%dT%H%M%SZ)"
    local out_file="${CAPTURE_DIR}/homekit_${ts}.pcap"
    local bpf='udp port 5353 or icmp6 or udp port 5683 or tcp[tcpflags] & tcp-rst != 0'

    printf '\nTarget file: %s\n' "${out_file}"
    printf 'BPF filter:  %s\n' "${bpf}"

    if [[ "${cap_secs}" =~ ^[0-9]+$ ]] && (( cap_secs > 0 )); then
        printf 'Running timed sudo tcpdump (%ss)...\n\n' "${cap_secs}"
        if command -v gtimeout >/dev/null 2>&1; then
            run_action sudo gtimeout --signal=INT "${cap_secs}" tcpdump -i "${chosen_iface}" -s 0 -w "${out_file}" "${bpf}"
        elif command -v timeout >/dev/null 2>&1; then
            run_action sudo timeout -s INT "${cap_secs}" tcpdump -i "${chosen_iface}" -s 0 -w "${out_file}" "${bpf}"
        else
            printf '(No timeout binary found; press Ctrl-C after ~%ss to stop capture.)\n' "${cap_secs}"
            run_action sudo tcpdump -i "${chosen_iface}" -s 0 -w "${out_file}" "${bpf}"
        fi
    else
        printf 'Press Ctrl-C when finished capturing...\n\n'
        run_action sudo tcpdump -i "${chosen_iface}" -s 0 -w "${out_file}" "${bpf}"
    fi

    if [[ -f "${out_file}" ]]; then
        LAST_PCAP="${out_file}"
        printf '\nSaved capture: %s\n' "${out_file}"
    fi
}

prompt_analyze_pcap() {
    local default_path="${LAST_PCAP}"
    if [[ -z "${default_path}" ]]; then
        default_path="${SCRIPT_DIR}/test/fixtures/storm_rejoin_anon.pcap"
    fi
    printf '\nBundled sample fixtures:\n'
    printf '  storm:   %s/test/fixtures/storm_rejoin_anon.pcap\n' "${SCRIPT_DIR}"
    printf '  healthy: %s/test/fixtures/quiet_healthy_anon.pcap\n' "${SCRIPT_DIR}"
    local pcap_path=""
    local bucket=""
    read -r -p "PCAP file path [${default_path}]: " pcap_path || return 0
    pcap_path="${pcap_path:-${default_path}}"
    read -r -p "Timeline bucket seconds [10]: " bucket || return 0
    bucket="${bucket:-10}"
    run_with_flags analyze-pcap "${pcap_path}" --bucket-seconds "${bucket}"
}

prompt_anonymize_pcap() {
    local default_src="${LAST_PCAP}"
    local src_path=""
    local dst_path=""
    local start_off=""
    local dur=""
    local max_pkts=""

    if [[ -n "${default_src}" ]]; then
        read -r -p "Input raw PCAP path [${default_src}]: " src_path || return 0
        src_path="${src_path:-${default_src}}"
    else
        read -r -p "Input raw PCAP path: " src_path || return 0
    fi
    if [[ -z "${src_path}" ]]; then
        printf 'No input file provided.\n'
        return 0
    fi

    local base_name=""
    base_name="$(basename "${src_path%.pcap}")"
    local default_dst="${CAPTURE_DIR}/${base_name}_anon.pcap"
    read -r -p "Output anonymized PCAP path [${default_dst}]: " dst_path || return 0
    dst_path="${dst_path:-${default_dst}}"
    read -r -p "Start offset seconds [0]: " start_off || return 0
    start_off="${start_off:-0}"
    read -r -p "Slice duration seconds (blank = full file): " dur || return 0
    read -r -p "Max output packets (blank = unlimited): " max_pkts || return 0

    local cmd_args=(anonymize-pcap "${src_path}" "${dst_path}" --start-offset "${start_off}")
    if [[ -n "${dur}" ]]; then
        cmd_args+=(--duration "${dur}")
    fi
    if [[ -n "${max_pkts}" ]]; then
        cmd_args+=(--max-packets "${max_pkts}")
    fi
    run_with_flags "${cmd_args[@]}"
}

prompt_html_report() {
    local mode=""
    local open_ans=""
    local out_path=""
    local stamp=""
    stamp="$(date -u +%Y%m%dT%H%M%SZ)"
    printf '\nHTML Report Mode:\n'
    printf '  1) Live network diagnostic report (topology + routes + logs + pings + hub reachability)\n'
    printf '  2) Offline PCAP file report\n'
    read -r -p "Choose mode [1]: " mode || return 0
    mode="${mode:-1}"
    read -r -p "Open in browser after generation? (y/N) [N]: " open_ans || return 0

    local open_flag=()
    if [[ "${open_ans}" == "y" || "${open_ans}" == "Y" ]]; then
        open_flag=("--open")
    fi

    if [[ "${mode}" == "2" ]]; then
        local default_pcap="${LAST_PCAP:-${SCRIPT_DIR}/test/fixtures/storm_rejoin_anon.pcap}"
        local pcap_path=""
        read -r -p "PCAP file path [${default_pcap}]: " pcap_path || return 0
        pcap_path="${pcap_path:-${default_pcap}}"
        local default_out="${SCRIPT_DIR}/reports/pcap_report_${stamp}.html"
        read -r -p "Output HTML path [${default_out}]: " out_path || return 0
        out_path="${out_path:-${default_out}}"
        if [[ ${#open_flag[@]} -gt 0 ]]; then
            run_with_flags analyze-pcap "${pcap_path}" --html "${out_path}" "${open_flag[@]}"
        else
            run_with_flags analyze-pcap "${pcap_path}" --html "${out_path}"
        fi
    else
        local default_out="${SCRIPT_DIR}/reports/homekit_report_${stamp}.html"
        read -r -p "Output HTML path [${default_out}]: " out_path || return 0
        out_path="${out_path:-${default_out}}"
        if [[ ${#open_flag[@]} -gt 0 ]]; then
            run_with_flags report --output "${out_path}" --duration "${SCAN_DURATION}" --check-hubs "${open_flag[@]}"
        else
            run_with_flags report --output "${out_path}" --duration "${SCAN_DURATION}" --check-hubs
        fi
    fi
}

configure_session() {
    local new_iface=""
    local new_dur=""
    local new_dir=""
    local new_json=""
    printf '\n--- Session Settings ---\n'
    read -r -p "Interface [${IFACE:-auto}]: " new_iface || return 0
    if [[ -n "${new_iface}" ]]; then
        if [[ "${new_iface}" == "auto" ]]; then
            IFACE="$(detect_interface)"
        else
            IFACE="${new_iface}"
        fi
    fi
    read -r -p "Default scan duration seconds [${SCAN_DURATION}]: " new_dur || return 0
    if [[ -n "${new_dur}" ]]; then
        SCAN_DURATION="${new_dur}"
    fi
    read -r -p "Capture directory [${CAPTURE_DIR}]: " new_dir || return 0
    if [[ -n "${new_dir}" ]]; then
        CAPTURE_DIR="${new_dir}"
    fi
    read -r -p "JSON output (on/off) [${JSON_MODE}]: " new_json || return 0
    if [[ "${new_json}" == "on" || "${new_json}" == "off" ]]; then
        JSON_MODE="${new_json}"
    fi
}

print_menu() {
    printf '\n==============================================================\n'
    printf '  HomeKit & Thread Network Debugger (Interactive Shell)\n'
    printf '==============================================================\n'
    printf '  Interface: %-10s | Scan: %ss | JSON: %-3s | Captures: %s\n' \
        "${IFACE:-auto}" "${SCAN_DURATION}" "${JSON_MODE}" "${CAPTURE_DIR}"
    if [[ -n "${LAST_PCAP}" ]]; then
        printf '  Last PCAP: %s\n' "${LAST_PCAP}"
    fi
    printf '%s\n' '--------------------------------------------------------------'
    printf '   1) Quick Full Health Check (topology + routes + logs + pings)\n'
    printf '   2) Live Thread Border Router Topology & mDNS/TREL/SRPL\n'
    printf '   3) Gentle Thread Device ICMPv6 Ping Test\n'
    printf '   4) Hub IPv4 vs IPv6 ULA/Link-Local Reachability Parity\n'
    printf '   5) Kernel IPv6 Thread Routes & NDP RA Lifetimes\n'
    printf '   6) macOS mDNSResponder Goodbye & TSR Log Timeline\n'
    printf '   7) Full Bonjour / DNS-SD Service Inventory\n'
    printf '   8) Watch Hub Restart / Partition Handover (Live Stream)\n'
    printf '   9) Synchronized Live mDNS JSONL + macOS Syslog Capture\n'
    printf '  10) Guided sudo tcpdump Packet Capture (mDNS/ICMPv6/CoAP/RST)\n'
    printf '  11) Analyze a PCAP Capture (or Bundled Anonymized Fixtures)\n'
    printf '  12) Anonymize & Slice a PCAP Capture for Safe Public Sharing\n'
    printf '  13) Run Test, Lint, Type & Security Suite (make check)\n'
    printf '  14) Generate Visual HTML Diagnostic Report (+ SVG Block Diagram)\n'
    printf '  15) Layer-7 CoAP Ping Test (Detect Wedged Thread Accessories)\n'
    printf '   s) Session Settings (interface, duration, capture dir, JSON)\n'
    printf '   q) Quit\n'
    printf '%s\n' '--------------------------------------------------------------'
}

# Keep Ctrl-C from exiting the interactive loop when idle at menu.
trap 'printf "\n(Use q to quit)\n"' INT

while true; do
    print_menu
    choice=""
    if ! read -r -p "Select an option [1-15, s, q]: " choice; then
        printf '\nExiting.\n'
        break
    fi

    case "${choice}" in
        1)
            run_with_flags health --duration "${SCAN_DURATION}"
            pause_for_menu
            ;;
        2)
            run_with_flags topology --duration "${SCAN_DURATION}"
            pause_for_menu
            ;;
        3)
            limit=""
            read -r -p "Max Thread devices to ping [8]: " limit || true
            limit="${limit:-8}"
            run_with_flags ping --limit "${limit}"
            pause_for_menu
            ;;
        4)
            run_with_flags hubs --duration "${SCAN_DURATION}"
            pause_for_menu
            ;;
        5)
            run_with_flags routes
            pause_for_menu
            ;;
        6)
            mins=""
            read -r -p "Log lookback minutes [10]: " mins || true
            mins="${mins:-10}"
            run_with_flags logs --minutes "${mins}"
            pause_for_menu
            ;;
        7)
            run_with_flags inventory
            pause_for_menu
            ;;
        8)
            watch_target=""
            watch_dur=""
            read -r -p "Optional hub name/IP filter (blank = all): " watch_target || true
            read -r -p "Watch duration seconds [30]: " watch_dur || true
            watch_dur="${watch_dur:-30}"
            if [[ -n "${watch_target}" ]]; then
                run_with_flags watch --target "${watch_target}" --duration "${watch_dur}"
            else
                run_with_flags watch --duration "${watch_dur}"
            fi
            pause_for_menu
            ;;
        9)
            cap_dur=""
            read -r -p "Live capture duration seconds [30]: " cap_dur || true
            cap_dur="${cap_dur:-30}"
            run_with_flags capture --duration "${cap_dur}" --output-dir "${CAPTURE_DIR}"
            pause_for_menu
            ;;
        10)
            prompt_tcpdump
            pause_for_menu
            ;;
        11)
            prompt_analyze_pcap
            pause_for_menu
            ;;
        12)
            prompt_anonymize_pcap
            pause_for_menu
            ;;
        13)
            run_action make -C "${SCRIPT_DIR}" check
            pause_for_menu
            ;;
        14)
            prompt_html_report
            pause_for_menu
            ;;
        15)
            coap_limit=""
            read -r -p "Max Thread devices to CoAP-ping [16]: " coap_limit || true
            coap_limit="${coap_limit:-16}"
            run_with_flags coap-ping --limit "${coap_limit}"
            pause_for_menu
            ;;
        s|S)
            configure_session
            ;;
        q|Q|quit|exit)
            printf 'Goodbye.\n'
            break
            ;;
        "")
            ;;
        *)
            printf 'Unknown selection: %s\n' "${choice}"
            ;;
    esac
done
