"""Command-line interface and interactive menu for homekit-thread-debugger."""

from __future__ import annotations

import argparse
import sys
import webbrowser
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from homekit_thread_debugger import __version__
from homekit_thread_debugger.anonymizer import slice_and_anonymize_pcap
from homekit_thread_debugger.formatting import (
    format_anonymize_stats,
    format_bonjour_inventory,
    format_coap_ping_report,
    format_health_report,
    format_hub_reachability,
    format_live_capture,
    format_mdns_logs,
    format_pcap_analysis,
    format_ping_report,
    format_routes_report,
    format_topology_report,
    format_watch_report,
    to_json,
)
from homekit_thread_debugger.network import (
    WatchEvent,
    check_hub_reachability,
    check_mdns_logs,
    coap_ping_thread_devices,
    detect_default_interface,
    inspect_bonjour_inventory,
    inspect_ipv6_routes,
    live_capture,
    ping_thread_devices,
    run_health_check,
    scan_topology,
    watch_hub,
)
from homekit_thread_debugger.pcap import COAP_PORT, analyze_pcap
from homekit_thread_debugger.report import write_health_html, write_pcap_html


def build_parser() -> argparse.ArgumentParser:
    """Create the top-level CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="homekit-thread-debugger",
        description="HomeKit, Thread, and mDNS/Bonjour live network debugger, PCAP storm analyzer, and anonymizer.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit structured JSON output.")
    parser.add_argument("-i", "--interface", default=None, help="Network interface name (e.g. en0, eth0).")

    sub = parser.add_subparsers(dest="command")

    p_health = sub.add_parser("health", help="Run a one-shot combined HomeKit/Thread network health check.")
    p_health.add_argument("--duration", type=float, default=8.0, help="mDNS discovery window in seconds (default: 8).")
    p_health.add_argument("--ping-limit", type=int, default=6, help="Max Thread devices to ping (default: 6).")
    p_health.add_argument("--log-minutes", type=int, default=10, help="macOS mDNSResponder log lookback (default: 10).")

    p_topo = sub.add_parser("topology", help="Scan live Thread Border Router roles, partitions, TREL, and SRPL.")
    p_topo.add_argument("--duration", type=float, default=8.0, help="Scan duration in seconds (default: 8).")
    p_topo.add_argument("--iface-ip", default=None, help="Explicit local IPv4 address for multicast binding.")

    sub.add_parser("routes", help="Inspect kernel IPv6 Thread ULA routes and NDP RA routers.")

    p_ping = sub.add_parser("ping", help="Gently ping discovered or specified Thread IPv6 devices.")
    p_ping.add_argument(
        "targets", nargs="*", help="Optional explicit IPv6 addresses to ping instead of auto-discovery."
    )
    p_ping.add_argument("--limit", type=int, default=8, help="Max discovered devices to ping (default: 8).")
    p_ping.add_argument("--timeout", type=float, default=2.0, help="Per-probe timeout in seconds (default: 2).")

    p_coap = sub.add_parser(
        "coap-ping",
        help="Send read-only RFC 7252 Layer-7 CoAP pings (UDP 5683) to detect wedged Thread accessories.",
    )
    p_coap.add_argument(
        "targets", nargs="*", help="Optional explicit IPv6/IPv4 addresses to CoAP-ping instead of auto-discovery."
    )
    p_coap.add_argument("--port", type=int, default=COAP_PORT, help="UDP port for explicit targets (default: 5683).")
    p_coap.add_argument("--limit", type=int, default=16, help="Max discovered devices to probe (default: 16).")
    p_coap.add_argument("--timeout", type=float, default=2.0, help="Per-attempt timeout in seconds (default: 2).")
    p_coap.add_argument("--retries", type=int, default=2, help="CoAP probe attempts per device (default: 2).")

    p_hubs = sub.add_parser("hubs", help="Test IPv4 vs IPv6 ULA vs IPv6 Link-Local reachability across hubs.")
    p_hubs.add_argument("--duration", type=float, default=5.0, help="Hub discovery window in seconds (default: 5).")

    p_logs = sub.add_parser("logs", help="Show macOS mDNSResponder Goodbye and TSR unified log timeline.")
    p_logs.add_argument("--minutes", type=int, default=10, help="Minutes of log history to inspect (default: 10).")

    p_inv = sub.add_parser("inventory", help="List discovered Bonjour / DNS-SD services and instances.")
    p_inv.add_argument("--duration", type=float, default=4.0, help="Browse duration in seconds (default: 4).")

    p_watch = sub.add_parser("watch", help="Stream live Border Router role changes, partitions, and Goodbyes.")
    p_watch.add_argument("--target", default=None, help="Optional hub name or IP substring filter.")
    p_watch.add_argument("--duration", type=float, default=30.0, help="Watch window in seconds (default: 30).")

    p_cap = sub.add_parser("capture", help="Record synchronized mDNS JSONL + macOS Home/mDNSResponder syslog.")
    p_cap.add_argument("--duration", type=float, default=30.0, help="Capture duration in seconds (default: 30).")
    p_cap.add_argument("--output-dir", default="captures", help="Directory to store capture folders.")

    p_pcap = sub.add_parser("analyze-pcap", help="Analyze a libpcap (.pcap) capture for HomeKit/Thread storms.")
    p_pcap.add_argument("path", help="Path to the .pcap file to analyze.")
    p_pcap.add_argument("--bucket-seconds", type=float, default=10.0, help="Timeline bucket width in seconds.")
    p_pcap.add_argument("--html", default=None, help="Optional path to also write a self-contained HTML report.")
    p_pcap.add_argument("--open", action="store_true", dest="open_browser", help="Open generated HTML in browser.")

    p_report = sub.add_parser(
        "report",
        help="Generate a self-contained HTML diagnostic report with inline SVG network block diagram.",
    )
    p_report.add_argument(
        "-o", "--output", default=None, help="Output HTML file path (default: reports/report_<ts>.html)."
    )
    p_report.add_argument("--duration", type=float, default=8.0, help="mDNS discovery window in seconds (default: 8).")
    p_report.add_argument("--ping-limit", type=int, default=12, help="Max Thread devices to ping (default: 12).")
    p_report.add_argument("--log-minutes", type=int, default=15, help="macOS mDNSResponder log lookback (default: 15).")
    p_report.add_argument(
        "--check-hubs",
        action="store_true",
        help="Also ping every Border Router over IPv4, IPv6 ULA, and IPv6 Link-Local.",
    )
    p_report.add_argument("--title", default=None, help="Optional custom HTML page title.")
    p_report.add_argument("--open", action="store_true", dest="open_browser", help="Open generated HTML in browser.")

    p_anon = sub.add_parser("anonymize-pcap", help="Slice and deeply anonymize a .pcap capture for safe sharing.")
    p_anon.add_argument("src", help="Input raw .pcap file path.")
    p_anon.add_argument("dst", help="Output anonymized .pcap file path.")
    p_anon.add_argument("--start-offset", type=float, default=0.0, help="Start offset in seconds from packet 0.")
    p_anon.add_argument("--duration", type=float, default=None, help="Optional slice duration in seconds.")
    p_anon.add_argument("--max-packets", type=int, default=None, help="Optional max output packet count.")

    sub.add_parser("interactive", help="Start the persistent interactive Python diagnostic menu.")

    return parser


def _emit(report: Any, formatted: str, *, as_json: bool) -> None:
    """Print either formatted human text or JSON output."""
    print(to_json(report) if as_json else formatted)


def _cmd_analyze_pcap(args: argparse.Namespace) -> int:
    src = Path(args.path)
    if not src.is_file():
        print(f"Error: PCAP file not found: {src}", file=sys.stderr)
        return 2
    analysis = analyze_pcap(src, bucket_seconds=args.bucket_seconds)
    if args.html:
        out_path = write_pcap_html(analysis, args.html)
        if not args.as_json:
            print(f"HTML report written to: {out_path}")
        if args.open_browser:
            webbrowser.open(out_path.resolve().as_uri())
    _emit(analysis, format_pcap_analysis(analysis), as_json=args.as_json)
    return 0


def _cmd_report(args: argparse.Namespace) -> int:
    health = run_health_check(
        duration=args.duration,
        ping_limit=args.ping_limit,
        log_minutes=args.log_minutes,
        interface=args.interface,
    )
    hub_reach = (
        check_hub_reachability(interface=health.interface.name, topology=health.topology) if args.check_hubs else None
    )
    if args.output:
        dst = Path(args.output)
    else:
        stamp = datetime.now(tz=UTC).strftime("%Y%m%dT%H%M%SZ")
        dst = Path("reports") / f"homekit_report_{stamp}.html"
    written = write_health_html(health, dst, hub_reachability=hub_reach, title=args.title)
    if args.open_browser:
        webbrowser.open(written.resolve().as_uri())
    if args.as_json:
        print(to_json({"report_path": str(written.resolve()), "verdict": health.verdict, "health": health.to_dict()}))
    else:
        print(format_health_report(health))
        print(f"\nHTML report written to: {written.resolve()}")
    return 0


def _cmd_anonymize_pcap(args: argparse.Namespace) -> int:
    src = Path(args.src)
    if not src.is_file():
        print(f"Error: Input PCAP file not found: {src}", file=sys.stderr)
        return 2
    stats = slice_and_anonymize_pcap(
        src,
        args.dst,
        start_offset=args.start_offset,
        duration=args.duration,
        max_packets=args.max_packets,
    )
    _emit(stats, format_anonymize_stats(stats, str(src), str(args.dst)), as_json=args.as_json)
    return 0


def _cmd_watch(args: argparse.Namespace) -> int:
    def _on_event(ev: WatchEvent) -> None:
        if not args.as_json:
            print(f"[+{ev.elapsed_seconds:6.2f}s] {ev.kind:7s} {ev.source:25s} {ev.detail}", flush=True)

    report = watch_hub(
        target=args.target,
        duration=args.duration,
        interface=args.interface,
        on_event=_on_event,
    )
    _emit(report, format_watch_report(report), as_json=args.as_json)
    return 0


def _run_interactive_loop(interface: str | None) -> int:
    """Pure-Python persistent interactive menu loop."""
    info = detect_default_interface(interface)
    cur_iface = interface or info.name
    duration = 8.0

    iface_args: list[str] = ["-i", cur_iface] if cur_iface else []
    menu_actions = {
        "1": ("Full Health Check", lambda: main([*iface_args, "health", "--duration", str(duration)])),
        "2": ("Live Thread Topology", lambda: main([*iface_args, "topology", "--duration", str(duration)])),
        "3": ("Thread Device Ping", lambda: main([*iface_args, "ping"])),
        "4": ("Hub IPv4 vs IPv6 Reachability", lambda: main([*iface_args, "hubs"])),
        "5": ("Kernel IPv6 Thread Routes", lambda: main([*iface_args, "routes"])),
        "6": ("macOS mDNSResponder Logs", lambda: main(["logs"])),
        "7": ("Bonjour / DNS-SD Inventory", lambda: main([*iface_args, "inventory"])),
        "8": ("Watch Hub Events", lambda: main([*iface_args, "watch", "--duration", "30"])),
    }

    while True:
        print("\n=== HomeKit & Thread Debugger (Interactive) ===")
        print(f"Interface: {cur_iface or 'auto'}  |  Scan duration: {duration:.0f}s")
        for key, (label, _) in menu_actions.items():
            print(f"  {key}) {label}")
        print("  9) Analyze a PCAP file")
        print("  q) Quit")
        try:
            choice = input("\nSelect option: ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        if choice in ("q", "quit", "exit"):
            return 0
        if choice == "9":
            try:
                pcap_path = input("Path to .pcap file: ").strip()
            except (EOFError, KeyboardInterrupt):
                print()
                continue
            if pcap_path:
                main(["analyze-pcap", pcap_path])
            continue
        entry = menu_actions.get(choice)
        if entry is None:
            print(f"Unknown option: {choice!r}")
            continue
        try:
            entry[1]()
        except KeyboardInterrupt:
            print("\nInterrupted; returning to menu.")


def _dispatch(args: argparse.Namespace) -> int:
    """Dispatch parsed CLI arguments to the selected subcommand."""
    cmd = args.command
    if cmd is None or cmd == "interactive":
        return _run_interactive_loop(args.interface)
    if cmd == "health":
        rep = run_health_check(
            duration=args.duration,
            ping_limit=args.ping_limit,
            log_minutes=args.log_minutes,
            interface=args.interface,
        )
        _emit(rep, format_health_report(rep), as_json=args.as_json)
        return 0
    if cmd == "topology":
        rep = scan_topology(duration=args.duration, interface=args.interface, iface_ip=args.iface_ip)
        _emit(rep, format_topology_report(rep), as_json=args.as_json)
        return 0
    if cmd == "routes":
        rep = inspect_ipv6_routes(interface=args.interface)
        _emit(rep, format_routes_report(rep), as_json=args.as_json)
        return 0
    if cmd == "ping":
        targets = [(t, t) for t in args.targets] if args.targets else None
        rep = ping_thread_devices(targets, limit=args.limit, timeout=args.timeout, interface=args.interface)
        _emit(rep, format_ping_report(rep), as_json=args.as_json)
        return 0
    if cmd == "coap-ping":
        endpoints = [(t, t, args.port) for t in args.targets] if args.targets else None
        rep = coap_ping_thread_devices(
            endpoints,
            limit=args.limit,
            timeout=args.timeout,
            retries=args.retries,
            interface=args.interface,
        )
        _emit(rep, format_coap_ping_report(rep), as_json=args.as_json)
        return 0
    if cmd == "hubs":
        rep = check_hub_reachability(duration=args.duration, interface=args.interface)
        _emit(rep, format_hub_reachability(rep), as_json=args.as_json)
        return 0
    if cmd == "logs":
        rep = check_mdns_logs(minutes=args.minutes)
        _emit(rep, format_mdns_logs(rep), as_json=args.as_json)
        return 0
    if cmd == "inventory":
        rep = inspect_bonjour_inventory(duration=args.duration, interface=args.interface)
        _emit(rep, format_bonjour_inventory(rep), as_json=args.as_json)
        return 0
    if cmd == "watch":
        return _cmd_watch(args)
    if cmd == "capture":
        rep = live_capture(duration=args.duration, output_dir=args.output_dir, interface=args.interface)
        _emit(rep, format_live_capture(rep), as_json=args.as_json)
        return 0
    if cmd == "analyze-pcap":
        return _cmd_analyze_pcap(args)
    if cmd == "report":
        return _cmd_report(args)
    if cmd == "anonymize-pcap":
        return _cmd_anonymize_pcap(args)
    return 1


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point returning an integer process exit code."""
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        return _dispatch(args)
    except KeyboardInterrupt:
        print("\nCancelled.", file=sys.stderr)
        return 130
