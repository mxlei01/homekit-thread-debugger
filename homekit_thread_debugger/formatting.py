"""Human-readable terminal table formatters and JSON serializer for diagnostic reports."""

from __future__ import annotations

import json
import os
import sys
from dataclasses import asdict, is_dataclass
from typing import Any

from homekit_thread_debugger.anonymizer import AnonymizeStats
from homekit_thread_debugger.network import (
    BonjourInventoryReport,
    CoapPingReport,
    HealthReport,
    HubReachabilityReport,
    LiveCaptureReport,
    MdnsLogReport,
    PingReport,
    RoutesReport,
    TopologyReport,
    WatchReport,
)
from homekit_thread_debugger.pcap import HealthFinding, PcapAnalysis


def _use_color() -> bool:
    """Return True when ANSI colors should be emitted to stdout."""
    return sys.stdout.isatty() and "NO_COLOR" not in os.environ


def _badge(level: str) -> str:
    """Render a status/severity badge with optional ANSI highlighting."""
    text = f"[{level}]"
    if not _use_color():
        return text
    colors = {
        "OK": "\033[1;32m",
        "WARNING": "\033[1;33m",
        "CRITICAL": "\033[1;31m",
        "STORM": "\033[1;31m",
    }
    prefix = colors.get(level, "\033[1;36m")
    return f"{prefix}{text}\033[0m"


def _format_findings(findings: list[HealthFinding]) -> list[str]:
    """Render a list of `HealthFinding` entries as indented bullet lines."""
    lines: list[str] = ["Findings:"]
    for item in findings:
        lines.append(f"  {_badge(item.severity)} {item.title} ({item.code})")
        lines.append(f"      Detail: {item.detail}")
        lines.append(f"      Action: {item.recommendation}")
    return lines


def _format_table(headers: list[str], rows: list[list[str]]) -> list[str]:
    """Format an aligned plain-text table."""
    widths = [len(h) for h in headers]
    for row in rows:
        for idx, cell in enumerate(row):
            widths[idx] = max(widths[idx], len(cell))
    sep = "  ".join("-" * w for w in widths)
    out = ["  ".join(h.ljust(widths[i]) for i, h in enumerate(headers)), sep]
    for row in rows:
        out.append("  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row)))
    return out


def to_json(report: Any) -> str:
    """Serialize any dataclass report or dictionary to pretty-printed JSON."""
    payload = asdict(report) if is_dataclass(report) and not isinstance(report, type) else report
    return json.dumps(payload, indent=2, sort_keys=False)


def format_pcap_analysis(analysis: PcapAnalysis) -> str:
    """Format a `PcapAnalysis` report for terminal display."""
    lines = [
        f"=== PCAP Storm Analysis: {analysis.path} ===",
        (
            f"Verdict: {_badge(analysis.verdict)}  |  Packets: {analysis.total_packets}  |  "
            f"Duration: {analysis.duration_seconds:.2f}s"
        ),
        (
            f"mDNS: {analysis.mdns_v4_packets} IPv4 + {analysis.mdns_v6_packets} IPv6 "
            f"({analysis.mdns_rate_per_sec:.1f} pkts/s; queries={analysis.mdns_queries}, resp={analysis.mdns_responses})"
        ),
        (
            f"Goodbyes (TTL=0): {analysis.total_goodbyes} ({analysis.goodbye_rate_per_sec:.2f}/s)  |  "
            f"TSR values: {analysis.tsr_values_seen}  |  HAP s# changes: {analysis.hap_state_changes}"
        ),
        f"Thread Partitions ({len(analysis.thread_partitions)}): {', '.join(analysis.thread_partitions) or 'none'}",
        f"Thread OMR Prefixes ({len(analysis.omr_prefixes)}): {', '.join(analysis.omr_prefixes) or 'none'}",
        f"ICMPv6: {analysis.icmpv6_counts or {}}  |  CoAP: {analysis.coap_packets}  |  TCP RST: {analysis.tcp_rst_count}",
    ]
    if analysis.echo_stats.requests > 0:
        es = analysis.echo_stats
        rtt_text = (
            f"min={es.min_ms}ms med={es.median_ms}ms max={es.max_ms}ms"
            if es.median_ms is not None
            else "no paired replies"
        )
        lines.append(f"ICMPv6 Echo: {es.paired}/{es.requests} paired ({es.loss_pct:.1f}% loss, {rtt_text})")

    if analysis.border_routers:
        lines.append("")
        lines.append(f"Thread Border Routers ({len(analysis.border_routers)}):")
        rows = [
            [
                h.name,
                h.ipv4 or "-",
                ",".join(h.roles) or "-",
                ",".join(h.partitions) or "-",
                str(h.mdns_packets),
                str(h.goodbyes),
            ]
            for h in analysis.border_routers
        ]
        lines.extend(_format_table(["Hub", "IPv4", "Role(s)", "Partition(s)", "mDNS", "Goodbyes"], rows))

    if analysis.top_goodbye_senders:
        lines.append("")
        lines.append("Top Goodbye Senders:")
        for ip, count in analysis.top_goodbye_senders[:5]:
            lines.append(f"  {ip}: {count}")

    if analysis.buckets:
        lines.append("")
        lines.append(f"Timeline ({analysis.bucket_seconds:.1f}s buckets, showing up to 15):")
        rows = [
            [
                f"{b.start_offset:.1f}-{b.end_offset:.1f}s",
                str(b.total_packets),
                str(b.mdns_v4),
                str(b.mdns_v6),
                str(b.goodbyes),
                str(b.icmpv6_ra),
                f"{b.icmpv6_echo_req}/{b.icmpv6_echo_rep}",
            ]
            for b in analysis.buckets[:15]
        ]
        lines.extend(_format_table(["Window", "Pkts", "mDNS4", "mDNS6", "Goodbyes", "RA", "Echo"], rows))

    lines.append("")
    lines.extend(_format_findings(analysis.findings))
    return "\n".join(lines)


def format_anonymize_stats(stats: AnonymizeStats, src: str, dst: str) -> str:
    """Format PCAP anonymization summary statistics."""
    return "\n".join(
        [
            "=== PCAP Anonymization Complete ===",
            f"Input:  {src} ({stats.input_packets} packets scanned)",
            f"Output: {dst} ({stats.output_packets} packets written, {stats.dropped_packets} dropped)",
            (
                f"Rewritten identifiers: {stats.unique_macs} MACs, {stats.unique_ipv4s} IPv4s, "
                f"{stats.unique_ipv6s} IPv6s ({stats.unique_ipv6_prefixes} /64 prefixes), {stats.unique_names} DNS labels"
            ),
        ]
    )


def format_topology_report(report: TopologyReport) -> str:
    """Format a live `TopologyReport` for terminal display."""
    lines = [
        "=== Live HomeKit / Thread Topology ===",
        (
            f"Verdict: {_badge(report.verdict)}  |  Interface: {report.interface or 'auto'} ({report.interface_ip or '?'})"
            f"  |  Window: {report.duration_seconds:.1f}s"
        ),
        (
            f"mDNS: {report.mdns_v4_packets} IPv4 + {report.mdns_v6_packets} IPv6 "
            f"({report.mdns_rate_per_sec:.1f} pkts/s)  |  Goodbyes: {report.total_goodbyes} ({report.goodbye_rate_per_sec:.2f}/s)"
        ),
        (
            f"Partitions ({len(report.partitions)}): {', '.join(report.partitions) or 'none'}  |  "
            f"OMR Prefixes: {', '.join(report.omr_prefixes) or 'none'}"
        ),
        (
            f"Services: {len(report.border_routers)} Border Router(s), {report.trel_peers_count} TREL peer(s), "
            f"{report.srpl_servers_count} SRPL server(s), {report.hap_services_count} HAP service(s)"
        ),
    ]
    if report.border_routers:
        lines.append("")
        rows = [
            [
                h.name,
                h.ipv4 or "-",
                h.role,
                h.partition or "-",
                "Y" if h.has_trel else "N",
                "Y" if h.has_srpl else "N",
                str(h.hap_advertised),
                str(h.goodbyes),
            ]
            for h in report.border_routers
        ]
        lines.extend(_format_table(["Hub", "IPv4", "Role", "Partition", "TREL", "SRPL", "HAP", "Goodbyes"], rows))
    lines.append("")
    lines.extend(_format_findings(report.findings))
    return "\n".join(lines)


def format_routes_report(report: RoutesReport) -> str:
    """Format a kernel IPv6 `RoutesReport` for terminal display."""
    lines = [
        f"=== Kernel IPv6 Thread Routes ({report.platform}, iface={report.interface or 'all'}) ===",
        f"OMR Prefixes ({len(report.omr_prefixes)}): {', '.join(report.omr_prefixes) or 'none'}",
    ]
    if report.thread_routes:
        lines.append("")
        rows = [[r.destination, r.gateway, r.flags, r.interface] for r in report.thread_routes]
        lines.extend(_format_table(["Destination", "Gateway", "Flags", "Interface"], rows))
    if report.ndp_routers:
        lines.append("")
        lines.append(f"NDP RA Routers ({len(report.ndp_routers)}):")
        rows = [[r.router, r.interface, r.flags or "-", r.expire_text or "-"] for r in report.ndp_routers]
        lines.extend(_format_table(["Router", "Interface", "Flags", "Expire"], rows))
    lines.append("")
    lines.extend(_format_findings(report.findings))
    return "\n".join(lines)


def format_ping_report(report: PingReport) -> str:
    """Format a Thread device `PingReport`."""
    lines = [
        "=== Thread Device Ping Test ===",
        f"Summary: {report.reachable}/{report.total} reachable ({report.loss_pct:.1f}% loss)",
    ]
    if report.results:
        lines.append("")
        rows = [
            [
                r.name,
                r.target,
                "OK" if r.reachable else "FAIL",
                f"{r.rtt_ms:.2f} ms" if r.rtt_ms is not None else (r.error or "-"),
            ]
            for r in report.results
        ]
        lines.extend(_format_table(["Device", "Target", "Status", "RTT / Error"], rows))
    return "\n".join(lines)


def format_coap_ping_report(report: CoapPingReport) -> str:
    """Format a Layer-7 RFC 7252 CoAP Ping `CoapPingReport`."""
    lines = [
        "=== Thread Device Layer-7 CoAP Ping Test (RFC 7252) ===",
        f"Summary: {report.reachable}/{report.total} CoAP responsive ({report.loss_pct:.1f}% loss)",
    ]
    if report.results:
        lines.append("")
        rows = [
            [
                r.name,
                f"[{r.target}]:{r.port}" if ":" in r.target else f"{r.target}:{r.port}",
                "COAP-OK" if r.reachable else "COAP-FAIL",
                f"{r.rtt_ms:.2f} ms" if r.rtt_ms is not None else (r.error or "-"),
            ]
            for r in report.results
        ]
        lines.extend(_format_table(["Device", "Endpoint", "CoAP Status", "RTT / Error"], rows))
    return "\n".join(lines)


def format_hub_reachability(report: HubReachabilityReport) -> str:
    """Format a `HubReachabilityReport` comparing IPv4 vs IPv6 ULA vs IPv6 Link-Local."""

    def _cell(ok: bool | None, ms: float | None) -> str:
        if ok is None:
            return "-"
        if not ok:
            return "FAIL"
        return f"OK ({ms:.1f}ms)" if ms is not None else "OK"

    lines = [f"=== Hub IPv4 vs IPv6 Reachability (iface={report.interface or 'auto'}) ==="]
    if report.results:
        rows = [
            [
                r.name,
                r.ipv4 or "-",
                _cell(r.ipv4_ok, r.ipv4_ms),
                _cell(r.ipv6_ula_ok, r.ipv6_ula_ms),
                _cell(r.ipv6_ll_ok, r.ipv6_ll_ms),
            ]
            for r in report.results
        ]
        lines.extend(_format_table(["Hub", "IPv4", "IPv4 Ping", "IPv6 ULA", "IPv6 Link-Local"], rows))
    lines.append("")
    lines.extend(_format_findings(report.findings))
    return "\n".join(lines)


def format_mdns_logs(report: MdnsLogReport) -> str:
    """Format a macOS `MdnsLogReport` Goodbye/TSR timeline."""
    lines = [f"=== mDNSResponder Unified Log Timeline (last {report.minutes}m) ==="]
    if not report.available:
        lines.append(report.note or "Log timeline unavailable on this platform.")
        return "\n".join(lines)
    lines.append(f"Totals: {report.total_goodbyes} Goodbye lines, {report.total_tsr_events} TSR lines")
    if report.buckets:
        lines.append("")
        rows = [[b.minute, str(b.goodbyes), str(b.tsr_events)] for b in report.buckets[-20:]]
        lines.extend(_format_table(["Minute", "Goodbyes", "TSR"], rows))
    return "\n".join(lines)


def format_bonjour_inventory(report: BonjourInventoryReport) -> str:
    """Format a `BonjourInventoryReport`."""
    lines = ["=== Bonjour / DNS-SD Inventory ==="]
    if report.note:
        lines.append(report.note)
    lines.append(f"Service types discovered: {len(report.services)}")
    for svc, instances in report.services.items():
        lines.append(f"  {svc} ({len(instances)}):")
        for inst in instances[:20]:
            lines.append(f"    - {inst}")
        if len(instances) > 20:
            lines.append(f"    ... (+{len(instances) - 20} more)")
    return "\n".join(lines)


def format_watch_report(report: WatchReport) -> str:
    """Format a `WatchReport` summary."""
    lines = [
        f"=== Hub Watch Summary (target={report.target or 'all'}, duration={report.duration_seconds:.1f}s) ===",
        (
            f"Events: {len(report.events)}  |  Goodbyes: {report.total_goodbyes}  |  "
            f"Partitions: {', '.join(report.partitions_seen) or 'none'}"
        ),
    ]
    if report.roles_seen:
        lines.append("Observed Hub Roles:")
        for hub, roles in report.roles_seen.items():
            lines.append(f"  {hub}: {', '.join(roles)}")
    return "\n".join(lines)


def format_live_capture(report: LiveCaptureReport) -> str:
    """Format a `LiveCaptureReport` summary."""
    lines = [
        "=== Synchronized Live Capture Complete ===",
        f"Output directory: {report.output_dir}",
        f"mDNS JSONL:       {report.mdns_jsonl_path} ({report.mdns_packets} packets, {report.goodbyes} Goodbyes)",
    ]
    if report.syslog_path:
        lines.append(f"macOS syslog:     {report.syslog_path} ({report.syslog_lines} lines)")
    return "\n".join(lines)


def format_health_report(report: HealthReport) -> str:
    """Format a comprehensive one-shot `HealthReport`."""
    lines = [
        "==================================================",
        f"HomeKit / Thread Network Health: {_badge(report.verdict)}",
        "==================================================",
        (
            f"Interface: {report.interface.name or 'auto'} "
            f"(IPv4={report.interface.ipv4 or '-'}, LL={report.interface.ipv6_link_local or '-'})"
        ),
        (
            f"Border Routers: {len(report.topology.border_routers)}  |  "
            f"Partitions: {', '.join(report.topology.partitions) or 'none'}  |  "
            f"mDNS Rate: {report.topology.mdns_rate_per_sec:.1f} pkts/s  |  "
            f"Live Goodbyes: {report.topology.total_goodbyes}"
        ),
        (
            f"Kernel OMR Routes: {', '.join(report.routes.omr_prefixes) or 'none'}  |  "
            f"NDP Routers: {len(report.routes.ndp_routers)}"
        ),
        (
            f"Thread Pings: {report.thread_pings.reachable}/{report.thread_pings.total} OK "
            f"({report.thread_pings.loss_pct:.1f}% loss)"
        ),
    ]
    if report.coap_pings is not None:
        lines.append(
            f"CoAP Layer-7 Pings: {report.coap_pings.reachable}/{report.coap_pings.total} OK "
            f"({report.coap_pings.loss_pct:.1f}% loss)"
        )
    if report.mdns_logs.available:
        lines.append(
            f"macOS mDNSResponder Logs ({report.mdns_logs.minutes}m): "
            f"{report.mdns_logs.total_goodbyes} Goodbyes, {report.mdns_logs.total_tsr_events} TSR events"
        )
    lines.append("")
    lines.extend(_format_findings(report.findings))
    return "\n".join(lines)
