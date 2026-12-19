"""Live HomeKit/Thread mDNS topology scanner, route/log inspectors, and health diagnostics."""

from __future__ import annotations

import concurrent.futures
import ipaddress
import json
import os
import pty
import re
import select
import shutil
import socket
import subprocess
import sys
import time
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from homekit_thread_debugger.mdns import (
    DNSPacket,
    decode_meshcop_state,
    open_v4_socket,
    open_v6_socket,
    parse_dns,
    send_mdns_query,
)
from homekit_thread_debugger.pcap import COAP_PORT, HealthFinding, build_coap_ping, parse_coap_header

_PING_RTT_RE = re.compile(r"time[=<]\s*([0-9]+(?:\.[0-9]+)?)\s*ms", re.IGNORECASE)
_SYSLOG_MINUTE_RE = re.compile(r"(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}|\d{2}:\d{2}):\d{2}")
_DNSSD_ADD_RE = re.compile(r"\s+Add\s+\d+\s+\d+\s+(\S+)\s+(\S+)\s+(.+)$")


@dataclass(frozen=True)
class InterfaceInfo:
    """Detected active local network interface and addresses."""

    name: str | None
    ipv4: str | None
    ipv6_link_local: str | None


@dataclass(frozen=True)
class BorderRouterInfo:
    """Observed Thread Border Router / HomeKit hub live metadata."""

    name: str
    host: str | None
    ipv4: str | None
    ipv6_link_local: str | None
    ipv6_ula: str | None
    role: str
    state_bitmap: str | None
    bbr_active: bool
    bbr_primary: bool
    partition: str | None
    network_name: str | None
    thread_version: str | None
    vendor: str | None
    model: str | None
    has_trel: bool
    has_srpl: bool
    hap_advertised: int
    mdns_packets: int
    goodbyes: int


@dataclass(frozen=True)
class TopologyReport:
    """Live Thread Border Router and mDNS/HomeKit topology scan result."""

    interface: str | None
    interface_ip: str | None
    duration_seconds: float
    mdns_v4_packets: int
    mdns_v6_packets: int
    mdns_rate_per_sec: float
    total_goodbyes: int
    goodbye_rate_per_sec: float
    border_routers: list[BorderRouterInfo]
    partitions: list[str]
    omr_prefixes: list[str]
    hap_services_count: int
    hap_advertisers: list[tuple[str, int]]
    top_mdns_senders: list[tuple[str, int]]
    top_goodbye_senders: list[tuple[str, int]]
    trel_peers_count: int
    srpl_servers_count: int
    thread_device_addresses: list[tuple[str, str]]
    verdict: str
    findings: list[HealthFinding]
    thread_device_endpoints: list[tuple[str, str, int]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return asdict(self)


@dataclass(frozen=True)
class IPv6RouteEntry:
    """Single IPv6 routing table entry."""

    destination: str
    gateway: str
    flags: str
    interface: str
    is_thread_ula: bool


@dataclass(frozen=True)
class NdpRouterEntry:
    """Single IPv6 Neighbor Discovery default/RA router entry."""

    router: str
    interface: str
    flags: str
    expire_text: str


@dataclass(frozen=True)
class RoutesReport:
    """Kernel IPv6 Thread routes and NDP Router Advertisement summary."""

    platform: str
    interface: str | None
    thread_routes: list[IPv6RouteEntry]
    ndp_routers: list[NdpRouterEntry]
    omr_prefixes: list[str]
    findings: list[HealthFinding]

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return asdict(self)


@dataclass(frozen=True)
class PingResult:
    """Result of a single ICMP/ICMPv6 ping probe."""

    name: str
    target: str
    reachable: bool
    rtt_ms: float | None
    error: str | None = None


@dataclass(frozen=True)
class PingReport:
    """Aggregated ping results across discovered Thread devices."""

    total: int
    reachable: int
    loss_pct: float
    results: list[PingResult]

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return asdict(self)


@dataclass(frozen=True)
class CoapPingResult:
    """Result of a single RFC 7252 Layer-7 CoAP Empty CON ping probe."""

    name: str
    target: str
    port: int
    reachable: bool
    rtt_ms: float | None
    msg_type: int | None = None
    error: str | None = None


@dataclass(frozen=True)
class CoapPingReport:
    """Aggregated Layer-7 CoAP ping results across Thread HAP accessories."""

    total: int
    reachable: int
    loss_pct: float
    results: list[CoapPingResult]

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return asdict(self)


@dataclass(frozen=True)
class HubReachabilityResult:
    """IPv4 vs IPv6 ULA vs IPv6 Link-Local reachability for a single hub."""

    name: str
    ipv4: str | None
    ipv4_ok: bool | None
    ipv4_ms: float | None
    ipv6_ula: str | None
    ipv6_ula_ok: bool | None
    ipv6_ula_ms: float | None
    ipv6_ll: str | None
    ipv6_ll_ok: bool | None
    ipv6_ll_ms: float | None


@dataclass(frozen=True)
class HubReachabilityReport:
    """Cross-protocol hub reachability parity report."""

    interface: str | None
    results: list[HubReachabilityResult]
    findings: list[HealthFinding]

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return asdict(self)


@dataclass(frozen=True)
class LogMinuteBucket:
    """Per-minute counts of mDNSResponder Goodbye and TSR log lines."""

    minute: str
    goodbyes: int
    tsr_events: int


@dataclass(frozen=True)
class MdnsLogReport:
    """macOS mDNSResponder Goodbye and TSR unified log timeline."""

    available: bool
    minutes: int
    total_goodbyes: int
    total_tsr_events: int
    buckets: list[LogMinuteBucket]
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return asdict(self)


@dataclass(frozen=True)
class BonjourInventoryReport:
    """Discovered Bonjour service types, instances, and host address mappings."""

    services: dict[str, list[str]]
    hosts: dict[str, list[str]]
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return asdict(self)


@dataclass(frozen=True)
class WatchEvent:
    """Timestamped live event observed while watching hub restarts or partitions."""

    elapsed_seconds: float
    kind: str
    source: str
    detail: str


@dataclass(frozen=True)
class WatchReport:
    """Summary of a live hub/partition watch session."""

    target: str | None
    duration_seconds: float
    events: list[WatchEvent]
    total_goodbyes: int
    partitions_seen: list[str]
    roles_seen: dict[str, list[str]]

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return asdict(self)


@dataclass(frozen=True)
class LiveCaptureReport:
    """Output summary from a synchronized mDNS JSONL + syslog capture session."""

    output_dir: str
    mdns_jsonl_path: str
    syslog_path: str | None
    duration_seconds: float
    mdns_packets: int
    goodbyes: int
    syslog_lines: int

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return asdict(self)


@dataclass(frozen=True)
class HealthReport:
    """Comprehensive one-shot HomeKit/Thread network health assessment."""

    interface: InterfaceInfo
    topology: TopologyReport
    routes: RoutesReport
    mdns_logs: MdnsLogReport
    thread_pings: PingReport
    verdict: str
    findings: list[HealthFinding]
    coap_pings: CoapPingReport | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return asdict(self)


def _run_cmd(argv: list[str], *, timeout: float = 5.0) -> tuple[int, str, str]:
    """Execute a local diagnostic binary safely without a shell."""
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
        return proc.returncode, proc.stdout, proc.stderr
    except (OSError, subprocess.TimeoutExpired) as exc:
        return -1, "", str(exc)


def parse_macos_route_default(output: str) -> str | None:
    """Extract the default interface name from macOS `route -n get default` output."""
    for line in output.splitlines():
        stripped = line.strip()
        if stripped.startswith("interface:"):
            return stripped.split(":", 1)[1].strip() or None
    return None


def parse_linux_route_default(output: str) -> tuple[str | None, str | None]:
    """Extract `(interface, src_ipv4)` from Linux `ip route get 1.1.1.1` output."""
    iface_match = re.search(r"\bdev\s+(\S+)", output)
    src_match = re.search(r"\bsrc\s+(\d+\.\d+\.\d+\.\d+)", output)
    return (
        iface_match.group(1) if iface_match else None,
        src_match.group(1) if src_match else None,
    )


def parse_ifconfig_addresses(output: str) -> tuple[str | None, str | None]:
    """Extract primary IPv4 and link-local IPv6 from `ifconfig <iface>` output."""
    ipv4: str | None = None
    ipv6_ll: str | None = None
    for line in output.splitlines():
        stripped = line.strip()
        if stripped.startswith("inet ") and ipv4 is None:
            parts = stripped.split()
            if len(parts) >= 2 and not parts[1].startswith("127."):
                ipv4 = parts[1]
        elif stripped.startswith("inet6 fe80:") and ipv6_ll is None:
            parts = stripped.split()
            if len(parts) >= 2:
                ipv6_ll = parts[1].split("%", 1)[0]
    return ipv4, ipv6_ll


def detect_default_interface(preferred_iface: str | None = None) -> InterfaceInfo:
    """Auto-detect the active LAN interface name, IPv4 address, and link-local IPv6."""
    iface = preferred_iface
    ipv4: str | None = None
    ipv6_ll: str | None = None

    if sys.platform == "darwin":
        if iface is None:
            rc, out, _ = _run_cmd(["route", "-n", "get", "default"], timeout=3.0)
            if rc == 0:
                iface = parse_macos_route_default(out)
        if iface:
            rc, out, _ = _run_cmd(["ifconfig", iface], timeout=3.0)
            if rc == 0:
                ipv4, ipv6_ll = parse_ifconfig_addresses(out)
    else:
        rc, out, _ = _run_cmd(["ip", "route", "get", "1.1.1.1"], timeout=3.0)
        if rc == 0:
            det_iface, det_v4 = parse_linux_route_default(out)
            iface = iface or det_iface
            ipv4 = det_v4
        if iface:
            rc, out, _ = _run_cmd(["ip", "-6", "-o", "addr", "show", "dev", iface, "scope", "link"], timeout=3.0)
            if rc == 0:
                m = re.search(r"inet6\s+(fe80:[0-9a-f:]+)", out, re.IGNORECASE)
                if m:
                    ipv6_ll = m.group(1)

    if ipv4 is None:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                probe.connect(("192.0.2.1", 80))
                ipv4 = str(probe.getsockname()[0])
        except OSError:
            ipv4 = None

    return InterfaceInfo(name=iface, ipv4=ipv4, ipv6_link_local=ipv6_ll)


def _is_ula_prefix(dest: str) -> bool:
    """Return True if a route destination starts with an `fd00::/8` IPv6 ULA prefix."""
    clean = dest.split("%", 1)[0].split("/", 1)[0].lower()
    return clean.startswith("fd") and ":" in clean


def parse_netstat_inet6_routes(output: str) -> list[IPv6RouteEntry]:
    """Parse macOS/BSD `netstat -rn -f inet6` table output."""
    entries: list[IPv6RouteEntry] = []
    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        dest, gw, flags, netif = parts[0], parts[1], parts[2], parts[3]
        if (":" not in dest and dest != "default") or dest.lower() == "destination":
            continue
        entries.append(
            IPv6RouteEntry(
                destination=dest,
                gateway=gw,
                flags=flags,
                interface=netif,
                is_thread_ula=_is_ula_prefix(dest),
            )
        )
    return entries


def parse_linux_ip6_routes(output: str) -> list[IPv6RouteEntry]:
    """Parse Linux `ip -6 route show` output."""
    entries: list[IPv6RouteEntry] = []
    for line in output.splitlines():
        parts = line.split()
        if not parts:
            continue
        dest = parts[0]
        if ":" not in dest and dest != "default":
            continue
        gw = ""
        iface = ""
        for idx, word in enumerate(parts):
            if word == "via" and idx + 1 < len(parts):
                gw = parts[idx + 1]
            elif word == "dev" and idx + 1 < len(parts):
                iface = parts[idx + 1]
        entries.append(
            IPv6RouteEntry(
                destination=dest,
                gateway=gw or "link",
                flags="UG" if gw else "U",
                interface=iface,
                is_thread_ula=_is_ula_prefix(dest),
            )
        )
    return entries


def parse_ndp_routers(output: str) -> list[NdpRouterEntry]:
    """Parse macOS/BSD `ndp -rn` default/RA router output."""
    routers: list[NdpRouterEntry] = []
    current_router: str | None = None
    for line in output.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("fe80:") and " if=" in stripped:
            parts = stripped.split()
            current_router = parts[0]
            iface = ""
            flags = ""
            expire = ""
            for token in parts[1:]:
                if token.startswith("if="):
                    iface = token.split("=", 1)[1].rstrip(",")
                elif token.startswith("flags="):
                    flags = token.split("=", 1)[1].rstrip(",")
                elif token.startswith("expire="):
                    expire = token.split("=", 1)[1].rstrip(",")
            routers.append(NdpRouterEntry(router=current_router, interface=iface, flags=flags, expire_text=expire))
        elif current_router and "expire=" in stripped and routers:
            m = re.search(r"expire=([^,\s]+)", stripped)
            if m and not routers[-1].expire_text:
                prev = routers[-1]
                routers[-1] = NdpRouterEntry(
                    router=prev.router,
                    interface=prev.interface,
                    flags=prev.flags,
                    expire_text=m.group(1),
                )
    return routers


def inspect_ipv6_routes(interface: str | None = None) -> RoutesReport:
    """Inspect kernel IPv6 routes and NDP RA routers for Thread OMR prefixes."""
    info = detect_default_interface(interface)
    routes: list[IPv6RouteEntry] = []
    ndp_routers: list[NdpRouterEntry] = []

    if sys.platform == "darwin":
        rc, out, _ = _run_cmd(["netstat", "-rn", "-f", "inet6"], timeout=4.0)
        if rc == 0:
            routes = parse_netstat_inet6_routes(out)
        rc_ndp, out_ndp, _ = _run_cmd(["ndp", "-rn"], timeout=4.0)
        if rc_ndp == 0:
            ndp_routers = parse_ndp_routers(out_ndp)
    else:
        rc, out, _ = _run_cmd(["ip", "-6", "route", "show"], timeout=4.0)
        if rc == 0:
            routes = parse_linux_ip6_routes(out)

    thread_routes = [
        r for r in routes if r.is_thread_ula and (info.name is None or not r.interface or r.interface == info.name)
    ]
    routed_prefixes = sorted({r.destination for r in thread_routes if "G" in r.flags and "/64" in r.destination})
    all_ula_prefixes = sorted({r.destination for r in thread_routes if "/64" in r.destination})
    omr_prefixes = routed_prefixes if routed_prefixes else all_ula_prefixes

    findings: list[HealthFinding] = []
    if not thread_routes:
        findings.append(
            HealthFinding(
                severity="WARNING",
                code="NO_THREAD_ROUTES",
                title="No kernel IPv6 Thread ULA routes found",
                detail="No fd00::/8 Thread OMR routes were present in the local IPv6 routing table.",
                recommendation="Ensure at least one Thread Border Router is advertising IPv6 RAs on this VLAN.",
            )
        )
    elif len(routed_prefixes) > 1:
        findings.append(
            HealthFinding(
                severity="WARNING",
                code="MULTIPLE_KERNEL_OMR_ROUTES",
                title="Multiple routed Thread OMR /64 prefixes in kernel table",
                detail=f"Kernel has gateway routes for {len(routed_prefixes)} ULA prefixes: {', '.join(routed_prefixes)}.",
                recommendation="Check whether an old or unplugged Border Router left a stale RA route.",
            )
        )
    else:
        findings.append(
            HealthFinding(
                severity="OK",
                code="ROUTES_OK",
                title="Kernel IPv6 Thread routes look clean",
                detail=f"Found {len(thread_routes)} ULA route(s) and {len(ndp_routers)} NDP RA router(s).",
                recommendation="Routing table looks healthy.",
            )
        )

    return RoutesReport(
        platform=sys.platform,
        interface=info.name,
        thread_routes=thread_routes,
        ndp_routers=ndp_routers,
        omr_prefixes=omr_prefixes,
        findings=findings,
    )


def parse_ping_rtt_ms(output: str) -> float | None:
    """Extract the first round-trip time in milliseconds from `ping` / `ping6` output."""
    match = _PING_RTT_RE.search(output)
    return float(match.group(1)) if match else None


def ping_host(
    target: str,
    *,
    name: str | None = None,
    is_v6: bool | None = None,
    interface: str | None = None,
    timeout: float = 2.0,
) -> PingResult:
    """Send a single gentle ICMP/ICMPv6 ping probe using OS-safe flags."""
    label = name or target
    v6 = (":" in target) if is_v6 is None else is_v6
    dest = target
    if v6 and target.lower().startswith("fe80:") and "%" not in target and interface:
        dest = f"{target}%{interface}"

    if v6:
        if sys.platform == "darwin":
            # macOS ping6 does not support -X/-x; enforce timeout strictly via subprocess.
            argv = ["ping6", "-c", "1", dest]
        else:
            argv = ["ping", "-6", "-c", "1", "-W", str(max(1, int(timeout))), dest]
    elif sys.platform == "darwin":
        argv = ["ping", "-c", "1", "-W", str(int(timeout * 1000)), dest]
    else:
        argv = ["ping", "-c", "1", "-W", str(max(1, int(timeout))), dest]

    rc, out, err = _run_cmd(argv, timeout=timeout + 0.5)
    rtt = parse_ping_rtt_ms(out)
    if rc == 0:
        return PingResult(name=label, target=dest, reachable=True, rtt_ms=rtt)
    return PingResult(name=label, target=dest, reachable=False, rtt_ms=None, error=(err.strip() or "timeout"))


def parse_mdns_log_lines(lines: Iterable[str]) -> tuple[int, int, list[LogMinuteBucket]]:
    """Aggregate mDNSResponder log lines into per-minute Goodbye and TSR counts."""
    per_min: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    total_gb = 0
    total_tsr = 0
    for line in lines:
        low = line.lower()
        is_gb = "goodbye" in low
        is_tsr = "tsr" in low
        if not (is_gb or is_tsr):
            continue
        m = _SYSLOG_MINUTE_RE.search(line)
        minute = m.group(1) if m else "unknown"
        if is_gb:
            per_min[minute][0] += 1
            total_gb += 1
        if is_tsr:
            per_min[minute][1] += 1
            total_tsr += 1

    buckets = [LogMinuteBucket(minute=k, goodbyes=v[0], tsr_events=v[1]) for k, v in sorted(per_min.items())]
    return total_gb, total_tsr, buckets


def check_mdns_logs(minutes: int = 10) -> MdnsLogReport:
    """Query macOS unified logs for mDNSResponder Goodbye and TSR events."""
    if sys.platform != "darwin" or not Path("/usr/bin/log").exists():
        return MdnsLogReport(
            available=False,
            minutes=minutes,
            total_goodbyes=0,
            total_tsr_events=0,
            buckets=[],
            note="Unified mDNSResponder log inspection requires macOS (/usr/bin/log).",
        )

    predicate = 'process == "mDNSResponder" AND (eventMessage CONTAINS[c] "goodbye" OR eventMessage CONTAINS[c] "TSR")'
    rc, out, err = _run_cmd(
        ["/usr/bin/log", "show", "--last", f"{max(1, minutes)}m", "--predicate", predicate, "--style", "syslog"],
        timeout=15.0,
    )
    if rc != 0:
        return MdnsLogReport(
            available=False,
            minutes=minutes,
            total_goodbyes=0,
            total_tsr_events=0,
            buckets=[],
            note=f"Failed to query /usr/bin/log: {err.strip() or rc}",
        )

    total_gb, total_tsr, buckets = parse_mdns_log_lines(out.splitlines())
    return MdnsLogReport(
        available=True,
        minutes=minutes,
        total_goodbyes=total_gb,
        total_tsr_events=total_tsr,
        buckets=buckets,
    )


def _extract_ula_prefix(addr_str: str) -> str | None:
    """Return the `/64` prefix if `addr_str` is an `fd00::/8` ULA address."""
    try:
        addr = ipaddress.IPv6Address(addr_str)
    except ValueError:
        return None
    if addr.packed[0] != 0xFD:
        return None
    return str(ipaddress.IPv6Network(f"{addr_str}/64", strict=False))


@dataclass
class _LiveHubAccum:
    """Mutable Border Router accumulator during live mDNS scanning."""

    name: str
    host: str | None = None
    ipv4: str | None = None
    ipv6_ll: str | None = None
    ipv6_ula: str | None = None
    role: str = "Unknown"
    state_bitmap: str | None = None
    bbr_active: bool = False
    bbr_primary: bool = False
    partition: str | None = None
    network_name: str | None = None
    thread_version: str | None = None
    vendor: str | None = None
    model: str | None = None
    ips: set[str] = field(default_factory=set)


class _TopologyAccumulator:
    """State accumulator for live mDNS topology scanning."""

    def __init__(
        self,
        *,
        ignore_source_ips: set[str] | None = None,
        max_hap_queries: int = 16,
    ) -> None:
        self._ignore_source_ips: set[str] = {ip.lower() for ip in (ignore_source_ips or set())}
        self._max_hap_queries = max(0, max_hap_queries)
        self._hap_srv_queries = 0
        self._hap_aaaa_queries = 0
        self.mdns_v4 = 0
        self.mdns_v6 = 0
        self.total_goodbyes = 0
        self.mdns_senders: Counter[str] = Counter()
        self.goodbye_senders: Counter[str] = Counter()
        self.hap_advertisers: Counter[str] = Counter()
        self.hap_services: set[str] = set()
        self.hap_srv_targets: dict[str, str] = {}
        self.hap_srv_ports: dict[str, int] = {}
        self.trel_hosts: set[str] = set()
        self.trel_ips: set[str] = set()
        self.trel_instances: set[str] = set()
        self.srpl_hosts: set[str] = set()
        self.srpl_ips: set[str] = set()
        self.srpl_instances: set[str] = set()
        self.host_v4: dict[str, str] = {}
        self.host_v6_ll: dict[str, str] = {}
        self.host_v6_ula: dict[str, str] = {}
        self.hubs: dict[str, _LiveHubAccum] = {}
        self.pending_queries: list[tuple[str, str]] = []
        self._queried: set[tuple[str, str]] = set()

    def _queue_query(self, name: str, qtype: str) -> None:
        key = (name.lower(), qtype)
        if key not in self._queried:
            self._queried.add(key)
            self.pending_queries.append((name, qtype))

    def process_packet(self, src_ip: str, is_v6: bool, raw: bytes) -> None:
        """Process one received UDP mDNS datagram."""
        clean_src = src_ip.split("%", 1)[0]
        if clean_src.lower() in self._ignore_source_ips:
            return
        if is_v6:
            self.mdns_v6 += 1
        else:
            self.mdns_v4 += 1
        self.mdns_senders[clean_src] += 1

        dns = parse_dns(raw)
        if dns is None or not dns.is_response:
            return

        for rr in dns.all_records:
            if rr.rtype == 41:
                continue
            if rr.ttl == 0:
                self.total_goodbyes += 1
                self.goodbye_senders[clean_src] += 1
            self._process_record(clean_src, rr.name, rr.rtype, rr.value)

    def _process_record(self, src_ip: str, name: str, rtype: int, value: Any) -> None:
        """Update topology tables from a single mDNS response record."""
        low = name.lower()
        if rtype == 1 and isinstance(value, str):
            self.host_v4[low] = value
        elif rtype == 28 and isinstance(value, str):
            if value.lower().startswith("fe80:"):
                self.host_v6_ll[low] = value
            elif value.lower().startswith("fd"):
                self.host_v6_ula[low] = value
        elif rtype == 12 and isinstance(value, str):
            self._handle_ptr(low, value)
        elif rtype == 33 and isinstance(value, dict):
            self._handle_srv(src_ip, name, low, str(value.get("target", "")), int(value.get("port", COAP_PORT)))
        elif rtype == 16 and isinstance(value, dict):
            self._handle_txt(src_ip, name, low, value)

    def _handle_ptr(self, low_name: str, target: str) -> None:
        if low_name == "_meshcop._udp.local":
            hub_name = target.split("._meshcop._udp", 1)[0]
            self.hubs.setdefault(hub_name, _LiveHubAccum(hub_name))
            self._queue_query(target, "SRV")
            self._queue_query(target, "TXT")
        elif low_name == "_trel._udp.local":
            self.trel_instances.add(target)
            self._queue_query(target, "SRV")
        elif low_name == "_srpl-tls._tcp.local":
            self.srpl_instances.add(target)
            self._queue_query(target, "SRV")
        elif low_name == "_hap._udp.local":
            self.hap_services.add(target)
            if self._hap_srv_queries < self._max_hap_queries:
                self._hap_srv_queries += 1
                self._queue_query(target, "SRV")

    def _handle_srv(self, src_ip: str, name: str, low_name: str, target: str, port: int = COAP_PORT) -> None:
        target_low = target.lower()
        if "_meshcop._udp" in low_name:
            hub_name = name.split("._meshcop._udp", 1)[0]
            hub = self.hubs.setdefault(hub_name, _LiveHubAccum(hub_name))
            hub.host = target
            hub.ips.add(src_ip)
            self._queue_query(target, "A")
            self._queue_query(target, "AAAA")
        elif "_trel._udp" in low_name:
            self.trel_instances.add(name)
            self.trel_hosts.add(target_low)
            self.trel_ips.add(src_ip)
        elif "_srpl-tls._tcp" in low_name:
            self.srpl_instances.add(name)
            self.srpl_hosts.add(target_low)
            self.srpl_ips.add(src_ip)
        elif "_hap._udp" in low_name:
            self.hap_services.add(name)
            self.hap_advertisers[src_ip] += 1
            self.hap_srv_targets[name] = target_low
            self.hap_srv_ports[name] = port or COAP_PORT
            if target_low not in self.host_v6_ula and self._hap_aaaa_queries < self._max_hap_queries:
                self._hap_aaaa_queries += 1
                self._queue_query(target, "AAAA")

    def _handle_txt(self, src_ip: str, name: str, low_name: str, txt: dict[str, bytes]) -> None:
        if "_hap._udp" in low_name:
            self.hap_services.add(name)
            self.hap_advertisers[src_ip] += 1
            return
        if "_meshcop._udp" not in low_name:
            return
        hub_name = name.split("._meshcop._udp", 1)[0]
        hub = self.hubs.setdefault(hub_name, _LiveHubAccum(hub_name))
        hub.ips.add(src_ip)
        if ":" not in src_ip:
            hub.ipv4 = hub.ipv4 or src_ip
        elif src_ip.lower().startswith("fe80:"):
            hub.ipv6_ll = hub.ipv6_ll or src_ip
        if "sb" in txt:
            state = decode_meshcop_state(txt["sb"])
            hub.role = state.summary_role
            hub.state_bitmap = state.raw_hex
            hub.bbr_active = state.bbr_active
            hub.bbr_primary = state.bbr_primary
        if txt.get("pt"):
            hub.partition = txt["pt"].hex()
        if txt.get("nn"):
            hub.network_name = txt["nn"].decode("utf-8", errors="replace")
        if txt.get("tv"):
            hub.thread_version = txt["tv"].decode("utf-8", errors="replace")
        if txt.get("vn"):
            hub.vendor = txt["vn"].decode("utf-8", errors="replace")
        if txt.get("mn"):
            hub.model = txt["mn"].decode("utf-8", errors="replace")


def _build_topology_findings(
    *,
    mdns_v4: int,
    mdns_v6: int,
    mdns_rate: float,
    total_goodbyes: int,
    goodbye_rate: float,
    hubs: list[BorderRouterInfo],
    partitions: list[str],
) -> tuple[str, list[HealthFinding]]:
    """Evaluate automated health findings for a live topology scan."""
    findings: list[HealthFinding] = []
    if total_goodbyes >= 20 or goodbye_rate >= 2.0:
        findings.append(
            HealthFinding(
                severity="CRITICAL",
                code="GOODBYE_STORM",
                title="Live mDNS Goodbye storm in progress",
                detail=f"Observed {total_goodbyes} TTL=0 Goodbyes ({goodbye_rate:.1f}/s) during live scan.",
                recommendation=(
                    "Check top Goodbye senders for SRP/TSR conflicts; temporarily isolate to one wired hub."
                ),
            )
        )
    if mdns_rate >= 50.0:
        findings.append(
            HealthFinding(
                severity="CRITICAL",
                code="MDNS_FLOOD",
                title="High live mDNS multicast rate",
                detail=f"Live mDNS rate is {mdns_rate:.1f} pkts/s (IPv4={mdns_v4}, IPv6={mdns_v6}).",
                recommendation="Verify Wi-Fi Multicast-to-Unicast is OFF and inspect top mDNS senders.",
            )
        )
    if mdns_v4 >= 20 and mdns_v6 == 0:
        findings.append(
            HealthFinding(
                severity="WARNING",
                code="IPV6_MDNS_MISSING",
                title="Zero IPv6 mDNS packets received",
                detail=f"Received {mdns_v4} IPv4 mDNS packets but 0 IPv6 mDNS packets.",
                recommendation="Check local interface IPv6 link-local status and AP IPv6 multicast filtering.",
            )
        )
    if len(partitions) > 1:
        findings.append(
            HealthFinding(
                severity="CRITICAL",
                code="MULTIPLE_THREAD_PARTITIONS",
                title="Split Thread mesh partitions",
                detail=f"Border Routers report {len(partitions)} distinct partitions: {', '.join(partitions)}.",
                recommendation="Verify TREL UDP reachability and 802.15.4 radio health across Border Routers.",
            )
        )
    disabled_hubs = [h.name for h in hubs if h.role.startswith("Disabled") or (not h.has_trel and h.partition is None)]
    if disabled_hubs:
        findings.append(
            HealthFinding(
                severity="WARNING",
                code="DEAF_BORDER_ROUTER",
                title="Border Router(s) without active Thread/TREL participation",
                detail=f"Hubs missing active Thread/TREL role: {', '.join(disabled_hubs[:6])}.",
                recommendation="Check whether AirPlay/P2P wireless is disabled on Apple TV or restart the hub.",
            )
        )
    if hubs and not any(h.bbr_primary for h in hubs):
        findings.append(
            HealthFinding(
                severity="WARNING",
                code="NO_PRIMARY_BBR",
                title="No Primary Backbone Router (PriBBR) advertised",
                detail=f"Saw {len(hubs)} Border Router(s), none with Primary BBR flag set.",
                recommendation="Wait 60s for Thread Leader/BBR election or inspect hub connectivity.",
            )
        )

    if not findings:
        findings.append(
            HealthFinding(
                severity="OK",
                code="HEALTHY_TOPOLOGY",
                title="Live HomeKit/Thread topology looks healthy",
                detail=(
                    f"{len(hubs)} hub(s), {len(partitions)} partition(s), "
                    f"{mdns_rate:.1f} mDNS pkts/s, {total_goodbyes} Goodbyes."
                ),
                recommendation="No live storms or partition splits detected.",
            )
        )
        return "OK", findings

    severities = {f.severity for f in findings}
    return ("STORM" if "CRITICAL" in severities else "WARNING"), findings


def _finalize_topology(
    acc: _TopologyAccumulator,
    *,
    interface: str | None,
    iface_ip: str | None,
    duration: float,
) -> TopologyReport:
    """Build a finalized `TopologyReport` from accumulated mDNS state."""
    hub_infos: list[BorderRouterInfo] = []
    hub_ula_addrs: set[str] = set()
    partitions: set[str] = set()

    for hub in sorted(acc.hubs.values(), key=lambda h: h.name):
        host_low = hub.host.lower() if hub.host else ""
        ipv4 = hub.ipv4 or (acc.host_v4.get(host_low) if host_low else None)
        ipv6_ll = hub.ipv6_ll or (acc.host_v6_ll.get(host_low) if host_low else None)
        ipv6_ula = hub.ipv6_ula or (acc.host_v6_ula.get(host_low) if host_low else None)
        if ipv4:
            hub.ips.add(ipv4)
        if ipv6_ll:
            hub.ips.add(ipv6_ll)
        if ipv6_ula:
            hub.ips.add(ipv6_ula)
            hub_ula_addrs.add(ipv6_ula)
        if hub.partition:
            partitions.add(hub.partition)

        has_trel = (host_low in acc.trel_hosts) or bool(hub.ips & acc.trel_ips)
        has_srpl = (host_low in acc.srpl_hosts) or bool(hub.ips & acc.srpl_ips)
        hub_infos.append(
            BorderRouterInfo(
                name=hub.name,
                host=hub.host,
                ipv4=ipv4,
                ipv6_link_local=ipv6_ll,
                ipv6_ula=ipv6_ula,
                role=hub.role,
                state_bitmap=hub.state_bitmap,
                bbr_active=hub.bbr_active,
                bbr_primary=hub.bbr_primary,
                partition=hub.partition,
                network_name=hub.network_name,
                thread_version=hub.thread_version,
                vendor=hub.vendor,
                model=hub.model,
                has_trel=has_trel,
                has_srpl=has_srpl,
                hap_advertised=sum(acc.hap_advertisers[ip] for ip in hub.ips),
                mdns_packets=sum(acc.mdns_senders[ip] for ip in hub.ips),
                goodbyes=sum(acc.goodbye_senders[ip] for ip in hub.ips),
            )
        )

    thread_devices: list[tuple[str, str]] = []
    thread_endpoints: list[tuple[str, str, int]] = []
    omr_prefixes: set[str] = set()
    for svc_name, target_low in sorted(acc.hap_srv_targets.items()):
        ula = acc.host_v6_ula.get(target_low)
        if ula and ula not in hub_ula_addrs:
            short = svc_name.split("._hap._udp", 1)[0]
            port = acc.hap_srv_ports.get(svc_name, COAP_PORT)
            thread_devices.append((short, ula))
            thread_endpoints.append((short, ula, port))
            pfx = _extract_ula_prefix(ula)
            if pfx:
                omr_prefixes.add(pfx)
    if not omr_prefixes:
        for ula in acc.host_v6_ula.values():
            pfx = _extract_ula_prefix(ula)
            if pfx:
                omr_prefixes.add(pfx)

    eff_dur = max(0.5, duration)
    total_mdns = acc.mdns_v4 + acc.mdns_v6
    mdns_rate = round(total_mdns / eff_dur, 2)
    gb_rate = round(acc.total_goodbyes / eff_dur, 2)
    part_list = sorted(partitions)
    verdict, findings = _build_topology_findings(
        mdns_v4=acc.mdns_v4,
        mdns_v6=acc.mdns_v6,
        mdns_rate=mdns_rate,
        total_goodbyes=acc.total_goodbyes,
        goodbye_rate=gb_rate,
        hubs=hub_infos,
        partitions=part_list,
    )

    return TopologyReport(
        interface=interface,
        interface_ip=iface_ip,
        duration_seconds=round(duration, 2),
        mdns_v4_packets=acc.mdns_v4,
        mdns_v6_packets=acc.mdns_v6,
        mdns_rate_per_sec=mdns_rate,
        total_goodbyes=acc.total_goodbyes,
        goodbye_rate_per_sec=gb_rate,
        border_routers=hub_infos,
        partitions=part_list,
        omr_prefixes=sorted(omr_prefixes),
        hap_services_count=len(acc.hap_services),
        hap_advertisers=acc.hap_advertisers.most_common(10),
        top_mdns_senders=acc.mdns_senders.most_common(10),
        top_goodbye_senders=acc.goodbye_senders.most_common(10),
        trel_peers_count=len(acc.trel_instances),
        srpl_servers_count=len(acc.srpl_instances),
        thread_device_addresses=thread_devices,
        verdict=verdict,
        findings=findings,
        thread_device_endpoints=thread_endpoints,
    )


def _open_mdns_sockets(use_ip: str, use_iface: str | None) -> list[tuple[socket.socket, bool]]:
    """Open best-effort IPv4 and IPv6 mDNS multicast sockets."""
    sockets: list[tuple[socket.socket, bool]] = []
    try:
        sockets.append((open_v4_socket(use_ip), False))
    except OSError:
        pass
    try:
        sockets.append((open_v6_socket(use_iface), True))
    except OSError:
        pass
    return sockets


def _send_query_batch(sockets: list[tuple[socket.socket, bool]], queries: Iterable[tuple[str, str]]) -> None:
    """Best-effort send a batch of `(qname, qtype)` queries over open mDNS sockets."""
    for sock, is_v6 in sockets:
        for qname, qtype in queries:
            try:
                send_mdns_query(sock, qname, qtype, is_v6=is_v6)
            except OSError:
                continue


def scan_topology(
    *,
    duration: float = 8.0,
    interface: str | None = None,
    iface_ip: str | None = None,
) -> TopologyReport:
    """Actively query and passively listen on IPv4+IPv6 mDNS to map Thread Border Routers."""
    info = detect_default_interface(interface)
    use_iface = interface or info.name
    use_ip = iface_ip or info.ipv4 or "0.0.0.0"  # nosec B104

    local_ips = {ip for ip in (use_ip, info.ipv4, info.ipv6_link_local) if ip and ip != "0.0.0.0"}  # nosec B104
    acc = _TopologyAccumulator(ignore_source_ips=local_ips)
    sockets = _open_mdns_sockets(use_ip, use_iface)
    bootstrap_queries = [
        ("_meshcop._udp.local", "PTR"),
        ("_trel._udp.local", "PTR"),
        ("_srpl-tls._tcp.local", "PTR"),
        ("_hap._udp.local", "PTR"),
    ]

    start = time.monotonic()
    deadline = start + max(1.0, duration)
    second_blast_sent = False
    _send_query_batch(sockets, bootstrap_queries)

    try:
        while sockets:
            now = time.monotonic()
            remaining = deadline - now
            if remaining <= 0:
                break
            if not second_blast_sent and (now - start) >= min(2.5, duration / 2.0):
                _send_query_batch(sockets, bootstrap_queries)
                second_blast_sent = True

            if acc.pending_queries:
                batch = acc.pending_queries[:16]
                del acc.pending_queries[:16]
                _send_query_batch(sockets, batch)

            readable, _, _ = select.select([s for s, _ in sockets], [], [], min(0.2, remaining))
            for sock in readable:
                is_v6 = sock.family == socket.AF_INET6
                while True:
                    try:
                        data, addr = sock.recvfrom(65535)
                    except (BlockingIOError, OSError):
                        break
                    acc.process_packet(str(addr[0]), is_v6, data)
    finally:
        for sock, _ in sockets:
            sock.close()

    return _finalize_topology(acc, interface=use_iface, iface_ip=use_ip, duration=time.monotonic() - start)


def ping_thread_devices(
    addresses: list[tuple[str, str]] | None = None,
    *,
    limit: int = 8,
    timeout: float = 2.0,
    interface: str | None = None,
) -> PingReport:
    """Gently ping up to `limit` discovered Thread devices via ICMPv6."""
    targets = addresses
    if targets is None:
        topo = scan_topology(duration=5.0, interface=interface)
        targets = topo.thread_device_addresses

    chosen = targets[: max(0, limit)]
    results: list[PingResult] = []
    for idx, (dev_name, addr) in enumerate(chosen):
        results.append(ping_host(addr, name=dev_name, is_v6=True, interface=interface, timeout=timeout))
        if idx + 1 < len(chosen):
            time.sleep(0.15)

    total = len(results)
    reachable = sum(1 for r in results if r.reachable)
    loss_pct = round(((total - reachable) / total * 100.0), 1) if total else 0.0
    return PingReport(total=total, reachable=reachable, loss_pct=loss_pct, results=results)


def check_hub_reachability(
    *,
    duration: float = 5.0,
    interface: str | None = None,
    topology: TopologyReport | None = None,
) -> HubReachabilityReport:
    """Compare IPv4 vs IPv6 ULA vs IPv6 Link-Local ping reachability across all discovered hubs."""
    topo = topology if topology is not None else scan_topology(duration=duration, interface=interface)
    use_iface = topo.interface
    results: list[HubReachabilityResult] = []
    ipv6_asymmetric: list[str] = []

    for hub in topo.border_routers:
        v4_res = ping_host(hub.ipv4, is_v6=False, timeout=1.5) if hub.ipv4 else None
        ula_res = ping_host(hub.ipv6_ula, is_v6=True, interface=use_iface, timeout=1.5) if hub.ipv6_ula else None
        ll_res = (
            ping_host(hub.ipv6_link_local, is_v6=True, interface=use_iface, timeout=1.5)
            if hub.ipv6_link_local
            else None
        )
        if v4_res and v4_res.reachable and ((ula_res and not ula_res.reachable) or (ll_res and not ll_res.reachable)):
            ipv6_asymmetric.append(hub.name)
        results.append(
            HubReachabilityResult(
                name=hub.name,
                ipv4=hub.ipv4,
                ipv4_ok=v4_res.reachable if v4_res else None,
                ipv4_ms=v4_res.rtt_ms if v4_res else None,
                ipv6_ula=hub.ipv6_ula,
                ipv6_ula_ok=ula_res.reachable if ula_res else None,
                ipv6_ula_ms=ula_res.rtt_ms if ula_res else None,
                ipv6_ll=hub.ipv6_link_local,
                ipv6_ll_ok=ll_res.reachable if ll_res else None,
                ipv6_ll_ms=ll_res.rtt_ms if ll_res else None,
            )
        )

    findings: list[HealthFinding] = []
    if ipv6_asymmetric:
        findings.append(
            HealthFinding(
                severity="WARNING",
                code="HUB_IPV6_DROP",
                title="Hubs reachable over IPv4 but failing IPv6 ping",
                detail=f"IPv4-only hubs: {', '.join(ipv6_asymmetric)}.",
                recommendation=(
                    "Check AP Multicast-to-Unicast / IGMP/MLD snooping or Wi-Fi sleep ND drops on those hubs."
                ),
            )
        )
    elif results:
        findings.append(
            HealthFinding(
                severity="OK",
                code="HUB_PARITY_OK",
                title="IPv4 and IPv6 hub reachability match",
                detail=f"Verified {len(results)} discovered Border Router(s).",
                recommendation="Hub IPv4/IPv6 reachability looks healthy.",
            )
        )
    else:
        findings.append(
            HealthFinding(
                severity="WARNING",
                code="NO_HUBS_FOUND",
                title="No Border Routers discovered",
                detail="No `_meshcop._udp.local` hubs responded during discovery.",
                recommendation="Check active network interface and VLAN mDNS reachability.",
            )
        )

    return HubReachabilityReport(interface=use_iface, results=results, findings=findings)


def _run_dnssd_pty(args: list[str], duration: float) -> str:
    """Run macOS `dns-sd` attached to a PTY so stdout flushes immediately instead of block-buffering."""
    master_fd, slave_fd = pty.openpty()
    chunks: list[bytes] = []
    proc = subprocess.Popen(
        ["dns-sd", *args],
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        close_fds=True,
    )
    os.close(slave_fd)
    deadline = time.monotonic() + max(0.5, duration)
    try:
        while time.monotonic() < deadline:
            ready, _, _ = select.select([master_fd], [], [], 0.2)
            if ready:
                try:
                    chunk = os.read(master_fd, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                chunks.append(chunk)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            proc.kill()
        os.close(master_fd)
    return b"".join(chunks).decode("utf-8", errors="replace")


def inspect_bonjour_inventory(*, duration: float = 4.0, interface: str | None = None) -> BonjourInventoryReport:
    """Enumerate local Bonjour service types and instances via PTY `dns-sd` or pure-Python mDNS."""
    services: dict[str, set[str]] = defaultdict(set)
    hosts: dict[str, set[str]] = defaultdict(set)

    if sys.platform == "darwin" and shutil.which("dns-sd"):
        out = _run_dnssd_pty(["-B", "_services._dns-sd._udp", "local."], duration=min(2.5, duration))
        svc_types: set[str] = set()
        for line in out.splitlines():
            m = _DNSSD_ADD_RE.search(line)
            if m:
                reg_type = m.group(2).rstrip(".")
                inst = m.group(3).strip()
                if reg_type in ("_udp.local", "_tcp.local"):
                    svc_types.add(f"{inst}.{reg_type.split('.')[0]}")
        for svc in sorted(svc_types)[:12]:
            sub_out = _run_dnssd_pty(["-B", svc, "local."], duration=0.8)
            for line in sub_out.splitlines():
                m = _DNSSD_ADD_RE.search(line)
                if m:
                    services[svc].add(m.group(3).strip())
        return BonjourInventoryReport(
            services={k: sorted(v) for k, v in sorted(services.items())},
            hosts={k: sorted(v) for k, v in sorted(hosts.items())},
            note="Collected via macOS PTY dns-sd browse.",
        )

    # Pure-Python fallback (Linux or when dns-sd is unavailable)
    topo = scan_topology(duration=duration, interface=interface)
    for hub in topo.border_routers:
        services["_meshcop._udp"].add(hub.name)
        if hub.host:
            for ip in (hub.ipv4, hub.ipv6_ula, hub.ipv6_link_local):
                if ip:
                    hosts[hub.host].add(ip)
    for dev_name, addr in topo.thread_device_addresses:
        services["_hap._udp"].add(dev_name)
        hosts[dev_name].add(addr)
    return BonjourInventoryReport(
        services={k: sorted(v) for k, v in sorted(services.items())},
        hosts={k: sorted(v) for k, v in sorted(hosts.items())},
        note="Collected via pure-Python mDNS fallback.",
    )


def _process_watch_packet(
    *,
    dns: DNSPacket,
    src: str,
    elapsed: float,
    target_low: str | None,
    last_role: dict[str, str],
    roles_seen: dict[str, set[str]],
    partitions: set[str],
    emit: Callable[[float, str, str, str], None],
) -> int:
    """Inspect a single live mDNS response during `watch_hub` and return Goodbye count."""
    gb_count = 0
    for rr in dns.all_records:
        if rr.rtype == 41:
            continue
        if rr.ttl == 0:
            gb_count += 1
        if "_meshcop._udp" in rr.name.lower() and rr.rtype == 16 and isinstance(rr.value, dict):
            hub = rr.name.split("._meshcop._udp", 1)[0]
            if target_low and target_low not in hub.lower() and target_low not in src.lower():
                continue
            role = decode_meshcop_state(rr.value["sb"]).summary_role if "sb" in rr.value else "Unknown"
            pt = rr.value["pt"].hex() if rr.value.get("pt") else None
            if pt:
                partitions.add(pt)
            roles_seen[hub].add(role)
            if last_role.get(hub) != role:
                last_role[hub] = role
                emit(elapsed, "ROLE", src, f"{hub} -> {role} (pt={pt or '?'})")
    if gb_count > 0 and (not target_low or target_low in src.lower()):
        emit(elapsed, "GOODBYE", src, f"{gb_count} TTL=0 record(s)")
    return gb_count


def watch_hub(
    *,
    target: str | None = None,
    duration: float = 30.0,
    interface: str | None = None,
    on_event: Callable[[WatchEvent], None] | None = None,
) -> WatchReport:
    """Watch live mDNS for Border Router role changes, partition splits, and Goodbye bursts."""
    info = detect_default_interface(interface)
    use_iface = interface or info.name
    use_ip = info.ipv4 or "0.0.0.0"  # nosec B104
    sockets = _open_mdns_sockets(use_ip, use_iface)

    events: list[WatchEvent] = []
    roles_seen: dict[str, set[str]] = defaultdict(set)
    last_role: dict[str, str] = {}
    partitions: set[str] = set()
    total_gb = 0
    target_low = target.lower() if target else None
    watch_queries = [
        ("_meshcop._udp.local", "PTR"),
        ("_srpl-tls._tcp.local", "PTR"),
        ("_trel._udp.local", "PTR"),
    ]

    def _emit(elapsed: float, kind: str, source: str, detail: str) -> None:
        ev = WatchEvent(elapsed_seconds=round(elapsed, 2), kind=kind, source=source, detail=detail)
        events.append(ev)
        if on_event is not None:
            on_event(ev)

    start = time.monotonic()
    next_query = start
    deadline = start + max(1.0, duration)

    try:
        while sockets:
            now = time.monotonic()
            remaining = deadline - now
            if remaining <= 0:
                break
            if now >= next_query:
                _send_query_batch(sockets, watch_queries)
                next_query = now + 5.0

            readable, _, _ = select.select([s for s, _ in sockets], [], [], min(0.25, remaining))
            for sock in readable:
                while True:
                    try:
                        data, addr = sock.recvfrom(65535)
                    except (BlockingIOError, OSError):
                        break
                    dns = parse_dns(data)
                    if dns is None or not dns.is_response:
                        continue
                    total_gb += _process_watch_packet(
                        dns=dns,
                        src=str(addr[0]).split("%", 1)[0],
                        elapsed=time.monotonic() - start,
                        target_low=target_low,
                        last_role=last_role,
                        roles_seen=roles_seen,
                        partitions=partitions,
                        emit=_emit,
                    )
    finally:
        for sock, _ in sockets:
            sock.close()

    return WatchReport(
        target=target,
        duration_seconds=round(time.monotonic() - start, 2),
        events=events,
        total_goodbyes=total_gb,
        partitions_seen=sorted(partitions),
        roles_seen={k: sorted(v) for k, v in sorted(roles_seen.items())},
    )


def _summarize_dns_event(ts: float, src: str, is_v6: bool, dns: DNSPacket) -> dict[str, Any]:
    """Serialize a compact mDNS packet summary for JSONL live capture logs."""
    goodbyes = [rr.name for rr in dns.all_records if rr.rtype != 41 and rr.ttl == 0]
    return {
        "ts": round(ts, 4),
        "src": src,
        "ip_version": 6 if is_v6 else 4,
        "qr": dns.qr,
        "questions": [q.name for q in dns.questions[:8]],
        "records": len(dns.all_records),
        "goodbyes": len(goodbyes),
        "goodbye_sample": goodbyes[:5],
        "tsr": dns.tsr_values,
    }


def live_capture(
    *,
    duration: float = 30.0,
    output_dir: str | Path = "captures",
    interface: str | None = None,
) -> LiveCaptureReport:
    """Capture synchronized IPv4/IPv6 mDNS JSONL alongside macOS Home/mDNSResponder syslog."""
    info = detect_default_interface(interface)
    use_iface = interface or info.name
    use_ip = info.ipv4 or "0.0.0.0"  # nosec B104

    stamp = datetime.now(tz=UTC).strftime("%Y%m%dT%H%M%SZ")
    session_dir = Path(output_dir) / f"capture_{stamp}"
    session_dir.mkdir(parents=True, exist_ok=True)
    jsonl_path = session_dir / "mdns_events.jsonl"
    syslog_path: Path | None = None
    log_proc: subprocess.Popen[str] | None = None
    log_fp = None

    if sys.platform == "darwin" and Path("/usr/bin/log").exists():
        syslog_path = session_dir / "macos_syslog.log"
        log_fp = syslog_path.open("w", encoding="utf-8")
        predicate = 'process == "mDNSResponder" OR process == "homed" OR process == "Home"'
        log_proc = subprocess.Popen(
            ["/usr/bin/log", "stream", "--predicate", predicate, "--style", "syslog"],
            stdout=log_fp,
            stderr=subprocess.DEVNULL,
            text=True,
        )

    sockets: list[socket.socket] = []
    try:
        sockets.append(open_v4_socket(use_ip))
    except OSError:
        pass
    try:
        sockets.append(open_v6_socket(use_iface))
    except OSError:
        pass

    start = time.monotonic()
    deadline = start + max(1.0, duration)
    mdns_packets = 0
    total_gb = 0

    try:
        with jsonl_path.open("w", encoding="utf-8") as jfp:
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not sockets:
                    break
                readable, _, _ = select.select(sockets, [], [], min(0.25, remaining))
                for sock in readable:
                    is_v6 = sock.family == socket.AF_INET6
                    while True:
                        try:
                            data, addr = sock.recvfrom(65535)
                        except (BlockingIOError, OSError):
                            break
                        mdns_packets += 1
                        dns = parse_dns(data)
                        if dns is not None:
                            rec = _summarize_dns_event(time.time(), str(addr[0]).split("%", 1)[0], is_v6, dns)
                            total_gb += int(rec["goodbyes"])
                            jfp.write(json.dumps(rec) + "\n")
    finally:
        for sock in sockets:
            sock.close()
        if log_proc is not None:
            log_proc.terminate()
            try:
                log_proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                log_proc.kill()
        if log_fp is not None:
            log_fp.close()

    syslog_lines = 0
    if syslog_path is not None and syslog_path.exists():
        syslog_lines = sum(1 for _ in syslog_path.open(encoding="utf-8", errors="replace"))

    return LiveCaptureReport(
        output_dir=str(session_dir),
        mdns_jsonl_path=str(jsonl_path),
        syslog_path=str(syslog_path) if syslog_path is not None else None,
        duration_seconds=round(time.monotonic() - start, 2),
        mdns_packets=mdns_packets,
        goodbyes=total_gb,
        syslog_lines=syslog_lines,
    )


def coap_ping_host(
    target: str,
    port: int = COAP_PORT,
    *,
    name: str | None = None,
    timeout: float = 2.0,
    retries: int = 2,
    msg_id: int = 0x4201,
) -> CoapPingResult:
    """Send a read-only RFC 7252 CoAP Empty Confirmable ping and wait for a matching RST/ACK."""
    label = name or target
    is_v6 = ":" in target
    family = socket.AF_INET6 if is_v6 else socket.AF_INET
    pkt = build_coap_ping(msg_id)
    sock = socket.socket(family, socket.SOCK_DGRAM)
    sock.settimeout(max(0.2, timeout))
    try:
        for _ in range(max(1, retries)):
            t0 = time.monotonic()
            sock.sendto(pkt, (target, port))
            try:
                resp, _ = sock.recvfrom(256)
            except TimeoutError:
                continue
            rtt_ms = round((time.monotonic() - t0) * 1000.0, 2)
            hdr = parse_coap_header(resp)
            if hdr is not None and hdr.msg_id == (msg_id & 0xFFFF):
                return CoapPingResult(
                    name=label,
                    target=target,
                    port=port,
                    reachable=True,
                    rtt_ms=rtt_ms,
                    msg_type=hdr.msg_type,
                )
        return CoapPingResult(
            name=label,
            target=target,
            port=port,
            reachable=False,
            rtt_ms=None,
            error="coap-timeout",
        )
    except OSError as exc:
        return CoapPingResult(
            name=label,
            target=target,
            port=port,
            reachable=False,
            rtt_ms=None,
            error=str(exc),
        )
    finally:
        sock.close()


def coap_ping_thread_devices(
    endpoints: list[tuple[str, str, int]] | None = None,
    *,
    limit: int = 16,
    timeout: float = 2.0,
    retries: int = 2,
    max_workers: int = 6,
    interface: str | None = None,
) -> CoapPingReport:
    """Run read-only RFC 7252 Layer-7 CoAP pings across discovered Thread HAP accessories."""
    targets = endpoints
    if targets is None:
        topo = scan_topology(duration=6.0, interface=interface)
        targets = topo.thread_device_endpoints or [
            (name, addr, COAP_PORT) for name, addr in topo.thread_device_addresses
        ]

    chosen = targets[: max(0, limit)]
    if not chosen:
        return CoapPingReport(total=0, reachable=0, loss_pct=0.0, results=[])

    def _probe(item: tuple[int, tuple[str, str, int]]) -> CoapPingResult:
        idx, (dev_name, addr, port) = item
        return coap_ping_host(
            addr,
            port=port,
            name=dev_name,
            timeout=timeout,
            retries=retries,
            msg_id=(0x4200 + idx) & 0xFFFF,
        )

    workers = max(1, min(max_workers, len(chosen)))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(_probe, enumerate(chosen)))

    total = len(results)
    reachable = sum(1 for r in results if r.reachable)
    loss_pct = round(((total - reachable) / total * 100.0), 1) if total else 0.0
    return CoapPingReport(total=total, reachable=reachable, loss_pct=loss_pct, results=results)


def run_health_check(
    *,
    duration: float = 8.0,
    ping_limit: int = 6,
    log_minutes: int = 10,
    interface: str | None = None,
) -> HealthReport:
    """Run a comprehensive one-shot HomeKit/Thread network health assessment."""
    info = detect_default_interface(interface)
    topo = scan_topology(duration=duration, interface=info.name, iface_ip=info.ipv4)
    routes = inspect_ipv6_routes(interface=info.name)
    logs = check_mdns_logs(minutes=log_minutes)
    pings = ping_thread_devices(
        topo.thread_device_addresses,
        limit=ping_limit,
        interface=info.name,
    )
    coap_endpoints = topo.thread_device_endpoints or [
        (name, addr, COAP_PORT) for name, addr in topo.thread_device_addresses
    ]
    coap_pings = coap_ping_thread_devices(coap_endpoints, limit=ping_limit, interface=info.name)

    combined: list[HealthFinding] = [f for f in [*topo.findings, *routes.findings] if f.severity != "OK"]
    if logs.available and logs.total_goodbyes >= 50:
        combined.append(
            HealthFinding(
                severity="CRITICAL",
                code="SYSLOG_GOODBYE_STORM",
                title="Recent mDNSResponder Goodbye storm in macOS logs",
                detail=(
                    f"Saw {logs.total_goodbyes} Goodbye and {logs.total_tsr_events} TSR log lines "
                    f"over the last {logs.minutes} minute(s)."
                ),
                recommendation="Inspect recent hub reboots or SRP table conflicts across Border Routers.",
            )
        )
    if pings.total >= 2 and pings.loss_pct >= 25.0:
        combined.append(
            HealthFinding(
                severity="CRITICAL" if pings.loss_pct >= 50.0 else "WARNING",
                code="THREAD_PING_FAILURE",
                title="Thread device ICMPv6 ping loss",
                detail=f"{pings.reachable}/{pings.total} Thread devices responded ({pings.loss_pct:.1f}% loss).",
                recommendation="Verify active Thread Border Router routes and 802.15.4 radio health.",
            )
        )
    icmp_ok_targets = {r.target for r in pings.results if r.reachable}
    coap_failed = [r for r in coap_pings.results if not r.reachable]
    wedged = [r.name for r in coap_failed if r.target in icmp_ok_targets]
    if wedged:
        combined.append(
            HealthFinding(
                severity="WARNING",
                code="COAP_WEDGED_ACCESSORY",
                title="Thread accessory answers ICMPv6 but fails Layer-7 CoAP Ping",
                detail=f"ICMPv6 OK / CoAP timeout on: {', '.join(wedged[:6])}.",
                recommendation=(
                    "Power-cycle only the affected accessory for 5 seconds to reset its wedged HAP-over-CoAP task "
                    "(or verify it is still plugged in)."
                ),
            )
        )
    elif coap_pings.total >= 2 and coap_pings.loss_pct >= 25.0:
        combined.append(
            HealthFinding(
                severity="CRITICAL" if coap_pings.loss_pct >= 50.0 else "WARNING",
                code="COAP_PING_FAILURE",
                title="Thread device Layer-7 CoAP Ping loss",
                detail=f"{coap_pings.reachable}/{coap_pings.total} accessories answered CoAP Ping ({coap_pings.loss_pct:.1f}% loss).",
                recommendation="Inspect failed accessories for unplugged power, stale SRP entries, or wedged HAP firmware.",
            )
        )

    if not combined:
        combined.append(
            HealthFinding(
                severity="OK",
                code="NETWORK_HEALTHY",
                title="HomeKit and Thread network look healthy",
                detail=(
                    f"{len(topo.border_routers)} Border Router(s), {len(topo.partitions)} partition(s), "
                    f"{topo.mdns_rate_per_sec:.1f} mDNS pkts/s, "
                    f"{pings.reachable}/{pings.total} ICMPv6 & {coap_pings.reachable}/{coap_pings.total} CoAP pings OK."
                ),
                recommendation="No issues detected.",
            )
        )
        verdict = "OK"
    else:
        severities = {f.severity for f in combined}
        verdict = "STORM" if "CRITICAL" in severities else "WARNING"

    return HealthReport(
        interface=info,
        topology=topo,
        routes=routes,
        mdns_logs=logs,
        thread_pings=pings,
        verdict=verdict,
        findings=combined,
        coap_pings=coap_pings,
    )
