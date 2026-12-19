"""Pure-Python libpcap reader/writer, L2/L3/L4 decoders, and HomeKit/Thread storm analyzer."""

from __future__ import annotations

import ipaddress
import socket
import statistics
import struct
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, BinaryIO

from homekit_thread_debugger.mdns import MDNS_PORT, DNSPacket, decode_meshcop_state, parse_dns

LINKTYPE_NULL = 0
LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101

ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_IPV6 = 0x86DD
ETHERTYPE_VLAN = 0x8100
ETHERTYPE_QINQ = 0x88A8

IP_PROTO_TCP = 6
IP_PROTO_UDP = 17
IP_PROTO_ICMPV6 = 58
COAP_PORT = 5683

ICMPV6_NAMES: dict[int, str] = {
    1: "DestUnreach",
    2: "PacketTooBig",
    3: "TimeExceeded",
    128: "EchoReq",
    129: "EchoRep",
    133: "RS",
    134: "RA",
    135: "NS",
    136: "NA",
    143: "MLDv2",
}

_PCAP_MAGICS: dict[bytes, tuple[str, bool]] = {
    b"\xd4\xc3\xb2\xa1": ("<", False),
    b"\xa1\xb2\xc3\xd4": (">", False),
    b"\x4d\x3c\xb2\xa1": ("<", True),
    b"\xa1\xb2\x3c\x4d": (">", True),
}


@dataclass(frozen=True)
class PcapHeader:
    """Global header of a libpcap capture file."""

    endian: str
    nano: bool
    version_major: int
    version_minor: int
    snaplen: int
    linktype: int


@dataclass(frozen=True)
class PcapPacket:
    """Single packet record from a libpcap file."""

    timestamp: float
    data: bytes
    orig_len: int


@dataclass(frozen=True)
class EthernetFrame:
    """Decoded Ethernet frame header and payload."""

    dst_mac: str
    src_mac: str
    ethertype: int
    vlan_id: int | None
    payload_offset: int
    payload: bytes


@dataclass(frozen=True)
class IPPacket:
    """Decoded IPv4 or IPv6 packet header and transport payload."""

    version: int
    src: str
    dst: str
    proto: int
    ttl: int
    header_len: int
    payload_offset: int
    payload: bytes


@dataclass(frozen=True)
class RAOptionPrefix:
    """ICMPv6 Router Advertisement Prefix Information Option (type 3)."""

    prefix: str
    prefix_len: int
    on_link: bool
    autonomous: bool
    valid_lifetime: int
    preferred_lifetime: int


@dataclass(frozen=True)
class RAOptionRoute:
    """ICMPv6 Router Advertisement Route Information Option (type 24)."""

    prefix: str
    prefix_len: int
    preference: int
    lifetime: int


@dataclass(frozen=True)
class ICMPv6RA:
    """Decoded ICMPv6 Router Advertisement (type 134)."""

    hop_limit: int
    flags: int
    router_lifetime: int
    prefixes: list[RAOptionPrefix] = field(default_factory=list)
    routes: list[RAOptionRoute] = field(default_factory=list)
    source_ll_mac: str | None = None


@dataclass(frozen=True)
class CoAPHeader:
    """Decoded 4-byte CoAP (RFC 7252) message header."""

    version: int
    msg_type: int
    token_len: int
    code_class: int
    code_detail: int
    msg_id: int


@dataclass(frozen=True)
class TimeBucket:
    """Per-interval packet and protocol statistics."""

    start_offset: float
    end_offset: float
    total_packets: int
    mdns_v4: int
    mdns_v6: int
    mdns_responses: int
    mdns_queries: int
    goodbyes: int
    icmpv6_ra: int
    icmpv6_ns: int
    icmpv6_echo_req: int
    icmpv6_echo_rep: int
    tcp_rst: int


@dataclass(frozen=True)
class HubSummary:
    """Observed Thread Border Router / HomeKit hub summary from a capture."""

    name: str
    ipv4: str | None
    ipv6_link_local: str | None
    roles: list[str]
    partitions: list[str]
    network_names: list[str]
    goodbyes: int
    mdns_packets: int


@dataclass(frozen=True)
class EchoStats:
    """ICMPv6 Echo Request/Reply pairing and RTT statistics."""

    requests: int
    replies: int
    paired: int
    loss_pct: float
    min_ms: float | None
    median_ms: float | None
    max_ms: float | None


@dataclass(frozen=True)
class HealthFinding:
    """Actionable diagnostic finding derived from capture or live analysis."""

    severity: str
    code: str
    title: str
    detail: str
    recommendation: str


@dataclass(frozen=True)
class PcapAnalysis:
    """Complete HomeKit/Thread storm and health analysis of a PCAP file."""

    path: str
    total_packets: int
    duration_seconds: float
    start_timestamp: float
    end_timestamp: float
    bucket_seconds: float
    buckets: list[TimeBucket]
    mdns_v4_packets: int
    mdns_v6_packets: int
    mdns_queries: int
    mdns_responses: int
    mdns_rate_per_sec: float
    total_goodbyes: int
    goodbye_rate_per_sec: float
    top_mdns_senders: list[tuple[str, int]]
    top_goodbye_senders: list[tuple[str, int]]
    top_goodbye_records: list[tuple[str, int]]
    top_hap_advertisers: list[tuple[str, int]]
    hap_state_changes: int
    tsr_values_seen: int
    tsr_senders: dict[str, int]
    border_routers: list[HubSummary]
    thread_partitions: list[str]
    omr_prefixes: list[str]
    ra_routers: dict[str, list[str]]
    icmpv6_counts: dict[str, int]
    coap_packets: int
    tcp_rst_count: int
    echo_stats: EchoStats
    verdict: str
    findings: list[HealthFinding]

    def to_dict(self) -> dict[str, Any]:
        """Convert this analysis dataclass hierarchy to a JSON-serializable dict."""
        return asdict(self)


def format_mac(raw: bytes) -> str:
    """Format 6 raw MAC address bytes as lowercase colon-separated hex."""
    return ":".join(f"{b:02x}" for b in raw[:6])


def parse_mac(mac: str) -> bytes:
    """Parse a colon-separated MAC address string into 6 raw bytes."""
    parts = mac.split(":")
    if len(parts) != 6:
        raise ValueError(f"Invalid MAC address: {mac!r}")
    return bytes(int(p, 16) for p in parts)


def internet_checksum(data: bytes) -> int:
    """Compute the RFC 1071 16-bit one's complement Internet checksum."""
    if len(data) % 2 == 1:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ipv4_header_checksum(header: bytes) -> int:
    """Compute the IPv4 header checksum with bytes 10..12 zeroed."""
    zeroed = header[:10] + b"\x00\x00" + header[12:]
    return internet_checksum(zeroed)


def ipv4_udp_checksum(src_ip: bytes, dst_ip: bytes, udp_segment: bytes) -> int:
    """Compute the IPv4 UDP checksum over the IPv4 pseudo-header and UDP segment."""
    if len(udp_segment) < 8:
        return 0
    zeroed = udp_segment[:6] + b"\x00\x00" + udp_segment[8:]
    pseudo = src_ip + dst_ip + struct.pack("!BBH", 0, IP_PROTO_UDP, len(zeroed))
    csum = internet_checksum(pseudo + zeroed)
    return 0xFFFF if csum == 0 else csum


def ipv4_tcp_checksum(src_ip: bytes, dst_ip: bytes, tcp_segment: bytes) -> int:
    """Compute the IPv4 TCP checksum over the IPv4 pseudo-header and TCP segment."""
    if len(tcp_segment) < 20:
        return 0
    zeroed = tcp_segment[:16] + b"\x00\x00" + tcp_segment[18:]
    pseudo = src_ip + dst_ip + struct.pack("!BBH", 0, IP_PROTO_TCP, len(zeroed))
    return internet_checksum(pseudo + zeroed)


def ipv6_l4_checksum(src_ip: bytes, dst_ip: bytes, next_header: int, payload: bytes) -> int:
    """Compute the IPv6 UDP, TCP, or ICMPv6 checksum over the IPv6 pseudo-header."""
    if next_header == IP_PROTO_UDP and len(payload) >= 8:
        zeroed = payload[:6] + b"\x00\x00" + payload[8:]
    elif next_header == IP_PROTO_TCP and len(payload) >= 20:
        zeroed = payload[:16] + b"\x00\x00" + payload[18:]
    elif next_header == IP_PROTO_ICMPV6 and len(payload) >= 4:
        zeroed = payload[:2] + b"\x00\x00" + payload[4:]
    else:
        zeroed = payload
    pseudo = src_ip + dst_ip + struct.pack("!I3xB", len(zeroed), next_header)
    csum = internet_checksum(pseudo + zeroed)
    if next_header == IP_PROTO_UDP and csum == 0:
        return 0xFFFF
    return csum


def read_pcap_header(fp: BinaryIO) -> PcapHeader:
    """Read and validate the 24-byte libpcap global header from a binary stream.

    Args:
        fp: Readable binary stream positioned at byte 0 of a libpcap file.

    Returns:
        Parsed `PcapHeader`.

    Raises:
        ValueError: If the stream is truncated or has an unsupported magic number.
    """
    raw = fp.read(24)
    if len(raw) < 24:
        raise ValueError("File is too short to contain a 24-byte libpcap global header")
    magic_info = _PCAP_MAGICS.get(raw[:4])
    if magic_info is None:
        raise ValueError(f"Unsupported PCAP magic header: {raw[:4].hex()}")
    endian, nano = magic_info
    ver_major, ver_minor, _thiszone, _sigfigs, snaplen, linktype = struct.unpack(f"{endian}HHiiii", raw[4:24])
    return PcapHeader(
        endian=endian,
        nano=nano,
        version_major=ver_major,
        version_minor=ver_minor,
        snaplen=snaplen,
        linktype=linktype,
    )


def iter_pcap(path: str | Path) -> Iterator[PcapPacket]:
    """Stream packets from a libpcap file (microsecond or nanosecond precision).

    Truncated trailing records are stopped cleanly rather than raising.

    Args:
        path: Path to the `.pcap` file.

    Yields:
        `PcapPacket` instances in file order.
    """
    with Path(path).open("rb") as fp:
        header = read_pcap_header(fp)
        rec_fmt = f"{header.endian}IIII"
        divisor = 1e9 if header.nano else 1e6
        while True:
            rec_hdr = fp.read(16)
            if len(rec_hdr) < 16:
                break
            ts_sec, ts_sub, incl_len, orig_len = struct.unpack(rec_fmt, rec_hdr)
            data = fp.read(incl_len)
            if len(data) < incl_len:
                break
            yield PcapPacket(timestamp=ts_sec + ts_sub / divisor, data=data, orig_len=orig_len)


def write_pcap(
    path: str | Path,
    packets: Iterable[PcapPacket],
    *,
    snaplen: int = 262144,
    linktype: int = LINKTYPE_ETHERNET,
) -> int:
    """Write packets to a standard little-endian microsecond libpcap file.

    Args:
        path: Destination `.pcap` file path.
        packets: Iterable of `PcapPacket` objects.
        snaplen: Maximum snapshot length written into the global header.
        linktype: Link-layer header type (defaults to `LINKTYPE_ETHERNET`).

    Returns:
        Number of packets written.
    """
    dst = Path(path)
    dst.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with dst.open("wb") as fp:
        fp.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, snaplen, linktype))
        for pkt in packets:
            ts_sec = int(pkt.timestamp)
            ts_usec = max(0, min(999999, round((pkt.timestamp - ts_sec) * 1e6)))
            incl_len = len(pkt.data)
            orig_len = max(pkt.orig_len, incl_len)
            fp.write(struct.pack("<IIII", ts_sec, ts_usec, incl_len, orig_len))
            fp.write(pkt.data)
            count += 1
    return count


def parse_ethernet(data: bytes) -> EthernetFrame | None:
    """Parse an Ethernet II frame, unwrapping 802.1Q / 802.1ad VLAN tags."""
    if len(data) < 14:
        return None
    dst_mac = format_mac(data[0:6])
    src_mac = format_mac(data[6:12])
    ethertype = struct.unpack("!H", data[12:14])[0]
    offset = 14
    vlan_id: int | None = None
    while ethertype in (ETHERTYPE_VLAN, ETHERTYPE_QINQ):
        if offset + 4 > len(data):
            return None
        tci, ethertype = struct.unpack("!HH", data[offset : offset + 4])
        vlan_id = tci & 0x0FFF
        offset += 4
    return EthernetFrame(
        dst_mac=dst_mac,
        src_mac=src_mac,
        ethertype=ethertype,
        vlan_id=vlan_id,
        payload_offset=offset,
        payload=data[offset:],
    )


def _walk_ipv6_ext_headers(payload: bytes, next_header: int, start_offset: int) -> tuple[int, int]:
    """Skip IPv6 extension headers (Hop-by-Hop, Routing, Fragment, DestOpts)."""
    off = start_offset
    total = len(payload)
    while next_header in (0, 43, 44, 60):
        if next_header == 44:
            if off + 8 > total:
                break
            next_header = payload[off]
            off += 8
        else:
            if off + 2 > total:
                break
            next_header = payload[off]
            ext_len = (payload[off + 1] + 1) * 8
            if off + ext_len > total:
                break
            off += ext_len
    return next_header, off


def parse_ip(eth: EthernetFrame) -> IPPacket | None:
    """Decode an IPv4 or IPv6 packet from an `EthernetFrame`."""
    buf = eth.payload
    if eth.ethertype == ETHERTYPE_IPV4:
        if len(buf) < 20:
            return None
        ver = buf[0] >> 4
        ihl = (buf[0] & 0x0F) * 4
        if ver != 4 or ihl < 20 or len(buf) < ihl:
            return None
        total_len = struct.unpack("!H", buf[2:4])[0]
        end = min(len(buf), total_len) if total_len >= ihl else len(buf)
        ttl = buf[8]
        proto = buf[9]
        src = socket.inet_ntop(socket.AF_INET, buf[12:16])
        dst = socket.inet_ntop(socket.AF_INET, buf[16:20])
        return IPPacket(
            version=4,
            src=src,
            dst=dst,
            proto=proto,
            ttl=ttl,
            header_len=ihl,
            payload_offset=eth.payload_offset + ihl,
            payload=buf[ihl:end],
        )

    if eth.ethertype == ETHERTYPE_IPV6:
        if len(buf) < 40 or (buf[0] >> 4) != 6:
            return None
        plen = struct.unpack("!H", buf[4:6])[0]
        nh = buf[6]
        hop_limit = buf[7]
        src = socket.inet_ntop(socket.AF_INET6, buf[8:24])
        dst = socket.inet_ntop(socket.AF_INET6, buf[24:40])
        end = min(len(buf), 40 + plen) if plen > 0 else len(buf)
        ip_body = buf[:end]
        final_proto, rel_off = _walk_ipv6_ext_headers(ip_body, nh, 40)
        return IPPacket(
            version=6,
            src=src,
            dst=dst,
            proto=final_proto,
            ttl=hop_limit,
            header_len=rel_off,
            payload_offset=eth.payload_offset + rel_off,
            payload=ip_body[rel_off:],
        )

    return None


def parse_icmpv6_ra(payload: bytes) -> ICMPv6RA | None:
    """Decode an ICMPv6 Router Advertisement (type 134) and its PIO/RIO/SLL options."""
    if len(payload) < 16 or payload[0] != 134:
        return None
    hop_limit = payload[4]
    flags = payload[5]
    router_lifetime = struct.unpack("!H", payload[6:8])[0]
    prefixes: list[RAOptionPrefix] = []
    routes: list[RAOptionRoute] = []
    source_ll_mac: str | None = None

    off = 16
    total = len(payload)
    while off + 2 <= total:
        opt_type = payload[off]
        opt_len = payload[off + 1] * 8
        if opt_len <= 0 or off + opt_len > total:
            break
        opt = payload[off : off + opt_len]
        if opt_type == 1 and opt_len >= 8:
            source_ll_mac = format_mac(opt[2:8])
        elif opt_type == 3 and opt_len >= 32:
            plen = opt[2]
            pflags = opt[3]
            valid_lt, pref_lt = struct.unpack("!II", opt[4:12])
            pfx = socket.inet_ntop(socket.AF_INET6, opt[16:32])
            prefixes.append(
                RAOptionPrefix(
                    prefix=pfx,
                    prefix_len=plen,
                    on_link=bool(pflags & 0x80),
                    autonomous=bool(pflags & 0x40),
                    valid_lifetime=valid_lt,
                    preferred_lifetime=pref_lt,
                )
            )
        elif opt_type == 24 and opt_len >= 8:
            plen = opt[2]
            pref = (opt[3] >> 3) & 0x03
            rlt = struct.unpack("!I", opt[4:8])[0]
            raw_pfx = opt[8:]
            padded = (raw_pfx + b"\x00" * 16)[:16]
            pfx = socket.inet_ntop(socket.AF_INET6, padded)
            routes.append(RAOptionRoute(prefix=pfx, prefix_len=plen, preference=pref, lifetime=rlt))
        off += opt_len

    return ICMPv6RA(
        hop_limit=hop_limit,
        flags=flags,
        router_lifetime=router_lifetime,
        prefixes=prefixes,
        routes=routes,
        source_ll_mac=source_ll_mac,
    )


def parse_coap_header(payload: bytes) -> CoAPHeader | None:
    """Decode the 4-byte CoAP header (RFC 7252) from a UDP payload."""
    if len(payload) < 4:
        return None
    b0, code, msg_id = struct.unpack("!BBH", payload[:4])
    version = (b0 >> 6) & 0x03
    if version != 1:
        return None
    return CoAPHeader(
        version=version,
        msg_type=(b0 >> 4) & 0x03,
        token_len=b0 & 0x0F,
        code_class=(code >> 5) & 0x07,
        code_detail=code & 0x1F,
        msg_id=msg_id,
    )


def build_coap_ping(msg_id: int = 0x4201) -> bytes:
    """Build a 4-byte RFC 7252 Empty Confirmable CoAP Ping (ver=1, CON, code 0.00).

    Per RFC 7252 Section 4.2, a live CoAP server responds to an Empty CON
    message with a matching 4-byte RST message without altering any state.
    """
    return struct.pack("!BBH", 0x40, 0x00, msg_id & 0xFFFF)


def _extract_ula_prefix(ip_str: str) -> str | None:
    """Return the `/64` prefix string if `ip_str` is an `fd00::/8` ULA IPv6 address."""
    try:
        addr = ipaddress.IPv6Address(ip_str)
    except ValueError:
        return None
    if addr.packed[0] != 0xFD:
        return None
    net = ipaddress.IPv6Network(f"{ip_str}/64", strict=False)
    return str(net)


class _BucketCounts:
    """Mutable counters for a single time bucket during PCAP scanning."""

    __slots__ = (
        "goodbyes",
        "icmpv6_echo_rep",
        "icmpv6_echo_req",
        "icmpv6_ns",
        "icmpv6_ra",
        "mdns_queries",
        "mdns_responses",
        "mdns_v4",
        "mdns_v6",
        "tcp_rst",
        "total_packets",
    )

    def __init__(self) -> None:
        self.total_packets = 0
        self.mdns_v4 = 0
        self.mdns_v6 = 0
        self.mdns_responses = 0
        self.mdns_queries = 0
        self.goodbyes = 0
        self.icmpv6_ra = 0
        self.icmpv6_ns = 0
        self.icmpv6_echo_req = 0
        self.icmpv6_echo_rep = 0
        self.tcp_rst = 0


class _HubAccum:
    """Mutable per-border-router accumulator."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.ipv4: str | None = None
        self.ipv6_ll: str | None = None
        self.roles: set[str] = set()
        self.partitions: set[str] = set()
        self.network_names: set[str] = set()
        self.ips: set[str] = set()


class _PcapAnalyzerState:
    """Incremental state collected across all packets in a PCAP capture."""

    def __init__(self, bucket_seconds: float) -> None:
        self.bucket_seconds = max(0.5, bucket_seconds)
        self.total_packets = 0
        self.start_ts: float | None = None
        self.end_ts: float = 0.0
        self.buckets: dict[int, _BucketCounts] = defaultdict(_BucketCounts)
        self.mdns_v4 = 0
        self.mdns_v6 = 0
        self.mdns_queries = 0
        self.mdns_responses = 0
        self.total_goodbyes = 0
        self.mdns_senders: Counter[str] = Counter()
        self.goodbye_senders: Counter[str] = Counter()
        self.goodbye_records: Counter[str] = Counter()
        self.hap_advertisers: Counter[str] = Counter()
        self.hap_state_map: dict[str, str] = {}
        self.hap_state_changes = 0
        self.tsr_values: set[int] = set()
        self.tsr_senders: Counter[str] = Counter()
        self.hubs: dict[str, _HubAccum] = {}
        self.partitions: set[str] = set()
        self.omr_prefixes: set[str] = set()
        self.ra_pio_prefixes: set[str] = set()
        self.ra_rio_prefixes: set[str] = set()
        self.ra_routers: dict[str, set[str]] = defaultdict(set)
        self.icmpv6_counts: Counter[str] = Counter()
        self.coap_packets = 0
        self.tcp_rst_count = 0
        self.echo_requests = 0
        self.echo_replies = 0
        self.echo_pending: dict[tuple[str, str, int, int], float] = {}
        self.echo_rtts_ms: list[float] = []

    def process_packet(self, pkt: PcapPacket) -> None:
        """Decode and accumulate statistics for a single PCAP packet."""
        if self.start_ts is None:
            self.start_ts = pkt.timestamp
        self.end_ts = max(self.end_ts, pkt.timestamp)
        self.total_packets += 1
        bucket_idx = max(0, int((pkt.timestamp - self.start_ts) / self.bucket_seconds))
        bucket = self.buckets[bucket_idx]
        bucket.total_packets += 1

        eth = parse_ethernet(pkt.data)
        if eth is None:
            return
        ip_pkt = parse_ip(eth)
        if ip_pkt is None:
            return

        if ip_pkt.proto == IP_PROTO_UDP and len(ip_pkt.payload) >= 8:
            sport, dport = struct.unpack("!HH", ip_pkt.payload[:4])
            udp_body = ip_pkt.payload[8:]
            if sport == MDNS_PORT or dport == MDNS_PORT:
                self._process_mdns(ip_pkt, udp_body, bucket)
            elif (sport == COAP_PORT or dport == COAP_PORT) and parse_coap_header(udp_body) is not None:
                self.coap_packets += 1
        elif ip_pkt.proto == IP_PROTO_ICMPV6 and ip_pkt.version == 6:
            self._process_icmpv6(ip_pkt, pkt.timestamp, bucket)
        elif ip_pkt.proto == IP_PROTO_TCP and len(ip_pkt.payload) >= 14:
            tcp_flags = ip_pkt.payload[13]
            if tcp_flags & 0x04:
                self.tcp_rst_count += 1
                bucket.tcp_rst += 1

    def _process_mdns(self, ip_pkt: IPPacket, payload: bytes, bucket: _BucketCounts) -> None:
        """Process an mDNS (UDP 5353) packet."""
        if ip_pkt.version == 4:
            self.mdns_v4 += 1
            bucket.mdns_v4 += 1
        else:
            self.mdns_v6 += 1
            bucket.mdns_v6 += 1
        self.mdns_senders[ip_pkt.src] += 1

        dns = parse_dns(payload)
        if dns is None:
            return
        if dns.is_response:
            self.mdns_responses += 1
            bucket.mdns_responses += 1
        else:
            self.mdns_queries += 1
            bucket.mdns_queries += 1

        for tsr in dns.tsr_values:
            self.tsr_values.add(tsr)
            self.tsr_senders[ip_pkt.src] += 1

        if dns.is_response:
            self._inspect_mdns_response(ip_pkt, dns, bucket)

    def _inspect_mdns_response(self, ip_pkt: IPPacket, dns: DNSPacket, bucket: _BucketCounts) -> None:
        """Extract Goodbyes, HAP state churn, OMR prefixes, and MeshCoP TBR data from responses."""
        for rr in dns.all_records:
            if rr.rtype == 41:
                continue
            if rr.ttl == 0:
                self.total_goodbyes += 1
                bucket.goodbyes += 1
                self.goodbye_senders[ip_pkt.src] += 1
                self.goodbye_records[rr.name] += 1

            lower_name = rr.name.lower()
            if "_hap._udp" in lower_name:
                self.hap_advertisers[ip_pkt.src] += 1
                if rr.rtype == 16 and isinstance(rr.value, dict):
                    s_num = rr.value.get("s#")
                    if isinstance(s_num, bytes):
                        s_val = s_num.decode("utf-8", errors="replace")
                        prev = self.hap_state_map.get(rr.name)
                        if prev is not None and prev != s_val:
                            self.hap_state_changes += 1
                        self.hap_state_map[rr.name] = s_val

            if rr.rtype == 28 and isinstance(rr.value, str):
                pfx = _extract_ula_prefix(rr.value)
                if pfx is not None:
                    self.omr_prefixes.add(pfx)

            if "_meshcop._udp" in lower_name and rr.rtype == 16 and isinstance(rr.value, dict):
                self._record_meshcop_hub(ip_pkt, rr.name, rr.value)

    def _record_meshcop_hub(self, ip_pkt: IPPacket, rr_name: str, txt: dict[str, bytes]) -> None:
        """Record Border Router role, partition, and address metadata from a MeshCoP TXT record."""
        hub_name = rr_name.split("._meshcop._udp", 1)[0]
        hub = self.hubs.get(hub_name)
        if hub is None:
            hub = _HubAccum(hub_name)
            self.hubs[hub_name] = hub
        hub.ips.add(ip_pkt.src)
        if ip_pkt.version == 4:
            hub.ipv4 = ip_pkt.src
        elif ip_pkt.src.lower().startswith("fe80:"):
            hub.ipv6_ll = ip_pkt.src

        if "sb" in txt:
            state = decode_meshcop_state(txt["sb"])
            hub.roles.add(state.summary_role)
        if txt.get("pt"):
            pt_hex = txt["pt"].hex()
            hub.partitions.add(pt_hex)
            self.partitions.add(pt_hex)
        if txt.get("nn"):
            hub.network_names.add(txt["nn"].decode("utf-8", errors="replace"))

    def _process_icmpv6(self, ip_pkt: IPPacket, ts: float, bucket: _BucketCounts) -> None:
        """Decode ICMPv6 message counts, RA prefixes/routes, and Echo RTT pairing."""
        payload = ip_pkt.payload
        if len(payload) < 4:
            return
        icmp_type = payload[0]
        type_name = ICMPV6_NAMES.get(icmp_type, f"Type_{icmp_type}")
        self.icmpv6_counts[type_name] += 1

        if icmp_type == 134:
            bucket.icmpv6_ra += 1
            ra = parse_icmpv6_ra(payload)
            if ra is not None:
                for pio in ra.prefixes:
                    if pio.valid_lifetime > 0:
                        pfx = _extract_ula_prefix(pio.prefix)
                        if pfx is not None:
                            self.ra_pio_prefixes.add(pfx)
                            self.ra_routers[ip_pkt.src].add(pfx)
                for rio in ra.routes:
                    if rio.lifetime > 0 and rio.prefix_len == 64:
                        pfx = _extract_ula_prefix(rio.prefix)
                        if pfx is not None:
                            self.ra_rio_prefixes.add(pfx)
                            self.ra_routers[ip_pkt.src].add(pfx)
        elif icmp_type == 135:
            bucket.icmpv6_ns += 1
        elif icmp_type == 128 and len(payload) >= 8:
            bucket.icmpv6_echo_req += 1
            self.echo_requests += 1
            ident, seq = struct.unpack("!HH", payload[4:8])
            self.echo_pending[(ip_pkt.src, ip_pkt.dst, ident, seq)] = ts
        elif icmp_type == 129 and len(payload) >= 8:
            bucket.icmpv6_echo_rep += 1
            self.echo_replies += 1
            ident, seq = struct.unpack("!HH", payload[4:8])
            req_ts = self.echo_pending.pop((ip_pkt.dst, ip_pkt.src, ident, seq), None)
            if req_ts is not None and ts >= req_ts:
                self.echo_rtts_ms.append((ts - req_ts) * 1000.0)


def _build_findings(
    *,
    mdns_v4: int,
    mdns_v6: int,
    mdns_rate: float,
    total_goodbyes: int,
    goodbye_rate: float,
    partitions: list[str],
    omr_prefixes: list[str],
    echo_stats: EchoStats,
) -> tuple[str, list[HealthFinding]]:
    """Derive actionable findings and an overall health verdict from capture metrics."""
    findings: list[HealthFinding] = []

    if total_goodbyes >= 50 or goodbye_rate >= 2.0:
        findings.append(
            HealthFinding(
                severity="CRITICAL",
                code="GOODBYE_STORM",
                title="mDNS Goodbye storm detected",
                detail=f"{total_goodbyes} TTL=0 Goodbye records ({goodbye_rate:.2f}/s) observed.",
                recommendation=(
                    "Check for SRP/TSR replication conflicts across Thread Border Routers; "
                    "temporarily reduce to one wired primary Border Router to clear stale SRP tables."
                ),
            )
        )
    elif total_goodbyes >= 10:
        findings.append(
            HealthFinding(
                severity="WARNING",
                code="ELEVATED_GOODBYES",
                title="Elevated mDNS Goodbye activity",
                detail=f"{total_goodbyes} TTL=0 Goodbye records ({goodbye_rate:.2f}/s) observed.",
                recommendation="Monitor Border Router SRP/mDNS logs for recurring TSR conflicts or sleeping hubs.",
            )
        )

    if mdns_rate >= 60.0:
        findings.append(
            HealthFinding(
                severity="CRITICAL",
                code="MDNS_FLOOD",
                title="Severe mDNS multicast flood",
                detail=f"Sustained mDNS rate of {mdns_rate:.1f} pkts/s across IPv4 ({mdns_v4}) and IPv6 ({mdns_v6}).",
                recommendation=(
                    "Disable Wi-Fi Multicast-to-Unicast, raise minimum 2.4/5 GHz data rates, "
                    "and isolate flapping HomeKit hubs."
                ),
            )
        )
    elif mdns_rate >= 25.0:
        findings.append(
            HealthFinding(
                severity="WARNING",
                code="MDNS_ELEVATED",
                title="Elevated mDNS multicast traffic",
                detail=f"mDNS rate of {mdns_rate:.1f} pkts/s (IPv4={mdns_v4}, IPv6={mdns_v6}).",
                recommendation="Check top mDNS senders for chattering Matter/HomeKit bridges or hub storms.",
            )
        )

    if (mdns_v4 >= 50 and mdns_v6 == 0) or (mdns_v6 >= 50 and mdns_v4 == 0):
        findings.append(
            HealthFinding(
                severity="WARNING",
                code="MDNS_FAMILY_MISSING",
                title="IPv4/IPv6 mDNS asymmetry detected",
                detail=f"Captured IPv4 mDNS={mdns_v4}, IPv6 mDNS={mdns_v6}.",
                recommendation=(
                    "Verify IPv6 link-local multicast is not filtered by Wi-Fi Multicast Enhancement "
                    "or IGMP/MLD snooping."
                ),
            )
        )
    elif mdns_v4 >= 20 and mdns_v6 >= 20:
        ratio = max(mdns_v4, mdns_v6) / min(mdns_v4, mdns_v6)
        if ratio >= 3.0:
            findings.append(
                HealthFinding(
                    severity="WARNING",
                    code="MDNS_V4_V6_IMBALANCE",
                    title="Significant IPv4 vs IPv6 mDNS imbalance",
                    detail=f"IPv4 mDNS={mdns_v4} vs IPv6 mDNS={mdns_v6} ({ratio:.1f}x ratio).",
                    recommendation=(
                        "Check AP Multicast-to-Unicast and IPv6 Neighbor Discovery behavior on Wi-Fi hubs."
                    ),
                )
            )

    if len(partitions) > 1:
        findings.append(
            HealthFinding(
                severity="CRITICAL",
                code="MULTIPLE_THREAD_PARTITIONS",
                title="Split Thread mesh partitions detected",
                detail=f"Observed {len(partitions)} distinct Thread partitions: {', '.join(partitions)}.",
                recommendation="Check TREL UDP reachability and 802.15.4 radio health across Border Routers.",
            )
        )

    if len(omr_prefixes) > 1:
        findings.append(
            HealthFinding(
                severity="WARNING",
                code="MULTIPLE_OMR_PREFIXES",
                title="Multiple Thread OMR /64 prefixes advertised",
                detail=f"Observed {len(omr_prefixes)} OMR prefixes: {', '.join(omr_prefixes)}.",
                recommendation="Verify whether a stale Border Router is still advertising an old /64 prefix via RA.",
            )
        )

    if echo_stats.requests >= 3 and echo_stats.loss_pct >= 20.0:
        sev = "CRITICAL" if echo_stats.loss_pct >= 50.0 else "WARNING"
        findings.append(
            HealthFinding(
                severity=sev,
                code="THREAD_PING_LOSS",
                title="ICMPv6 Echo packet loss detected",
                detail=(
                    f"{echo_stats.paired}/{echo_stats.requests} ICMPv6 Echo requests paired "
                    f"({echo_stats.loss_pct:.1f}% loss)."
                ),
                recommendation="Inspect kernel IPv6 Thread routes (`netstat -rn -f inet6`) for dead Border Router hops.",
            )
        )

    if not findings:
        findings.append(
            HealthFinding(
                severity="OK",
                code="HEALTHY_CAPTURE",
                title="No HomeKit/Thread storms detected",
                detail=(
                    f"mDNS rate {mdns_rate:.1f} pkts/s, {total_goodbyes} Goodbyes, "
                    f"{len(partitions)} Thread partition(s), {len(omr_prefixes)} OMR prefix(es)."
                ),
                recommendation="Capture looks healthy.",
            )
        )
        return "OK", findings

    severities = {f.severity for f in findings}
    verdict = "STORM" if "CRITICAL" in severities else "WARNING"
    return verdict, findings


def analyze_pcap(path: str | Path, *, bucket_seconds: float = 10.0) -> PcapAnalysis:
    """Analyze a libpcap capture for HomeKit/Thread storms, partitions, and anomalies.

    Args:
        path: Path to the `.pcap` capture file.
        bucket_seconds: Width of each timeline summary bucket in seconds.

    Returns:
        Structured `PcapAnalysis` containing timeline buckets, Border Router
        topology, mDNS/Goodbye/TSR breakdowns, ICMPv6 metrics, and findings.
    """
    state = _PcapAnalyzerState(bucket_seconds=bucket_seconds)
    for pkt in iter_pcap(path):
        state.process_packet(pkt)

    start_ts = state.start_ts if state.start_ts is not None else 0.0
    end_ts = state.end_ts if state.start_ts is not None else 0.0
    duration = max(0.0, end_ts - start_ts)
    effective_dur = duration if duration > 0.0 else 1.0

    buckets: list[TimeBucket] = []
    if state.buckets:
        max_idx = max(state.buckets.keys())
        for idx in range(max_idx + 1):
            b = state.buckets.get(idx)
            if b is None:
                b = _BucketCounts()
            buckets.append(
                TimeBucket(
                    start_offset=round(idx * state.bucket_seconds, 2),
                    end_offset=round((idx + 1) * state.bucket_seconds, 2),
                    total_packets=b.total_packets,
                    mdns_v4=b.mdns_v4,
                    mdns_v6=b.mdns_v6,
                    mdns_responses=b.mdns_responses,
                    mdns_queries=b.mdns_queries,
                    goodbyes=b.goodbyes,
                    icmpv6_ra=b.icmpv6_ra,
                    icmpv6_ns=b.icmpv6_ns,
                    icmpv6_echo_req=b.icmpv6_echo_req,
                    icmpv6_echo_rep=b.icmpv6_echo_rep,
                    tcp_rst=b.tcp_rst,
                )
            )

    hub_summaries = [
        HubSummary(
            name=hub.name,
            ipv4=hub.ipv4,
            ipv6_link_local=hub.ipv6_ll,
            roles=sorted(hub.roles),
            partitions=sorted(hub.partitions),
            network_names=sorted(hub.network_names),
            goodbyes=sum(state.goodbye_senders[ip] for ip in hub.ips),
            mdns_packets=sum(state.mdns_senders[ip] for ip in hub.ips),
        )
        for hub in sorted(state.hubs.values(), key=lambda h: h.name)
    ]

    rtts = state.echo_rtts_ms
    paired = len(rtts)
    loss_pct = ((state.echo_requests - paired) / state.echo_requests * 100.0) if state.echo_requests > 0 else 0.0
    echo_stats = EchoStats(
        requests=state.echo_requests,
        replies=state.echo_replies,
        paired=paired,
        loss_pct=round(loss_pct, 1),
        min_ms=round(min(rtts), 2) if rtts else None,
        median_ms=round(statistics.median(rtts), 2) if rtts else None,
        max_ms=round(max(rtts), 2) if rtts else None,
    )

    total_mdns = state.mdns_v4 + state.mdns_v6
    mdns_rate = round(total_mdns / effective_dur, 2)
    goodbye_rate = round(state.total_goodbyes / effective_dur, 2)
    partitions = sorted(state.partitions)
    # Prefer RA Route Information Options (RIO) as authoritative Thread OMR /64 prefixes;
    # exclude on-link LAN ULA PIO prefixes unless no RIO was observed in the capture.
    if state.ra_rio_prefixes:
        omr_set = set(state.ra_rio_prefixes) | (state.omr_prefixes - state.ra_pio_prefixes)
    else:
        omr_set = set(state.omr_prefixes) | set(state.ra_pio_prefixes)
    omr_prefixes = sorted(omr_set)

    verdict, findings = _build_findings(
        mdns_v4=state.mdns_v4,
        mdns_v6=state.mdns_v6,
        mdns_rate=mdns_rate,
        total_goodbyes=state.total_goodbyes,
        goodbye_rate=goodbye_rate,
        partitions=partitions,
        omr_prefixes=omr_prefixes,
        echo_stats=echo_stats,
    )

    return PcapAnalysis(
        path=str(path),
        total_packets=state.total_packets,
        duration_seconds=round(duration, 2),
        start_timestamp=start_ts,
        end_timestamp=end_ts,
        bucket_seconds=state.bucket_seconds,
        buckets=buckets,
        mdns_v4_packets=state.mdns_v4,
        mdns_v6_packets=state.mdns_v6,
        mdns_queries=state.mdns_queries,
        mdns_responses=state.mdns_responses,
        mdns_rate_per_sec=mdns_rate,
        total_goodbyes=state.total_goodbyes,
        goodbye_rate_per_sec=goodbye_rate,
        top_mdns_senders=state.mdns_senders.most_common(10),
        top_goodbye_senders=state.goodbye_senders.most_common(10),
        top_goodbye_records=state.goodbye_records.most_common(10),
        top_hap_advertisers=state.hap_advertisers.most_common(10),
        hap_state_changes=state.hap_state_changes,
        tsr_values_seen=len(state.tsr_values),
        tsr_senders=dict(state.tsr_senders.most_common(10)),
        border_routers=hub_summaries,
        thread_partitions=partitions,
        omr_prefixes=omr_prefixes,
        ra_routers={k: sorted(v) for k, v in sorted(state.ra_routers.items())},
        icmpv6_counts=dict(sorted(state.icmpv6_counts.items())),
        coap_packets=state.coap_packets,
        tcp_rst_count=state.tcp_rst_count,
        echo_stats=echo_stats,
        verdict=verdict,
        findings=findings,
    )
