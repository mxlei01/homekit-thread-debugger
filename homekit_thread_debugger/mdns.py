"""Pure-Python DNS/mDNS wire parser, serializer, and Thread MeshCoP/EDNS0 decoders."""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass, field
from typing import Any

MDNS_V4 = "224.0.0.251"
MDNS_V6 = "ff02::fb"
MDNS_PORT = 5353

EDNS_OPT_TSR = 65002

RR_TYPES: dict[int, str] = {
    1: "A",
    2: "NS",
    5: "CNAME",
    12: "PTR",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    41: "OPT",
    47: "NSEC",
    255: "ANY",
}

RR_TYPE_CODES: dict[str, int] = {name: code for code, name in RR_TYPES.items()}

THREAD_ROLES: dict[int, str] = {
    0: "Disabled",
    1: "Child",
    2: "Router",
    3: "Leader",
}


@dataclass(frozen=True)
class EDNSOption:
    """Single EDNS0 option inside an OPT pseudo-record."""

    code: int
    data: bytes

    @property
    def tsr_seconds(self) -> int | None:
        """Return the 32-bit TSR timestamp offset if this is OPT 65002."""
        if self.code == EDNS_OPT_TSR and len(self.data) >= 4:
            return int(struct.unpack("!I", self.data[:4])[0])
        return None


@dataclass(frozen=True)
class DNSQuestion:
    """Decoded DNS/mDNS question entry."""

    name: str
    qtype: int
    qtype_name: str
    unicast_response: bool = False
    qclass: int = 1


@dataclass(frozen=True)
class DNSRecord:
    """Decoded DNS/mDNS resource record."""

    name: str
    rtype: int
    rtype_name: str
    rclass: int
    cache_flush: bool
    ttl: int
    rdata: bytes
    value: Any = None


@dataclass(frozen=True)
class DNSPacket:
    """Decoded DNS/mDNS message."""

    txid: int
    flags: int
    qr: int
    questions: list[DNSQuestion] = field(default_factory=list)
    answers: list[DNSRecord] = field(default_factory=list)
    authority: list[DNSRecord] = field(default_factory=list)
    additional: list[DNSRecord] = field(default_factory=list)

    @property
    def is_response(self) -> bool:
        """Return True when the QR bit indicates a response packet."""
        return self.qr == 1

    @property
    def all_records(self) -> list[DNSRecord]:
        """Return answers, authority, and additional records in wire order."""
        return [*self.answers, *self.authority, *self.additional]

    @property
    def tsr_values(self) -> list[int]:
        """Extract all EDNS0 OPT 65002 TSR values carried in additional records."""
        values: list[int] = []
        for rr in self.additional:
            if rr.rtype == 41 and isinstance(rr.value, list):
                for opt in rr.value:
                    if isinstance(opt, EDNSOption) and opt.tsr_seconds is not None:
                        values.append(opt.tsr_seconds)
        return values


@dataclass(frozen=True)
class MeshCoPState:
    """Decoded OpenThread / Thread 1.4 MeshCoP State Bitmap (`sb`) value."""

    raw_hex: str
    connection_mode: int
    interface_status: int
    availability: int
    bbr_active: bool
    bbr_primary: bool
    role: int
    role_name: str
    epskc_supported: bool

    @property
    def summary_role(self) -> str:
        """Return a concise role label including Primary BBR status."""
        if self.bbr_primary:
            return f"{self.role_name}+PriBBR"
        return self.role_name


def decode_meshcop_state(raw: bytes | str) -> MeshCoPState:
    """Decode a 4-byte Thread MeshCoP state bitmap (`sb` TXT field).

    Args:
        raw: Either the 4 raw bytes from a `_meshcop._udp` TXT record or an
            8-character hexadecimal string.

    Returns:
        Decoded `MeshCoPState` structure.
    """
    if isinstance(raw, bytes):
        sb_hex = raw.hex()
    else:
        sb_hex = raw.strip().lower()
    value = int(sb_hex, 16) if sb_hex else 0
    role = (value >> 9) & 0x3
    return MeshCoPState(
        raw_hex=sb_hex.zfill(8) if sb_hex else "00000000",
        connection_mode=value & 0x7,
        interface_status=(value >> 3) & 0x3,
        availability=(value >> 5) & 0x3,
        bbr_active=bool((value >> 7) & 0x1),
        bbr_primary=bool((value >> 8) & 0x1),
        role=role,
        role_name=THREAD_ROLES.get(role, f"Role_{role}"),
        epskc_supported=bool((value >> 11) & 0x1),
    )


def decode_name(buf: bytes, offset: int) -> tuple[str, int]:
    """Decode a DNS domain name with compression pointer cycle protection.

    Args:
        buf: Complete DNS message bytes.
        offset: Byte offset where the name starts.

    Returns:
        Tuple of `(decoded_name, next_offset)` where `next_offset` points
        immediately after the name (or first compression pointer) in `buf`.
    """
    labels: list[str] = []
    jumped = False
    orig_next = offset
    seen: set[int] = set()
    buf_len = len(buf)

    while offset < buf_len:
        if offset in seen:
            if not jumped:
                orig_next = buf_len
            break
        seen.add(offset)
        length = buf[offset]
        if length == 0:
            offset += 1
            if not jumped:
                orig_next = offset
            break
        if (length & 0xC0) == 0xC0:
            if offset + 1 >= buf_len:
                if not jumped:
                    orig_next = buf_len
                break
            ptr = ((length & 0x3F) << 8) | buf[offset + 1]
            if not jumped:
                orig_next = offset + 2
            jumped = True
            if ptr >= buf_len:
                break
            offset = ptr
            continue
        if (length & 0xC0) != 0:
            # Reserved/invalid label type; stop safely.
            if not jumped:
                orig_next = buf_len
            break
        offset += 1
        end = offset + length
        if end > buf_len:
            if not jumped:
                orig_next = buf_len
            break
        labels.append(buf[offset:end].decode("utf-8", errors="replace"))
        offset = end
        if not jumped:
            orig_next = offset

    return ".".join(labels), orig_next


def encode_name(name: str) -> bytes:
    """Encode a domain name to uncompressed DNS wire labels using UTF-8 byte lengths.

    Args:
        name: Domain name (with or without trailing dot).

    Returns:
        Wire-encoded DNS name terminated by a zero-length root label.

    Raises:
        ValueError: If any UTF-8 encoded label exceeds the 63-byte DNS limit.
    """
    stripped = name.strip(".")
    if not stripped:
        return b"\x00"
    parts: list[bytes] = []
    for label in stripped.split("."):
        raw = label.encode("utf-8")
        if len(raw) > 63:
            raise ValueError(f"DNS label exceeds 63 UTF-8 bytes: {label!r}")
        parts.append(bytes([len(raw)]) + raw)
    parts.append(b"\x00")
    return b"".join(parts)


def parse_txt_rdata(rdata: bytes) -> dict[str, bytes]:
    """Parse RFC 6763 DNS-SD TXT key=value pairs.

    Args:
        rdata: Raw TXT RDATA bytes.

    Returns:
        Mapping from decoded key strings to raw byte values.
    """
    kv: dict[str, bytes] = {}
    i = 0
    total = len(rdata)
    while i < total:
        ln = rdata[i]
        i += 1
        item = rdata[i : i + ln]
        i += ln
        if b"=" in item:
            k, v = item.split(b"=", 1)
            kv[k.decode("utf-8", errors="replace")] = v
        elif item:
            kv[item.decode("utf-8", errors="replace")] = b""
    return kv


def encode_txt_rdata(items: dict[str, bytes | str]) -> bytes:
    """Serialize a dictionary of TXT key/value pairs to RFC 6763 wire bytes.

    Args:
        items: Key/value mapping; string values are UTF-8 encoded.

    Returns:
        Wire-encoded TXT RDATA bytes (a single zero length byte when empty).
    """
    if not items:
        return b"\x00"
    chunks: list[bytes] = []
    for key, val in items.items():
        val_bytes = val.encode("utf-8") if isinstance(val, str) else val
        entry = key.encode("utf-8") + (b"=" + val_bytes if val_bytes is not None else b"")
        if len(entry) > 255:
            entry = entry[:255]
        chunks.append(bytes([len(entry)]) + entry)
    return b"".join(chunks)


def parse_edns_options(rdata: bytes) -> list[EDNSOption]:
    """Parse EDNS0 TLV options inside an OPT (type 41) record."""
    opts: list[EDNSOption] = []
    off = 0
    total = len(rdata)
    while off + 4 <= total:
        code, olen = struct.unpack("!HH", rdata[off : off + 4])
        off += 4
        if off + olen > total:
            break
        opts.append(EDNSOption(code=code, data=rdata[off : off + olen]))
        off += olen
    return opts


def encode_edns_options(options: list[EDNSOption]) -> bytes:
    """Serialize EDNS0 TLV options for an OPT (type 41) record."""
    return b"".join(struct.pack("!HH", opt.code, len(opt.data)) + opt.data for opt in options)


def _decode_rdata_value(pkt: bytes, rtype: int, rdata: bytes, rdata_start: int) -> Any:
    """Decode structured value for common DNS/mDNS resource record types."""
    if rtype == 1 and len(rdata) == 4:
        return socket.inet_ntop(socket.AF_INET, rdata)
    if rtype == 28 and len(rdata) == 16:
        return socket.inet_ntop(socket.AF_INET6, rdata)
    if rtype in (2, 5, 12):
        target, _ = decode_name(pkt, rdata_start)
        return target
    if rtype == 33 and len(rdata) >= 6:
        prio, weight, port = struct.unpack("!HHH", rdata[:6])
        target, _ = decode_name(pkt, rdata_start + 6)
        return {"priority": prio, "weight": weight, "port": port, "target": target}
    if rtype == 16:
        return parse_txt_rdata(rdata)
    if rtype == 41:
        return parse_edns_options(rdata)
    if rtype == 47 and rdata:
        next_domain, next_off = decode_name(pkt, rdata_start)
        bitmap_off = next_off - rdata_start
        return {"next_domain": next_domain, "type_bitmap": rdata[bitmap_off:]}
    return None


def parse_dns(pkt: bytes) -> DNSPacket | None:
    """Parse a raw DNS/mDNS UDP payload into a `DNSPacket`.

    Args:
        pkt: Raw UDP payload bytes.

    Returns:
        Parsed `DNSPacket`, or `None` if `pkt` is shorter than the 12-byte header.
    """
    if len(pkt) < 12:
        return None
    txid, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", pkt[:12])
    qr = (flags >> 15) & 1
    off = 12
    pkt_len = len(pkt)

    questions: list[DNSQuestion] = []
    for _ in range(qdcount):
        if off >= pkt_len:
            break
        qname, off = decode_name(pkt, off)
        if off + 4 > pkt_len:
            break
        qtype, qclass_raw = struct.unpack("!HH", pkt[off : off + 4])
        off += 4
        questions.append(
            DNSQuestion(
                name=qname,
                qtype=qtype,
                qtype_name=RR_TYPES.get(qtype, str(qtype)),
                unicast_response=bool(qclass_raw & 0x8000),
                qclass=qclass_raw & 0x7FFF,
            )
        )

    def read_rrs(count: int) -> list[DNSRecord]:
        nonlocal off
        records: list[DNSRecord] = []
        for _ in range(count):
            if off >= pkt_len:
                break
            name, off = decode_name(pkt, off)
            if off + 10 > pkt_len:
                break
            rtype, rclass_raw, ttl, rdlen = struct.unpack("!HHIH", pkt[off : off + 10])
            off += 10
            if off + rdlen > pkt_len:
                break
            rdata_start = off
            rdata = pkt[off : off + rdlen]
            off += rdlen
            val = _decode_rdata_value(pkt, rtype, rdata, rdata_start)
            records.append(
                DNSRecord(
                    name=name,
                    rtype=rtype,
                    rtype_name=RR_TYPES.get(rtype, str(rtype)),
                    rclass=rclass_raw if rtype == 41 else (rclass_raw & 0x7FFF),
                    cache_flush=False if rtype == 41 else bool(rclass_raw & 0x8000),
                    ttl=ttl,
                    rdata=rdata,
                    value=val,
                )
            )
        return records

    answers = read_rrs(ancount)
    authority = read_rrs(nscount)
    additional = read_rrs(arcount)
    return DNSPacket(
        txid=txid,
        flags=flags,
        qr=qr,
        questions=questions,
        answers=answers,
        authority=authority,
        additional=additional,
    )


def build_dns_packet(pkt: DNSPacket) -> bytes:
    """Serialize a `DNSPacket` into uncompressed DNS wire bytes.

    Args:
        pkt: Structured DNS/mDNS packet to encode.

    Returns:
        Complete DNS UDP payload bytes.
    """
    header = struct.pack(
        "!HHHHHH",
        pkt.txid,
        pkt.flags,
        len(pkt.questions),
        len(pkt.answers),
        len(pkt.authority),
        len(pkt.additional),
    )
    out = [header]
    for q in pkt.questions:
        qclass_wire = q.qclass | (0x8000 if q.unicast_response else 0)
        out.append(encode_name(q.name) + struct.pack("!HH", q.qtype, qclass_wire))

    for rr in pkt.all_records:
        rclass_wire = rr.rclass if rr.rtype == 41 else (rr.rclass | (0x8000 if rr.cache_flush else 0))
        out.append(encode_name(rr.name) + struct.pack("!HHIH", rr.rtype, rclass_wire, rr.ttl, len(rr.rdata)) + rr.rdata)

    return b"".join(out)


def build_mdns_query(qname: str, qtype: int | str = 12, unicast_response: bool = False) -> bytes:
    """Build a standard mDNS query packet with UTF-8 safe label encoding.

    Args:
        qname: Fully qualified local name (e.g. `_meshcop._udp.local`).
        qtype: Numeric DNS RR type code or name (`"PTR"`, `"TXT"`, `"AAAA"`, etc.).
        unicast_response: Set the QU (unicast-response) bit if True.

    Returns:
        Wire-encoded mDNS query payload.
    """
    qtype_code = RR_TYPE_CODES[qtype] if isinstance(qtype, str) else qtype
    pkt = DNSPacket(
        txid=0,
        flags=0,
        qr=0,
        questions=[
            DNSQuestion(
                name=qname,
                qtype=qtype_code,
                qtype_name=RR_TYPES.get(qtype_code, str(qtype_code)),
                unicast_response=unicast_response,
            )
        ],
    )
    return build_dns_packet(pkt)


def open_v4_socket(iface_ip: str = "0.0.0.0") -> socket.socket:  # nosec B104
    """Open a non-blocking IPv4 UDP multicast socket subscribed to 224.0.0.251:5353.

    Args:
        iface_ip: Local interface IPv4 address for multicast group membership,
            or `"0.0.0.0"` to let the OS select the default interface.

    Returns:
        Bound non-blocking UDP socket.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if hasattr(socket, "SO_REUSEPORT"):
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    sock.bind(("", MDNS_PORT))
    mreq = socket.inet_aton(MDNS_V4) + socket.inet_aton(iface_ip)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
    if iface_ip != "0.0.0.0":  # nosec B104
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(iface_ip))
    sock.setblocking(False)
    return sock


def open_v6_socket(iface_name: str | None = None) -> socket.socket:
    """Open a non-blocking IPv6 UDP multicast socket subscribed to ff02::fb:5353.

    Args:
        iface_name: Network interface name (e.g. `"en0"` or `"en13"`). When
            `None`, uses interface index `0` (OS default).

    Returns:
        Bound non-blocking IPv6 UDP socket.
    """
    sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if hasattr(socket, "SO_REUSEPORT"):
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    sock.bind(("::", MDNS_PORT))
    ifidx = socket.if_nametoindex(iface_name) if iface_name else 0
    mreq = socket.inet_pton(socket.AF_INET6, MDNS_V6) + struct.pack("@I", ifidx)
    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, mreq)
    if ifidx:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, struct.pack("@I", ifidx))
    sock.setblocking(False)
    return sock


def send_mdns_query(
    sock: socket.socket,
    qname: str,
    qtype: int | str = 12,
    *,
    is_v6: bool = False,
    unicast_response: bool = False,
) -> None:
    """Send an mDNS query over an open IPv4 or IPv6 multicast socket."""
    pkt = build_mdns_query(qname, qtype=qtype, unicast_response=unicast_response)
    dest = (MDNS_V6, MDNS_PORT) if is_v6 else (MDNS_V4, MDNS_PORT)
    sock.sendto(pkt, dest)
