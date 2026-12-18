"""Deterministic multi-layer PCAP anonymizer for safe public sharing of HomeKit/Thread captures."""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass
from pathlib import Path

from homekit_thread_debugger.mdns import (
    EDNS_OPT_TSR,
    MDNS_PORT,
    DNSPacket,
    DNSQuestion,
    DNSRecord,
    EDNSOption,
    build_dns_packet,
    encode_edns_options,
    encode_name,
    encode_txt_rdata,
    parse_dns,
)
from homekit_thread_debugger.pcap import (
    COAP_PORT,
    ETHERTYPE_IPV4,
    ETHERTYPE_IPV6,
    IP_PROTO_ICMPV6,
    IP_PROTO_TCP,
    IP_PROTO_UDP,
    PcapPacket,
    internet_checksum,
    ipv4_header_checksum,
    ipv4_tcp_checksum,
    ipv4_udp_checksum,
    ipv6_l4_checksum,
    iter_pcap,
    parse_coap_header,
    parse_ethernet,
    parse_ip,
    parse_mac,
    write_pcap,
)

ETHERTYPE_ARP = 0x0806
IP_PROTO_ICMPV4 = 1

# Fixed synthetic base timestamp: 2026-01-01T00:00:00Z
DEFAULT_BASE_EPOCH = 1767225600.0

# Strict allowlist of standard RFC/Apple/Thread/Matter DNS-SD labels preserved verbatim.
SAFE_DNS_LABELS: frozenset[str] = frozenset(
    {
        "local",
        "arpa",
        "in-addr",
        "ip6",
        "dns-sd",
        "default",
        "service",
        "_udp",
        "_tcp",
        "udp",
        "tcp",
        "_services",
        "_sub",
        "_hap",
        "_meshcop",
        "_trel",
        "_srpl-tls",
        "_airplay",
        "_raop",
        "_companion-link",
        "_homekit",
        "_matter",
        "_matterc",
        "_matterd",
        "_sleep-proxy",
        "_rdlink",
        "_touch-able",
        "_mediaremotetv",
        "_apple-mobdev2",
        "_ssh",
        "_sftp-ssh",
        "_smb",
        "_http",
        "_https",
        "_ipp",
        "_ipps",
        "_printer",
        "_scanner",
        "_device-info",
        "_airport",
        "_adisk",
        "_afpovertcp",
        "_rfb",
        "_dacp",
        "_daap",
        "_atc",
        "_remotepairing",
        "_googlecast",
        "_sonos",
        "_hue",
        "_esphomelib",
        "_workstation",
        "b",
        "db",
        "r",
        "dr",
        "lb",
    }
)

_SAFE_HAP_NUMERIC_KEYS: frozenset[str] = frozenset({"c#", "ff", "pv", "s#", "sf", "ci"})


@dataclass(frozen=True)
class AnonymizeStats:
    """Summary counts from anonymizing a PCAP file."""

    input_packets: int
    output_packets: int
    dropped_packets: int
    unique_macs: int
    unique_ipv4s: int
    unique_ipv6s: int
    unique_ipv6_prefixes: int
    unique_names: int


def _is_ascii_alnum_punct(raw: bytes) -> bool:
    """Return True if raw bytes contain only safe ASCII digits, hex letters, or dots."""
    return all((48 <= b <= 57) or (65 <= b <= 70) or (97 <= b <= 102) or b == 46 for b in raw)


class PcapAnonymizer:
    """Stateful deterministic anonymizer across Ethernet, ARP, IP, ICMPv6, UDP/TCP, and mDNS.

    Uses allowlist-only reconstruction at every protocol layer so unrecognized
    headers, options, DNS record types, TXT keys, and application payloads
    cannot leak private network details.
    """

    def __init__(self, *, base_epoch: float = DEFAULT_BASE_EPOCH) -> None:
        """Initialize deterministic translation tables.

        Args:
            base_epoch: Synthetic UNIX epoch applied to packet 0 and TSR timestamps.
        """
        self.base_epoch = base_epoch
        self._first_ts: float | None = None
        self._first_tsr: int | None = None

        self._mac_map: dict[bytes, bytes] = {}
        self._ipv4_map: dict[bytes, bytes] = {}
        self._ipv6_map: dict[bytes, bytes] = {}
        self._ipv6_pfx_map: dict[bytes, bytes] = {}
        self._ipv6_sn_map: dict[bytes, bytes] = {}
        self._domain_label_map: dict[tuple[str, str], str] = {}
        self._partition_map: dict[bytes, bytes] = {}
        self._xpan_map: dict[bytes, bytes] = {}
        self._ba_id_map: dict[bytes, bytes] = {}
        self._ext_addr_map: dict[bytes, bytes] = {}
        self._hap_id_map: dict[bytes, str] = {}

    @property
    def unique_macs(self) -> int:
        """Return the count of unique unicast MAC addresses mapped."""
        return len(self._mac_map)

    @property
    def unique_ipv4s(self) -> int:
        """Return the count of unique unicast IPv4 addresses mapped."""
        return len(self._ipv4_map)

    @property
    def unique_ipv6s(self) -> int:
        """Return the count of unique unicast IPv6 addresses mapped."""
        return len(self._ipv6_map)

    @property
    def unique_ipv6_prefixes(self) -> int:
        """Return the count of unique `/64` IPv6 prefixes mapped."""
        return len(self._ipv6_pfx_map)

    @property
    def unique_names(self) -> int:
        """Return the count of unique DNS labels anonymized."""
        return len(self._domain_label_map)

    def map_mac(self, raw: bytes) -> bytes:
        """Deterministically anonymize a 6-byte Ethernet MAC address."""
        if len(raw) != 6:
            return b"\x02\x00\x00\x00\x00\x00"
        if raw in (b"\xff\xff\xff\xff\xff\xff", b"\x00\x00\x00\x00\x00\x00"):
            return raw
        if raw[:3] == b"\x01\x00\x5e":
            return raw
        if raw[:2] == b"\x33\x33":
            if raw[2] == 0xFF:
                mapped_suffix = self._map_solicited_suffix(raw[3:6])
                return b"\x33\x33\xff" + mapped_suffix
            return raw
        mapped = self._mac_map.get(raw)
        if mapped is None:
            idx = len(self._mac_map) + 1
            mapped = bytes([0x02, 0x00, 0x00, 0x00, (idx >> 8) & 0xFF, idx & 0xFF])
            self._mac_map[raw] = mapped
        return mapped

    def _map_solicited_suffix(self, suffix3: bytes) -> bytes:
        """Map the trailing 24 bits of an IPv6 solicited-node multicast address or MAC."""
        mapped = self._ipv6_sn_map.get(suffix3)
        if mapped is None:
            idx = len(self._ipv6_sn_map) + 1
            mapped = bytes([0x00, (idx >> 8) & 0xFF, idx & 0xFF])
            self._ipv6_sn_map[suffix3] = mapped
        return mapped

    def map_ipv4(self, raw: bytes) -> bytes:
        """Deterministically map non-multicast IPv4 addresses into RFC 5737 TEST-NET ranges."""
        if len(raw) != 4:
            return socket.inet_aton("192.0.2.1")
        first = raw[0]
        if raw in (b"\x00\x00\x00\x00", b"\xff\xff\xff\xff") or (224 <= first <= 239):
            return raw
        mapped = self._ipv4_map.get(raw)
        if mapped is None:
            idx = len(self._ipv4_map) + 10
            if idx <= 250:
                mapped = bytes([192, 0, 2, idx])
            elif idx <= 500:
                mapped = bytes([198, 51, 100, idx - 250])
            else:
                mapped = bytes([203, 0, 113, ((idx - 501) % 250) + 1])
            self._ipv4_map[raw] = mapped
        return mapped

    def map_ipv6_prefix(self, raw_prefix: bytes) -> bytes:
        """Deterministically map an 8-byte `/64` IPv6 prefix to `fd00:1:1:<id>::/64`."""
        pfx8 = (raw_prefix + b"\x00" * 8)[:8]
        if pfx8 == b"\x00" * 8:
            return pfx8
        mapped = self._ipv6_pfx_map.get(pfx8)
        if mapped is None:
            idx = len(self._ipv6_pfx_map) + 1
            mapped = struct.pack("!HHHH", 0xFD00, 0x0001, 0x0001, idx)
            self._ipv6_pfx_map[pfx8] = mapped
        return mapped

    def map_ipv6(self, raw: bytes) -> bytes:
        """Deterministically anonymize a 16-byte IPv6 address while preserving prefix grouping."""
        if len(raw) != 16:
            return socket.inet_pton(socket.AF_INET6, "fe80::1")
        if raw in (b"\x00" * 16, b"\x00" * 15 + b"\x01"):
            return raw
        if raw[0] == 0xFF:
            if raw[:13] == bytes.fromhex("ff0200000000000000000001ff"):
                return raw[:13] + self._map_solicited_suffix(raw[13:16])
            return raw

        mapped = self._ipv6_map.get(raw)
        if mapped is not None:
            return mapped

        idx = len(self._ipv6_map) + 1
        if raw[0] == 0xFE and (raw[1] & 0xC0) == 0x80:
            mapped = struct.pack("!HHHHQ", 0xFE80, 0, 0, 0, 0xA0000000 + idx)
        else:
            pfx8 = self.map_ipv6_prefix(raw[:8])
            mapped = pfx8 + struct.pack("!Q", 0x100 + idx)

        self._ipv6_map[raw] = mapped
        self._ipv6_sn_map.setdefault(raw[13:16], mapped[13:16])
        return mapped

    def _map_label(self, category: str, orig: str) -> str:
        """Map an individual private DNS label to a clean deterministic ASCII alias."""
        key = (category, orig.lower())
        existing = self._domain_label_map.get(key)
        if existing is not None:
            return existing
        count = sum(1 for c, _ in self._domain_label_map if c == category) + 1
        if category == "trel":
            alias = f"trel{count:012x}"
        elif category == "hub":
            alias = f"Hub-{count:02d}"
        elif category == "hap":
            alias = f"Accessory-{count:02d}"
        elif category == "srpl":
            alias = f"srpl-{count:02d}"
        elif category == "matter":
            alias = f"Matter-{count:02d}"
        elif category == "host":
            alias = f"host-{count:02d}"
        else:
            alias = f"Device-{count:02d}"
        self._domain_label_map[key] = alias
        return alias

    def _anonymize_reverse_dns(self, labels: list[str]) -> str | None:
        """Anonymize `.in-addr.arpa` and `.ip6.arpa` reverse-lookup names."""
        lower = [lbl.lower() for lbl in labels]
        if len(lower) == 6 and lower[4:] == ["in-addr", "arpa"]:
            try:
                octets = bytes(int(x) for x in reversed(lower[:4]))
            except ValueError:
                return None
            mapped = self.map_ipv4(octets)
            return ".".join(str(b) for b in reversed(mapped)) + ".in-addr.arpa"

        if len(lower) == 34 and lower[32:] == ["ip6", "arpa"]:
            try:
                hex_str = "".join(reversed(lower[:32]))
                raw16 = bytes.fromhex(hex_str)
            except ValueError:
                return None
            mapped = self.map_ipv6(raw16)
            nibbles = ".".join(reversed(mapped.hex()))
            return f"{nibbles}.ip6.arpa"

        return None

    def anonymize_domain(self, name: str) -> str:
        """Anonymize a DNS/mDNS domain name using a strict protocol label allowlist."""
        stripped = name.strip(".")
        if not stripped:
            return ""
        labels = stripped.split(".")
        rev = self._anonymize_reverse_dns(labels)
        if rev is not None:
            return rev

        lower = [lbl.lower() for lbl in labels]
        if "_meshcop" in lower:
            cat = "hub"
        elif "_trel" in lower:
            cat = "trel"
        elif "_srpl-tls" in lower:
            cat = "srpl"
        elif "_hap" in lower:
            cat = "hap"
        elif any(tag in lower for tag in ("_matter", "_matterc", "_matterd")):
            cat = "matter"
        elif len(lower) == 2 and lower[1] == "local" and not lower[0].startswith("_"):
            cat = "host"
        else:
            cat = "device"

        out: list[str] = []
        for idx, lbl in enumerate(labels):
            low = lbl.lower()
            if low in SAFE_DNS_LABELS:
                out.append(low)
            elif idx == len(labels) - 2 and lower[-1] == "local" and not low.startswith("_"):
                out.append(self._map_label("host", lbl))
            else:
                out.append(self._map_label(cat, lbl))
        return ".".join(out)

    def _map_bytes_token(self, table: dict[bytes, bytes], raw: bytes, prefix: bytes, total_len: int) -> bytes:
        """Map an opaque binary identifier (partition, XPANID, etc.) to deterministic synthetic bytes."""
        mapped = table.get(raw)
        if mapped is None:
            idx = len(table) + 1
            pad_len = max(0, total_len - len(prefix) - 2)
            mapped = (prefix + (b"\x00" * pad_len) + struct.pack("!H", idx))[:total_len]
            table[raw] = mapped
        return mapped

    def _anonymize_meshcop_txt(self, kv: dict[str, bytes]) -> bytes:
        """Sanitize a `_meshcop._udp` TXT record."""
        out: dict[str, bytes | str] = {}
        if "sb" in kv and len(kv["sb"]) == 4:
            out["sb"] = kv["sb"]
        if "sq" in kv and len(kv["sq"]) == 1:
            out["sq"] = kv["sq"]
        if "tv" in kv and _is_ascii_alnum_punct(kv["tv"]):
            out["tv"] = kv["tv"]
        if "rv" in kv and _is_ascii_alnum_punct(kv["rv"]):
            out["rv"] = kv["rv"]
        if "vn" in kv:
            out["vn"] = "ExampleVendor"
        if "mn" in kv:
            out["mn"] = "BorderRouter"
        if "nn" in kv:
            out["nn"] = "DemoThreadNet"
        if kv.get("pt"):
            out["pt"] = self._map_bytes_token(self._partition_map, kv["pt"], b"\xaa\xbb", 4)
        if kv.get("xp"):
            out["xp"] = self._map_bytes_token(self._xpan_map, kv["xp"], b"\xde\xad\xbe\xef\x00\x01", 8)
        if kv.get("id"):
            out["id"] = self._map_bytes_token(self._ba_id_map, kv["id"], b"\x01" * 14, 16)
        if kv.get("xa"):
            out["xa"] = self._map_bytes_token(self._ext_addr_map, kv["xa"], b"\x02\x00\x00\x00\x00\x00", 8)
        if "omr" in kv and len(kv["omr"]) >= 9:
            plen = kv["omr"][0]
            out["omr"] = bytes([plen]) + self.map_ipv6_prefix(kv["omr"][1:9])
        return encode_txt_rdata(out)

    def _anonymize_hap_txt(self, kv: dict[str, bytes]) -> bytes:
        """Sanitize a `_hap._udp` or `_hap._tcp` TXT record."""
        out_hap: dict[str, bytes | str] = {}
        for k in _SAFE_HAP_NUMERIC_KEYS:
            if k in kv and _is_ascii_alnum_punct(kv[k]):
                out_hap[k] = kv[k]
        if "md" in kv:
            out_hap["md"] = "DemoAccessory"
        if "id" in kv:
            alias_id = self._hap_id_map.get(kv["id"])
            if alias_id is None:
                idx = len(self._hap_id_map) + 1
                alias_id = f"02:00:00:00:{(idx >> 8) & 0xFF:02X}:{idx & 0xFF:02X}"
                self._hap_id_map[kv["id"]] = alias_id
            out_hap["id"] = alias_id
        if "sh" in kv:
            out_hap["sh"] = "AAAAAA=="
        return encode_txt_rdata(out_hap)

    def _anonymize_txt(self, rr_name: str, kv: dict[str, bytes]) -> bytes:
        """Sanitize DNS-SD TXT records using strict per-service allowlists."""
        low = rr_name.lower()
        if "_meshcop._udp" in low:
            return self._anonymize_meshcop_txt(kv)
        if "_hap._udp" in low or "_hap._tcp" in low:
            return self._anonymize_hap_txt(kv)
        if "_trel._udp" in low:
            out_trel: dict[str, bytes | str] = {}
            if kv.get("xa"):
                out_trel["xa"] = self._map_bytes_token(self._ext_addr_map, kv["xa"], b"\x02\x00\x00\x00\x00\x00", 8)
            if kv.get("xp"):
                out_trel["xp"] = self._map_bytes_token(self._xpan_map, kv["xp"], b"\xde\xad\xbe\xef\x00\x01", 8)
            return encode_txt_rdata(out_trel)
        if "_srpl-tls._tcp" in low:
            out_srpl: dict[str, bytes | str] = {}
            if "dn" in kv:
                out_srpl["dn"] = "default.service.arpa"
            if "tv" in kv and _is_ascii_alnum_punct(kv["tv"]):
                out_srpl["tv"] = kv["tv"]
            return encode_txt_rdata(out_srpl)
        return b"\x00"

    def _anonymize_record(self, rr: DNSRecord) -> DNSRecord | None:
        """Rewrite a single DNS resource record or return None to drop unsupported types."""
        if rr.rtype == 41:
            if not isinstance(rr.value, list):
                return None
            safe_opts: list[EDNSOption] = []
            for opt in rr.value:
                if isinstance(opt, EDNSOption) and opt.tsr_seconds is not None:
                    if self._first_tsr is None:
                        self._first_tsr = opt.tsr_seconds
                    rebased = int(self.base_epoch) + (opt.tsr_seconds - self._first_tsr)
                    safe_opts.append(EDNSOption(code=EDNS_OPT_TSR, data=struct.pack("!I", rebased & 0xFFFFFFFF)))
            if not safe_opts:
                return None
            return DNSRecord(
                name="",
                rtype=41,
                rtype_name="OPT",
                rclass=rr.rclass,
                cache_flush=False,
                ttl=0,
                rdata=encode_edns_options(safe_opts),
                value=safe_opts,
            )

        anon_name = self.anonymize_domain(rr.name)
        new_rdata: bytes | None = None
        if rr.rtype == 1 and len(rr.rdata) == 4:
            new_rdata = self.map_ipv4(rr.rdata)
        elif rr.rtype == 28 and len(rr.rdata) == 16:
            new_rdata = self.map_ipv6(rr.rdata)
        elif rr.rtype in (2, 5, 12) and isinstance(rr.value, str):
            new_rdata = encode_name(self.anonymize_domain(rr.value))
        elif rr.rtype == 33 and isinstance(rr.value, dict):
            target = self.anonymize_domain(str(rr.value["target"]))
            new_rdata = struct.pack(
                "!HHH",
                int(rr.value["priority"]),
                int(rr.value["weight"]),
                int(rr.value["port"]),
            ) + encode_name(target)
        elif rr.rtype == 16 and isinstance(rr.value, dict):
            new_rdata = self._anonymize_txt(rr.name, rr.value)
        elif rr.rtype == 47 and isinstance(rr.value, dict):
            next_dom = self.anonymize_domain(str(rr.value["next_domain"]))
            bitmap = rr.value["type_bitmap"]
            if isinstance(bitmap, bytes):
                new_rdata = encode_name(next_dom) + bitmap

        if new_rdata is None:
            return None
        return DNSRecord(
            name=anon_name,
            rtype=rr.rtype,
            rtype_name=rr.rtype_name,
            rclass=rr.rclass,
            cache_flush=rr.cache_flush,
            ttl=rr.ttl,
            rdata=new_rdata,
        )

    def _anonymize_dns_payload(self, payload: bytes) -> bytes | None:
        """Parse, sanitize, and re-serialize an mDNS UDP payload."""
        dns = parse_dns(payload)
        if dns is None:
            return None
        questions = [
            DNSQuestion(
                name=self.anonymize_domain(q.name),
                qtype=q.qtype,
                qtype_name=q.qtype_name,
                unicast_response=q.unicast_response,
                qclass=q.qclass,
            )
            for q in dns.questions
        ]
        answers = [r for rr in dns.answers if (r := self._anonymize_record(rr)) is not None]
        authority = [r for rr in dns.authority if (r := self._anonymize_record(rr)) is not None]
        additional = [r for rr in dns.additional if (r := self._anonymize_record(rr)) is not None]

        rebuilt = build_dns_packet(
            DNSPacket(
                txid=dns.txid,
                flags=dns.flags,
                qr=dns.qr,
                questions=questions,
                answers=answers,
                authority=authority,
                additional=additional,
            )
        )
        if len(rebuilt) > 65000:
            return None
        return rebuilt

    def _anonymize_nd_options(self, options: bytes) -> bytes:
        """Sanitize ICMPv6 Neighbor Discovery / Router Advertisement options."""
        out: list[bytes] = []
        off = 0
        total = len(options)
        while off + 2 <= total:
            opt_type = options[off]
            opt_len = options[off + 1] * 8
            if opt_len <= 0 or off + opt_len > total:
                break
            opt = options[off : off + opt_len]
            if opt_type in (1, 2) and opt_len >= 8:
                out.append(struct.pack("!BB", opt_type, 1) + self.map_mac(opt[2:8]))
            elif opt_type == 3 and opt_len >= 32:
                mapped_pfx = self.map_ipv6_prefix(opt[16:24]) + b"\x00" * 8
                out.append(opt[:16] + mapped_pfx)
            elif opt_type == 5 and opt_len == 8:
                out.append(opt)
            elif opt_type == 24 and opt_len >= 8:
                raw_pfx = (opt[8:] + b"\x00" * 8)[:8]
                mapped_pfx = self.map_ipv6_prefix(raw_pfx)
                pfx_bytes_len = opt_len - 8
                padded = (mapped_pfx + b"\x00" * 16)[:pfx_bytes_len]
                out.append(opt[:8] + padded)
            elif opt_type == 25 and opt_len >= 24:
                addrs = [self.map_ipv6(opt[i : i + 16]) for i in range(8, opt_len, 16) if i + 16 <= opt_len]
                out.append(
                    struct.pack("!BBHI", 25, 1 + 2 * len(addrs), 0, struct.unpack("!I", opt[4:8])[0]) + b"".join(addrs)
                )
            off += opt_len
        return b"".join(out)

    def _anonymize_icmpv6(self, src_b: bytes, dst_b: bytes, payload: bytes) -> bytes | None:
        """Sanitize an ICMPv6 packet and recompute its IPv6 pseudo-header checksum."""
        if len(payload) < 4:
            return None
        icmp_type = payload[0]
        code = payload[1]
        if icmp_type == 134 and len(payload) >= 16:
            body = payload[4:16] + self._anonymize_nd_options(payload[16:])
        elif icmp_type in (135, 136) and len(payload) >= 24:
            target = self.map_ipv6(payload[8:24])
            body = payload[4:8] + target + self._anonymize_nd_options(payload[24:])
        elif icmp_type in (128, 129) and len(payload) >= 8:
            body = payload[4:8] + (b"\x00" * (len(payload) - 8))
        elif icmp_type == 133 and len(payload) >= 8:
            body = payload[4:8] + self._anonymize_nd_options(payload[8:])
        elif icmp_type == 143 and len(payload) >= 8:
            body = self._anonymize_mldv2(payload[4:])
        else:
            body = payload[4:8] if len(payload) >= 8 else b"\x00\x00\x00\x00"

        raw = struct.pack("!BBH", icmp_type, code, 0) + body
        csum = ipv6_l4_checksum(src_b, dst_b, IP_PROTO_ICMPV6, raw)
        return struct.pack("!BBH", icmp_type, code, csum) + body

    def _anonymize_mldv2(self, body: bytes) -> bytes:
        """Sanitize MLDv2 listener report multicast records."""
        if len(body) < 4:
            return body
        reserved, num_records = struct.unpack("!HH", body[:4])
        out = [struct.pack("!HH", reserved, 0)]
        off = 4
        kept = 0
        for _ in range(num_records):
            if off + 20 > len(body):
                break
            rec_type, aux_len, num_srcs = struct.unpack("!BBH", body[off : off + 4])
            mcast = self.map_ipv6(body[off + 4 : off + 20])
            step = 20 + num_srcs * 16 + aux_len * 4
            if off + step > len(body):
                break
            out.append(struct.pack("!BBH", rec_type, 0, 0) + mcast)
            kept += 1
            off += step
        out[0] = struct.pack("!HH", reserved, kept)
        return b"".join(out)

    def _anonymize_udp_payload(self, sport: int, dport: int, udp_body: bytes) -> bytes | None:
        """Sanitize a UDP payload (mDNS parsed, CoAP 4-byte header kept, all others zeroed)."""
        if sport == MDNS_PORT or dport == MDNS_PORT:
            return self._anonymize_dns_payload(udp_body)
        if (sport == COAP_PORT or dport == COAP_PORT) and parse_coap_header(udp_body) is not None:
            return udp_body[:4] + (b"\x00" * (len(udp_body) - 4))
        return b"\x00" * len(udp_body)

    def _anonymize_tcp_segment(self, tcp_payload: bytes) -> bytes | None:
        """Rebuild a minimal 20-byte TCP header (preserving ports, seq/ack, flags) with zeroed data."""
        if len(tcp_payload) < 20:
            return None
        sport, dport, seq, ack, data_off_raw, flags, window, _csum, urg = struct.unpack("!HHIIBBHHH", tcp_payload[:20])
        hdr_len = (data_off_raw >> 4) * 4
        app_len = max(0, len(tcp_payload) - hdr_len)
        return struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 0x50, flags, window, 0, urg) + (b"\x00" * app_len)

    def _anonymize_arp(self, dst_mac: bytes, src_mac: bytes, payload: bytes) -> bytes | None:
        """Sanitize an Ethernet IPv4 ARP packet."""
        if len(payload) < 28:
            return None
        htype, ptype, hlen, plen, oper = struct.unpack("!HHBBH", payload[:8])
        if htype != 1 or ptype != ETHERTYPE_IPV4 or hlen != 6 or plen != 4:
            return None
        sha = self.map_mac(payload[8:14])
        spa = self.map_ipv4(payload[14:18])
        tha = self.map_mac(payload[18:24])
        tpa = self.map_ipv4(payload[24:28])
        arp_body = struct.pack("!HHBBH", htype, ptype, hlen, plen, oper) + sha + spa + tha + tpa
        return dst_mac + src_mac + struct.pack("!H", ETHERTYPE_ARP) + arp_body

    def _anonymize_ipv4_frame(
        self, dst_mac: bytes, src_mac: bytes, ip_bytes: bytes, proto: int, ttl: int, l4: bytes
    ) -> bytes | None:
        """Rebuild an anonymized IPv4 Ethernet frame with valid L3 and L4 checksums."""
        src_b = self.map_ipv4(ip_bytes[12:16])
        dst_b = self.map_ipv4(ip_bytes[16:20])
        new_l4: bytes | None = None

        if proto == IP_PROTO_UDP and len(l4) >= 8:
            sport, dport = struct.unpack("!HH", l4[:4])
            new_body = self._anonymize_udp_payload(sport, dport, l4[8:])
            if new_body is None:
                return None
            udp_raw = struct.pack("!HHHH", sport, dport, 8 + len(new_body), 0) + new_body
            csum = ipv4_udp_checksum(src_b, dst_b, udp_raw)
            new_l4 = struct.pack("!HHHH", sport, dport, 8 + len(new_body), csum) + new_body
        elif proto == IP_PROTO_TCP:
            tcp_raw = self._anonymize_tcp_segment(l4)
            if tcp_raw is None:
                return None
            csum = ipv4_tcp_checksum(src_b, dst_b, tcp_raw)
            new_l4 = tcp_raw[:16] + struct.pack("!H", csum) + tcp_raw[18:]
        elif proto == IP_PROTO_ICMPV4 and len(l4) >= 8:
            icmp_raw = l4[:2] + b"\x00\x00" + l4[4:8] + (b"\x00" * (len(l4) - 8))
            csum = internet_checksum(icmp_raw)
            new_l4 = icmp_raw[:2] + struct.pack("!H", csum) + icmp_raw[4:]
        else:
            return None

        total_len = 20 + len(new_l4)
        if total_len > 65535:
            return None
        ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, 0, 0, ttl, proto, 0, src_b, dst_b)
        ip_csum = ipv4_header_checksum(ip_hdr)
        ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, 0, 0, ttl, proto, ip_csum, src_b, dst_b)
        return dst_mac + src_mac + struct.pack("!H", ETHERTYPE_IPV4) + ip_hdr + new_l4

    def _anonymize_ipv6_frame(
        self, dst_mac: bytes, src_mac: bytes, ip_bytes: bytes, proto: int, ttl: int, l4: bytes
    ) -> bytes | None:
        """Rebuild an anonymized IPv6 Ethernet frame with valid L4 checksums."""
        src_b = self.map_ipv6(ip_bytes[8:24])
        dst_b = self.map_ipv6(ip_bytes[24:40])
        # Keep solicited-node multicast destination MAC synchronized with remapped IPv6 destination.
        if dst_b[:13] == bytes.fromhex("ff0200000000000000000001ff"):
            dst_mac = b"\x33\x33\xff" + dst_b[13:16]

        new_l4: bytes | None = None
        if proto == IP_PROTO_UDP and len(l4) >= 8:
            sport, dport = struct.unpack("!HH", l4[:4])
            new_body = self._anonymize_udp_payload(sport, dport, l4[8:])
            if new_body is None:
                return None
            udp_raw = struct.pack("!HHHH", sport, dport, 8 + len(new_body), 0) + new_body
            csum = ipv6_l4_checksum(src_b, dst_b, IP_PROTO_UDP, udp_raw)
            new_l4 = struct.pack("!HHHH", sport, dport, 8 + len(new_body), csum) + new_body
        elif proto == IP_PROTO_ICMPV6:
            new_l4 = self._anonymize_icmpv6(src_b, dst_b, l4)
        elif proto == IP_PROTO_TCP:
            tcp_raw = self._anonymize_tcp_segment(l4)
            if tcp_raw is None:
                return None
            csum = ipv6_l4_checksum(src_b, dst_b, IP_PROTO_TCP, tcp_raw)
            new_l4 = tcp_raw[:16] + struct.pack("!H", csum) + tcp_raw[18:]
        else:
            return None

        if new_l4 is None or len(new_l4) > 65535:
            return None
        ip6_hdr = struct.pack("!IHBB16s16s", 0x60000000, len(new_l4), proto, ttl, src_b, dst_b)
        return dst_mac + src_mac + struct.pack("!H", ETHERTYPE_IPV6) + ip6_hdr + new_l4

    def anonymize_packet(self, pkt: PcapPacket) -> PcapPacket | None:
        """Anonymize a single `PcapPacket`, or return `None` if dropped by allowlist rules."""
        if self._first_ts is None:
            self._first_ts = pkt.timestamp
        shifted_ts = self.base_epoch + (pkt.timestamp - self._first_ts)

        eth = parse_ethernet(pkt.data)
        if eth is None:
            return None
        dst_mac = self.map_mac(parse_mac(eth.dst_mac))
        src_mac = self.map_mac(parse_mac(eth.src_mac))

        if eth.ethertype == ETHERTYPE_ARP:
            rebuilt = self._anonymize_arp(dst_mac, src_mac, eth.payload)
        else:
            ip_pkt = parse_ip(eth)
            if ip_pkt is None:
                return None
            if ip_pkt.version == 4:
                rebuilt = self._anonymize_ipv4_frame(
                    dst_mac, src_mac, eth.payload, ip_pkt.proto, ip_pkt.ttl, ip_pkt.payload
                )
            else:
                rebuilt = self._anonymize_ipv6_frame(
                    dst_mac, src_mac, eth.payload, ip_pkt.proto, ip_pkt.ttl, ip_pkt.payload
                )

        if rebuilt is None:
            return None
        return PcapPacket(timestamp=shifted_ts, data=rebuilt, orig_len=len(rebuilt))


def slice_and_anonymize_pcap(
    src_path: str | Path,
    dst_path: str | Path,
    *,
    start_offset: float = 0.0,
    duration: float | None = None,
    max_packets: int | None = None,
    base_epoch: float = DEFAULT_BASE_EPOCH,
) -> AnonymizeStats:
    """Slice an optional time/count window from `src_path` and write an anonymized PCAP to `dst_path`.

    Args:
        src_path: Input `.pcap` file path.
        dst_path: Output anonymized `.pcap` file path.
        start_offset: Seconds after packet 0 in `src_path` to begin extracting.
        duration: Optional maximum window duration in seconds from `start_offset`.
        max_packets: Optional maximum number of anonymized output packets.
        base_epoch: Synthetic UNIX timestamp assigned to the first output packet.

    Returns:
        `AnonymizeStats` summarizing packet and identifier counts.
    """
    anon = PcapAnonymizer(base_epoch=base_epoch)
    t0: float | None = None
    in_count = 0
    dropped = 0
    out_packets: list[PcapPacket] = []

    for pkt in iter_pcap(src_path):
        if t0 is None:
            t0 = pkt.timestamp
        rel = pkt.timestamp - t0
        if rel < start_offset:
            continue
        if duration is not None and rel >= start_offset + duration:
            break
        in_count += 1
        sanitized = anon.anonymize_packet(pkt)
        if sanitized is None:
            dropped += 1
            continue
        out_packets.append(sanitized)
        if max_packets is not None and len(out_packets) >= max_packets:
            break

    write_pcap(dst_path, out_packets)
    return AnonymizeStats(
        input_packets=in_count,
        output_packets=len(out_packets),
        dropped_packets=dropped,
        unique_macs=anon.unique_macs,
        unique_ipv4s=anon.unique_ipv4s,
        unique_ipv6s=anon.unique_ipv6s,
        unique_ipv6_prefixes=anon.unique_ipv6_prefixes,
        unique_names=anon.unique_names,
    )
