from __future__ import annotations

import socket
import struct
from pathlib import Path

import pytest

from homekit_thread_debugger.mdns import (
    EDNS_OPT_TSR,
    MDNS_PORT,
    MDNS_V4,
    MDNS_V6,
    DNSPacket,
    DNSRecord,
    EDNSOption,
    build_dns_packet,
    encode_edns_options,
    encode_txt_rdata,
)
from homekit_thread_debugger.pcap import (
    COAP_PORT,
    ETHERTYPE_IPV4,
    ETHERTYPE_IPV6,
    ETHERTYPE_VLAN,
    IP_PROTO_ICMPV6,
    IP_PROTO_TCP,
    IP_PROTO_UDP,
    PcapPacket,
    analyze_pcap,
    build_coap_ping,
    internet_checksum,
    ipv4_header_checksum,
    ipv4_udp_checksum,
    ipv6_l4_checksum,
    iter_pcap,
    parse_coap_header,
    parse_ethernet,
    parse_icmpv6_ra,
    parse_ip,
    parse_mac,
    write_pcap,
)


def _eth_header(src_mac: str, dst_mac: str, ethertype: int, vlan_id: int | None = None) -> bytes:
    base = parse_mac(dst_mac) + parse_mac(src_mac)
    if vlan_id is not None:
        return base + struct.pack("!HHH", ETHERTYPE_VLAN, vlan_id, ethertype)
    return base + struct.pack("!H", ethertype)


def _build_ipv4_udp(
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    payload: bytes,
    *,
    vlan_id: int | None = None,
) -> bytes:
    src_b = socket.inet_aton(src_ip)
    dst_b = socket.inet_aton(dst_ip)
    udp_len = 8 + len(payload)
    udp_hdr = struct.pack("!HHHH", sport, dport, udp_len, 0) + payload
    udp_csum = ipv4_udp_checksum(src_b, dst_b, udp_hdr)
    udp_seg = struct.pack("!HHHH", sport, dport, udp_len, udp_csum) + payload

    total_len = 20 + len(udp_seg)
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, 0, 0, 64, IP_PROTO_UDP, 0, src_b, dst_b)
    ip_csum = ipv4_header_checksum(ip_hdr)
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, 0, 0, 64, IP_PROTO_UDP, ip_csum, src_b, dst_b)
    return _eth_header("02:00:00:00:00:01", "01:00:5e:00:00:fb", ETHERTYPE_IPV4, vlan_id=vlan_id) + ip_hdr + udp_seg


def _build_ipv6_packet(
    src_ip: str,
    dst_ip: str,
    proto: int,
    payload: bytes,
    *,
    hop_by_hop: bool = False,
) -> bytes:
    src_b = socket.inet_pton(socket.AF_INET6, src_ip)
    dst_b = socket.inet_pton(socket.AF_INET6, dst_ip)
    if proto == IP_PROTO_UDP and len(payload) >= 8:
        csum = ipv6_l4_checksum(src_b, dst_b, IP_PROTO_UDP, payload)
        payload = payload[:6] + struct.pack("!H", csum) + payload[8:]
    elif proto == IP_PROTO_ICMPV6 and len(payload) >= 4:
        csum = ipv6_l4_checksum(src_b, dst_b, IP_PROTO_ICMPV6, payload)
        payload = payload[:2] + struct.pack("!H", csum) + payload[4:]

    ext = b""
    nh = proto
    if hop_by_hop:
        # 8-byte Hop-by-Hop header (next_hdr=proto, hdr_ext_len=0 -> 8 bytes total)
        ext = struct.pack("!BB6x", proto, 0)
        nh = 0

    body = ext + payload
    ip6_hdr = struct.pack("!IHBB16s16s", 0x60000000, len(body), nh, 64, src_b, dst_b)
    return _eth_header("02:00:00:00:00:02", "33:33:00:00:00:fb", ETHERTYPE_IPV6) + ip6_hdr + body


def _build_ipv6_udp(src_ip: str, dst_ip: str, sport: int, dport: int, payload: bytes) -> bytes:
    udp_seg = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    return _build_ipv6_packet(src_ip, dst_ip, IP_PROTO_UDP, udp_seg)


def _build_ra_payload(prefix: str, route_prefix: str, src_mac: str = "02:00:00:00:00:09") -> bytes:
    # Type 134, code 0, csum 0, hop 64, flags 0, lifetime 1800, reachable 0, retrans 0
    ra_hdr = struct.pack("!BBHBBHII", 134, 0, 0, 64, 0, 1800, 0, 0)
    sll = struct.pack("!BB", 1, 1) + parse_mac(src_mac)
    pio = struct.pack("!BBBBII4x", 3, 4, 64, 0xC0, 1800, 900) + socket.inet_pton(socket.AF_INET6, prefix)
    rio = struct.pack("!BBBBI", 24, 2, 64, 0x08, 1800) + socket.inet_pton(socket.AF_INET6, route_prefix)[:8]
    return ra_hdr + sll + pio + rio


def test_pcap_write_and_read_roundtrip_and_truncation(tmp_path: Path) -> None:
    pcap_path = tmp_path / "sample.pcap"
    frame = _build_ipv4_udp("192.0.2.10", MDNS_V4, MDNS_PORT, MDNS_PORT, b"hello", vlan_id=10)
    written = write_pcap(
        pcap_path,
        [
            PcapPacket(timestamp=1700000000.125, data=frame, orig_len=len(frame)),
            PcapPacket(timestamp=1700000001.5, data=frame, orig_len=len(frame)),
        ],
    )
    assert written == 2

    packets = list(iter_pcap(pcap_path))
    assert len(packets) == 2
    assert abs(packets[0].timestamp - 1700000000.125) < 1e-5
    assert packets[1].data == frame

    # Append a truncated trailing record; reader must ignore it safely.
    with pcap_path.open("ab") as fp:
        fp.write(struct.pack("<IIII", 1700000002, 0, 50, 50) + b"\x00" * 10)
    assert len(list(iter_pcap(pcap_path))) == 2


def test_pcap_invalid_magic_raises(tmp_path: Path) -> None:
    bad = tmp_path / "bad.pcap"
    bad.write_bytes(b"not a pcap header at all!!!!")
    with pytest.raises(ValueError, match="Unsupported PCAP magic"):
        list(iter_pcap(bad))


def test_ethernet_vlan_ip_checksums_and_ext_headers() -> None:
    frame = _build_ipv4_udp("192.0.2.10", MDNS_V4, MDNS_PORT, MDNS_PORT, b"test", vlan_id=42)
    eth = parse_ethernet(frame)
    assert eth is not None
    assert eth.vlan_id == 42
    assert eth.ethertype == ETHERTYPE_IPV4
    ip_pkt = parse_ip(eth)
    assert ip_pkt is not None
    assert ip_pkt.src == "192.0.2.10"
    assert ip_pkt.proto == IP_PROTO_UDP
    # Verify IPv4 header checksum verifies to 0
    assert internet_checksum(eth.payload[:20]) == 0

    ra_bytes = _build_ra_payload("fd00:1:1:1::", "fd00:1:1:2::")
    v6_frame = _build_ipv6_packet("fe80::1", "ff02::1", IP_PROTO_ICMPV6, ra_bytes, hop_by_hop=True)
    eth6 = parse_ethernet(v6_frame)
    assert eth6 is not None
    ip6 = parse_ip(eth6)
    assert ip6 is not None
    assert ip6.proto == IP_PROTO_ICMPV6
    ra = parse_icmpv6_ra(ip6.payload)
    assert ra is not None
    assert ra.source_ll_mac == "02:00:00:00:00:09"
    assert len(ra.prefixes) == 1
    assert ra.prefixes[0].prefix == "fd00:1:1:1::"
    assert len(ra.routes) == 1
    assert ra.routes[0].prefix == "fd00:1:1:2::"


def test_parse_coap_header() -> None:
    coap = parse_coap_header(struct.pack("!BBH", 0x40, 0x01, 0x1234))
    assert coap is not None
    assert coap.version == 1
    assert coap.code_class == 0
    assert coap.code_detail == 1
    assert coap.msg_id == 0x1234
    assert parse_coap_header(b"\x00\x00\x00\x00") is None

    ping_wire = build_coap_ping(0x5678)
    decoded = parse_coap_header(ping_wire)
    assert decoded is not None
    assert decoded.version == 1
    assert decoded.msg_type == 0
    assert decoded.code_class == 0
    assert decoded.code_detail == 0
    assert decoded.msg_id == 0x5678


def test_analyze_pcap_healthy_baseline(tmp_path: Path) -> None:
    pcap_path = tmp_path / "healthy.pcap"
    txt = encode_txt_rdata(
        {
            "sb": bytes.fromhex("000007b1"),
            "pt": bytes.fromhex("a1b2c3d4"),
            "nn": "DemoNet",
        }
    )
    dns = build_dns_packet(
        DNSPacket(
            txid=0,
            flags=0x8400,
            qr=1,
            answers=[
                DNSRecord(
                    name="AppleTV-01._meshcop._udp.local",
                    rtype=16,
                    rtype_name="TXT",
                    rclass=1,
                    cache_flush=True,
                    ttl=4500,
                    rdata=txt,
                )
            ],
        )
    )
    echo_req = struct.pack("!BBHHH", 128, 0, 0, 0x0042, 1) + b"ping"
    echo_rep = struct.pack("!BBHHH", 129, 0, 0, 0x0042, 1) + b"ping"
    coap_payload = struct.pack("!BBH", 0x40, 0x01, 7)

    packets = [
        PcapPacket(1000.0, _build_ipv4_udp("192.0.2.10", MDNS_V4, MDNS_PORT, MDNS_PORT, dns), 0),
        PcapPacket(1000.1, _build_ipv6_udp("fe80::10", MDNS_V6, MDNS_PORT, MDNS_PORT, dns), 0),
        PcapPacket(
            1001.0,
            _build_ipv6_packet(
                "fe80::10", "ff02::1", IP_PROTO_ICMPV6, _build_ra_payload("fd00:1:1:1::", "fd00:1:1:1::")
            ),
            0,
        ),
        PcapPacket(
            1002.0,
            _build_ipv6_packet("fd00:1:1:1::2", "fd00:1:1:1::99", IP_PROTO_ICMPV6, echo_req),
            0,
        ),
        PcapPacket(
            1002.025,
            _build_ipv6_packet("fd00:1:1:1::99", "fd00:1:1:1::2", IP_PROTO_ICMPV6, echo_rep),
            0,
        ),
        PcapPacket(1003.0, _build_ipv6_udp("fd00:1:1:1::2", "fd00:1:1:1::99", 50000, COAP_PORT, coap_payload), 0),
    ]
    write_pcap(pcap_path, packets)

    analysis = analyze_pcap(pcap_path, bucket_seconds=2.0)
    assert analysis.verdict == "OK"
    assert analysis.total_packets == 6
    assert analysis.total_goodbyes == 0
    assert analysis.thread_partitions == ["a1b2c3d4"]
    assert analysis.omr_prefixes == ["fd00:1:1:1::/64"]
    assert len(analysis.border_routers) == 1
    assert analysis.border_routers[0].roles == ["Leader+PriBBR"]
    assert analysis.coap_packets == 1
    assert analysis.echo_stats.paired == 1
    assert analysis.echo_stats.median_ms is not None
    assert abs(analysis.echo_stats.median_ms - 25.0) < 0.2
    assert analysis.to_dict()["verdict"] == "OK"


def test_analyze_pcap_detects_storm_partitions_tsr_and_rst(tmp_path: Path) -> None:
    pcap_path = tmp_path / "storm.pcap"
    opt_rr = DNSRecord(
        name="",
        rtype=41,
        rtype_name="OPT",
        rclass=1440,
        cache_flush=False,
        ttl=0,
        rdata=encode_edns_options([EDNSOption(code=EDNS_OPT_TSR, data=struct.pack("!I", 999))]),
    )

    def _goodbye_pkt(s_num: str, partition: str, hub: str) -> bytes:
        hap_txt = encode_txt_rdata({"s#": s_num, "c#": "1"})
        mesh_txt = encode_txt_rdata({"sb": bytes.fromhex("000005b1"), "pt": bytes.fromhex(partition)})
        return build_dns_packet(
            DNSPacket(
                txid=0,
                flags=0x8400,
                qr=1,
                answers=[
                    DNSRecord(
                        name="Bulb-01._hap._udp.local",
                        rtype=16,
                        rtype_name="TXT",
                        rclass=1,
                        cache_flush=True,
                        ttl=0,
                        rdata=hap_txt,
                    ),
                    DNSRecord(
                        name=f"{hub}._meshcop._udp.local",
                        rtype=16,
                        rtype_name="TXT",
                        rclass=1,
                        cache_flush=True,
                        ttl=4500,
                        rdata=mesh_txt,
                    ),
                ],
                additional=[opt_rr],
            )
        )

    packets: list[PcapPacket] = []
    # 55 Goodbye packets across two split Thread partitions with HAP state change
    for idx in range(55):
        s_num = "1" if idx < 25 else "2"
        pt = "aaaa1111" if idx % 2 == 0 else "bbbb2222"
        hub = "Hub-01" if idx % 2 == 0 else "Hub-02"
        raw_dns = _goodbye_pkt(s_num, pt, hub)
        frame = _build_ipv4_udp(f"192.0.2.{10 + (idx % 2)}", MDNS_V4, MDNS_PORT, MDNS_PORT, raw_dns)
        packets.append(PcapPacket(2000.0 + idx * 0.05, frame, len(frame)))

    # Add two different OMR prefixes via RA
    ra1 = _build_ipv6_packet("fe80::10", "ff02::1", IP_PROTO_ICMPV6, _build_ra_payload("fd00:1:1:1::", "fd00:1:1:1::"))
    ra2 = _build_ipv6_packet("fe80::11", "ff02::1", IP_PROTO_ICMPV6, _build_ra_payload("fd00:1:1:2::", "fd00:1:1:2::"))
    packets.append(PcapPacket(2003.0, ra1, len(ra1)))
    packets.append(PcapPacket(2003.1, ra2, len(ra2)))

    # Add one TCP RST packet
    src_b = socket.inet_aton("192.0.2.10")
    dst_b = socket.inet_aton("192.0.2.11")
    tcp_rst = struct.pack("!HHIIBBHHH", 50000, 49152, 1, 0, 0x50, 0x04, 0, 0, 0)
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40, 0, 0, 64, IP_PROTO_TCP, 0, src_b, dst_b)
    tcp_frame = _eth_header("02:00:00:00:00:01", "02:00:00:00:00:02", ETHERTYPE_IPV4) + ip_hdr + tcp_rst
    packets.append(PcapPacket(2003.2, tcp_frame, len(tcp_frame)))

    write_pcap(pcap_path, packets)
    analysis = analyze_pcap(pcap_path, bucket_seconds=1.0)
    codes = {f.code for f in analysis.findings}
    assert analysis.verdict == "STORM"
    assert "GOODBYE_STORM" in codes
    assert "MULTIPLE_THREAD_PARTITIONS" in codes
    assert "MULTIPLE_OMR_PREFIXES" in codes
    assert analysis.total_goodbyes == 55
    assert analysis.hap_state_changes == 1
    assert analysis.tsr_values_seen == 1
    assert analysis.tcp_rst_count == 1
