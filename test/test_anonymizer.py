from __future__ import annotations

import re
import socket
import struct
from pathlib import Path

from homekit_thread_debugger.anonymizer import (
    DEFAULT_BASE_EPOCH,
    ETHERTYPE_ARP,
    PcapAnonymizer,
    slice_and_anonymize_pcap,
)
from homekit_thread_debugger.mdns import (
    EDNS_OPT_TSR,
    MDNS_PORT,
    MDNS_V4,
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
    ETHERTYPE_IPV4,
    ETHERTYPE_IPV6,
    IP_PROTO_ICMPV6,
    IP_PROTO_UDP,
    PcapPacket,
    analyze_pcap,
    internet_checksum,
    ipv4_header_checksum,
    ipv4_udp_checksum,
    ipv6_l4_checksum,
    iter_pcap,
    parse_ethernet,
    parse_icmpv6_ra,
    parse_ip,
    parse_mac,
    write_pcap,
)

FIXTURES_DIR = Path(__file__).parent / "fixtures"
STORM_FIXTURE = FIXTURES_DIR / "storm_rejoin_anon.pcap"
HEALTHY_FIXTURE = FIXTURES_DIR / "quiet_healthy_anon.pcap"

_ALLOWED_DNS_LABEL_RE = re.compile(
    r"^(Hub-\d+|Accessory-\d+|Device-\d+|Matter-\d+|host-\d+|srpl-\d+|trel[0-9a-f]{12}|"
    r"_[a-z0-9-]+|[0-9a-f]+|local|arpa|in-addr|ip6|dns-sd|default|service|udp|tcp|b|db|r|dr|lb)$"
)
_ALLOWED_TXT_KEYS = frozenset(
    {
        "c#",
        "ci",
        "dn",
        "ff",
        "id",
        "md",
        "mn",
        "nn",
        "omr",
        "pt",
        "pv",
        "rv",
        "s#",
        "sb",
        "sf",
        "sh",
        "sq",
        "tv",
        "vn",
        "xa",
        "xp",
    }
)
_ALLOWED_TXT_STRING_VALS = frozenset(
    {"DemoAccessory", "BorderRouter", "DemoThreadNet", "ExampleVendor", "default.service.arpa", "AAAAAA=="}
)


def _make_raw_ipv4_mdns(src_mac: str, src_ip: str, dns_bytes: bytes) -> bytes:
    src_b = socket.inet_aton(src_ip)
    dst_b = socket.inet_aton(MDNS_V4)
    udp_raw = struct.pack("!HHHH", MDNS_PORT, MDNS_PORT, 8 + len(dns_bytes), 0) + dns_bytes
    udp_seg = (
        struct.pack("!HHHH", MDNS_PORT, MDNS_PORT, 8 + len(dns_bytes), ipv4_udp_checksum(src_b, dst_b, udp_raw))
        + dns_bytes
    )
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp_seg), 0, 0, 255, IP_PROTO_UDP, 0, src_b, dst_b)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp_seg), 0, 0, 255, IP_PROTO_UDP, ipv4_header_checksum(ip_hdr), src_b, dst_b
    )
    return parse_mac("01:00:5e:00:00:fb") + parse_mac(src_mac) + struct.pack("!H", ETHERTYPE_IPV4) + ip_hdr + udp_seg


def test_anonymizer_strips_private_identifiers_and_recomputes_checksums(tmp_path: Path) -> None:
    secret_meshcop_txt = encode_txt_rdata(
        {
            "sb": bytes.fromhex("000007b1"),
            "pt": bytes.fromhex("12345678"),
            "nn": "PrivateHomeWiFi",
            "vn": "RealVendorInc",
            "mn": "SecretModel99",
            "xp": bytes.fromhex("1122334455667788"),
            "id": bytes(range(16)),
            "custom_field": "private-metadata",
        }
    )
    secret_airplay_txt = encode_txt_rdata({"deviceid": "AA:BB:CC:DD:EE:FF", "serialNumber": "SN999999"})
    # EDNS0 option 4 (Apple OWNER MAC) + option 65002 (TSR)
    edns_opt = DNSRecord(
        name="",
        rtype=41,
        rtype_name="OPT",
        rclass=1440,
        cache_flush=False,
        ttl=0,
        rdata=encode_edns_options(
            [
                EDNSOption(code=4, data=b"\x00\x00\xaa\xbb\xcc\xdd\xee\xff"),
                EDNSOption(code=EDNS_OPT_TSR, data=struct.pack("!I", 1797500000)),
            ]
        ),
    )

    dns_bytes = build_dns_packet(
        DNSPacket(
            txid=0,
            flags=0x8400,
            qr=1,
            questions=[DNSQuestion(name="SecretRoom._meshcop._udp.local", qtype=16, qtype_name="TXT")],
            answers=[
                DNSRecord(
                    name="SecretRoom._meshcop._udp.local",
                    rtype=16,
                    rtype_name="TXT",
                    rclass=1,
                    cache_flush=True,
                    ttl=4500,
                    rdata=secret_meshcop_txt,
                ),
                DNSRecord(
                    name="PrivateSpeaker._airplay._tcp.local",
                    rtype=16,
                    rtype_name="TXT",
                    rclass=1,
                    cache_flush=True,
                    ttl=4500,
                    rdata=secret_airplay_txt,
                ),
                DNSRecord(
                    name="PrivateHost.local",
                    rtype=1,
                    rtype_name="A",
                    rclass=1,
                    cache_flush=True,
                    ttl=120,
                    rdata=socket.inet_aton("10.20.30.40"),
                ),
                DNSRecord(
                    name="PrivateHost.local",
                    rtype=28,
                    rtype_name="AAAA",
                    rclass=1,
                    cache_flush=True,
                    ttl=120,
                    rdata=socket.inet_pton(socket.AF_INET6, "fd99:abcd:ef01:2345::77"),
                ),
                DNSRecord(
                    name="40.30.20.10.in-addr.arpa",
                    rtype=12,
                    rtype_name="PTR",
                    rclass=1,
                    cache_flush=False,
                    ttl=120,
                    rdata=encode_name("PrivateHost.local"),
                ),
            ],
            additional=[edns_opt],
        )
    )

    raw_src = tmp_path / "raw.pcap"
    anon_dst = tmp_path / "anon.pcap"
    frame = _make_raw_ipv4_mdns("aa:bb:cc:dd:ee:ff", "10.20.30.40", dns_bytes)
    # Include an ARP frame and an unknown EtherType frame (0x88cc LLDP) that must be dropped.
    arp_body = (
        struct.pack("!HHBBH", 1, ETHERTYPE_IPV4, 6, 4, 1)
        + parse_mac("aa:bb:cc:dd:ee:ff")
        + socket.inet_aton("10.20.30.40")
        + b"\x00" * 6
        + socket.inet_aton("10.20.30.1")
    )
    arp_frame = (
        parse_mac("ff:ff:ff:ff:ff:ff") + parse_mac("aa:bb:cc:dd:ee:ff") + struct.pack("!H", ETHERTYPE_ARP) + arp_body
    )
    lldp_frame = (
        parse_mac("01:80:c2:00:00:0e") + parse_mac("aa:bb:cc:dd:ee:ff") + struct.pack("!H", 0x88CC) + b"SecretSwitch"
    )

    write_pcap(
        raw_src,
        [
            PcapPacket(1797500000.25, frame, len(frame)),
            PcapPacket(1797500001.50, arp_frame, len(arp_frame)),
            PcapPacket(1797500002.00, lldp_frame, len(lldp_frame)),
        ],
    )

    stats = slice_and_anonymize_pcap(raw_src, anon_dst)
    assert stats.input_packets == 3
    assert stats.output_packets == 2
    assert stats.dropped_packets == 1

    raw_out = anon_dst.read_bytes()
    for forbidden in (
        b"SecretRoom",
        b"PrivateHomeWiFi",
        b"RealVendorInc",
        b"SecretModel99",
        b"private-metadata",
        b"SN999999",
        b"PrivateHost",
        b"SecretSwitch",
        bytes.fromhex("aabbccddeeff"),
        socket.inet_aton("10.20.30.40"),
        bytes.fromhex("fd99abcdef012345"),
    ):
        assert forbidden not in raw_out

    out_pkts = list(iter_pcap(anon_dst))
    assert abs(out_pkts[0].timestamp - DEFAULT_BASE_EPOCH) < 1e-4
    assert abs(out_pkts[1].timestamp - (DEFAULT_BASE_EPOCH + 1.25)) < 1e-4

    eth = parse_ethernet(out_pkts[0].data)
    assert eth is not None
    assert eth.src_mac == "02:00:00:00:00:01"
    # Verify recomputed IPv4 header checksum is valid
    assert internet_checksum(eth.payload[:20]) == 0
    ip_pkt = parse_ip(eth)
    assert ip_pkt is not None
    assert ip_pkt.src == "192.0.2.10"
    dns = parse_dns(ip_pkt.payload[8:])
    assert dns is not None
    # Verify EDNS0 Option 4 was dropped while OPT 65002 TSR was rebased to DEFAULT_BASE_EPOCH
    assert dns.tsr_values == [int(DEFAULT_BASE_EPOCH)]
    opt_rr = next(rr for rr in dns.additional if rr.rtype == 41)
    assert [opt.code for opt in opt_rr.value] == [EDNS_OPT_TSR]
    # Verify AirPlay TXT was scrubbed empty
    airplay_rr = next(rr for rr in dns.answers if "_airplay._tcp" in rr.name)
    assert airplay_rr.value == {}


def test_anonymizer_ipv6_prefix_and_solicited_node_consistency() -> None:
    anon = PcapAnonymizer()
    a1 = anon.map_ipv6(socket.inet_pton(socket.AF_INET6, "fd12:3456:789a:bcde::10"))
    a2 = anon.map_ipv6(socket.inet_pton(socket.AF_INET6, "fd12:3456:789a:bcde::20"))
    b1 = anon.map_ipv6(socket.inet_pton(socket.AF_INET6, "fd99:8877:6655:4433::10"))
    # Same /64 prefix preserved, distinct prefix gets distinct synthetic /64
    assert a1[:8] == a2[:8]
    assert a1[:8] != b1[:8]
    assert a1[:6] == bytes.fromhex("fd0000010001")

    # Solicited-node multicast matches the mapped unicast address's trailing 24 bits
    sn = anon.map_ipv6(socket.inet_pton(socket.AF_INET6, "ff02::1:ff00:10"))
    assert sn[13:16] == a1[13:16]

    # ICMPv6 RA checksum validity after anonymization
    ra_hdr = struct.pack("!BBHBBHII", 134, 0, 0, 64, 0, 1800, 0, 0)
    pio = struct.pack("!BBBBII4x", 3, 4, 64, 0xC0, 1800, 900) + socket.inet_pton(
        socket.AF_INET6, "fd12:3456:789a:bcde::"
    )
    src_b = socket.inet_pton(socket.AF_INET6, "fe80::dead:beef")
    dst_b = socket.inet_pton(socket.AF_INET6, "ff02::1")
    ra_raw = ra_hdr + pio
    csum = ipv6_l4_checksum(src_b, dst_b, IP_PROTO_ICMPV6, ra_raw)
    ra_pkt = ra_raw[:2] + struct.pack("!H", csum) + ra_raw[4:]
    ip6_hdr = struct.pack("!IHBB16s16s", 0x60000000, len(ra_pkt), IP_PROTO_ICMPV6, 255, src_b, dst_b)
    frame = (
        parse_mac("33:33:00:00:00:01")
        + parse_mac("11:22:33:44:55:66")
        + struct.pack("!H", ETHERTYPE_IPV6)
        + ip6_hdr
        + ra_pkt
    )

    sanitized = anon.anonymize_packet(PcapPacket(100.0, frame, len(frame)))
    assert sanitized is not None
    eth = parse_ethernet(sanitized.data)
    assert eth is not None
    ip6 = parse_ip(eth)
    assert ip6 is not None
    ra = parse_icmpv6_ra(ip6.payload)
    assert ra is not None
    assert ra.prefixes[0].prefix == socket.inet_ntop(socket.AF_INET6, a1[:8] + b"\x00" * 8)
    # Re-verifying ICMPv6 checksum over anonymized IPv6 pseudo-header must yield 0
    s_src = socket.inet_pton(socket.AF_INET6, ip6.src)
    s_dst = socket.inet_pton(socket.AF_INET6, ip6.dst)
    pseudo = s_src + s_dst + struct.pack("!I3xB", len(ip6.payload), IP_PROTO_ICMPV6)
    assert internet_checksum(pseudo + ip6.payload) == 0


def test_analyze_storm_rejoin_fixture() -> None:
    assert STORM_FIXTURE.exists()
    analysis = analyze_pcap(STORM_FIXTURE, bucket_seconds=1.0)
    codes = {f.code for f in analysis.findings}
    assert analysis.verdict == "STORM"
    assert "GOODBYE_STORM" in codes
    assert "MDNS_FLOOD" in codes
    assert analysis.total_packets == 320
    assert analysis.total_goodbyes >= 200
    assert analysis.tsr_values_seen >= 50
    assert analysis.mdns_v4_packets > 100
    assert analysis.mdns_v6_packets > 100
    assert len(analysis.omr_prefixes) >= 2


def test_analyze_quiet_healthy_fixture() -> None:
    assert HEALTHY_FIXTURE.exists()
    analysis = analyze_pcap(HEALTHY_FIXTURE, bucket_seconds=5.0)
    assert analysis.verdict == "OK"
    assert [f.code for f in analysis.findings] == ["HEALTHY_CAPTURE"]
    assert analysis.total_packets == 276
    assert len(analysis.border_routers) >= 10
    assert len(analysis.thread_partitions) == 1
    assert len(analysis.omr_prefixes) == 1
    assert analysis.echo_stats.requests == 16
    assert analysis.echo_stats.paired == 16
    assert analysis.echo_stats.loss_pct == 0.0
    assert analysis.echo_stats.median_ms is not None
    assert 5.0 < analysis.echo_stats.median_ms < 200.0


def _assert_clean_dns_payload(payload: bytes, fixture_name: str) -> None:
    dns = parse_dns(payload)
    assert dns is not None
    names = [q.name for q in dns.questions] + [rr.name for rr in dns.all_records]
    for rr in dns.all_records:
        if rr.rtype in (2, 5, 12) and isinstance(rr.value, str):
            names.append(rr.value)
        elif rr.rtype == 33 and isinstance(rr.value, dict):
            names.append(str(rr.value["target"]))
        elif rr.rtype == 47 and isinstance(rr.value, dict):
            names.append(str(rr.value["next_domain"]))
        elif rr.rtype == 1 and isinstance(rr.value, str):
            assert rr.value.startswith(("192.0.2.", "198.51.100.", "203.0.113."))
        elif rr.rtype == 28 and isinstance(rr.value, str):
            assert rr.value.startswith(("fe80::a000:", "fd00:1:1:"))
        elif rr.rtype == 16 and isinstance(rr.value, dict):
            for key, raw_val in rr.value.items():
                assert key in _ALLOWED_TXT_KEYS, f"Unexpected TXT key {key!r} in {fixture_name}"
                if key not in ("sb", "sq", "pt", "xp", "id", "xa", "omr"):
                    text_val = raw_val.decode("ascii")
                    assert (
                        text_val in _ALLOWED_TXT_STRING_VALS or re.fullmatch(r"[0-9A-Fa-f.]+", text_val) is not None
                    ), f"Unexpected TXT value {key}={text_val!r} in {fixture_name}"
    for domain in names:
        for label in domain.split(".") if domain else []:
            assert label.isascii(), f"Non-ASCII DNS label {label!r} in {fixture_name}"
            assert _ALLOWED_DNS_LABEL_RE.match(label), f"Unexpected DNS label {label!r} in {fixture_name}"


def test_strict_privacy_audit_on_committed_pcap_fixtures() -> None:
    """Enforce zero private MACs, IPs, DNS labels, TXT values, or non-ASCII text in committed PCAP fixtures."""
    for fixture in sorted(FIXTURES_DIR.glob("*.pcap")):
        for pkt in iter_pcap(fixture):
            # All fixture timestamps must be in synthetic 2026-01-01 window
            assert DEFAULT_BASE_EPOCH <= pkt.timestamp < DEFAULT_BASE_EPOCH + 86400.0
            eth = parse_ethernet(pkt.data)
            assert eth is not None
            for mac in (eth.src_mac, eth.dst_mac):
                assert mac.startswith(("02:00:00:00:", "01:00:5e:", "33:33:")) or mac in (
                    "ff:ff:ff:ff:ff:ff",
                    "00:00:00:00:00:00",
                ), f"Non-synthetic MAC {mac} in {fixture.name}"

            ip_pkt = parse_ip(eth)
            if ip_pkt is None:
                continue
            if ip_pkt.version == 4:
                for addr in (ip_pkt.src, ip_pkt.dst):
                    assert addr.startswith(("192.0.2.", "198.51.100.", "203.0.113.", "224.", "239.")) or addr in (
                        socket.inet_ntoa(b"\x00\x00\x00\x00"),
                        "255.255.255.255",
                    ), f"Non-synthetic IPv4 {addr} in {fixture.name}"
            else:
                for addr in (ip_pkt.src, ip_pkt.dst):
                    assert addr.startswith(("fe80::a000:", "fd00:1:1:", "ff02:", "ff05:", "ff0e:")) or addr in (
                        "::",
                        "::1",
                    ), f"Non-synthetic IPv6 {addr} in {fixture.name}"

            if ip_pkt.proto == IP_PROTO_UDP and len(ip_pkt.payload) >= 8:
                sport, dport = struct.unpack("!HH", ip_pkt.payload[:4])
                if sport == MDNS_PORT or dport == MDNS_PORT:
                    _assert_clean_dns_payload(ip_pkt.payload[8:], fixture.name)


def test_repo_files_contain_no_local_user_paths() -> None:
    """Ensure source, test, and config files do not leak local home directory paths."""
    repo_root = Path(__file__).resolve().parent.parent
    forbidden_paths = ("/" + "Users/", "/" + "Volumes/")
    for pattern in ("homekit_thread_debugger/**/*.py", "test/**/*.py", "*.md", "*.toml", "Makefile"):
        for path in repo_root.glob(pattern):
            content = path.read_text(encoding="utf-8")
            for forbidden in forbidden_paths:
                assert forbidden not in content, f"Local path leaked in {path}"
