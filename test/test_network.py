from __future__ import annotations

import json
import socket
import struct
import threading
from unittest.mock import patch

from homekit_thread_debugger.formatting import (
    format_bonjour_inventory,
    format_coap_ping_report,
    format_health_report,
    format_hub_reachability,
    format_mdns_logs,
    format_pcap_analysis,
    format_ping_report,
    format_routes_report,
    format_topology_report,
    to_json,
)
from homekit_thread_debugger.mdns import (
    DNSPacket,
    DNSRecord,
    build_dns_packet,
    encode_name,
    encode_txt_rdata,
)
from homekit_thread_debugger.network import (
    BonjourInventoryReport,
    HealthReport,
    HubReachabilityReport,
    HubReachabilityResult,
    InterfaceInfo,
    MdnsLogReport,
    PingReport,
    PingResult,
    _finalize_topology,
    _TopologyAccumulator,
    check_mdns_logs,
    coap_ping_host,
    coap_ping_thread_devices,
    inspect_ipv6_routes,
    parse_ifconfig_addresses,
    parse_linux_ip6_routes,
    parse_linux_route_default,
    parse_macos_route_default,
    parse_mdns_log_lines,
    parse_ndp_routers,
    parse_netstat_inet6_routes,
    parse_ping_rtt_ms,
    ping_host,
)
from homekit_thread_debugger.pcap import analyze_pcap
from test.test_anonymizer import HEALTHY_FIXTURE


def test_interface_and_route_parsers() -> None:
    macos_route = """
       route to: default
    destination: default
        gateway: 192.0.2.1
      interface: en0
    """
    assert parse_macos_route_default(macos_route) == "en0"
    assert parse_linux_route_default("1.1.1.1 via 192.0.2.1 dev eth0 src 192.0.2.42 uid 1000") == ("eth0", "192.0.2.42")

    ifconfig_out = """
    en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
        inet6 fe80::a000:1%en0 prefixlen 64 secured scopeid 0x4
        inet 192.0.2.42 netmask 0xffffff00 broadcast 192.0.2.255
    """
    assert parse_ifconfig_addresses(ifconfig_out) == ("192.0.2.42", "fe80::a000:1")

    netstat_out = """
    Internet6:
    Destination                             Gateway                         Flags         Netif Expire
    default                                 fe80::1%en0                     UGcg            en0
    fd00:1:1:1::/64                         link#4                          UC              en0
    fd00:1:1:2::/64                         fe80::a000:10%en0               UGc             en0
    """
    routes = parse_netstat_inet6_routes(netstat_out)
    assert len(routes) == 3
    thread_routes = [r for r in routes if r.is_thread_ula]
    assert [r.destination for r in thread_routes] == ["fd00:1:1:1::/64", "fd00:1:1:2::/64"]

    linux_out = """
    fd00:1:1:1::/64 dev eth0 proto ra metric 100 pref medium
    fd00:1:1:2::/64 via fe80::a000:10 dev eth0 proto ra metric 100 pref medium
    """
    lroutes = parse_linux_ip6_routes(linux_out)
    assert len(lroutes) == 2
    assert lroutes[1].gateway == "fe80::a000:10"
    assert lroutes[1].is_thread_ula

    ndp_out = """
    fe80::a000:10%en0 if=en0, flags=, pref=medium, expire=29m12s
    fe80::a000:11%en0 if=en0, flags=O, pref=medium
      expire=14m5s
    """
    ndp = parse_ndp_routers(ndp_out)
    assert len(ndp) == 2
    assert ndp[0].expire_text == "29m12s"
    assert ndp[1].expire_text == "14m5s"


def test_mdns_log_and_ping_parsers() -> None:
    sample_logs = [
        "2026-01-01 12:00:05.123 mDNSResponder[123]: Sending Goodbye for Bulb-01._hap._udp.local",
        "2026-01-01 12:00:15.456 mDNSResponder[123]: TSR conflict detected on interface en0",
        "2026-01-01 12:00:25.789 mDNSResponder[123]: goodbye + TSR event combined",
        "2026-01-01 12:01:02.000 mDNSResponder[123]: unrelated debug message",
    ]
    gb, tsr, buckets = parse_mdns_log_lines(sample_logs)
    assert gb == 2
    assert tsr == 2
    assert len(buckets) == 1
    assert buckets[0].minute == "2026-01-01 12:00"

    assert parse_ping_rtt_ms("16 bytes from fd00:1:1:2::101, icmp_seq=0 hlim=64 time=23.456 ms") == 23.456
    assert parse_ping_rtt_ms("Request timeout for icmp_seq 0") is None


def test_topology_accumulator_maps_border_routers_and_thread_devices() -> None:
    acc = _TopologyAccumulator()
    mesh_txt = encode_txt_rdata(
        {
            "sb": bytes.fromhex("000007b1"),
            "pt": bytes.fromhex("aabb0001"),
            "nn": "DemoThreadNet",
            "tv": "1.4.0",
            "vn": "ExampleVendor",
            "mn": "BorderRouter",
        }
    )
    pkt1 = build_dns_packet(
        DNSPacket(
            txid=0,
            flags=0x8400,
            qr=1,
            answers=[
                DNSRecord(
                    name="_meshcop._udp.local",
                    rtype=12,
                    rtype_name="PTR",
                    rclass=1,
                    cache_flush=False,
                    ttl=4500,
                    rdata=encode_name("Hub-01._meshcop._udp.local"),
                ),
                DNSRecord(
                    name="Hub-01._meshcop._udp.local",
                    rtype=33,
                    rtype_name="SRV",
                    rclass=1,
                    cache_flush=True,
                    ttl=120,
                    rdata=struct.pack("!HHH", 0, 0, 49152) + encode_name("host-01.local"),
                ),
                DNSRecord(
                    name="Hub-01._meshcop._udp.local",
                    rtype=16,
                    rtype_name="TXT",
                    rclass=1,
                    cache_flush=True,
                    ttl=4500,
                    rdata=mesh_txt,
                ),
                DNSRecord(
                    name="trel000000000001._trel._udp.local",
                    rtype=33,
                    rtype_name="SRV",
                    rclass=1,
                    cache_flush=True,
                    ttl=120,
                    rdata=struct.pack("!HHH", 0, 0, 49153) + encode_name("host-01.local"),
                ),
                DNSRecord(
                    name="srpl-01._srpl-tls._tcp.local",
                    rtype=33,
                    rtype_name="SRV",
                    rclass=1,
                    cache_flush=True,
                    ttl=120,
                    rdata=struct.pack("!HHH", 0, 0, 49154) + encode_name("host-01.local"),
                ),
                DNSRecord(
                    name="host-01.local",
                    rtype=1,
                    rtype_name="A",
                    rclass=1,
                    cache_flush=True,
                    ttl=120,
                    rdata=socket.inet_aton("192.0.2.10"),
                ),
                DNSRecord(
                    name="host-01.local",
                    rtype=28,
                    rtype_name="AAAA",
                    rclass=1,
                    cache_flush=True,
                    ttl=120,
                    rdata=socket.inet_pton(socket.AF_INET6, "fe80::a000:1"),
                ),
                DNSRecord(
                    name="Bulb-01._hap._udp.local",
                    rtype=33,
                    rtype_name="SRV",
                    rclass=1,
                    cache_flush=True,
                    ttl=120,
                    rdata=struct.pack("!HHH", 0, 0, 55000) + encode_name("bulb-01.local"),
                ),
                DNSRecord(
                    name="bulb-01.local",
                    rtype=28,
                    rtype_name="AAAA",
                    rclass=1,
                    cache_flush=True,
                    ttl=120,
                    rdata=socket.inet_pton(socket.AF_INET6, "fd00:1:1:2::101"),
                ),
            ],
        )
    )
    acc.process_packet("192.0.2.10", False, pkt1)
    acc.process_packet("fe80::a000:1%en0", True, pkt1)

    report = _finalize_topology(acc, interface="en0", iface_ip="192.0.2.42", duration=5.0)
    assert report.verdict == "OK"
    assert len(report.border_routers) == 1
    hub = report.border_routers[0]
    assert hub.name == "Hub-01"
    assert hub.role == "Leader+PriBBR"
    assert hub.has_trel is True
    assert hub.has_srpl is True
    assert hub.ipv4 == "192.0.2.10"
    assert report.partitions == ["aabb0001"]
    assert report.omr_prefixes == ["fd00:1:1:2::/64"]
    assert report.thread_device_addresses == [("Bulb-01", "fd00:1:1:2::101")]
    assert report.thread_device_endpoints == [("Bulb-01", "fd00:1:1:2::101", 55000)]

    rendered = format_topology_report(report)
    assert "Hub-01" in rendered
    assert "Leader+PriBBR" in rendered
    assert json.loads(to_json(report))["verdict"] == "OK"


def test_topology_accumulator_ignores_local_host_and_caps_hap_queries() -> None:
    acc = _TopologyAccumulator(ignore_source_ips={"192.0.2.42", "fe80::a000:42"}, max_hap_queries=2)
    ptr_pkt = build_dns_packet(
        DNSPacket(
            txid=0,
            flags=0x8400,
            qr=1,
            answers=[
                DNSRecord(
                    name="_hap._udp.local",
                    rtype=12,
                    rtype_name="PTR",
                    rclass=1,
                    cache_flush=False,
                    ttl=4500,
                    rdata=encode_name(f"Accessory-{idx:02d}._hap._udp.local"),
                )
                for idx in range(1, 6)
            ],
        )
    )
    # Self-sourced packets must not inflate ambient counts.
    acc.process_packet("192.0.2.42", False, ptr_pkt)
    acc.process_packet("fe80::a000:42%en0", True, ptr_pkt)
    assert acc.mdns_v4 == 0
    assert acc.mdns_v6 == 0

    # Remote response is counted once and caps follow-up HAP SRV queries to 2.
    acc.process_packet("192.0.2.10", False, ptr_pkt)
    assert acc.mdns_v4 == 1
    assert len(acc.hap_services) == 5
    assert len(acc.pending_queries) == 2


def test_coap_ping_loopback_success_and_timeout() -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))
    srv.settimeout(3.0)
    port = srv.getsockname()[1]

    def _responder() -> None:
        try:
            data, peer = srv.recvfrom(64)
            if len(data) >= 4:
                msg_id = struct.unpack("!H", data[2:4])[0]
                # RFC 7252 Empty RST (ver=1, type=3 -> 0x70, code=0.00)
                srv.sendto(struct.pack("!BBH", 0x70, 0x00, msg_id), peer)
        finally:
            srv.close()

    t = threading.Thread(target=_responder, daemon=True)
    t.start()
    ok = coap_ping_host("127.0.0.1", port=port, name="Loopback-Bulb", timeout=1.0, retries=1, msg_id=0x4321)
    t.join(timeout=2.0)
    assert ok.reachable is True
    assert ok.msg_type == 3
    assert ok.rtt_ms is not None

    # Silent socket produces a clean coap-timeout result
    silent = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    silent.bind(("127.0.0.1", 0))
    silent_port = silent.getsockname()[1]
    try:
        rep = coap_ping_thread_devices([("Wedged-Device", "127.0.0.1", silent_port)], timeout=0.2, retries=1)
    finally:
        silent.close()
    assert rep.total == 1
    assert rep.reachable == 0
    assert rep.loss_pct == 100.0
    assert rep.results[0].error == "coap-timeout"
    assert "COAP-FAIL" in format_coap_ping_report(rep)


def test_mocked_ping_routes_logs_and_formatters() -> None:
    with patch("homekit_thread_debugger.network._run_cmd") as mock_cmd:
        mock_cmd.return_value = (0, "16 bytes from fd00:1:1:2::101: icmp_seq=0 time=19.5 ms\n", "")
        res = ping_host("fe80::a000:1", is_v6=True, interface="en0", timeout=1.0)
        assert res.reachable is True
        assert res.rtt_ms == 19.5
        assert "%en0" in res.target

    with patch("homekit_thread_debugger.network.sys.platform", "linux"):
        with (
            patch(
                "homekit_thread_debugger.network.detect_default_interface",
                return_value=InterfaceInfo("eth0", "192.0.2.5", "fe80::a000:5"),
            ),
            patch(
                "homekit_thread_debugger.network._run_cmd",
                return_value=(0, "fd00:1:1:2::/64 via fe80::a000:10 dev eth0 proto ra\n", ""),
            ),
        ):
            routes = inspect_ipv6_routes("eth0")
            assert routes.omr_prefixes == ["fd00:1:1:2::/64"]
            assert "fd00:1:1:2::/64" in format_routes_report(routes)
        log_rep = check_mdns_logs(5)
        assert log_rep.available is False
        assert "requires macOS" in format_mdns_logs(log_rep)

    # Exercise remaining report formatters cleanly
    ping_rep = PingReport(
        total=1, reachable=1, loss_pct=0.0, results=[PingResult("Bulb-01", "fd00:1:1:2::101", True, 21.0)]
    )
    assert "Bulb-01" in format_ping_report(ping_rep)

    hub_rep = HubReachabilityReport(
        interface="en0",
        results=[
            HubReachabilityResult(
                "Hub-01", "192.0.2.10", True, 1.2, "fd00:1:1:1::10", True, 2.1, "fe80::a000:1", False, None
            )
        ],
        findings=[],
    )
    assert "Hub-01" in format_hub_reachability(hub_rep)

    inv_rep = BonjourInventoryReport(services={"_meshcop._udp": ["Hub-01"]}, hosts={"host-01.local": ["192.0.2.10"]})
    assert "Hub-01" in format_bonjour_inventory(inv_rep)

    pcap_text = format_pcap_analysis(analyze_pcap(HEALTHY_FIXTURE))
    assert "PCAP Storm Analysis" in pcap_text

    acc = _TopologyAccumulator()
    topo = _finalize_topology(acc, interface="en0", iface_ip="192.0.2.5", duration=2.0)
    health = HealthReport(
        interface=InterfaceInfo("en0", "192.0.2.5", "fe80::a000:5"),
        topology=topo,
        routes=routes,
        mdns_logs=MdnsLogReport(available=False, minutes=10, total_goodbyes=0, total_tsr_events=0, buckets=[]),
        thread_pings=ping_rep,
        verdict="OK",
        findings=topo.findings,
    )
    assert "HomeKit / Thread Network Health" in format_health_report(health)
