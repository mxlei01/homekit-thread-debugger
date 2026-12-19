from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from homekit_thread_debugger.cli import main
from homekit_thread_debugger.network import (
    BorderRouterInfo,
    CoapPingReport,
    CoapPingResult,
    HealthReport,
    HubReachabilityReport,
    HubReachabilityResult,
    InterfaceInfo,
    IPv6RouteEntry,
    LogMinuteBucket,
    MdnsLogReport,
    NdpRouterEntry,
    PingReport,
    PingResult,
    RoutesReport,
    TopologyReport,
)
from homekit_thread_debugger.pcap import HealthFinding, analyze_pcap
from homekit_thread_debugger.report import (
    render_health_html,
    render_pcap_html,
    write_health_html,
    write_pcap_html,
)
from test.test_anonymizer import HEALTHY_FIXTURE, STORM_FIXTURE

REPO_ROOT = Path(__file__).resolve().parent.parent
GENERATE_REPORT_SH = REPO_ROOT / "generate_report.sh"


def _sample_health_report() -> tuple[HealthReport, HubReachabilityReport]:
    hubs = [
        BorderRouterInfo(
            name="Hub-Leader",
            host="hub-leader.local",
            ipv4="192.0.2.10",
            ipv6_link_local="fe80::a000:1",
            ipv6_ula="fd00:1:1:1::10",
            role="Leader+PriBBR",
            state_bitmap="000007b1",
            bbr_active=True,
            bbr_primary=True,
            partition="aabb0001",
            network_name="DemoThreadNet",
            thread_version="1.4.0",
            vendor="ExampleVendor",
            model="BorderRouter",
            has_trel=True,
            has_srpl=True,
            hap_advertised=42,
            mdns_packets=85,
            goodbyes=0,
        ),
        BorderRouterInfo(
            name="Hub-NoTrel",
            host="hub-notrel.local",
            ipv4="192.0.2.11",
            ipv6_link_local="fe80::a000:2",
            ipv6_ula="fd00:1:1:1::11",
            role="Router",
            state_bitmap="000005b1",
            bbr_active=True,
            bbr_primary=False,
            partition="aabb0001",
            network_name="DemoThreadNet",
            thread_version="1.4.0",
            vendor="ExampleVendor",
            model="BorderRouter",
            has_trel=False,
            has_srpl=False,
            hap_advertised=12,
            mdns_packets=44,
            goodbyes=7,
        ),
        BorderRouterInfo(
            name='<script>alert("xss")</script>Hub',
            host="hub-disabled.local",
            ipv4="192.0.2.12",
            ipv6_link_local="fe80::a000:3",
            ipv6_ula=None,
            role="Disabled",
            state_bitmap="00000000",
            bbr_active=False,
            bbr_primary=False,
            partition=None,
            network_name=None,
            thread_version=None,
            vendor=None,
            model=None,
            has_trel=False,
            has_srpl=False,
            hap_advertised=0,
            mdns_packets=4,
            goodbyes=0,
        ),
    ]
    findings = [
        HealthFinding(
            severity="CRITICAL",
            code="SYSLOG_GOODBYE_STORM",
            title="Recent mDNSResponder Goodbye storm",
            detail="Observed 450 Goodbyes and 210 TSR events.",
            recommendation="Check SRP/TSR replication across Border Routers.",
        )
    ]
    topo = TopologyReport(
        interface="en0",
        interface_ip="192.0.2.42",
        duration_seconds=8.0,
        mdns_v4_packets=60,
        mdns_v6_packets=58,
        mdns_rate_per_sec=14.75,
        total_goodbyes=7,
        goodbye_rate_per_sec=0.88,
        border_routers=hubs,
        partitions=["aabb0001"],
        omr_prefixes=["fd00:1:1:2::/64"],
        hap_services_count=20,
        hap_advertisers=[("192.0.2.10", 42)],
        top_mdns_senders=[("192.0.2.10", 85), ("192.0.2.11", 44)],
        top_goodbye_senders=[("192.0.2.11", 7)],
        trel_peers_count=1,
        srpl_servers_count=1,
        thread_device_addresses=[
            ("Bulb-01", "fd00:1:1:2::101"),
            ("Sensor-02", "fd00:1:1:2::102"),
            ("Plug-03", "fd00:1:1:2::103"),
        ],
        verdict="WARNING",
        findings=findings,
    )
    routes = RoutesReport(
        platform="darwin",
        interface="en0",
        thread_routes=[
            IPv6RouteEntry("fd00:1:1:2::/64", "fe80::a000:1%en0", "UGc", "en0", True),
        ],
        ndp_routers=[NdpRouterEntry("fe80::a000:1%en0", "en0", "-", "1h59m")],
        omr_prefixes=["fd00:1:1:2::/64"],
        findings=[],
    )
    logs = MdnsLogReport(
        available=True,
        minutes=15,
        total_goodbyes=450,
        total_tsr_events=210,
        buckets=[
            LogMinuteBucket("2026-01-01 12:00", 300, 140),
            LogMinuteBucket("2026-01-01 12:01", 120, 50),
            LogMinuteBucket("2026-01-01 12:02", 30, 20),
        ],
    )
    pings = PingReport(
        total=2,
        reachable=2,
        loss_pct=0.0,
        results=[
            PingResult("Bulb-01", "fd00:1:1:2::101", True, 24.5),
            PingResult("Sensor-02", "fd00:1:1:2::102", True, 31.2),
        ],
    )
    coap_pings = CoapPingReport(
        total=2,
        reachable=1,
        loss_pct=50.0,
        results=[
            CoapPingResult("Bulb-01", "fd00:1:1:2::101", 5683, True, 26.1, msg_type=3),
            CoapPingResult("Sensor-02", "fd00:1:1:2::102", 5683, False, None, error="coap-timeout"),
        ],
    )
    reach = HubReachabilityReport(
        interface="en0",
        results=[
            HubReachabilityResult(
                "Hub-Leader", "192.0.2.10", True, 0.5, "fd00:1:1:1::10", True, 0.9, "fe80::a000:1", True, 0.8
            ),
            HubReachabilityResult(
                "Hub-NoTrel", "192.0.2.11", True, 1.2, "fd00:1:1:1::11", False, None, "fe80::a000:2", False, None
            ),
        ],
        findings=[],
    )
    health = HealthReport(
        interface=InterfaceInfo("en0", "192.0.2.42", "fe80::a000:42"),
        topology=topo,
        routes=routes,
        mdns_logs=logs,
        thread_pings=pings,
        verdict="STORM",
        findings=findings,
        coap_pings=coap_pings,
    )
    return health, reach


def test_render_health_html_contains_svg_diagram_charts_and_escapes_xss(tmp_path: Path) -> None:
    health, reach = _sample_health_report()
    html_text = render_health_html(health, hub_reachability=reach)

    assert html_text.startswith("<!DOCTYPE html>")
    assert '<svg class="diagram-svg"' in html_text
    assert '<svg class="chart-svg"' in html_text
    assert "Thread Partition: aabb0001" in html_text
    assert "Disconnected / Disabled / No Partition" in html_text
    assert "TREL:True" in html_text
    assert "TREL:False" in html_text
    assert "CONNECTED" in html_text
    assert "ICMP OK • COAP TIMEOUT!" in html_text
    assert "COAP-OK" in html_text
    assert "COAP-FAIL" in html_text
    assert "SRPL" in html_text
    assert "TSR Conflicts / Flushes" in html_text
    assert "Hub-Leader" in html_text
    assert "Hub-NoTrel" in html_text
    # Ensure unescaped script tags cannot be injected via device/hub names
    assert '<script>alert("xss")</script>' not in html_text
    assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in html_text

    out_file = write_health_html(health, tmp_path / "live_report.html", hub_reachability=reach)
    assert out_file.is_file()
    assert out_file.read_text(encoding="utf-8") == html_text


def test_render_pcap_html_on_anonymized_fixtures(tmp_path: Path) -> None:
    storm_analysis = analyze_pcap(STORM_FIXTURE, bucket_seconds=1.0)
    storm_html = render_pcap_html(storm_analysis)
    assert "VERDICT: STORM" in storm_html
    assert "GOODBYE_STORM" in storm_html
    assert '<svg class="diagram-svg"' in storm_html
    assert '<svg class="chart-svg"' in storm_html

    healthy_analysis = analyze_pcap(HEALTHY_FIXTURE, bucket_seconds=5.0)
    out = write_pcap_html(healthy_analysis, tmp_path / "healthy.html")
    content = out.read_text(encoding="utf-8")
    assert "VERDICT: OK" in content
    assert "16/16" in content
    assert "Hub-02" in content


def test_cli_report_and_analyze_pcap_html_and_helper_script(
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    # 1) CLI analyze-pcap --html
    pcap_html = tmp_path / "storm.html"
    rc = main(["analyze-pcap", str(STORM_FIXTURE), "--html", str(pcap_html)])
    assert rc == 0
    assert pcap_html.is_file()
    assert "GOODBYE_STORM" in pcap_html.read_text(encoding="utf-8")
    capsys.readouterr()

    # 2) CLI report --json (mocked live runners)
    health, reach = _sample_health_report()
    live_html = tmp_path / "live.html"
    with (
        patch("homekit_thread_debugger.cli.run_health_check", return_value=health),
        patch("homekit_thread_debugger.cli.check_hub_reachability", return_value=reach),
    ):
        rc_rep = main(["--json", "report", "--output", str(live_html), "--check-hubs"])
    assert rc_rep == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["verdict"] == "STORM"
    assert Path(payload["report_path"]) == live_html.resolve()
    assert live_html.is_file()

    # 3) Helper shell script syntax, --help, and --pcap execution
    assert GENERATE_REPORT_SH.is_file()
    syntax = subprocess.run(["bash", "-n", str(GENERATE_REPORT_SH)], capture_output=True, text=True, check=False)
    assert syntax.returncode == 0, syntax.stderr

    help_run = subprocess.run(
        [str(GENERATE_REPORT_SH), "--help"], capture_output=True, text=True, timeout=15, check=False
    )
    assert help_run.returncode == 0, help_run.stderr
    assert "--pcap" in help_run.stdout

    sh_out = tmp_path / "from_script.html"
    pcap_run = subprocess.run(
        [str(GENERATE_REPORT_SH), "--pcap", str(HEALTHY_FIXTURE), "--output", str(sh_out)],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert pcap_run.returncode == 0, pcap_run.stderr
    assert sh_out.is_file()
    assert "VERDICT: OK" in sh_out.read_text(encoding="utf-8")
