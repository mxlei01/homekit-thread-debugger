from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from homekit_thread_debugger.cli import main
from homekit_thread_debugger.network import CoapPingReport, CoapPingResult, MdnsLogReport, RoutesReport
from test.test_anonymizer import HEALTHY_FIXTURE, STORM_FIXTURE

REPO_ROOT = Path(__file__).resolve().parent.parent
DEBUGGER_SH = REPO_ROOT / "debugger.sh"


def test_cli_analyze_pcap_human_and_json(capsys: pytest.CaptureFixture[str]) -> None:
    rc = main(["analyze-pcap", str(STORM_FIXTURE), "--bucket-seconds", "1.0"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "PCAP Storm Analysis" in out
    assert "GOODBYE_STORM" in out

    rc_json = main(["--json", "analyze-pcap", str(HEALTHY_FIXTURE)])
    assert rc_json == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["verdict"] == "OK"
    assert payload["echo_stats"]["paired"] == 16


def test_cli_analyze_pcap_missing_file(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    rc = main(["analyze-pcap", str(tmp_path / "does_not_exist.pcap")])
    assert rc == 2
    assert "not found" in capsys.readouterr().err


def test_cli_anonymize_pcap_end_to_end(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    dst = tmp_path / "re_anon.pcap"
    rc = main(["--json", "anonymize-pcap", str(HEALTHY_FIXTURE), str(dst), "--max-packets", "20"])
    assert rc == 0
    stats = json.loads(capsys.readouterr().out)
    assert stats["output_packets"] == 20
    assert dst.is_file()


def test_cli_routes_and_logs_mocked(capsys: pytest.CaptureFixture[str]) -> None:
    fake_routes = RoutesReport(
        platform="linux",
        interface="eth0",
        thread_routes=[],
        ndp_routers=[],
        omr_prefixes=["fd00:1:1:2::/64"],
        findings=[],
    )
    with patch("homekit_thread_debugger.cli.inspect_ipv6_routes", return_value=fake_routes):
        assert main(["--json", "routes"]) == 0
        data = json.loads(capsys.readouterr().out)
        assert data["omr_prefixes"] == ["fd00:1:1:2::/64"]

    fake_logs = MdnsLogReport(available=False, minutes=5, total_goodbyes=0, total_tsr_events=0, buckets=[], note="mock")
    with patch("homekit_thread_debugger.cli.check_mdns_logs", return_value=fake_logs):
        assert main(["logs", "--minutes", "5"]) == 0
        assert "mock" in capsys.readouterr().out

    fake_coap = CoapPingReport(
        total=1,
        reachable=1,
        loss_pct=0.0,
        results=[CoapPingResult("Bulb-01", "fd00:1:1:2::101", 5683, True, 22.0, msg_type=3)],
    )
    with patch("homekit_thread_debugger.cli.coap_ping_thread_devices", return_value=fake_coap):
        assert main(["--json", "coap-ping", "fd00:1:1:2::101"]) == 0
        coap_out = json.loads(capsys.readouterr().out)
        assert coap_out["reachable"] == 1


def test_debugger_shell_syntax_help_and_interactive_quit() -> None:
    assert DEBUGGER_SH.is_file()
    syntax = subprocess.run(["bash", "-n", str(DEBUGGER_SH)], capture_output=True, text=True, check=False)
    assert syntax.returncode == 0, syntax.stderr

    help_run = subprocess.run([str(DEBUGGER_SH), "--help"], capture_output=True, text=True, timeout=15, check=False)
    assert help_run.returncode == 0, help_run.stderr
    assert "analyze-pcap" in help_run.stdout

    # Interactive mode: run option 11 (bundled storm PCAP fixture), press Enter to return to menu, then quit with 'q'.
    loop_run = subprocess.run(
        [str(DEBUGGER_SH)],
        input="11\n\n\n\nq\n",
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert loop_run.returncode == 0, loop_run.stderr
    assert "HomeKit & Thread Network Debugger" in loop_run.stdout
    assert "GOODBYE_STORM" in loop_run.stdout
    assert loop_run.stdout.count("HomeKit & Thread Network Debugger") >= 2
    assert "Goodbye." in loop_run.stdout
