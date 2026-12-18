import socket
import struct

import pytest

from homekit_thread_debugger.mdns import (
    EDNS_OPT_TSR,
    DNSPacket,
    DNSQuestion,
    DNSRecord,
    EDNSOption,
    build_dns_packet,
    build_mdns_query,
    decode_meshcop_state,
    decode_name,
    encode_edns_options,
    encode_name,
    encode_txt_rdata,
    parse_dns,
    parse_edns_options,
    parse_txt_rdata,
)


def test_encode_decode_name_ascii_and_utf8() -> None:
    raw = encode_name("LivingRoom._meshcop._udp.local")
    name, next_off = decode_name(raw, 0)
    assert name == "LivingRoom._meshcop._udp.local"
    assert next_off == len(raw)

    # Multi-byte UTF-8 label uses byte length, not character count.
    utf8_name = "Café-Hub._meshcop._udp.local"
    raw_utf8 = encode_name(utf8_name)
    assert raw_utf8[0] == len("Café-Hub".encode())
    decoded, off = decode_name(raw_utf8, 0)
    assert decoded == utf8_name
    assert off == len(raw_utf8)


def test_encode_name_rejects_oversized_label() -> None:
    with pytest.raises(ValueError, match="63"):
        encode_name("a" * 64 + ".local")


def test_decode_name_handles_compression_pointer_cycle() -> None:
    # Self-referential pointer at offset 0 (0xC000) must terminate safely.
    bad = b"\xc0\x00"
    name, off = decode_name(bad, 0)
    assert name == ""
    assert off == 2

    # Two-node cycle: offset 0 -> 2, offset 2 -> 0.
    cycle = b"\xc0\x02\xc0\x00"
    name2, off2 = decode_name(cycle, 0)
    assert name2 == ""
    assert off2 == 2


def test_txt_round_trip() -> None:
    encoded = encode_txt_rdata({"vn": "Apple", "sb": bytes.fromhex("00000fb1"), "flag": ""})
    parsed = parse_txt_rdata(encoded)
    assert parsed["vn"] == b"Apple"
    assert parsed["sb"] == bytes.fromhex("00000fb1")
    assert parsed["flag"] == b""


def test_edns_tsr_round_trip() -> None:
    tsr_val = 123456
    rdata = encode_edns_options([EDNSOption(code=EDNS_OPT_TSR, data=struct.pack("!I", tsr_val))])
    opts = parse_edns_options(rdata)
    assert len(opts) == 1
    assert opts[0].code == EDNS_OPT_TSR
    assert opts[0].tsr_seconds == tsr_val


@pytest.mark.parametrize(
    ("sb_hex", "role_name", "bbr_primary", "summary"),
    [
        ("00000ab1", "Child", False, "Child"),
        ("00000cb1", "Router", False, "Router"),
        ("00000db1", "Router", True, "Router+PriBBR"),
        ("00000eb1", "Leader", False, "Leader"),
        ("00000fb1", "Leader", True, "Leader+PriBBR"),
        ("00000021", "Disabled", False, "Disabled"),
    ],
)
def test_decode_meshcop_state(sb_hex: str, role_name: str, bbr_primary: bool, summary: str) -> None:
    state = decode_meshcop_state(bytes.fromhex(sb_hex))
    assert state.raw_hex == sb_hex
    assert state.role_name == role_name
    assert state.bbr_primary is bbr_primary
    assert state.summary_role == summary


def test_full_dns_packet_round_trip_with_tsr() -> None:
    ptr_rdata = encode_name("Bulb-01._hap._udp.local")
    srv_rdata = struct.pack("!HHH", 0, 0, 5683) + encode_name("bulb-01.local")
    aaaa_rdata = socket.inet_pton(socket.AF_INET6, "fd00:1:1:1::10")
    txt_rdata = encode_txt_rdata({"s#": "42", "id": "02:00:00:00:00:01"})
    opt_rdata = encode_edns_options([EDNSOption(code=EDNS_OPT_TSR, data=struct.pack("!I", 987654))])

    pkt = DNSPacket(
        txid=0,
        flags=0x8400,
        qr=1,
        questions=[DNSQuestion(name="_hap._udp.local", qtype=12, qtype_name="PTR")],
        answers=[
            DNSRecord("_hap._udp.local", 12, "PTR", 1, False, 4500, ptr_rdata),
            DNSRecord("Bulb-01._hap._udp.local", 33, "SRV", 1, True, 120, srv_rdata),
            DNSRecord("Bulb-01._hap._udp.local", 16, "TXT", 1, True, 4500, txt_rdata),
            DNSRecord("bulb-01.local", 28, "AAAA", 1, True, 120, aaaa_rdata),
        ],
        additional=[
            DNSRecord("", 41, "OPT", 1440, False, 0, opt_rdata),
        ],
    )
    wire = build_dns_packet(pkt)
    parsed = parse_dns(wire)
    assert parsed is not None
    assert parsed.is_response
    assert len(parsed.answers) == 4
    assert parsed.answers[0].value == "Bulb-01._hap._udp.local"
    assert parsed.answers[1].value == {"priority": 0, "weight": 0, "port": 5683, "target": "bulb-01.local"}
    assert parsed.answers[2].value["s#"] == b"42"
    assert parsed.answers[3].value == "fd00:1:1:1::10"
    assert parsed.tsr_values == [987654]


def test_build_mdns_query_and_truncated_input() -> None:
    q = build_mdns_query("_meshcop._udp.local", "PTR", unicast_response=True)
    parsed = parse_dns(q)
    assert parsed is not None
    assert not parsed.is_response
    assert parsed.questions[0].name == "_meshcop._udp.local"
    assert parsed.questions[0].qtype == 12
    assert parsed.questions[0].unicast_response is True

    assert parse_dns(b"\x00\x01") is None
    # Truncated record past header returns safely without raising.
    truncated = struct.pack("!HHHHHH", 0, 0x8400, 0, 1, 0, 0) + b"\x04test\x00\x00\x01"
    partial = parse_dns(truncated)
    assert partial is not None
    assert partial.answers == []
