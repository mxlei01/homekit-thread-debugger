# homekit-thread-debugger

[![CI](https://github.com/mxlei01/homekit-thread-debugger/actions/workflows/ci.yaml/badge.svg)](https://github.com/mxlei01/homekit-thread-debugger/actions/workflows/ci.yaml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
![Zero Runtime Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

Zero-dependency pure-Python diagnostic toolkit, PCAP storm analyzer, multi-layer capture anonymizer, and persistent interactive shell (`debugger.sh`) for troubleshooting **Apple HomeKit**, **Thread Border Routers**, and **mDNS/Bonjour** instability.

## What Problems It Catches

Large Apple HomeKit + Thread networks (especially after tvOS / HomePod OS updates) often fail in ways that standard ping tests hide. This toolkit directly detects:

1. **mDNS Goodbye Storms & EDNS0 TSR Conflicts**: Counts `TTL=0` Goodbye floods (strictly separating DNS responses `qr=1` from known-answer suppression queries `qr=0`) and tracks EDNS0 `OPT 65002` Timestamp Register (TSR) conflicts across SRP/Border Routers.
2. **Deaf Thread Border Routers**: Decodes `_meshcop._udp` 4-byte state bitmaps (`sb`), Thread roles (`Leader+PriBBR`, `Router`, `Child`, `Disabled`), partitions (`pt`), `_trel._udp`, and `_srpl-tls._tcp` — catching hubs whose 802.15.4 radio went offline (e.g. Apple TV with AirPlay/P2P wireless disabled).
3. **Wi-Fi Multicast-to-Unicast / IPv6 ND Drops**: Measures IPv4 vs IPv6 mDNS packet symmetry and tests each hub on IPv4, IPv6 ULA, and IPv6 Link-Local (`fe80::...%iface`) side by side.
4. **Split Thread Partitions & Stale Kernel RA Routes**: Inspects ICMPv6 Router Advertisement PIO vs RIO prefixes and kernel IPv6 routes (`netstat -rn -f inet6`, `ndp -rn`, or `ip -6 route`) to catch stale or competing `/64` Thread OMR prefixes.
5. **macOS `mDNSResponder` Unified Log Timelines**: Queries `/usr/bin/log` for case-insensitive Goodbye and TSR spikes per minute.

## Quickstart (Interactive Shell)

No third-party runtime packages are required (Python 3.11+ standard library only).

```bash
git clone https://github.com/mxlei01/homekit-thread-debugger.git
cd homekit-thread-debugger
./debugger.sh
```

`./debugger.sh` launches a **persistent interactive menu** so you can run diagnostics, take guided `sudo tcpdump` captures, inspect PCAP files, and adjust session settings without re-invoking commands:

```text
==============================================================
  HomeKit & Thread Network Debugger (Interactive Shell)
==============================================================
  Interface: en0        | Scan: 8s | JSON: off | Captures: ./captures
--------------------------------------------------------------
   1) Quick Full Health Check (topology + routes + logs + pings)
   2) Live Thread Border Router Topology & mDNS/TREL/SRPL
   3) Gentle Thread Device ICMPv6 Ping Test
   4) Hub IPv4 vs IPv6 ULA/Link-Local Reachability Parity
   5) Kernel IPv6 Thread Routes & NDP RA Lifetimes
   6) macOS mDNSResponder Goodbye & TSR Log Timeline
   7) Full Bonjour / DNS-SD Service Inventory
   8) Watch Hub Restart / Partition Handover (Live Stream)
   9) Synchronized Live mDNS JSONL + macOS Syslog Capture
  10) Guided sudo tcpdump Packet Capture (mDNS/ICMPv6/CoAP/RST)
  11) Analyze a PCAP Capture (or Bundled Anonymized Fixtures)
  12) Anonymize & Slice a PCAP Capture for Safe Public Sharing
  13) Run Test, Lint, Type & Security Suite (make check)
  14) Generate Visual HTML Diagnostic Report (+ SVG Block Diagram)
  15) Layer-7 CoAP Ping Test (Detect Wedged Thread Accessories)
   s) Session Settings (interface, duration, capture dir, JSON)
   q) Quit
--------------------------------------------------------------
```

## Direct CLI Usage

Pass any subcommand directly to `./debugger.sh`, `python3 -m homekit_thread_debugger`, or `uv run homekit-thread-debugger`:

```bash
# One-shot comprehensive health check
./debugger.sh health

# Live Thread Border Router roles, partitions, TREL, SRPL, and mDNS rates
./debugger.sh topology --duration 10

# Generate a self-contained live HTML report with inline SVG block diagram & open in browser
./generate_report.sh --open

# Or generate an HTML storm report directly from an offline PCAP capture
./generate_report.sh --pcap test/fixtures/storm_rejoin_anon.pcap --open

# Analyze a tcpdump capture (or try the bundled anonymized storm fixture)
./debugger.sh analyze-pcap test/fixtures/storm_rejoin_anon.pcap --bucket-seconds 1

# Emit structured JSON for any command
./debugger.sh --json analyze-pcap test/fixtures/quiet_healthy_anon.pcap

# Slice and deeply anonymize a raw capture before sharing in bug reports
./debugger.sh anonymize-pcap raw_capture.pcap safe_share_anon.pcap --start-offset 60 --duration 30
```

| Subcommand | Description |
| --- | --- |
| `health` | Combined topology scan, kernel IPv6 route audit, macOS mDNSResponder logs, and gentle Thread pings |
| `topology` | Active + passive IPv4/IPv6 mDNS scan of `_meshcop._udp`, `_trel._udp`, `_srpl-tls._tcp`, and `_hap._udp` |
| `ping` | Rate-limited ICMPv6 ping probe against discovered (or explicit) Thread devices |
| `coap-ping` | Read-only RFC 7252 Layer-7 CoAP ping (UDP 5683) to catch wedged/unplugged Thread accessories |
| `hubs` | IPv4 vs IPv6 ULA vs IPv6 Link-Local reachability parity matrix across all discovered hubs |
| `routes` | Kernel IPv6 Thread OMR `/64` routes (`netstat -rn -f inet6` / `ip -6 route`) and NDP RA lifetimes |
| `logs` | macOS `/usr/bin/log` per-minute `mDNSResponder` Goodbye & TSR event timeline |
| `inventory` | Bonjour / DNS-SD service discovery (PTY-backed `dns-sd` on macOS, pure-Python fallback on Linux) |
| `watch` | Live event stream of Border Router role transitions, partition changes, and Goodbye bursts |
| `capture` | Synchronized IPv4/IPv6 mDNS JSONL + macOS `Home`/`homed`/`mDNSResponder` syslog recording |
| `report` | Generate a self-contained HTML dashboard with SVG network/device block diagram & Goodbye/TSR chart |
| `analyze-pcap` | Pure-Python libpcap storm analyzer (mDNS rates, Goodbyes, TSR, HAP `s#`, RAs, CoAP, Echo RTT, TCP RST; supports `--html`) |
| `anonymize-pcap` | Allowlist-only multi-layer PCAP anonymizer and time/packet slicer |
| `interactive` | Pure-Python persistent interactive menu |

## Capture Anonymization & Privacy Guarantees

Sharing raw HomeKit/Thread packet captures exposes MAC addresses, LAN IPs, IPv6 ULA prefixes, room names, SSIDs, Thread XPANIDs, AirPlay serials, and even raw Ethernet MACs embedded inside Apple EDNS0 Option 4 (`OWNER`) records.

`anonymize-pcap` uses **allowlist-only multi-layer reconstruction**:

- **Timestamps**: Rebased to `2026-01-01T00:00:00Z` preserving exact microsecond deltas (including EDNS0 `OPT 65002` TSR values).
- **L2 / ARP / ND**: Unicast MACs mapped to locally-administered `02:00:00:00:xx:yy`; solicited-node multicast MACs synchronized with remapped IPv6 addresses; unrecognized EtherTypes dropped.
- **IPv4 / IPv6**: Unicast IPv4 mapped into RFC 5737 `192.0.2.0/24` (overflowing to `198.51.100.0/24` and `203.0.113.0/24`); link-local IPv6 mapped to `fe80::a000:<id>`; ULA/OMR IPv6 mapped to `fd00:1:1:<pfx_id>::<host_id>` while preserving `/64` prefix grouping across AAAA records and ICMPv6 RA PIO/RIO options.
- **DNS / mDNS**: Only standard protocol labels (`_hap`, `_meshcop`, `_trel`, `_srpl-tls`, `_udp`, `_tcp`, `local`, etc.) are preserved; every hostname, room name, and instance name is deterministically replaced with pure-ASCII aliases (`Hub-01`, `Accessory-01`, `host-01.local`, `trel000000000001`). TXT records use strict per-service allowlists (AirPlay/Companion/device-info TXT records are scrubbed empty; EDNS0 Option 4 is stripped).
- **Checksums**: Valid IPv4 header, IPv4/IPv6 UDP, TCP, ICMPv4, and ICMPv6 pseudo-header checksums are recomputed on every rewritten packet.
- **Automated Privacy Gate in CI**: `test/test_anonymizer.py` inspects every packet of every committed `.pcap` fixture (`storm_rejoin_anon.pcap` and `quiet_healthy_anon.pcap`) to guarantee zero real MACs, RFC 1918 IPs, personal labels, or non-ASCII text ever enter the repository.

## Baseline Wi-Fi / Router Recommendations for Apple HomeKit & Thread

- **Multicast to Unicast / Multicast Enhancement**: `OFF` (converts L2 multicast to unicast and breaks IPv6 Neighbor Discovery & sleepy HomeKit/Thread mDNS listeners).
- **Multicast & Broadcast Control / Block LAN-to-WLAN**: `OFF`.
- **IGMP / MLD Snooping**: Usually `OFF` on home LANs unless carefully tuned for mDNS + IPv6 MLDv2.
- **Minimum Data Rate**: Raise modestly above legacy 1 Mbps beacons on 2.4 GHz (e.g., 6–12 Mbps) so multicast frames do not saturate airtime.
- **Wired Apple TV Preferred Hub**: Keep AirPlay / peer-to-peer wireless enabled on Apple TV models with Thread radios so the 802.15.4 radio remains active.

## Development

```bash
make dev         # Sync locked uv dev environment (ruff, ty, bandit, pytest)
make format      # Auto-sort imports and format with ruff
make lint        # Run ruff check, ruff format --check, and ty check
make audit       # Run bandit security scan
make shellcheck  # Run shellcheck / bash -n on debugger.sh
make test        # Run full pytest suite (including anonymized PCAP & privacy audits)
make check       # Run lint + audit + shellcheck + test
```

## License

MIT License — see [LICENSE](LICENSE).
