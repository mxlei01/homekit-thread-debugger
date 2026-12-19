# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-18

### Added

- **Pure-Python mDNS & MeshCoP Core (`homekit_thread_debugger.mdns`)** (#1):
  - Cycle-safe DNS name decoder, UTF-8 byte-length name encoder, RFC 6763 TXT parser/serializer, EDNS0 TLV parser/serializer (`OPT 65002` TSR), Thread MeshCoP 4-byte state bitmap (`sb`) decoder, and dual-stack IPv4/IPv6 multicast socket helpers.
- **Pure-Python PCAP Reader/Writer & Storm Analyzer (`homekit_thread_debugger.pcap`)** (#2):
  - Streaming microsecond/nanosecond libpcap reader and writer, 802.1Q VLAN / IPv4 / IPv6 extension-header decoders, ICMPv6 RA PIO/RIO/SLL decoder, CoAP header parser, RFC 1071 L3/L4 checksum helpers, and `analyze_pcap()` with Goodbye storm, mDNS flood, split-partition, multi-OMR, and Echo RTT diagnostics.
- **Multi-Layer Allowlist PCAP Anonymizer & Real-Capture Test Fixtures (`homekit_thread_debugger.anonymizer`)** (#3):
  - Deterministic `PcapAnonymizer` and `slice_and_anonymize_pcap()` sanitizing Ethernet MACs, ARP, IPv4/IPv6 addresses with `/64` prefix preservation, ICMPv6 RA/NS/NA/Echo/MLDv2, mDNS names/TXT/EDNS0, CoAP, and TCP/UDP payloads with full checksum recomputation.
  - Bundled deeply-anonymized fixtures (`storm_rejoin_anon.pcap` and `quiet_healthy_anon.pcap`) with strict automated privacy-leak checks in CI.
- **Live HomeKit/Thread Diagnostics & Formatters (`homekit_thread_debugger.network`, `formatting`)** (#4):
  - Interface auto-detection, live IPv4+IPv6 Thread Border Router topology scanner, kernel IPv6 route & NDP RA inspector, rate-limited Thread ICMPv6 pinger, IPv4 vs IPv6 hub reachability parity check, macOS `mDNSResponder` Goodbye/TSR log timeline, PTY-backed `dns-sd` Bonjour inventory, live hub watcher, synchronized mDNS+syslog capture, and one-shot `health` report.
- **Unified CLI & Persistent Interactive Shell (`homekit_thread_debugger.cli`, `debugger.sh`)** (#5):
  - Full `argparse` CLI (`--json`, `-i/--interface`) and executable persistent menu launcher `./debugger.sh` with guided `sudo tcpdump` capture, session settings, and direct CLI passthrough.
- **Layer-7 RFC 7252 CoAP Ping (`coap-ping`)** (#21):
  - Added read-only RFC 7252 Empty Confirmable CoAP Ping (`0x40 0x00 <msg_id>`) to detect Thread HAP accessories whose CoAP UDP 5683 server is wedged or unplugged despite stale SRP/ICMPv6 responses, wired into `health`, `coap-ping` CLI, HTML/SVG reports, and `debugger.sh` option 15.
- **Self-Contained HTML Report & SVG Block Diagram Generator (`homekit_thread_debugger.report`, `generate_report.sh`)** (#19):
  - Generates offline HTML dashboards for both live network scans (`report` / `./generate_report.sh`) and offline PCAP captures (`analyze-pcap --html`), including inline SVG network topology & connected/unreachable device block diagrams, Goodbye/TSR timeline charts, and filterable TREL/SRPL Border Router state tables.
- **CI/CD, Security Hygiene & Documentation** (#6):
  - Pinned-SHA GitHub Actions CI (`ruff`, `ty`, `bandit`, `shellcheck`, `pytest --cov`, Python 3.11–3.14 Linux + macOS matrix) and weekly Dependabot updates.
