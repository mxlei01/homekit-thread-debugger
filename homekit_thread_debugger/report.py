"""Self-contained HTML diagnostic report and inline SVG block diagram generator."""

from __future__ import annotations

import html
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from homekit_thread_debugger.network import (
    BorderRouterInfo,
    CoapPingResult,
    HealthReport,
    HubReachabilityReport,
    HubReachabilityResult,
    PingResult,
)
from homekit_thread_debugger.pcap import HealthFinding, PcapAnalysis


@dataclass(frozen=True)
class _DiagramHub:
    """Normalized Border Router node rendered inside the SVG block diagram."""

    name: str
    ipv4: str
    role: str
    partition: str | None
    has_trel: bool | None
    has_srpl: bool | None
    goodbyes: int
    hap_advertised: int
    reach_state: str  # "ok" | "partial" | "fail" | "unknown"


@dataclass(frozen=True)
class _DiagramDevice:
    """Normalized Thread accessory node rendered inside the SVG block diagram."""

    name: str
    target: str
    reachable: bool | None
    rtt_ms: float | None
    coap_reachable: bool | None = None
    coap_rtt_ms: float | None = None


def _esc(value: object) -> str:
    """HTML-escape any value safely for both HTML text and attribute contexts."""
    return html.escape(str(value), quote=True)


def _truncate(text: str, max_len: int) -> str:
    """Truncate text for fixed-width SVG labels while preserving readability."""
    if len(text) <= max_len:
        return text
    return text[: max(1, max_len - 1)] + "…"


def _verdict_class(level: str) -> str:
    """Map verdict/severity string to a CSS class name."""
    low = level.upper()
    if low in ("CRITICAL", "STORM", "FAIL"):
        return "crit"
    if low == "WARNING":
        return "warn"
    return "ok"


def _role_stroke_color(role: str) -> str:
    """Choose accent stroke color for a Thread Border Router role."""
    low = role.lower()
    if "leader" in low or "pribbr" in low:
        return "#f59e0b"
    if "router" in low:
        return "#38bdf8"
    if "child" in low:
        return "#2dd4bf"
    if "disabled" in low:
        return "#f43f5e"
    return "#94a3b8"


def _hub_reach_state(reach: HubReachabilityResult | None) -> str:
    """Classify IPv4/IPv6 hub reachability into ok/partial/fail/unknown."""
    if reach is None:
        return "unknown"
    checks = [c for c in (reach.ipv4_ok, reach.ipv6_ula_ok, reach.ipv6_ll_ok) if c is not None]
    if not checks:
        return "unknown"
    if all(checks):
        return "ok"
    if any(checks):
        return "partial"
    return "fail"


def _render_hub_svg_card(hub: _DiagramHub, x: int, y: int, w: int, h: int) -> list[str]:
    """Render one Border Router card inside the SVG topology diagram."""
    accent = _role_stroke_color(hub.role)
    is_disabled = "disabled" in hub.role.lower() or hub.partition is None
    dash = ' stroke-dasharray="5,4"' if is_disabled else ""
    trel_label = "TREL:?" if hub.has_trel is None else ("TREL:True" if hub.has_trel else "TREL:False")
    trel_bg = "#334155" if hub.has_trel is None else ("#064e3b" if hub.has_trel else "#7f1d1d")
    trel_fg = "#cbd5e1" if hub.has_trel is None else ("#6ee7b7" if hub.has_trel else "#fda4af")

    tooltip = (
        f"{hub.name} | IPv4={hub.ipv4} | Role={hub.role} | "
        f"Partition={hub.partition or 'none'} | {trel_label} | "
        f"SRPL={'Y' if hub.has_srpl else 'N'} | Goodbyes={hub.goodbyes}"
    )

    parts = [
        f'<g class="svg-node" transform="translate({x},{y})">',
        f"<title>{_esc(tooltip)}</title>",
        f'<rect x="0" y="0" width="{w}" height="{h}" rx="10" fill="#0f172a" stroke="{accent}" stroke-width="1.8"{dash}/>',
        f'<rect x="0" y="0" width="{w}" height="6" rx="3" fill="{accent}"/>',
        f'<text x="12" y="25" fill="#f8fafc" font-size="13" font-weight="700">{_esc(_truncate(hub.name, 20))}</text>',
        (
            f'<text x="12" y="42" fill="#94a3b8" font-size="11" font-family="ui-monospace,SFMono-Regular,Menlo,monospace">'
            f"{_esc(hub.ipv4)}</text>"
        ),
        f'<text x="12" y="59" fill="{accent}" font-size="11" font-weight="600">{_esc(_truncate(hub.role, 20))}</text>',
        # TREL pill
        f'<rect x="12" y="68" width="76" height="20" rx="5" fill="{trel_bg}"/>',
        (
            f'<text x="50" y="82" text-anchor="middle" fill="{trel_fg}" font-size="10" font-weight="700">'
            f"{_esc(trel_label)}</text>"
        ),
    ]

    if hub.has_srpl:
        parts.extend(
            [
                '<rect x="94" y="68" width="48" height="20" rx="5" fill="#3b0764"/>',
                '<text x="118" y="82" text-anchor="middle" fill="#d8b4fe" font-size="10" font-weight="700">SRPL</text>',
            ]
        )
    if hub.goodbyes > 0:
        gb_x = 148 if hub.has_srpl else 94
        parts.extend(
            [
                f'<rect x="{gb_x}" y="68" width="56" height="20" rx="5" fill="#881337"/>',
                (
                    f'<text x="{gb_x + 28}" y="82" text-anchor="middle" fill="#fecdd3" font-size="10" font-weight="700">'
                    f"GB:{hub.goodbyes}</text>"
                ),
            ]
        )

    if hub.reach_state != "unknown":
        dot_color = {"ok": "#10b981", "partial": "#f59e0b", "fail": "#f43f5e"}[hub.reach_state]
        parts.append(f'<circle cx="{w - 14}" cy="20" r="5" fill="{dot_color}"/>')

    parts.append("</g>")
    return parts


def _render_topology_svg(
    *,
    lan_label: str,
    lan_sublabel: str,
    hubs: list[_DiagramHub],
    omr_prefixes: list[str],
    devices: list[_DiagramDevice],
    extra_accessory_count: int,
) -> str:
    """Build a crisp inline SVG block diagram of LAN -> Thread Partitions/Hubs -> OMR -> Devices."""
    width = 1120
    card_w, card_h = 232, 98
    gap_x, gap_y = 18, 16
    cols = 4
    pad_x = 24

    # Group hubs by partition; place Disabled / unpartitioned hubs in a separate alert group.
    groups: list[tuple[str, str, list[_DiagramHub], bool]] = []
    by_part: dict[str, list[_DiagramHub]] = {}
    disconnected: list[_DiagramHub] = []
    for hub in hubs:
        if "disabled" in hub.role.lower() or not hub.partition:
            disconnected.append(hub)
        else:
            by_part.setdefault(hub.partition, []).append(hub)

    for part in sorted(by_part):
        groups.append(
            (f"Thread Partition: {part}", f"{len(by_part[part])} active Border Router(s)", by_part[part], False)
        )
    if disconnected:
        groups.append(
            (
                "Disconnected / Disabled / No Partition",
                f"{len(disconnected)} hub(s) not participating in active Thread partition",
                disconnected,
                True,
            )
        )
    if not groups:
        groups.append(("Thread Border Routers", "No _meshcop._udp Border Routers observed", [], True))

    svg: list[str] = []
    # Layer 1: LAN / Host Backbone Box
    lan_x, lan_y, lan_w, lan_h = 260, 18, 600, 64
    svg.extend(
        [
            (
                f'<rect x="{lan_x}" y="{lan_y}" width="{lan_w}" height="{lan_h}" rx="12" '
                'fill="#1e293b" stroke="#60a5fa" stroke-width="2"/>'
            ),
            (
                f'<text x="{lan_x + lan_w // 2}" y="{lan_y + 27}" text-anchor="middle" '
                f'fill="#f8fafc" font-size="15" font-weight="700">{_esc(lan_label)}</text>'
            ),
            (
                f'<text x="{lan_x + lan_w // 2}" y="{lan_y + 49}" text-anchor="middle" '
                f'fill="#93c5fd" font-size="12" font-family="ui-monospace,SFMono-Regular,Menlo,monospace">'
                f"{_esc(lan_sublabel)}</text>"
            ),
        ]
    )

    cur_y = lan_y + lan_h + 34
    lan_bottom_x = lan_x + lan_w // 2
    lan_bottom_y = lan_y + lan_h
    last_active_box_bottom = lan_bottom_y

    # Layer 2: Partition / Disconnected containers
    for grp_title, grp_sub, grp_hubs, is_alert in groups:
        rows = max(1, (len(grp_hubs) + cols - 1) // cols) if grp_hubs else 1
        box_h = 46 + (rows * card_h + (rows - 1) * gap_y + 20 if grp_hubs else 42)
        box_x = pad_x
        box_w = width - 2 * pad_x
        stroke = "#f43f5e" if is_alert else "#38bdf8"
        bg = "#1f1220" if is_alert else "#111c33"
        dash = ' stroke-dasharray="7,5"' if is_alert else ""

        # Connector line from LAN backbone down to group container
        svg.append(
            f'<line x1="{lan_bottom_x}" y1="{lan_bottom_y}" x2="{width // 2}" y2="{cur_y}" '
            f'stroke="{stroke}" stroke-width="2"{dash} opacity="0.8"/>'
        )
        svg.extend(
            [
                (
                    f'<rect x="{box_x}" y="{cur_y}" width="{box_w}" height="{box_h}" rx="14" '
                    f'fill="{bg}" stroke="{stroke}" stroke-width="1.8"{dash}/>'
                ),
                (
                    f'<text x="{box_x + 18}" y="{cur_y + 26}" fill="#f8fafc" font-size="14" font-weight="700">'
                    f"{_esc(grp_title)}</text>"
                ),
                (
                    f'<text x="{box_x + box_w - 18}" y="{cur_y + 26}" text-anchor="end" fill="#cbd5e1" font-size="12">'
                    f"{_esc(grp_sub)}</text>"
                ),
            ]
        )

        if grp_hubs:
            grid_w = min(len(grp_hubs), cols) * card_w + max(0, min(len(grp_hubs), cols) - 1) * gap_x
            start_x = box_x + (box_w - grid_w) // 2
            for idx, hub in enumerate(grp_hubs):
                col = idx % cols
                row = idx // cols
                hx = start_x + col * (card_w + gap_x)
                hy = cur_y + 44 + row * (card_h + gap_y)
                svg.extend(_render_hub_svg_card(hub, hx, hy, card_w, card_h))
        else:
            svg.append(
                f'<text x="{width // 2}" y="{cur_y + 68}" text-anchor="middle" fill="#94a3b8" font-size="12">'
                "No Border Router advertisements captured in this window.</text>"
            )

        if not is_alert:
            last_active_box_bottom = cur_y + box_h
        cur_y += box_h + 26

    # Layer 3: Thread OMR /64 Prefixes & Connected vs Unreachable Devices
    omr_box_h = 56
    omr_stroke = "#f59e0b" if len(omr_prefixes) > 1 else "#10b981"
    omr_title = (
        f"Thread OMR /64 Prefixes ({len(omr_prefixes)} — Multiple Prefixes!)"
        if len(omr_prefixes) > 1
        else f"Active Thread OMR /64 Prefix ({len(omr_prefixes)})"
    )
    omr_text = ", ".join(omr_prefixes) if omr_prefixes else "None observed"
    svg.append(
        f'<line x1="{width // 2}" y1="{last_active_box_bottom}" x2="{width // 2}" y2="{cur_y}" '
        f'stroke="{omr_stroke}" stroke-width="2" opacity="0.85"/>'
    )
    svg.extend(
        [
            (
                f'<rect x="{pad_x}" y="{cur_y}" width="{width - 2 * pad_x}" height="{omr_box_h}" rx="12" '
                f'fill="#0f1f24" stroke="{omr_stroke}" stroke-width="1.8"/>'
            ),
            (
                f'<text x="{pad_x + 18}" y="{cur_y + 23}" fill="#f8fafc" font-size="13" font-weight="700">'
                f"{_esc(omr_title)}</text>"
            ),
            (
                f'<text x="{pad_x + 18}" y="{cur_y + 43}" fill="#a7f3d0" font-size="12" '
                f'font-family="ui-monospace,SFMono-Regular,Menlo,monospace">{_esc(_truncate(omr_text, 120))}</text>'
            ),
        ]
    )
    cur_y += omr_box_h + 24

    # Device Grid (Connected vs Unreachable / CoAP-Wedged Thread accessories)
    dev_cards: list[tuple[str, str, str, str, bool]] = []
    for dev in devices[:15]:
        if dev.coap_reachable is False and dev.reachable is True:
            dev_cards.append((dev.name, "ICMP OK • COAP TIMEOUT!", "#f43f5e", "#4c0519", True))
        elif dev.reachable is True:
            rtt_part = f"{dev.rtt_ms:.1f} ms" if dev.rtt_ms is not None else "OK"
            coap_part = f" • CoAP {dev.coap_rtt_ms:.1f} ms" if dev.coap_rtt_ms is not None else ""
            dev_cards.append((dev.name, f"CONNECTED • {rtt_part}{coap_part}", "#10b981", "#064e3b", False))
        elif dev.reachable is False or dev.coap_reachable is False:
            dev_cards.append((dev.name, "UNREACHABLE", "#f43f5e", "#4c0519", True))
        else:
            dev_cards.append((dev.name, "DISCOVERED (NOT PINGED)", "#64748b", "#1e293b", False))
    if extra_accessory_count > 0:
        dev_cards.append(
            (
                f"+{extra_accessory_count} More Accessories",
                "Discovered via _hap._udp",
                "#38bdf8",
                "#0c2238",
                False,
            )
        )

    if dev_cards:
        dev_cols = 4
        dev_w, dev_h = 248, 56
        dev_rows = (len(dev_cards) + dev_cols - 1) // dev_cols
        dev_box_h = 44 + dev_rows * dev_h + (dev_rows - 1) * 12 + 16
        svg.append(
            f'<line x1="{width // 2}" y1="{cur_y - 24}" x2="{width // 2}" y2="{cur_y}" '
            'stroke="#10b981" stroke-width="2" opacity="0.8"/>'
        )
        svg.extend(
            [
                (
                    f'<rect x="{pad_x}" y="{cur_y}" width="{width - 2 * pad_x}" height="{dev_box_h}" rx="14" '
                    'fill="#0f172a" stroke="#334155" stroke-width="1.5"/>'
                ),
                (
                    f'<text x="{pad_x + 18}" y="{cur_y + 25}" fill="#f8fafc" font-size="13" font-weight="700">'
                    "Thread Accessories — Reachability Block Diagram</text>"
                ),
            ]
        )
        start_x = (
            pad_x
            + (
                width
                - 2 * pad_x
                - (min(len(dev_cards), dev_cols) * dev_w + max(0, min(len(dev_cards), dev_cols) - 1) * 14)
            )
            // 2
        )
        for idx, (dname, dstatus, dstroke, dfill, ddash) in enumerate(dev_cards):
            c = idx % dev_cols
            r = idx // dev_cols
            dx = start_x + c * (dev_w + 14)
            dy = cur_y + 40 + r * (dev_h + 12)
            dash_attr = ' stroke-dasharray="5,3"' if ddash else ""
            svg.extend(
                [
                    f'<g transform="translate({dx},{dy})">',
                    f"<title>{_esc(dname)} — {_esc(dstatus)}</title>",
                    (
                        f'<rect x="0" y="0" width="{dev_w}" height="{dev_h}" rx="9" fill="{dfill}" '
                        f'stroke="{dstroke}" stroke-width="1.6"{dash_attr}/>'
                    ),
                    (
                        f'<text x="12" y="23" fill="#f8fafc" font-size="12" font-weight="700">'
                        f"{_esc(_truncate(dname, 26))}</text>"
                    ),
                    f'<text x="12" y="42" fill="{dstroke}" font-size="10.5" font-weight="700">{_esc(dstatus)}</text>',
                    "</g>",
                ]
            )
        cur_y += dev_box_h + 18

    # Legend bar
    legend_items = [
        ("#f59e0b", "Leader+PriBBR"),
        ("#38bdf8", "Router"),
        ("#2dd4bf", "Child"),
        ("#f43f5e", "Disabled / Unreachable"),
        ("#064e3b", "TREL=True"),
        ("#7f1d1d", "TREL=False"),
        ("#3b0764", "SRPL Server"),
    ]
    lx = pad_x + 8
    ly = cur_y + 14
    for color, label in legend_items:
        svg.append(f'<rect x="{lx}" y="{ly - 10}" width="12" height="12" rx="3" fill="{color}"/>')
        svg.append(f'<text x="{lx + 18}" y="{ly}" fill="#94a3b8" font-size="11">{_esc(label)}</text>')
        lx += 28 + len(label) * 6 + 18

    total_h = ly + 22
    return (
        f'<svg class="diagram-svg" viewBox="0 0 {width} {total_h}" '
        f'width="100%" role="img" aria-label="HomeKit and Thread network topology block diagram">'
        + "".join(svg)
        + "</svg>"
    )


def _render_storm_chart_svg(
    *,
    labels: list[str],
    series_a: list[int],
    series_a_name: str,
    series_a_color: str,
    series_b: list[int],
    series_b_name: str,
    series_b_color: str,
    empty_note: str,
) -> str:
    """Render an inline dual-series SVG bar chart for Goodbye / TSR or mDNS storm timelines."""
    if not labels:
        return f'<p class="muted">{_esc(empty_note)}</p>'

    w, h = 1040, 270
    pad_l, pad_r, pad_t, pad_b = 58, 24, 34, 54
    plot_w = w - pad_l - pad_r
    plot_h = h - pad_t - pad_b
    max_val = max(1, max(series_a, default=0), max(series_b, default=0))
    n = len(labels)
    slot_w = plot_w / max(1, n)
    bar_w = max(4.0, min(22.0, (slot_w - 6.0) / 2.0))

    parts: list[str] = [
        # Legend
        f'<rect x="{pad_l}" y="10" width="12" height="12" rx="2" fill="{series_a_color}"/>',
        f'<text x="{pad_l + 18}" y="20" fill="#e2e8f0" font-size="12" font-weight="600">{_esc(series_a_name)}</text>',
        f'<rect x="{pad_l + 160}" y="10" width="12" height="12" rx="2" fill="{series_b_color}"/>',
        f'<text x="{pad_l + 178}" y="20" fill="#e2e8f0" font-size="12" font-weight="600">{_esc(series_b_name)}</text>',
    ]

    # Grid lines (4 steps)
    for step in range(5):
        frac = step / 4.0
        gy = pad_t + plot_h * (1.0 - frac)
        val = round(max_val * frac)
        parts.append(
            f'<line x1="{pad_l}" y1="{gy:.1f}" x2="{w - pad_r}" y2="{gy:.1f}" stroke="#1f2937" stroke-width="1"/>'
        )
        parts.append(
            f'<text x="{pad_l - 8}" y="{gy + 4:.1f}" text-anchor="end" fill="#94a3b8" '
            f'font-size="11" font-family="ui-monospace,SFMono-Regular,Menlo,monospace">{val}</text>'
        )

    label_step = max(1, (n + 11) // 12)
    for idx, lbl in enumerate(labels):
        va = series_a[idx]
        vb = series_b[idx]
        cx = pad_l + idx * slot_w + slot_w / 2.0
        ha = (va / max_val) * plot_h
        hb = (vb / max_val) * plot_h
        ya = pad_t + plot_h - ha
        yb = pad_t + plot_h - hb
        tip = f"{lbl}: {series_a_name}={va}, {series_b_name}={vb}"
        parts.append("<g>")
        parts.append(f"<title>{_esc(tip)}</title>")
        parts.append(
            f'<rect x="{cx - bar_w - 1:.1f}" y="{ya:.1f}" width="{bar_w:.1f}" '
            f'height="{max(1.0 if va else 0.0, ha):.1f}" rx="2" fill="{series_a_color}"/>'
        )
        parts.append(
            f'<rect x="{cx + 1:.1f}" y="{yb:.1f}" width="{bar_w:.1f}" '
            f'height="{max(1.0 if vb else 0.0, hb):.1f}" rx="2" fill="{series_b_color}"/>'
        )
        if idx % label_step == 0 or idx == n - 1:
            short_lbl = lbl[-5:] if len(lbl) > 10 and ":" in lbl else _truncate(lbl, 11)
            parts.append(
                f'<text x="{cx:.1f}" y="{h - 24}" text-anchor="middle" fill="#94a3b8" '
                f'font-size="10.5" font-family="ui-monospace,SFMono-Regular,Menlo,monospace">{_esc(short_lbl)}</text>'
            )
        parts.append("</g>")

    return (
        f'<svg class="chart-svg" viewBox="0 0 {w} {h}" width="100%" role="img" '
        f'aria-label="{_esc(series_a_name)} and {_esc(series_b_name)} timeline">' + "".join(parts) + "</svg>"
    )


def _render_findings_html(findings: list[HealthFinding]) -> str:
    """Render actionable finding cards."""
    cards: list[str] = []
    for item in findings:
        cls = _verdict_class(item.severity)
        cards.append(
            f'<div class="finding finding-{cls}">'
            f'<div class="finding-head"><span class="badge badge-{cls}">{_esc(item.severity)}</span>'
            f"<strong>{_esc(item.title)}</strong><code>{_esc(item.code)}</code></div>"
            f'<p class="finding-detail">{_esc(item.detail)}</p>'
            f'<p class="finding-action"><strong>Action:</strong> {_esc(item.recommendation)}</p>'
            "</div>"
        )
    return '<div class="findings-grid">' + "".join(cards) + "</div>"


def _render_sender_bars(title: str, senders: list[tuple[str, int]], color: str) -> str:
    """Render a horizontal bar list of top senders."""
    if not senders:
        return f'<div class="subcard"><h3>{_esc(title)}</h3><p class="muted">None recorded.</p></div>'
    peak = max(1, senders[0][1])
    rows: list[str] = []
    for sender, count in senders[:8]:
        pct = min(100.0, count / peak * 100.0)
        rows.append(
            '<div class="bar-row">'
            f'<span class="mono">{_esc(sender)}</span>'
            f'<div class="bar-track"><div class="bar-fill" style="width:{pct:.1f}%;background:{color}"></div></div>'
            f'<span class="bar-val mono">{count}</span>'
            "</div>"
        )
    return f'<div class="subcard"><h3>{_esc(title)}</h3>' + "".join(rows) + "</div>"


def _render_hubs_table(
    hubs: list[BorderRouterInfo],
    reach_map: dict[str, HubReachabilityResult],
) -> str:
    """Render a searchable/filterable Border Router status table."""
    if not hubs:
        return '<p class="muted">No Thread Border Routers discovered.</p>'

    rows_html: list[str] = []
    for h in hubs:
        trel_badge = (
            '<span class="pill pill-ok">True</span>' if h.has_trel else '<span class="pill pill-crit">False</span>'
        )
        srpl_badge = (
            '<span class="pill pill-violet">Yes</span>' if h.has_srpl else '<span class="pill pill-muted">No</span>'
        )
        role_cls = "crit" if "disabled" in h.role.lower() else ("warn" if "leader" in h.role.lower() else "ok")
        is_issue = (not h.has_trel) or ("disabled" in h.role.lower()) or (h.goodbyes > 0) or (not h.partition)
        reach = reach_map.get(h.name)
        reach_txt = "-"
        if reach is not None:
            v4 = "v4:OK" if reach.ipv4_ok else ("v4:FAIL" if reach.ipv4_ok is False else "v4:-")
            ula = "ULA:OK" if reach.ipv6_ula_ok else ("ULA:FAIL" if reach.ipv6_ula_ok is False else "ULA:-")
            ll = "LL:OK" if reach.ipv6_ll_ok else ("LL:FAIL" if reach.ipv6_ll_ok is False else "LL:-")
            reach_txt = f"{v4} / {ula} / {ll}"
        rows_html.append(
            f'<tr data-trel="{"true" if h.has_trel else "false"}" '
            f'data-srpl="{"true" if h.has_srpl else "false"}" '
            f'data-issue="{"true" if is_issue else "false"}" '
            f'data-gb="{h.goodbyes}">'
            f"<td><strong>{_esc(h.name)}</strong></td>"
            f'<td class="mono">{_esc(h.ipv4 or "-")}</td>'
            f'<td><span class="pill pill-{role_cls}">{_esc(h.role)}</span></td>'
            f'<td class="mono">{_esc(h.partition or "-")}</td>'
            f"<td>{trel_badge}</td>"
            f"<td>{srpl_badge}</td>"
            f'<td class="mono">{h.hap_advertised}</td>'
            f'<td class="mono">{h.mdns_packets}</td>'
            f'<td class="mono{" text-crit" if h.goodbyes > 0 else ""}">{h.goodbyes}</td>'
            f'<td class="mono">{_esc(reach_txt)}</td>'
            f'<td class="mono muted">{_esc(h.state_bitmap or "-")}</td>'
            "</tr>"
        )

    return (
        '<div class="toolbar">'
        '<input id="hubSearch" class="search" type="search" placeholder="Filter hubs by name, IP, role, partition...">'
        '<div class="filter-btns">'
        '<button class="fbtn active" data-filter="all">All</button>'
        '<button class="fbtn" data-filter="trel-false">TREL = False</button>'
        '<button class="fbtn" data-filter="srpl">SRPL Servers</button>'
        '<button class="fbtn" data-filter="issues">Issues Only</button>'
        "</div></div>"
        '<div class="table-wrap"><table id="hubTable"><thead><tr>'
        "<th>Hub</th><th>IPv4</th><th>Role</th><th>Partition</th><th>TREL</th><th>SRPL</th>"
        "<th>HAP</th><th>mDNS</th><th>Goodbyes</th><th>Reachability</th><th>Bitmap</th>"
        "</tr></thead><tbody>" + "".join(rows_html) + "</tbody></table></div>"
    )


def _render_ping_and_devices_table(
    pings: list[PingResult],
    discovered: list[tuple[str, str]],
    coap_pings: list[CoapPingResult] | None = None,
) -> str:
    """Render connected vs unreachable Thread devices (ICMPv6 + Layer-7 CoAP) plus discovered accessories."""
    coap_by_target = {c.target: c for c in (coap_pings or [])}
    rows: list[str] = []
    pinged_addrs: set[str] = set()
    for p in pings:
        pinged_addrs.add(p.target)
        coap = coap_by_target.get(p.target)
        icmp_badge = (
            '<span class="pill pill-ok">OK</span>' if p.reachable else '<span class="pill pill-crit">Unreachable</span>'
        )
        rtt = f"{p.rtt_ms:.2f} ms" if p.rtt_ms is not None else (p.error or "timeout")
        if coap is None:
            coap_cell = '<span class="pill pill-muted">-</span>'
        elif coap.reachable:
            c_rtt = f"{coap.rtt_ms:.1f} ms" if coap.rtt_ms is not None else "OK"
            coap_cell = f'<span class="pill pill-ok">COAP-OK ({_esc(c_rtt)})</span>'
        else:
            coap_cell = f'<span class="pill pill-crit">COAP-FAIL ({_esc(coap.error or "timeout")})</span>'
        rows.append(
            "<tr>"
            f"<td><strong>{_esc(p.name)}</strong></td>"
            f'<td class="mono">{_esc(p.target)}</td>'
            f"<td>{icmp_badge}</td>"
            f'<td class="mono">{_esc(rtt)}</td>'
            f"<td>{coap_cell}</td>"
            "</tr>"
        )

    for name, addr in discovered:
        if addr in pinged_addrs:
            continue
        rows.append(
            "<tr>"
            f"<td>{_esc(name)}</td>"
            f'<td class="mono">{_esc(addr)}</td>'
            '<td><span class="pill pill-muted">Discovered</span></td>'
            '<td class="mono muted">not pinged</td>'
            '<td><span class="pill pill-muted">-</span></td>'
            "</tr>"
        )

    if not rows:
        return '<p class="muted">No Thread device addresses were resolved during this scan.</p>'

    return (
        '<div class="table-wrap"><table><thead><tr>'
        "<th>Device</th><th>Thread IPv6 ULA</th><th>ICMPv6</th><th>ICMP RTT</th><th>Layer-7 CoAP (UDP 5683)</th>"
        "</tr></thead><tbody>" + "".join(rows) + "</tbody></table></div>"
    )


_CSS = """
:root {
  --bg: #0b1120; --surface: #111827; --surface-2: #0f172a; --border: #1f2937;
  --text: #f8fafc; --muted: #94a3b8; --ok: #10b981; --warn: #f59e0b; --crit: #f43f5e; --accent: #38bdf8;
}
* { box-sizing: border-box; }
body {
  margin: 0; padding: 24px; background: var(--bg); color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  line-height: 1.5;
}
.container { max-width: 1200px; margin: 0 auto; }
header.hero {
  display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 16px;
  background: linear-gradient(135deg, #111827 0%, #172554 100%);
  border: 1px solid #1e3a8a; border-radius: 16px; padding: 22px 26px; margin-bottom: 20px;
}
header.hero h1 { margin: 0 0 6px 0; font-size: 1.55rem; }
.meta { color: #cbd5e1; font-size: 0.9rem; }
.kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); gap: 12px; margin-bottom: 20px; }
.kpi {
  background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 14px 16px;
}
.kpi-label { color: var(--muted); font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.04em; }
.kpi-val { font-size: 1.45rem; font-weight: 700; margin-top: 4px; }
.kpi-sub { color: var(--muted); font-size: 0.8rem; margin-top: 2px; }
section.card {
  background: var(--surface); border: 1px solid var(--border); border-radius: 14px;
  padding: 20px 22px; margin-bottom: 20px;
}
section.card h2 { margin: 0 0 14px 0; font-size: 1.15rem; border-bottom: 1px solid var(--border); padding-bottom: 8px; }
.badge { display: inline-block; padding: 5px 12px; border-radius: 999px; font-weight: 700; font-size: 0.85rem; }
.badge-ok { background: #064e3b; color: #6ee7b7; border: 1px solid #10b981; }
.badge-warn { background: #451a03; color: #fcd34d; border: 1px solid #f59e0b; }
.badge-crit { background: #4c0519; color: #fda4af; border: 1px solid #f43f5e; }
.pill { display: inline-block; padding: 2px 8px; border-radius: 6px; font-size: 0.78rem; font-weight: 700; }
.pill-ok { background: #064e3b; color: #6ee7b7; }
.pill-warn { background: #451a03; color: #fcd34d; }
.pill-crit { background: #7f1d1d; color: #fda4af; }
.pill-violet { background: #3b0764; color: #d8b4fe; }
.pill-muted { background: #1e293b; color: #94a3b8; }
.findings-grid { display: grid; gap: 10px; }
.finding { border-radius: 10px; padding: 12px 15px; background: var(--surface-2); border-left: 4px solid var(--accent); }
.finding-ok { border-left-color: var(--ok); }
.finding-warn { border-left-color: var(--warn); }
.finding-crit { border-left-color: var(--crit); }
.finding-head { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-bottom: 6px; }
.finding-head code { color: var(--muted); font-size: 0.78rem; margin-left: auto; }
.finding p { margin: 3px 0; font-size: 0.9rem; }
.finding-action { color: #cbd5e1; }
.diagram-svg, .chart-svg { display: block; width: 100%; height: auto; background: #090f1d; border-radius: 10px; border: 1px solid #1e293b; }
.toolbar { display: flex; flex-wrap: wrap; gap: 10px; justify-content: space-between; align-items: center; margin-bottom: 12px; }
.search {
  background: var(--surface-2); color: var(--text); border: 1px solid #334155; border-radius: 8px;
  padding: 7px 12px; min-width: 260px; font-size: 0.88rem;
}
.filter-btns { display: flex; flex-wrap: wrap; gap: 6px; }
.fbtn {
  background: #1e293b; color: #cbd5e1; border: 1px solid #334155; border-radius: 8px;
  padding: 6px 11px; font-size: 0.82rem; cursor: pointer; font-weight: 600;
}
.fbtn.active, .fbtn:hover { background: #1d4ed8; color: #ffffff; border-color: #3b82f6; }
.table-wrap { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-size: 0.86rem; }
th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); white-space: nowrap; }
th { color: var(--muted); font-weight: 600; background: var(--surface-2); }
tr:hover td { background: rgba(56, 189, 248, 0.06); }
.two-col { display: grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap: 16px; }
.subcard { background: var(--surface-2); border: 1px solid var(--border); border-radius: 10px; padding: 14px; }
.subcard h3 { margin: 0 0 10px 0; font-size: 0.96rem; }
.bar-row { display: grid; grid-template-columns: 185px 1fr 56px; align-items: center; gap: 8px; margin-bottom: 7px; font-size: 0.82rem; }
.bar-track { height: 9px; background: #1e293b; border-radius: 5px; overflow: hidden; }
.bar-fill { height: 100%; border-radius: 5px; }
.bar-val { text-align: right; color: #cbd5e1; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }
.muted { color: var(--muted); }
.text-crit { color: #fda4af; font-weight: 700; }
footer { text-align: center; color: var(--muted); font-size: 0.8rem; margin-top: 24px; }
@media print {
  body { background: #fff; color: #111; }
  section.card, .kpi { border-color: #ccc; background: #fff; }
}
"""

_JS = """
(function() {
  var table = document.getElementById("hubTable");
  if (!table) return;
  var search = document.getElementById("hubSearch");
  var buttons = document.querySelectorAll(".fbtn");
  var mode = "all";
  function applyFilters() {
    var q = (search ? search.value : "").trim().toLowerCase();
    var rows = table.querySelectorAll("tbody tr");
    rows.forEach(function(row) {
      var show = true;
      if (mode === "trel-false" && row.getAttribute("data-trel") !== "false") show = false;
      if (mode === "srpl" && row.getAttribute("data-srpl") !== "true") show = false;
      if (mode === "issues" && row.getAttribute("data-issue") !== "true") show = false;
      if (show && q && row.textContent.toLowerCase().indexOf(q) === -1) show = false;
      row.style.display = show ? "" : "none";
    });
  }
  if (search) search.addEventListener("input", applyFilters);
  buttons.forEach(function(btn) {
    btn.addEventListener("click", function() {
      buttons.forEach(function(b) { b.classList.remove("active"); });
      btn.classList.add("active");
      mode = btn.getAttribute("data-filter") || "all";
      applyFilters();
    });
  });
})();
"""


def _wrap_html(page_title: str, body_html: str) -> str:
    """Wrap rendered sections inside a complete self-contained HTML5 document."""
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"<title>{_esc(page_title)}</title>\n"
        f"<style>{_CSS}</style>\n"
        "</head>\n<body>\n"
        f'<div class="container">{body_html}'
        "<footer>Generated by homekit-thread-debugger (offline self-contained HTML report)</footer>"
        "</div>\n"
        f"<script>{_JS}</script>\n"
        "</body>\n</html>\n"
    )


def render_health_html(
    report: HealthReport,
    *,
    hub_reachability: HubReachabilityReport | None = None,
    title: str | None = None,
) -> str:
    """Render a live `HealthReport` as a self-contained HTML dashboard with SVG diagrams."""
    topo = report.topology
    routes = report.routes
    logs = report.mdns_logs
    pings = report.thread_pings

    generated_at = datetime.now(tz=UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    page_title = title or "HomeKit & Thread Live Diagnostic Report"
    reach_map = {r.name: r for r in hub_reachability.results} if hub_reachability else {}

    trel_false_count = sum(1 for h in topo.border_routers if not h.has_trel)
    srpl_count = sum(1 for h in topo.border_routers if h.has_srpl)

    diagram_hubs = [
        _DiagramHub(
            name=h.name,
            ipv4=h.ipv4 or "-",
            role=h.role,
            partition=h.partition,
            has_trel=h.has_trel,
            has_srpl=h.has_srpl,
            goodbyes=h.goodbyes,
            hap_advertised=h.hap_advertised,
            reach_state=_hub_reach_state(reach_map.get(h.name)),
        )
        for h in topo.border_routers
    ]
    coap_pings = report.coap_pings
    coap_map = {c.target: c for c in coap_pings.results} if coap_pings is not None else {}
    diagram_devices = [
        _DiagramDevice(
            name=p.name,
            target=p.target,
            reachable=p.reachable,
            rtt_ms=p.rtt_ms,
            coap_reachable=coap_map[p.target].reachable if p.target in coap_map else None,
            coap_rtt_ms=coap_map[p.target].rtt_ms if p.target in coap_map else None,
        )
        for p in pings.results
    ]
    extra_acc = max(0, topo.hap_services_count - len(diagram_devices))

    omr_display = routes.omr_prefixes or topo.omr_prefixes
    topology_svg = _render_topology_svg(
        lan_label=f"Local LAN / Wi-Fi ({report.interface.name or 'auto'})",
        lan_sublabel=(
            f"Host {report.interface.ipv4 or '-'}  •  mDNS {topo.mdns_rate_per_sec:.1f} pkts/s "
            f"(v4={topo.mdns_v4_packets}, v6={topo.mdns_v6_packets})  •  Live Goodbyes={topo.total_goodbyes}"
        ),
        hubs=diagram_hubs,
        omr_prefixes=omr_display,
        devices=diagram_devices,
        extra_accessory_count=extra_acc,
    )

    storm_chart = _render_storm_chart_svg(
        labels=[b.minute for b in logs.buckets],
        series_a=[b.goodbyes for b in logs.buckets],
        series_a_name="Goodbyes",
        series_a_color="#f43f5e",
        series_b=[b.tsr_events for b in logs.buckets],
        series_b_name="TSR Conflicts / Flushes",
        series_b_color="#f59e0b",
        empty_note=logs.note or f"No Goodbye or TSR events logged over the last {logs.minutes} minute(s).",
    )

    route_rows = "".join(
        f'<tr><td class="mono">{_esc(r.destination)}</td><td class="mono">{_esc(r.gateway)}</td>'
        f'<td class="mono">{_esc(r.flags)}</td><td class="mono">{_esc(r.interface)}</td></tr>'
        for r in routes.thread_routes
    )
    routes_table = (
        '<div class="table-wrap"><table><thead><tr><th>Prefix</th><th>Gateway</th><th>Flags</th><th>Interface</th></tr></thead>'
        f"<tbody>{route_rows}</tbody></table></div>"
        if route_rows
        else '<p class="muted">No kernel IPv6 Thread ULA routes found.</p>'
    )

    ndp_rows = "".join(
        f'<tr><td class="mono">{_esc(r.router)}</td><td class="mono">{_esc(r.interface)}</td>'
        f'<td class="mono">{_esc(r.flags or "-")}</td><td class="mono">{_esc(r.expire_text or "-")}</td></tr>'
        for r in routes.ndp_routers
        if not r.interface.startswith("utun")
    )
    ndp_table = (
        '<div class="table-wrap"><table><thead><tr><th>RA Router</th><th>Interface</th><th>Flags</th><th>Expire</th></tr></thead>'
        f"<tbody>{ndp_rows}</tbody></table></div>"
        if ndp_rows
        else '<p class="muted">No non-tunnel NDP RA routers reported.</p>'
    )

    verdict_cls = _verdict_class(report.verdict)
    kpis = [
        ("Border Routers", str(len(topo.border_routers)), f"SRPL={srpl_count} • TREL=False: {trel_false_count}"),
        ("Thread Partitions", str(len(topo.partitions)), ", ".join(topo.partitions) or "none"),
        (
            "Ambient mDNS Rate",
            f"{topo.mdns_rate_per_sec:.1f}/s",
            f"IPv4={topo.mdns_v4_packets} • IPv6={topo.mdns_v6_packets}",
        ),
        (
            f"Goodbyes ({logs.minutes}m log)" if logs.available else "Live Goodbyes",
            str(logs.total_goodbyes if logs.available else topo.total_goodbyes),
            f"TSR={logs.total_tsr_events} • Live={topo.total_goodbyes}"
            if logs.available
            else f"Rate={topo.goodbye_rate_per_sec:.2f}/s",
        ),
        (
            "Thread Pings",
            f"{pings.reachable}/{pings.total} ICMP",
            (
                f"CoAP L7: {coap_pings.reachable}/{coap_pings.total} OK ({coap_pings.loss_pct:.1f}% loss)"
                if coap_pings is not None
                else f"{pings.loss_pct:.1f}% loss"
            ),
        ),
        ("OMR /64 Prefixes", str(len(omr_display)), f"{topo.hap_services_count} HAP services"),
    ]
    kpi_html = "".join(
        f'<div class="kpi"><div class="kpi-label">{_esc(lbl)}</div>'
        f'<div class="kpi-val">{_esc(val)}</div><div class="kpi-sub">{_esc(sub)}</div></div>'
        for lbl, val, sub in kpis
    )

    sections = [
        (
            '<header class="hero">'
            f"<div><h1>{_esc(page_title)}</h1>"
            f'<div class="meta">Generated {_esc(generated_at)} • Interface {_esc(report.interface.name or "auto")} '
            f"({_esc(report.interface.ipv4 or '-')}) • Scan window {topo.duration_seconds:.1f}s</div></div>"
            f'<span class="badge badge-{verdict_cls}">VERDICT: {_esc(report.verdict)}</span>'
            "</header>"
        ),
        f'<div class="kpi-grid">{kpi_html}</div>',
        f'<section class="card"><h2>Actionable Findings</h2>{_render_findings_html(report.findings)}</section>',
        f'<section class="card"><h2>Network Topology &amp; Device Block Diagram</h2>{topology_svg}</section>',
        f'<section class="card"><h2>Goodbye &amp; TSR Storm Timeline (last {logs.minutes}m mDNSResponder log)</h2>{storm_chart}</section>',
        f'<section class="card"><h2>Thread Border Routers — Roles, TREL &amp; SRPL State</h2>{_render_hubs_table(topo.border_routers, reach_map)}</section>',
        f'<section class="card"><h2>Thread Accessories — Connected vs Unreachable</h2>{_render_ping_and_devices_table(pings.results, topo.thread_device_addresses, coap_pings.results if coap_pings else None)}</section>',
        (
            '<section class="card"><h2>Top mDNS &amp; Goodbye Talkers</h2><div class="two-col">'
            f"{_render_sender_bars('Top Ambient mDNS Senders', topo.top_mdns_senders, '#38bdf8')}"
            f"{_render_sender_bars('Top Goodbye Senders (TTL=0)', topo.top_goodbye_senders, '#f43f5e')}"
            "</div></section>"
        ),
        (
            '<section class="card"><h2>Kernel IPv6 Thread Routes &amp; NDP RA Routers</h2><div class="two-col">'
            f'<div class="subcard"><h3>Kernel IPv6 ULA Routes ({len(routes.thread_routes)})</h3>{routes_table}</div>'
            f'<div class="subcard"><h3>NDP RA Routers</h3>{ndp_table}</div>'
            "</div></section>"
        ),
    ]
    return _wrap_html(page_title, "".join(sections))


def write_health_html(
    report: HealthReport,
    output_path: str | Path,
    *,
    hub_reachability: HubReachabilityReport | None = None,
    title: str | None = None,
) -> Path:
    """Render and write a live `HealthReport` HTML dashboard to `output_path`."""
    dst = Path(output_path)
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text(render_health_html(report, hub_reachability=hub_reachability, title=title), encoding="utf-8")
    return dst


def render_pcap_html(analysis: PcapAnalysis, *, title: str | None = None) -> str:
    """Render an offline `PcapAnalysis` as a self-contained HTML dashboard with SVG diagrams."""
    page_title = title or f"PCAP Storm Analysis — {Path(analysis.path).name}"
    verdict_cls = _verdict_class(analysis.verdict)

    diagram_hubs = [
        _DiagramHub(
            name=h.name,
            ipv4=h.ipv4 or "-",
            role=", ".join(h.roles) or "Unknown",
            partition=h.partitions[0] if h.partitions else None,
            has_trel=None,
            has_srpl=None,
            goodbyes=h.goodbyes,
            hap_advertised=0,
            reach_state="unknown",
        )
        for h in analysis.border_routers
    ]
    es = analysis.echo_stats
    diagram_devices: list[_DiagramDevice] = []
    if es.requests > 0:
        diagram_devices.append(
            _DiagramDevice(
                name=f"ICMPv6 Echo ({es.paired}/{es.requests} paired)",
                target=f"loss={es.loss_pct:.1f}%",
                reachable=es.loss_pct < 20.0,
                rtt_ms=es.median_ms,
            )
        )

    topology_svg = _render_topology_svg(
        lan_label=f"PCAP Capture: {Path(analysis.path).name}",
        lan_sublabel=(
            f"{analysis.total_packets} pkts in {analysis.duration_seconds:.2f}s  •  "
            f"mDNS {analysis.mdns_rate_per_sec:.1f}/s (v4={analysis.mdns_v4_packets}, v6={analysis.mdns_v6_packets})  •  "
            f"Goodbyes={analysis.total_goodbyes}  •  TSR={analysis.tsr_values_seen}"
        ),
        hubs=diagram_hubs,
        omr_prefixes=analysis.omr_prefixes,
        devices=diagram_devices,
        extra_accessory_count=0,
    )

    timeline_chart = _render_storm_chart_svg(
        labels=[f"{b.start_offset:.0f}s" for b in analysis.buckets[:30]],
        series_a=[b.goodbyes for b in analysis.buckets[:30]],
        series_a_name="Goodbyes (TTL=0)",
        series_a_color="#f43f5e",
        series_b=[b.mdns_v4 + b.mdns_v6 for b in analysis.buckets[:30]],
        series_b_name="Total mDNS Packets",
        series_b_color="#38bdf8",
        empty_note="No packet buckets available in capture.",
    )

    hub_rows = "".join(
        "<tr>"
        f"<td><strong>{_esc(h.name)}</strong></td>"
        f'<td class="mono">{_esc(h.ipv4 or "-")}</td>'
        f'<td class="mono">{_esc(h.ipv6_link_local or "-")}</td>'
        f"<td>{_esc(', '.join(h.roles) or '-')}</td>"
        f'<td class="mono">{_esc(", ".join(h.partitions) or "-")}</td>'
        f'<td class="mono">{h.mdns_packets}</td>'
        f'<td class="mono{" text-crit" if h.goodbyes > 0 else ""}">{h.goodbyes}</td>'
        "</tr>"
        for h in analysis.border_routers
    )
    hubs_table = (
        '<div class="table-wrap"><table><thead><tr>'
        "<th>Hub</th><th>IPv4</th><th>IPv6 Link-Local</th><th>Role(s)</th><th>Partition(s)</th>"
        "<th>mDNS</th><th>Goodbyes</th></tr></thead>"
        f"<tbody>{hub_rows}</tbody></table></div>"
        if hub_rows
        else '<p class="muted">No `_meshcop._udp` Border Router TXT records appeared in this capture slice.</p>'
    )

    kpis = [
        ("Total Packets", str(analysis.total_packets), f"{analysis.duration_seconds:.2f}s duration"),
        (
            "mDNS Rate",
            f"{analysis.mdns_rate_per_sec:.1f}/s",
            f"v4={analysis.mdns_v4_packets} • v6={analysis.mdns_v6_packets}",
        ),
        ("Goodbyes (TTL=0)", str(analysis.total_goodbyes), f"{analysis.goodbye_rate_per_sec:.2f}/s"),
        ("TSR Values", str(analysis.tsr_values_seen), f"HAP s# changes: {analysis.hap_state_changes}"),
        (
            "Partitions / OMR",
            f"{len(analysis.thread_partitions)} / {len(analysis.omr_prefixes)}",
            ", ".join(analysis.omr_prefixes) or "none",
        ),
        (
            "ICMPv6 Echo",
            f"{es.paired}/{es.requests}" if es.requests else "0",
            f"med={es.median_ms}ms ({es.loss_pct:.1f}% loss)" if es.median_ms is not None else "no echo traffic",
        ),
    ]
    kpi_html = "".join(
        f'<div class="kpi"><div class="kpi-label">{_esc(lbl)}</div>'
        f'<div class="kpi-val">{_esc(val)}</div><div class="kpi-sub">{_esc(sub)}</div></div>'
        for lbl, val, sub in kpis
    )

    sections = [
        (
            '<header class="hero">'
            f"<div><h1>{_esc(page_title)}</h1>"
            f'<div class="meta">Source: <span class="mono">{_esc(analysis.path)}</span> • '
            f"CoAP={analysis.coap_packets} • TCP RST={analysis.tcp_rst_count}</div></div>"
            f'<span class="badge badge-{verdict_cls}">VERDICT: {_esc(analysis.verdict)}</span>'
            "</header>"
        ),
        f'<div class="kpi-grid">{kpi_html}</div>',
        f'<section class="card"><h2>Actionable Findings</h2>{_render_findings_html(analysis.findings)}</section>',
        f'<section class="card"><h2>Observed Topology Block Diagram</h2>{topology_svg}</section>',
        f'<section class="card"><h2>Goodbye &amp; mDNS Storm Timeline ({analysis.bucket_seconds:.1f}s buckets)</h2>{timeline_chart}</section>',
        f'<section class="card"><h2>Observed Border Routers ({len(analysis.border_routers)})</h2>{hubs_table}</section>',
        (
            '<section class="card"><h2>Top Senders &amp; Goodbye Storm Sources</h2><div class="two-col">'
            f"{_render_sender_bars('Top mDNS Senders', analysis.top_mdns_senders, '#38bdf8')}"
            f"{_render_sender_bars('Top Goodbye Senders (TTL=0)', analysis.top_goodbye_senders, '#f43f5e')}"
            "</div></section>"
        ),
    ]
    return _wrap_html(page_title, "".join(sections))


def write_pcap_html(analysis: PcapAnalysis, output_path: str | Path, *, title: str | None = None) -> Path:
    """Render and write an offline `PcapAnalysis` HTML dashboard to `output_path`."""
    dst = Path(output_path)
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text(render_pcap_html(analysis, title=title), encoding="utf-8")
    return dst
