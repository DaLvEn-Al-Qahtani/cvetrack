"""Output formats: terminal table, detail view, Markdown and JSON."""

from __future__ import annotations

import datetime as dt
import json
import shutil
import textwrap

from .core import CVE, PRIORITY_REASONS

PRIORITY_COLORS = {"P1": "\033[1;31m", "P2": "\033[31m", "P3": "\033[33m", "P4": "\033[90m"}
RESET = "\033[0m"


def _fmt_cvss(c: CVE) -> str:
    return f"{c.cvss:.1f}" if c.cvss is not None else "-"


def _fmt_epss(c: CVE) -> str:
    return f"{c.epss:.1%}" if c.epss is not None else "-"


def _fmt_kev(c: CVE) -> str:
    if not c.kev:
        return ""
    return "KEV+R" if c.kev_ransomware else "KEV"


def _summary(c: CVE) -> str:
    text = c.kev_name or c.description
    if c.vendor_product and not c.kev_name:
        text = f"[{c.vendor_product}] {text}"
    return text


def table(cves: list[CVE], color: bool = False, title: str = "") -> str:
    width = shutil.get_terminal_size((120, 20)).columns
    header = f"{'PRI':3}  {'CVE':16}  {'CVSS':>4}  {'EPSS':>6}  {'KEV':5}  {'DATE':10}  SUMMARY"
    fixed = len(header) - len("SUMMARY")
    room = max(20, width - fixed - 1)
    lines = [title, ""] if title else []
    lines.append(header)
    lines.append("-" * min(width - 1, fixed + room))
    for c in cves:
        pri = f"{PRIORITY_COLORS[c.priority]}{c.priority}{RESET}" if color else c.priority
        date = c.kev_date_added or c.published
        lines.append(
            f"{pri:3}  {c.id:16}  {_fmt_cvss(c):>4}  {_fmt_epss(c):>6}  {_fmt_kev(c):5}  {date:10}  "
            + textwrap.shorten(_summary(c), room, placeholder="...")
        )
    if not cves:
        lines.append("(no matching CVEs)")
    lines += ["", _legend()]
    return "\n".join(lines)


def _legend() -> str:
    parts = [f"{p}: {r}" for p, r in PRIORITY_REASONS.items()]
    return "  ".join(parts) + "   KEV+R: used in ransomware"


def detail(c: CVE) -> str:
    rows = [
        ("Priority", f"{c.priority} - {c.priority_reason}"),
        ("CVSS", f"{_fmt_cvss(c)} {c.severity} (v{c.cvss_version})" if c.cvss is not None else "not scored yet"),
        ("EPSS", f"{_fmt_epss(c)} (percentile {c.epss_percentile:.1%})" if c.epss is not None else "-"),
        ("Published", c.published or "-"),
        ("NVD status", c.status or "-"),
        ("Affects", c.vendor_product or "-"),
        ("CWE", ", ".join(c.cwes) or "-"),
    ]
    if c.kev:
        rows += [
            ("CISA KEV", f"added {c.kev_date_added}, federal due date {c.kev_due_date}"),
            ("Ransomware", "known use" if c.kev_ransomware else "unknown"),
            ("Action", c.kev_action),
        ]
    out = [c.id + (f"  {c.kev_name}" if c.kev_name else ""), "=" * len(c.id)]
    out += [f"{k:11} {v}" for k, v in rows]
    out += ["", textwrap.fill(c.description or "(no description)", 100), "", f"NVD: {c.url}"]
    out += [f"  - {r}" for r in c.references[:8]]
    return "\n".join(out)


def _md(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def markdown(cves: list[CVE], title: str = "") -> str:
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [f"## {title}" if title else "## CVE report", "", f"_Generated {now} by cvetrack._", ""]
    counts = {p: sum(1 for c in cves if c.priority == p) for p in PRIORITY_REASONS}
    lines.append(" · ".join(f"**{p}** {n}" for p, n in counts.items()) + f" · **Total** {len(cves)}")
    lines += ["", "| Priority | CVE | CVSS | EPSS | KEV | Affects | Summary |", "|---|---|---|---|---|---|---|"]
    for c in cves:
        kev = ("yes, ransomware" if c.kev_ransomware else "yes") if c.kev else ""
        summary = textwrap.shorten(c.kev_name or c.description, 160, placeholder="...")
        lines.append(
            f"| {c.priority} | [{c.id}]({c.url}) | {_fmt_cvss(c)} | {_fmt_epss(c)} | {kev} "
            f"| {_md(c.vendor_product)} | {_md(summary)} |"
        )
    if not cves:
        lines.append("| | _no matching CVEs_ | | | | | |")
    lines += ["", "Priority: " + "; ".join(f"**{p}** {r}" for p, r in PRIORITY_REASONS.items()) + "."]
    return "\n".join(lines) + "\n"


def to_json(cves: list[CVE]) -> str:
    return json.dumps([c.to_dict() for c in cves], indent=2, ensure_ascii=False)
