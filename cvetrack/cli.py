"""Command-line interface: ``cvetrack recent | kev | show``."""

from __future__ import annotations

import argparse
import datetime as dt
import os
import sys

from . import __version__, render
from .core import (CVE, CVE_ID_RE, SORT_KEYS, apply_epss, apply_kev, cve_from_kev, filter_cves,
                   load_watchlist, merge_nvd, parse_nvd_item, sort_cves)
from .sources import Client, SourceError


def _warn(message: str) -> None:
    print(f"warning: {message}", file=sys.stderr)


def _enrich_epss(client: Client, cves: list[CVE]) -> None:
    if not cves:
        return
    try:
        apply_epss(cves, client.epss([c.id for c in cves]))
    except SourceError as err:
        _warn(f"EPSS unavailable, continuing without it ({err})")


def _terms(args) -> list[str]:
    terms = list(args.match or [])
    if args.watchlist:
        with open(args.watchlist, encoding="utf-8") as fh:
            terms += load_watchlist(fh.read())
    return terms


# --------------------------------------------------------------------- commands
def cmd_recent(args, client: Client) -> tuple[list[CVE], str]:
    items = client.nvd_recent(args.days)
    cves = [parse_nvd_item(i) for i in items]
    try:
        kev = client.kev()
        for c in cves:
            if c.id in kev:
                apply_kev(c, kev[c.id])
    except SourceError as err:
        _warn(f"CISA KEV unavailable ({err})")
    cves = filter_cves(cves, _terms(args), args.min_cvss, args.include_unscored, args.kev_only)
    _enrich_epss(client, cves)
    title = f"CVEs published in the last {args.days:g} day(s)"
    if args.min_cvss is not None:
        title += f", CVSS >= {args.min_cvss:g}"
    return cves, title


def cmd_kev(args, client: Client) -> tuple[list[CVE], str]:
    since = (dt.date.today() - dt.timedelta(days=args.days)).isoformat()
    cves = [cve_from_kev(e) for e in client.kev().values() if e.get("dateAdded", "") >= since]
    cves = filter_cves(cves, _terms(args))
    if cves and not args.no_nvd:
        try:
            by_id = {}
            for item in client.nvd_kev_window(args.days + 1):
                parsed = parse_nvd_item(item)
                by_id[parsed.id] = parsed
            for c in cves:
                if c.id in by_id:
                    merge_nvd(c, by_id[c.id])
        except SourceError as err:
            _warn(f"NVD unavailable, CVSS scores omitted ({err})")
    _enrich_epss(client, cves)
    return cves, f"Added to CISA KEV in the last {args.days:g} day(s)"


def cmd_show(args, client: Client) -> tuple[list[CVE], str]:
    kev: dict = {}
    try:
        kev = client.kev()
    except SourceError as err:
        _warn(f"CISA KEV unavailable ({err})")
    cves = []
    for raw in args.ids:
        cve_id = raw.strip().upper()
        if not CVE_ID_RE.match(cve_id):
            _warn(f"'{raw}' is not a CVE ID, skipped")
            continue
        item = client.nvd_cve(cve_id)
        if item:
            cve = parse_nvd_item(item)
            if cve_id in kev:
                apply_kev(cve, kev[cve_id])
        elif cve_id in kev:
            cve = cve_from_kev(kev[cve_id])
        else:
            _warn(f"{cve_id} not found")
            continue
        cves.append(cve)
    _enrich_epss(client, cves)
    return cves, "CVE details"


# ------------------------------------------------------------------------ main
def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("-f", "--format", choices=("table", "markdown", "json"), default="table")
    common.add_argument("-o", "--output", metavar="FILE", help="write the report to FILE instead of stdout")
    common.add_argument("--sort", choices=sorted(SORT_KEYS), default="priority")
    common.add_argument("-n", "--limit", type=int, default=0, help="show at most N CVEs (0 = all)")
    common.add_argument("--no-cache", action="store_true", help="always download a fresh KEV catalog")
    common.add_argument("--timeout", type=float, default=60.0)
    common.add_argument("--no-color", action="store_true")
    common.add_argument("-v", "--verbose", action="store_true", help="log API calls to stderr")

    filters = argparse.ArgumentParser(add_help=False)
    filters.add_argument("-m", "--match", action="append", metavar="TERM",
                         help="keep CVEs whose ID, vendor, product or text contains TERM (repeatable)")
    filters.add_argument("-w", "--watchlist", metavar="FILE",
                         help="file with one TERM per line (# comments allowed), e.g. your tech stack")

    parser = argparse.ArgumentParser(
        prog="cvetrack",
        description="Track new and actively exploited CVEs using NVD, CISA KEV and FIRST EPSS.",
        epilog="Set NVD_API_KEY for faster NVD queries (free key: https://nvd.nist.gov/developers/request-an-api-key).",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("recent", parents=[common, filters], help="CVEs published recently (NVD)")
    p.add_argument("-d", "--days", type=float, default=3, help="look back N days (default 3, max 120)")
    p.add_argument("--min-cvss", type=float, default=7.0,
                   help="minimum CVSS score (default 7.0; KEV entries are always kept)")
    p.add_argument("--include-unscored", action="store_true",
                   help="also keep CVEs that have no CVSS score yet")
    p.add_argument("--kev-only", action="store_true", help="only CVEs already in CISA KEV")
    p.set_defaults(func=cmd_recent)

    p = sub.add_parser("kev", parents=[common, filters], help="CVEs recently added to CISA KEV")
    p.add_argument("-d", "--days", type=float, default=30, help="look back N days (default 30)")
    p.add_argument("--no-nvd", action="store_true", help="skip fetching CVSS scores from NVD")
    p.set_defaults(func=cmd_kev)

    p = sub.add_parser("show", parents=[common], help="full details for specific CVE IDs")
    p.add_argument("ids", nargs="+", metavar="CVE-ID")
    p.set_defaults(func=cmd_show)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    client = Client(timeout=args.timeout, use_cache=not args.no_cache, verbose=args.verbose)
    try:
        cves, title = args.func(args, client)
    except SourceError as err:
        print(f"error: {err}", file=sys.stderr)
        return 1
    except OSError as err:
        print(f"error: {err}", file=sys.stderr)
        return 1

    if args.command != "show":  # `show` keeps the order the user typed
        cves = sort_cves(cves, args.sort)
    if args.limit:
        cves = cves[: args.limit]

    to_file = bool(args.output)
    color = (not to_file and not args.no_color and sys.stdout.isatty() and "NO_COLOR" not in os.environ)
    if color and os.name == "nt":
        os.system("")  # enable ANSI colours in the Windows console

    if args.format == "json":
        text = render.to_json(cves)
    elif args.format == "markdown":
        text = render.markdown(cves, title)
    elif args.command == "show":
        text = "\n\n".join(render.detail(c) for c in cves)
    else:
        text = render.table(cves, color, title)

    if to_file:
        with open(args.output, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text if text.endswith("\n") else text + "\n")
    else:
        try:
            print(text)
        except BrokenPipeError:  # e.g. piped into `head`
            sys.stderr.close()
    return 0 if cves or args.command != "show" else 1
