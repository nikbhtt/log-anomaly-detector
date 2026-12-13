"""Command line: loganomaly --auth auth.log --web access.log [--geo geo.csv]"""

from __future__ import annotations

import argparse
import sys
import tempfile
from pathlib import Path

from . import detectors as d
from .alerts import SEVERITIES, severity_rank, to_json, to_markdown
from .geo import GeoTable
from .parsers import read_events


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="loganomaly", description=__doc__)
    p.add_argument("--auth", help="sshd syslog file (auth.log / secure)")
    p.add_argument("--web", help="combined-format web access log")
    p.add_argument("--geo", help="CSV of cidr,city,country,lat,lon for impossible-travel checks")
    p.add_argument("--year", type=int, help="year for syslog timestamps (default: current year)")
    p.add_argument("--json", dest="json_out", help="write alerts as JSON here")
    p.add_argument("--md", dest="md_out", help="write a Markdown summary here")
    p.add_argument("--fail-on", choices=SEVERITIES, help="exit 1 if any alert is at or above this severity")
    p.add_argument("--bf-threshold", type=int, default=10, help="failed logins per window (default 10)")
    p.add_argument("--bf-window", type=int, default=300, help="brute-force window in seconds (default 300)")
    p.add_argument("--z", type=float, default=4.0, help="z-score for rate spikes (default 4)")
    p.add_argument("--contamination", type=float, default=0.02, help="IsolationForest outlier share")
    p.add_argument("--demo", action="store_true", help="run on built-in synthetic logs")
    return p


def run(args: argparse.Namespace) -> tuple[list, dict]:
    events, stats = [], {}
    if args.auth:
        ev, st = read_events(args.auth, "auth", args.year)
        events += ev
        stats["auth lines"] = f"{st.parsed}/{st.lines}"
    if args.web:
        ev, st = read_events(args.web, "web", args.year)
        events += ev
        stats["web lines"] = f"{st.parsed}/{st.lines}"
    events.sort(key=lambda e: e.ts)

    alerts = []
    alerts += d.detect_bruteforce(events, window_s=args.bf_window, threshold=args.bf_threshold)
    if args.geo:
        alerts += d.detect_impossible_travel(events, GeoTable.from_csv(args.geo))
    alerts += d.detect_rare_user_agents(events)
    alerts += d.detect_rate_spikes(events, z_threshold=args.z)
    alerts += d.detect_outlier_ips(events, contamination=args.contamination)
    return alerts, stats


def _write_demo(folder: Path) -> tuple[str, str, str]:
    import random
    from datetime import timedelta

    from . import synth

    rng = random.Random(7)
    auth = synth.normal_auth(rng, n_days=2)
    auth += synth.bruteforce("203.0.113.66", synth.START + timedelta(hours=3), 40, then_success_as="asha")
    auth.append(synth.syslog(synth.START + timedelta(hours=5), "Accepted publickey for ravi from 192.0.2.140 port 50001 ssh2"))
    auth.append(synth.syslog(synth.START + timedelta(hours=5, minutes=40),
                             "Accepted publickey for ravi from 198.51.100.9 port 50002 ssh2"))
    web = synth.normal_web(rng)
    web += synth.scanner_web("198.51.100.77", synth.START + timedelta(minutes=90), 180)
    (folder / "auth.log").write_text("\n".join(auth) + "\n")
    (folder / "access.log").write_text("\n".join(web) + "\n")
    (folder / "geo.csv").write_text(synth.GEO_CSV)
    return str(folder / "auth.log"), str(folder / "access.log"), str(folder / "geo.csv")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    tmp = None
    if args.demo:
        tmp = tempfile.TemporaryDirectory()
        args.auth, args.web, args.geo = _write_demo(Path(tmp.name))
        args.year = args.year or 2026
    if not (args.auth or args.web):
        print("give --auth and/or --web (or --demo)", file=sys.stderr)
        return 2
    try:
        alerts, stats = run(args)
    finally:
        if tmp:
            tmp.cleanup()

    md = to_markdown(alerts, stats)
    if args.json_out:
        Path(args.json_out).write_text(to_json(alerts, stats), encoding="utf-8")
    if args.md_out:
        Path(args.md_out).write_text(md, encoding="utf-8")
    if not (args.json_out or args.md_out):
        print(md)
    else:
        print(f"{len(alerts)} alerts written.")

    if args.fail_on and any(severity_rank(a.severity) >= severity_rank(args.fail_on) for a in alerts):
        return 1
    return 0
