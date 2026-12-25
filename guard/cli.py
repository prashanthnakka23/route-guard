#!/usr/bin/env python3
"""Check a reverse-proxy config change before you reload it.

    python guard/cli.py --current /etc/nginx/nginx.conf \
                        --candidate /tmp/nginx.conf.new \
                        --traffic /var/log/nginx/routes-24h.json

Exit codes, because this runs in a deploy pipeline:

    0  no route a client uses today will stop working
    1  at least one breaking change
    2  could not run (a config nginx rejects, an unreadable file)

Meant to sit immediately after `nginx -t` and before `nginx -s reload`. It does
not replace `nginx -t`; it answers the other question. A config can pass one and
fail the other in both directions.

    --allow HOST[/PATH]   a removal you meant. Repeatable.
    --traffic FILE        request counts per host and path, to tell a
                          decommission from an accident
    --metrics FILE        Prometheus textfile
    --json
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from diff import BREAKING, INFO, WARN, compare
from parse import nginx_available, parse_file

BOLD, DIM, RESET = "\033[1m", "\033[2m", "\033[0m"
RED, YEL, GRN, CYA = "\033[31m", "\033[33m", "\033[32m", "\033[36m"


def wrap(text, width=72):
    words, line, out = text.split(), "", []
    for w in words:
        if len(line) + len(w) + 1 > width:
            out.append(line)
            line = w
        else:
            line = f"{line} {w}".strip()
    if line:
        out.append(line)
    return out


def render(d, before, after, traffic, color):
    def p(s, c):
        return f"{c}{s}{RESET}" if color else s

    o = ["", p("  ROUTE GUARD", BOLD),
         p(f"  {d.before} routes / {d.hosts_before} hosts  ->  "
           f"{d.after} routes / {d.hosts_after} hosts", DIM), ""]

    if not nginx_available():
        o.append(p("  nginx not found; parsed the files directly. Includes "
                   "resolved here, not by nginx.", YEL))
        o.append("")
    if traffic is None:
        o.append(p("  no traffic data: every removal is treated as breaking. "
                   "Pass --traffic to tell a decommission from an accident.", DIM))
        o.append("")

    for w in (before.warnings + after.warnings)[:6]:
        o.append(p(f"  parse: {w}", YEL))
    if before.warnings or after.warnings:
        o.append("")

    groups = [(BREAKING, "BREAKING — clients that work today will stop", RED),
              (WARN, "WARN — probably deliberate, worth one read", YEL),
              (INFO, "NEW — additions break nobody", CYA)]
    for sev, title, tone in groups:
        items = [f for f in d.findings if f.severity == sev]
        if not items:
            continue
        o.append(p(f"  {title}", tone))
        o.append("")
        shown = items if sev != INFO else items[:8]
        for f in shown:
            hits = "" if f.hits is None else f"  [{f.hits:,} req]"
            o.append(f"    {p(f.check, BOLD)}{hits}")
            o.append(f"      {f.detail}")
            if f.fix and sev != INFO:
                for seg in wrap(f.fix, 68):
                    o.append(f"      {p(seg, DIM)}")
            o.append("")
        if len(items) > len(shown):
            o.append(p(f"    ... and {len(items) - len(shown)} more", DIM))
            o.append("")

    if d.safe:
        o.append(p(f"  SAFE TO RELOAD  {len(d.warnings)} warning(s), "
                   f"{len(d.additions)} addition(s)", GRN + BOLD))
    else:
        o.append(p(f"  DO NOT RELOAD  {len(d.breaking)} breaking change(s)",
                   RED + BOLD))
    o.append("")
    return "\n".join(o)


def write_metrics(path, d):
    by_check: dict = {}
    for f in d.findings:
        by_check[f.check] = by_check.get(f.check, 0) + 1
    lines = [
        "# HELP route_guard_routes Routes served by each config.",
        "# TYPE route_guard_routes gauge",
        f'route_guard_routes{{config="current"}} {d.before}',
        f'route_guard_routes{{config="candidate"}} {d.after}',
        "# HELP route_guard_hosts Hosts served by each config.",
        "# TYPE route_guard_hosts gauge",
        f'route_guard_hosts{{config="current"}} {d.hosts_before}',
        f'route_guard_hosts{{config="candidate"}} {d.hosts_after}',
        "# HELP route_guard_breaking Breaking changes in the last check. A",
        "# config that passed nginx -t can still be non-zero here.",
        "# TYPE route_guard_breaking gauge",
        f"route_guard_breaking {len(d.breaking)}",
        "# HELP route_guard_findings Findings by check.",
        "# TYPE route_guard_findings gauge",
    ]
    for check, n in sorted(by_check.items()):
        lines.append(f'route_guard_findings{{check="{check}"}} {n}')
    lines += [
        "# HELP route_guard_last_check_timestamp_seconds When this ran.",
        "# Alert on its age: a gate that stopped running looks exactly like a",
        "# gate that keeps passing.",
        "# TYPE route_guard_last_check_timestamp_seconds gauge",
        f"route_guard_last_check_timestamp_seconds {time.time():.0f}",
    ]
    Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--current", required=True)
    ap.add_argument("--candidate", required=True)
    ap.add_argument("--traffic", help="pre-computed {host: {path: count}} JSON")
    ap.add_argument("--access-log", action="append", default=[],
                    help="real nginx access log(s) to count routes from; "
                         ".gz accepted. Repeatable.")
    ap.add_argument("--log-host",
                    help="host to attribute log lines to, for a log format "
                         "that does not include $host")
    ap.add_argument("--allow", action="append", default=[])
    ap.add_argument("--metrics")
    ap.add_argument("--no-nginx", action="store_true",
                    help="parse the files directly even if nginx is installed")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--no-color", action="store_true")
    args = ap.parse_args()

    use_nginx = not args.no_nginx
    try:
        before = parse_file(args.current, use_nginx=use_nginx)
        after = parse_file(args.candidate, use_nginx=use_nginx)
    except (OSError, ValueError) as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 2

    if not len(before):
        print(f"{args.current}: no routes found. Refusing to compare against "
              f"an empty table, which would make every candidate look safe.",
              file=sys.stderr)
        return 2

    traffic = None
    if args.access_log:
        import accesslog
        try:
            traffic = accesslog.read(
                args.access_log, host=args.log_host,
                known_paths_by_host=accesslog.paths_by_host(before))
        except (OSError, accesslog.NoHostInLog) as exc:
            print(f"access log error: {exc}", file=sys.stderr)
            return 2
        if not traffic:
            print("access log parsed but produced no counts; treating as no "
                  "traffic data rather than as zero traffic, which would make "
                  "every removal look safe.", file=sys.stderr)
            traffic = None
    if args.traffic:
        try:
            raw = json.loads(Path(args.traffic).read_text(encoding="utf-8"))
            traffic = {k: v for k, v in raw.items() if not k.startswith("_")}
        except (OSError, ValueError) as exc:
            print(f"traffic error: {exc}", file=sys.stderr)
            return 2

    d = compare(before, after, traffic=traffic, allow=set(args.allow))

    if args.json:
        print(json.dumps({
            "safe": d.safe,
            "routes_before": d.before, "routes_after": d.after,
            "hosts_before": d.hosts_before, "hosts_after": d.hosts_after,
            "breaking": len(d.breaking), "warnings": len(d.warnings),
            "additions": len(d.additions),
            "findings": [{"check": f.check, "severity": f.severity,
                          "detail": f.detail, "route": f.route,
                          "hits": f.hits} for f in d.findings],
        }, indent=2))
    else:
        color = not args.no_color and sys.stdout.isatty()
        print(render(d, before, after, traffic, color))

    if args.metrics:
        write_metrics(args.metrics, d)

    return 0 if d.safe else 1


if __name__ == "__main__":
    raise SystemExit(main())
