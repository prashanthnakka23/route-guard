#!/usr/bin/env python3
"""Does the guard catch what `nginx -t` misses?

The central invariant, checked first and on every run: **every config in
fixtures/ passes `nginx -t`.** If one ever stops passing, the whole argument
collapses, because the claim is not "here are some broken configs" - it is
"here are configs nginx is perfectly happy to load, and six of them would take
production down".

That check runs against the real nginx binary. It is not a model of nginx and
it is not my opinion about what nginx accepts.

    python eval/cases.py            run and print
    python eval/cases.py --check    enforce invariants, exit 1 on failure
    python eval/cases.py --json
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "guard"))

from diff import BREAKING, compare
from parse import parse_file

BASELINE = ROOT / "fixtures" / "baseline" / "nginx.conf"
CAND = ROOT / "fixtures" / "candidates"
TRAFFIC = ROOT / "fixtures" / "traffic-24h.json"

# candidate -> (expected check, expected severity without traffic)
EXPECTED = {
    "dropped-blocks": ("host.removed", BREAKING),
    "upstream-moved": ("upstream.changed", BREAKING),
    "tls-lost": ("tls.lost", BREAKING),
    "shadowed": ("route.shadowed", BREAKING),
    "decommission": ("host.removed", BREAKING),
    "safe-addition": (None, None),          # must be clean
}

# With traffic data, these should soften. The point of the traffic input.
SOFTENS_WITH_TRAFFIC = {"decommission"}

BLIND_SPOTS = [
    ("a decommission and an accident are the same diff",
     "removing a retired application is correct work and produces exactly the "
     "change a template bug produces. Nothing in the config distinguishes "
     "them. Traffic data narrows it and does not close it: a route with no "
     "requests in 24h may be a quarterly job."),
    ("regex locations in arbitrary order",
     "nginx tries regex locations in file order and takes the first match. "
     "The model here reproduces that for ordinary patterns, but two regexes "
     "that overlap in ways that depend on PCRE specifics are not something "
     "this resolves; it reports the candidate it would pick rather than "
     "guessing silently."),
    ("anything resolved at request time",
     "map blocks, variables in proxy_pass, auth_request, and upstreams whose "
     "membership comes from service discovery. The route table is what the "
     "config declares, not what a particular request will hit."),
    ("the upstream being down",
     "this compares configs. A route that still exists and points at a dead "
     "container is somebody else's check, and conflating the two would make "
     "this gate fail for reasons a config change cannot fix."),
]


def nginx_bin():
    return shutil.which("nginx")


def nginx_validates(path: Path):
    """(ok, message) from the real binary."""
    b = nginx_bin()
    if not b:
        return None, "nginx not installed"
    p = subprocess.run([b, "-t", "-c", str(path.resolve())],
                       capture_output=True, text=True, check=False)
    return p.returncode == 0, (p.stderr or p.stdout).strip().splitlines()[-1:]


def run() -> dict:
    traffic = {k: v for k, v in
               json.loads(TRAFFIC.read_text(encoding="utf-8")).items()
               if not k.startswith("_")}

    configs = [BASELINE, *sorted(CAND.glob("*.nginx.conf"))]
    validity = []
    for c in configs:
        ok, msg = nginx_validates(c)
        validity.append({"config": c.name, "nginx_t_passes": ok,
                         "message": msg})

    before = parse_file(BASELINE)
    rows = []
    for name, (want, want_sev) in sorted(EXPECTED.items()):
        path = CAND / f"{name}.nginx.conf"
        after = parse_file(path)
        plain = compare(before, after)
        withtr = compare(before, after, traffic=traffic)

        got = {f.check for f in plain.findings}
        breaking = {f.check for f in plain.breaking}
        if want is None:
            hit = not plain.breaking and not plain.warnings
        else:
            hit = want in breaking if want_sev == BREAKING else want in got

        softened = (len(withtr.breaking) < len(plain.breaking))
        rows.append({
            "candidate": name,
            "expected": want,
            "detected": bool(hit),
            "breaking_no_traffic": len(plain.breaking),
            "breaking_with_traffic": len(withtr.breaking),
            "warnings_with_traffic": len(withtr.warnings),
            "softened_by_traffic": softened,
            "should_soften": name in SOFTENS_WITH_TRAFFIC,
            "checks": sorted(got),
            "routes_after": len(after),
        })

    detected = sum(1 for r in rows if r["detected"])
    safe_row = next(r for r in rows if r["candidate"] == "safe-addition")
    all_valid = all(v["nginx_t_passes"] for v in validity
                    if v["nginx_t_passes"] is not None)
    tested_with_nginx = any(v["nginx_t_passes"] is not None for v in validity)

    return {
        "nginx": nginx_bin() or "",
        "tested_against_real_nginx": tested_with_nginx,
        "all_fixtures_pass_nginx_t": all_valid,
        "validity": validity,
        "configs_checked": len(configs),
        "baseline_routes": len(before),
        "baseline_hosts": len(before.hosts),
        "detection": f"{detected}/{len(rows)}",
        "detected": detected,
        "candidates": len(rows),
        "false_positives_on_safe_change": safe_row["breaking_no_traffic"],
        "traffic_softening_correct": all(
            r["softened_by_traffic"] == r["should_soften"]
            or not r["should_soften"] for r in rows),
        "rows": rows,
    }


def text(r) -> str:
    o = ["", "  ROUTE-GUARD EVAL", ""]
    if r["tested_against_real_nginx"]:
        o.append(f"  nginx: {r['nginx']}")
        o.append(f"  every fixture passes nginx -t: "
                 f"{'YES' if r['all_fixtures_pass_nginx_t'] else 'NO'}  "
                 f"({r['configs_checked']} configs)")
        o.append("")
        o.append("  that is the point. Each config below is one nginx will")
        o.append("  load without complaint. Five of the six take something down.")
    else:
        o.append("  nginx NOT INSTALLED - fixture validity was not verified.")
        o.append("  The numbers below are still computed; the claim that these")
        o.append("  configs are valid is not checked in this environment.")
    o.append("")
    o.append(f"  baseline: {r['baseline_routes']} routes across "
             f"{r['baseline_hosts']} hosts")
    o.append("")
    o.append(f"  detection {r['detection']}     false positives on a safe "
             f"change: {r['false_positives_on_safe_change']}")
    o.append("")
    for row in r["rows"]:
        mark = "ok  " if row["detected"] else "MISS"
        exp = row["expected"] or "(must be clean)"
        o.append(f"    {mark}  {row['candidate']:<16} {exp:<18} "
                 f"routes->{row['routes_after']:<3} "
                 f"breaking {row['breaking_no_traffic']:>2}")
        if row["checks"]:
            o.append(f"            fired: {', '.join(row['checks'])}")
    o.append("")
    o.append("  what traffic data changes")
    o.append("")
    for row in r["rows"]:
        if row["breaking_no_traffic"] == row["breaking_with_traffic"]:
            continue
        o.append(f"    {row['candidate']:<16} "
                 f"{row['breaking_no_traffic']} breaking -> "
                 f"{row['breaking_with_traffic']} breaking + "
                 f"{row['warnings_with_traffic']} warn")
    o.append("")
    o.append("    a removal with no recorded requests is a warning, not a")
    o.append("    block. Without traffic the guard stays over-cautious: the")
    o.append("    cost of a false block is one --allow flag, the cost of a")
    o.append("    false pass is every app returning 404.")
    o.append("")
    o.append("  blind spots")
    o.append("")
    for name, why in BLIND_SPOTS:
        o.append(f"    {name}")
        words, line = why.split(), ""
        for w in words:
            if len(line) + len(w) + 1 > 66:
                o.append(f"        {line}")
                line = w
            else:
                line = f"{line} {w}".strip()
        if line:
            o.append(f"        {line}")
    o.append("")
    return "\n".join(o)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    r = run()
    print(json.dumps(r, indent=2) if args.json else text(r))

    if args.check:
        if r["tested_against_real_nginx"] and not r["all_fixtures_pass_nginx_t"]:
            bad = [v["config"] for v in r["validity"] if v["nginx_t_passes"] is False]
            print(f"  FAIL these fixtures no longer pass nginx -t: {bad}. "
                  f"The repository's whole claim is that they do.",
                  file=sys.stderr)
            return 1
        if r["detected"] != r["candidates"]:
            missed = [x["candidate"] for x in r["rows"] if not x["detected"]]
            print(f"  FAIL not detected: {missed}", file=sys.stderr)
            return 1
        if r["false_positives_on_safe_change"]:
            print("  FAIL a purely additive change was reported as breaking",
                  file=sys.stderr)
            return 1
        if not r["traffic_softening_correct"]:
            print("  FAIL traffic data did not downgrade the no-traffic "
                  "removal", file=sys.stderr)
            return 1
        print("  invariants hold")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
