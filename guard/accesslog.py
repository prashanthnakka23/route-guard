"""Build the traffic table from real nginx access logs.

The guard needs to know which routes are actually used, and the only honest
source for that is the log the proxy already writes. A hand-maintained list of
"apps we still care about" is wrong within a month and wrong in the direction
that gets somebody paged.

Reads nginx's default `combined` format, plus the common variant that prepends
the virtual host. Both are matched by the same regex against the fields that
matter; everything else in the line is ignored rather than parsed, because a
log parser that insists on understanding the user-agent string is a log parser
that breaks on a user-agent string.

    combined        127.0.0.1 - - [25/Dec/2026:10:00:00 +0530] "GET /x HTTP/1.1" 200 12 "-" "curl"
    with vhost      hrms.example.internal 127.0.0.1 - - [...] "GET /x HTTP/1.1" 200 12 "-" "curl"

Where the vhost is not in the line, `--host-from` names the header nginx logs
it under, or the caller passes a single host. A log with no host information at
all cannot produce a per-host traffic table, and this says so rather than
attributing every request to one host.
"""

from __future__ import annotations

import gzip
import re
from collections import defaultdict
from pathlib import Path

# The request and status, which every variant of the format shares.
#
# Deliberately not one regex over the whole line. An earlier version tried
# that, with an optional leading host of `\S+\.\S+`, and it happily split
# 10.0.0.1 into host "10.0.0." and address "1" - silently attributing every
# request on a hostless log to a host that does not exist. Matching the
# stable part and then deciding about the first token is uglier and right.
LINE = re.compile(
    r'\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>[^\s"]+)[^"]*"\s+'
    r'(?P<status>\d{3})'
)

IPV4 = re.compile(r'^\d{1,3}(?:\.\d{1,3}){3}$')


def _leading_host(line: str) -> str | None:
    """The virtual host, if the log format puts one at the start of the line.

    A hostname here has to contain a dot and at least one letter, and must not
    be an IP address. `localhost` is accepted because single-site proxies log
    it, and a bare IP never is: an address is the client, not the vhost.
    """
    first = line.split(None, 1)[0] if line.split() else ""
    if not first or IPV4.match(first) or ":" in first:
        return None
    if first == "localhost":
        return first
    if "." in first and any(c.isalpha() for c in first):
        return first
    return None


class NoHostInLog(ValueError):
    pass


def _open(path: Path):
    if str(path).endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, encoding="utf-8", errors="replace")


def normalise(path: str, known_paths: list | None = None) -> str:
    """Collapse a request URI onto the location that served it.

    A log line says `/api/users/4821?expand=1`. The config says `location /api`.
    Counting raw URIs would produce a traffic table with a hundred thousand
    keys and no overlap with the route table at all, which is the mistake that
    makes this kind of tooling useless on real data.

    With the route table's paths supplied, the longest matching prefix wins,
    which is nginx's own rule. Without them, the query string is dropped and
    the path is kept whole.
    """
    path = path.split("?", 1)[0] or "/"
    if not known_paths:
        return path
    best = ""
    for p in known_paths:
        if path == p:
            return p
        if path.startswith(p) and len(p) > len(best):
            best = p
    return best or path


def read(paths, host: str | None = None,
         known_paths_by_host: dict | None = None,
         include_errors: bool = True) -> dict:
    """Return {host: {path: count}}.

    `include_errors` keeps 4xx and 5xx in the count on purpose. A route that is
    only ever returning 502 is still a route somebody is calling, and dropping
    it from the traffic table would let the guard treat a currently-broken
    application as safe to delete.
    """
    out: dict = defaultdict(lambda: defaultdict(int))
    seen_any, seen_host = 0, 0

    for p in ([paths] if isinstance(paths, (str, Path)) else paths):
        f = Path(p)
        with _open(f) as fh:
            for line in fh:
                m = LINE.search(line)
                if not m:
                    continue
                seen_any += 1
                h = _leading_host(line) or host
                if not h:
                    continue
                seen_host += 1
                if not include_errors and not m.group("status").startswith("2"):
                    continue
                known = (known_paths_by_host or {}).get(h)
                out[h][normalise(m.group("path"), known)] += 1

    if seen_any and not seen_host:
        raise NoHostInLog(
            "no virtual host in any log line and none supplied. Add $host to "
            "the log_format, or pass --log-host for a single-site proxy. "
            "Attributing every request to one host would be worse than "
            "refusing.")
    return {h: dict(v) for h, v in out.items()}


def paths_by_host(table) -> dict:
    """Route-table paths per host, for normalise()."""
    out: dict = defaultdict(list)
    for r in table.routes:
        out[r.host].append(r.path)
    return {h: sorted(set(v), key=len, reverse=True) for h, v in out.items()}
