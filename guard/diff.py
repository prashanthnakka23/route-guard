"""Diff two route tables and decide whether the reload is safe.

The judgement this makes, and the one `nginx -t` cannot:

    BREAKING   a client that works now will stop working. A host disappeared,
               a route disappeared, an upstream moved, TLS was lost, or a new
               block now shadows an existing one.
    WARN       something changed that is probably deliberate but is worth a
               human reading once.
    INFO       new routes. Additions do not break anybody.

The honest limit, stated here rather than discovered in an incident: **removing
a route that nobody uses and removing a route that everybody uses look
identical from the config alone.** Decommissioning an application is correct
work and produces exactly the diff an accident produces.

So removals are BREAKING by default, and `--traffic` downgrades the ones with
no recorded requests to WARN. Without traffic data the tool is deliberately
over-cautious, because the cost of a false block here is one engineer adding
`--allow`, and the cost of a false pass is seventeen applications returning 404
with every dashboard green.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from routes import PREFIX, REGEX, Route, RouteTable, resolves_to

BREAKING, WARN, INFO = "breaking", "warn", "info"


@dataclass
class Finding:
    check: str
    severity: str
    detail: str
    fix: str = ""
    route: str = ""
    hits: int | None = None          # requests seen, when traffic was supplied


@dataclass
class DiffResult:
    findings: list = field(default_factory=list)
    before: int = 0
    after: int = 0
    hosts_before: int = 0
    hosts_after: int = 0

    @property
    def breaking(self) -> list:
        return [f for f in self.findings if f.severity == BREAKING]

    @property
    def warnings(self) -> list:
        return [f for f in self.findings if f.severity == WARN]

    @property
    def additions(self) -> list:
        return [f for f in self.findings if f.severity == INFO]

    @property
    def safe(self) -> bool:
        return not self.breaking


def _hits_for(traffic: dict | None, r: Route) -> int | None:
    if traffic is None:
        return None
    return int(traffic.get(r.host, {}).get(r.path, 0))


def _allowed(allow: set, r: Route) -> bool:
    return r.host in allow or f"{r.host}{r.path}" in allow


def compare(before: RouteTable, after: RouteTable,
            traffic: dict | None = None,
            allow: set | None = None) -> DiffResult:
    allow = allow or set()
    res = DiffResult(before=len(before), after=len(after),
                     hosts_before=len(before.hosts), hosts_after=len(after.hosts))

    b_keys, a_keys = before.by_key(), after.by_key()

    # Host-level TLS loss, computed before anything else.
    #
    # Dropping `ssl` from a listen directive moves every route on that host
    # from :443 to :80, so a naive key diff reports it as a pile of removals
    # and an equal pile of additions. Both halves are true and neither says the
    # thing that matters. This reports it once, as what it is, and the removals
    # it accounts for are suppressed below.
    tls_lost_hosts = set()
    for host in sorted(before.hosts & after.hosts):
        was = any(r.tls for r in before.for_host(host))
        now = any(r.tls for r in after.for_host(host))
        if was and not now:
            tls_lost_hosts.add(host)
            res.findings.append(Finding(
                check="tls.lost", severity=BREAKING,
                detail=f"{host} is no longer served over TLS at all",
                fix="Check the listen directive still carries `ssl` and that "
                    "the certificate paths resolve. Every client on https:// "
                    "breaks, and nginx -t passes either way.",
                route=host))

    def _covered_by_tls_loss(r: Route) -> bool:
        """Was this removal just the :443 -> :80 move already reported?"""
        if r.host not in tls_lost_hosts:
            return False
        return any(n.host == r.host and n.path == r.path and n.match == r.match
                   for n in after.routes)

    # Whole hosts first. Eighteen applications dropping out should read as
    # eighteen findings, not thirty-six, or the report is unusable at exactly
    # the moment it matters most.
    gone_hosts = sorted(before.hosts - after.hosts)
    for host in gone_hosts:
        rs = before.for_host(host)
        hits = None
        if traffic is not None:
            hits = sum(traffic.get(host, {}).values())
        if host in allow:
            res.findings.append(Finding(
                check="host.removed", severity=WARN,
                detail=f"{host} is gone ({len(rs)} route(s)); allowed explicitly",
                fix="Remove it from the allow list once the decommission is done.",
                route=host, hits=hits))
        elif hits == 0:
            res.findings.append(Finding(
                check="host.removed", severity=WARN,
                detail=f"{host} is gone ({len(rs)} route(s)), no requests in "
                       f"the traffic window",
                fix="Looks like a deliberate decommission. Confirm the window "
                    "is long enough to cover a weekly or monthly job.",
                route=host, hits=0))
        else:
            seen = "" if hits is None else f", {hits:,} requests in the window"
            res.findings.append(Finding(
                check="host.removed", severity=BREAKING,
                detail=f"{host} is gone entirely ({len(rs)} route(s)){seen}",
                fix="If this is intentional, pass --allow " + host +
                    ". If it is not, the template that generates this config "
                    "dropped a block and nginx -t will not tell you.",
                route=host, hits=hits))

    # Individual routes, on hosts that still exist.
    for key, r in b_keys.items():
        if r.host in (set(gone_hosts)):
            continue
        if key in a_keys:
            continue
        if _covered_by_tls_loss(r):
            continue
        hits = _hits_for(traffic, r)
        if _allowed(allow, r):
            sev, fix = WARN, "Allowed explicitly."
        elif hits == 0:
            sev, fix = WARN, ("No requests recorded. Probably deliberate; "
                              "check the window covers infrequent callers.")
        else:
            sev, fix = BREAKING, ("Restore the location block, or pass "
                                  f"--allow {r.host}{r.path} if the route is "
                                  "being retired on purpose.")
        seen = "" if hits is None else f" ({hits:,} requests)"
        res.findings.append(Finding(
            check="route.removed", severity=sev,
            detail=f"{r.label} -> {r.target} no longer exists{seen}",
            fix=fix, route=r.label, hits=hits))

    # Changed in place.
    for key, r in b_keys.items():
        n = a_keys.get(key)
        if n is None:
            continue
        if r.action == "proxy" and n.action == "proxy" and r.upstream != n.upstream:
            res.findings.append(Finding(
                check="upstream.changed", severity=BREAKING,
                detail=f"{r.label} now proxies to {n.upstream} "
                       f"(was {r.upstream})",
                fix="Intentional cutovers belong in their own change. If this "
                    "came with unrelated edits, it was probably a template "
                    "variable resolving differently.",
                route=r.label))
        if r.action != n.action:
            res.findings.append(Finding(
                check="action.changed", severity=BREAKING,
                detail=f"{r.label} changed from {r.action} to {n.action}",
                fix="A proxy that became a return, or a return that became a "
                    "deny, changes what every client gets.",
                route=r.label))
        if r.tls and not n.tls:
            res.findings.append(Finding(
                check="tls.lost", severity=BREAKING,
                detail=f"{r.label} is no longer served over TLS",
                fix="Check the listen directive still carries `ssl` and the "
                    "certificate paths resolved.",
                route=r.label))

    # Shadowing: the route still exists, but something else now wins for it.
    for key, r in b_keys.items():
        if key not in a_keys or r.match == REGEX:
            continue
        winner = resolves_to(after, r.host, r.port, _probe_path(r))
        if winner is None:
            continue
        if winner.key == key:
            continue
        res.findings.append(Finding(
            check="route.shadowed", severity=BREAKING,
            detail=f"{r.label} still exists but {winner.label} now answers "
                   f"for it ({winner.target})",
            fix="A new location block matches earlier or more specifically. "
                "nginx resolves exact, then longest prefix, then regex in file "
                "order; reordering alone can cause this.",
            route=r.label))

    for key, n in a_keys.items():
        if key in b_keys:
            continue
        if n.host not in before.hosts:
            continue   # reported as part of a new host below
        if n.host in tls_lost_hosts:
            continue   # the :80 twin of a route already reported as tls.lost
        res.findings.append(Finding(
            check="route.added", severity=INFO,
            detail=f"{n.label} -> {n.target} is new", route=n.label))

    for host in sorted(after.hosts - before.hosts):
        res.findings.append(Finding(
            check="host.added", severity=INFO,
            detail=f"{host} is new ({len(after.for_host(host))} route(s))",
            route=host))

    order = {BREAKING: 0, WARN: 1, INFO: 2}
    res.findings.sort(key=lambda f: (order[f.severity], f.check, f.route))
    return res


def _probe_path(r: Route) -> str:
    """A concrete path that the route should answer for.

    Prefix routes are probed with a path just inside them, because a bare
    prefix is also matched by any longer prefix and probing with the prefix
    itself would make every nested location look like shadowing.
    """
    if r.match == PREFIX and not r.path.endswith("/"):
        return r.path + "/probe"
    if r.match == PREFIX:
        return r.path + "probe"
    return r.path
