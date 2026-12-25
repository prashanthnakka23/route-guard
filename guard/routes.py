"""What a reverse proxy actually serves, as a comparable table.

`nginx -t` answers one question: will this file parse and load. It is a syntax
check wearing the costume of a safety check, and the gap between the two is
where shared-proxy outages live. A config that has lost seventeen of its
eighteen `server` blocks is syntactically perfect. nginx will load it, reload
cleanly with no dropped connections, and serve 404s to everything.

So this builds the other thing: the set of (host, port, path) a config will
answer on, and where each one sends the request. Two of those sets can be
diffed. "Your config is valid" cannot.

The route key is deliberately (host, port, location) and not the whole server
block. Reverse proxies get reorganised constantly - blocks merged, split,
reordered, moved between included files - and none of that changes what a
client sees. Keying on anything structural reports every refactor as an outage,
which is the fastest way to get a safety check removed from a pipeline.
"""

from __future__ import annotations

from dataclasses import dataclass, field

# Location match types, in the order nginx resolves them.
EXACT = "exact"          # location = /path
PREFIX_PRI = "prefix^~"  # location ^~ /path
REGEX = "regex"          # location ~ or ~*
PREFIX = "prefix"        # location /path

# nginx checks exact first, then the longest matching prefix, then regexes in
# file order, then falls back to that longest prefix. Encoded here because
# "which block wins" is the question a shadowing bug turns on, and getting the
# order wrong makes the whole diff wrong in a way that still looks plausible.
MATCH_RANK = {EXACT: 0, PREFIX_PRI: 1, REGEX: 2, PREFIX: 3}


@dataclass(frozen=True)
class Route:
    host: str
    port: int
    path: str
    match: str = PREFIX
    upstream: str = ""        # proxy_pass target, or "" for a non-proxy
    action: str = "proxy"     # proxy | return | static | deny
    tls: bool = False
    source: str = ""          # file:line it came from, for the report only
    order: int = 0            # position in file, matters for regex locations

    @property
    def key(self) -> tuple:
        """What makes two routes the same route across configs.

        Source file and line are excluded on purpose: moving a server block
        into a different include is not a change a client can observe.
        """
        return (self.host, self.port, self.path, self.match)

    @property
    def label(self) -> str:
        scheme = "https" if self.tls else "http"
        shown = {EXACT: "= ", PREFIX_PRI: "^~ ", REGEX: "~ ", PREFIX: ""}[self.match]
        return f"{scheme}://{self.host}:{self.port}{(shown and ' ' + shown) or ''}{self.path}"

    @property
    def target(self) -> str:
        if self.action == "proxy":
            return self.upstream or "(no upstream)"
        return f"({self.action})"


@dataclass
class RouteTable:
    routes: list = field(default_factory=list)
    # Hosts that appear in the config at all. Kept separately because a server
    # block that exists with zero locations is a different situation from a
    # host that vanished entirely, and the report should not conflate them.
    hosts: set = field(default_factory=set)
    warnings: list = field(default_factory=list)

    def by_key(self) -> dict:
        return {r.key: r for r in self.routes}

    def for_host(self, host: str) -> list:
        return [r for r in self.routes if r.host == host]

    def __len__(self) -> int:
        return len(self.routes)

    def summary(self) -> str:
        return (f"{len(self.routes)} routes across {len(self.hosts)} hosts"
                + (f", {len(self.warnings)} parse warning(s)"
                   if self.warnings else ""))


def resolves_to(table: RouteTable, host: str, port: int, path: str) -> Route | None:
    """Which route nginx would actually pick for a request.

    Not a full implementation of nginx's matching - regex semantics alone would
    be a project - but it covers the cases a shared proxy is built from, and it
    is the piece that makes shadowing detectable. Where it is unsure it returns
    the candidate it would pick and the caller can see the match type; it never
    guesses silently between two regexes.
    """
    candidates = [r for r in table.routes if r.host == host and r.port == port]
    if not candidates:
        # nginx falls back to the default server for the port; modelled as a
        # miss here, which is what the client experiences on a shared proxy
        # whose default server returns 444 or a holding page.
        return None

    for r in candidates:
        if r.match == EXACT and r.path == path:
            return r

    prefixes = [r for r in candidates
                if r.match in (PREFIX, PREFIX_PRI) and path.startswith(r.path)]
    longest = max(prefixes, key=lambda r: len(r.path), default=None)

    if longest is not None and longest.match == PREFIX_PRI:
        return longest

    regexes = sorted([r for r in candidates if r.match == REGEX],
                     key=lambda r: r.order)
    for r in regexes:
        import re
        try:
            if re.search(r.path, path):
                return r
        except re.error:
            continue

    return longest
