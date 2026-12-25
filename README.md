# route-guard

**`nginx -t` tells you the config is valid. It does not tell you your sites
still work.**

A shared reverse proxy in front of eighteen internal applications. A CI job
regenerates its config from a template. One variable resolves empty, seventeen
`server` blocks never get written, and the file that comes out is perfectly
valid nginx.

`nginx -t` passes. `nginx -s reload` succeeds with no dropped connections.
Nothing is logged as an error. Every container is healthy, every upstream is
up, every probe is green — and seventeen applications are serving 404 from the
default server.

This catches that, in the gap between `nginx -t` and `nginx -s reload`.

```bash
make check   # nginx -t every config in this repo: all pass
make demo    # then diff them: five of six would take production down
```

Built by [Prashanth Nakka](https://www.linkedin.com/in/prashanthnakka) — six
years running production infrastructure, including a shared nginx proxy
fronting 18 internal applications across dev, UAT and production.

## Verified by nginx, not by me

Every config in `fixtures/` loads in real nginx. CI installs nginx and asserts
it on every push:

```
fixtures/baseline/nginx.conf                   test is successful
fixtures/candidates/decommission.nginx.conf    test is successful
fixtures/candidates/dropped-blocks.nginx.conf  test is successful
fixtures/candidates/safe-addition.nginx.conf   test is successful
fixtures/candidates/shadowed.nginx.conf        test is successful
fixtures/candidates/tls-lost.nginx.conf        test is successful
fixtures/candidates/upstream-moved.nginx.conf  test is successful
```

That is the argument. These are not broken configs — they are configs nginx is
happy to load, and five of them are outages.

```
detection 6/6     false positives on a safe change: 0
```

| Candidate | `nginx -t` | route-guard |
|---|---|---|
| `dropped-blocks` — 17 of 18 apps gone | passes | **17 breaking** |
| `upstream-moved` — one app repointed | passes | **1 breaking** |
| `tls-lost` — one host drops `ssl` | passes | **1 breaking** |
| `shadowed` — a regex location now wins | passes | **1 breaking** |
| `decommission` — one retired app removed | passes | 1 breaking → **warn** with traffic |
| `safe-addition` — a new app | passes | **clean** |

## The route table is the thing

`nginx -t` answers "will this parse and load". This builds the other thing: the
set of `(host, port, location)` the config will answer on, and where each one
sends the request. Two of those can be diffed. "Your config is valid" cannot.

The route key is `(host, port, path, match type)` and deliberately **not** the
server block. Proxy configs get reorganised constantly — blocks merged, split,
moved between includes — and none of that changes what a client sees. Keying on
anything structural reports every refactor as an outage, which is the fastest
way to get a safety check deleted from a pipeline.

Where nginx is installed, the table is read from **`nginx -T`** — the fully
merged config, every include resolved by nginx itself. That matters: an
`include` whose glob stops matching any file is invisible in the source text
and obvious in `nginx -T`. It is also a real way to lose seventeen server
blocks without touching a line of config, so the fallback parser treats a glob
that matches nothing as a warning, never as silence.

## Traffic data, and the thing this cannot do alone

**Removing a retired application and accidentally deleting a live one produce
exactly the same diff.** Nothing in the config distinguishes them. That is the
honest limit of static analysis here.

So point it at your actual access logs:

```bash
python guard/cli.py --current /etc/nginx/nginx.conf \
                    --candidate /tmp/nginx.conf.new \
                    --access-log /var/log/nginx/access.log \
                    --access-log /var/log/nginx/access.log.1.gz
```

It reads nginx's `combined` format (and the vhost-prefixed variant), collapses
request URIs onto the location that served them using nginx's own
longest-prefix rule, and counts per host and path. `/api/users/4821?expand=1`
becomes a hit on `location /api`, not a unique key — without that the traffic
table has a hundred thousand entries and no overlap with the route table at
all, which is what makes this kind of tooling useless on real data.

Then:

```
WARN — probably deliberate, worth one read

  host.removed  [0 req]
    travel.example.internal is gone (2 route(s)), no requests in the traffic window
    Looks like a deliberate decommission. Confirm the window is long
    enough to cover a weekly or monthly job.

SAFE TO RELOAD  1 warning(s), 0 addition(s)
```

**Without traffic data every removal is breaking.** Deliberately over-cautious:
the cost of a false block is one engineer adding `--allow`, and the cost of a
false pass is every application returning 404 with the dashboard green.

Errors stay in the count on purpose. A route that only ever returns 502 is
still a route somebody is calling, and dropping it would let the guard treat a
currently-broken application as safe to delete.

## Using it for real

Between the test and the reload, which is the only place it belongs:

```bash
nginx -t -c /tmp/nginx.conf.new || exit 1

python guard/cli.py \
  --current   /etc/nginx/nginx.conf \
  --candidate /tmp/nginx.conf.new \
  --access-log /var/log/nginx/access.log \
  --metrics /var/lib/node_exporter/textfile_collector/route_guard.prom \
  || exit 1

install -m 644 /tmp/nginx.conf.new /etc/nginx/nginx.conf
nginx -s reload
```

Exit `0` safe, `1` breaking, `2` could not run. An empty or unreadable current
config exits `2` rather than comparing against nothing — a tool that compares
against an empty route table calls every candidate safe, which is the worst
failure available to it. CI asserts that.

`--allow host` or `--allow host/path` for removals you mean.

## Bugs this repo caught in itself

**The access-log parser split IP addresses.** The first version used one regex
over the whole line with an optional leading `\S+\.\S+` host. On a log without
a vhost it matched `10.0.0.1` as host `10.0.0.` and address `1`, then happily
attributed every request to a host that does not exist. Now a hostless log is
**refused** unless you pass `--log-host`, because inventing a host is worse
than failing. CI tests the refusal.

**The shadowing fixture wasn't shadowing.** I wrote `location ^~ /health`
alongside the existing `location /healthz` and expected a conflict. nginx picks
the longest prefix, `/healthz` is longer, nothing was shadowed — my model was
right and my test case was wrong. Real shadowing needs a *regex* location:
nginx checks regexes after the longest prefix only when that prefix is not `=`
or `^~`, and a matching regex then wins regardless of length.

## Blind spots

Printed on every eval run:

| Not caught | Why |
|---|---|
| decommission vs. accident | identical diffs; traffic narrows it and does not close it — a route idle for 24h may be a quarterly job |
| overlapping regex locations | file-order semantics are reproduced; PCRE corner cases are not guessed at silently |
| anything resolved at request time | `map`, variables in `proxy_pass`, `auth_request`, discovery-backed upstreams |
| the upstream being down | this compares configs; a route pointing at a dead container is a different check |

That last one is a deliberate boundary. Folding it in would make this gate fail
for reasons a config change cannot fix, and a gate that fails for unfixable
reasons gets bypassed.

## What is real here, and what is not

**Real:** nginx 1.24, installed in CI and used to validate every fixture and to
produce the route tables via `nginx -T`. The access-log parser reads the actual
combined format and the actual `.gz` rotations. The config shapes — one shared
proxy, per-app upstreams, wildcard TLS, `/healthz` probes — are how a shared
proxy is really built.

**Synthetic:** the eighteen hostnames, and the request counts in
`fixtures/traffic-24h.json`. They stand in for a real estate so the repository
ships something runnable without shipping anyone's logs.

Point `--current` at a real `/etc/nginx/nginx.conf` and `--access-log` at a
real log and nothing about the tool changes.

## Running it

```bash
make certs   # throwaway self-signed certs so nginx will load the fixtures
make check   # nginx -t every fixture
make eval    # detection, false positives, what traffic data changes
make demo    # the 17-apps-dropped case in full
make ci      # everything the workflow runs
```

Standard library only, Python 3.10+. nginx optional but strongly preferred; the
report says which mode it used.

## Observability

`observability/proxy.rules.yml`. `RouteGuardNotRunning` is first — a gate that
silently stopped running looks exactly like a gate that keeps passing, and the
reload it should have blocked goes out anyway.

`ProxyLostHosts` pages: the running config serves fewer hosts than an hour ago
and nothing blocked it. `RouteGuardBlockingDeploys` is a **ticket**, not a page
— a gate that pages on its own findings gets bypassed, and a bypassed gate is
worse than no gate because everyone believes it ran.

## Related

- [agent-trace](https://github.com/prashanthnakka23/agent-trace) — a finished agent run is not a correct one
- [invoice-gap](https://github.com/prashanthnakka23/invoice-gap) — a token count is not a bill
- [contract-drift](https://github.com/prashanthnakka23/contract-drift) — a green Airflow task is not correct data
- [release-gate](https://github.com/prashanthnakka23/release-gate) — decides whether a model version ships
- [what-changed](https://github.com/prashanthnakka23/what-changed) — RCA that ranks what changed, not what looks similar
- [fde-preflight](https://github.com/prashanthnakka23/fde-preflight) — what breaks in a customer environment, before you promise a date
- [gpu-truth](https://github.com/prashanthnakka23/gpu-truth) — GPU metrics that report healthy while the hardware sits idle

## License

MIT
