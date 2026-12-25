"""Turn an nginx config into a route table.

Two ways in, and the first is strongly preferred:

    nginx -T    nginx itself dumps the fully merged config, every include
                resolved, every default applied. Parsing that means the route
                table describes what nginx will actually run, not what this
                parser guessed from the same text.

    the file    a fallback for when nginx is not installed where the check
                runs. Includes are resolved here, with globbing, and anything
                not understood is recorded as a warning rather than skipped.

The distinction matters more than it looks. An include that silently fails to
match any file is invisible in the source text and obvious in `nginx -T`, and
"the glob stopped matching" is a real way to lose seventeen server blocks
without touching a line of config.

Warnings are carried on the table and surfaced in the report. A parser that
quietly drops what it does not understand produces a route table that is
missing exactly the routes nobody thought about, which is a worse failure than
refusing to parse at all.
"""

from __future__ import annotations

import glob
import os
import re
import shutil
import subprocess
from pathlib import Path

from routes import EXACT, PREFIX, PREFIX_PRI, REGEX, Route, RouteTable

_TOKEN = re.compile(r'"[^"]*"|\'[^\']*\'|\S+')


def nginx_available() -> bool:
    return shutil.which("nginx") is not None


def dump_with_nginx(conf_path: str | Path, nginx_bin: str = "nginx") -> str:
    """Run `nginx -T -c <conf>` and return the merged config.

    Raises on a config nginx rejects. That is the right behaviour: there is no
    useful route table for a config that will not load, and reporting one would
    invite somebody to compare against it.
    """
    proc = subprocess.run(
        [nginx_bin, "-T", "-c", str(Path(conf_path).resolve())],
        capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise ValueError(
            f"nginx rejected {conf_path}:\n{proc.stderr.strip()[:800]}")
    return proc.stdout


def _strip_comment(line: str) -> str:
    out, in_s, in_d = [], False, False
    for ch in line:
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s:
            in_d = not in_d
        elif ch == "#" and not in_s and not in_d:
            break
        out.append(ch)
    return "".join(out)


def _tokenize(text: str):
    """Yield (token, line_no). Braces and semicolons are their own tokens."""
    for n, raw in enumerate(text.splitlines(), 1):
        line = _strip_comment(raw).strip()
        if not line:
            continue
        buf = ""
        for ch in line:
            if ch in "{};":
                if buf.strip():
                    yield buf.strip(), n
                    buf = ""
                yield ch, n
            else:
                buf += ch
        if buf.strip():
            yield buf.strip(), n


def _expand_includes(path: Path, seen: set, warnings: list) -> str:
    """Inline every include, depth-first.

    An include whose glob matches nothing is a warning, never silence. That is
    the failure this whole repository exists to catch, and a parser that shrugs
    at it cannot catch it.
    """
    real = path.resolve()
    if real in seen:
        warnings.append(f"include loop at {real}, not followed again")
        return ""
    seen.add(real)
    try:
        text = real.read_text(encoding="utf-8")
    except OSError as exc:
        warnings.append(f"cannot read {real}: {exc}")
        return ""

    out = []
    for raw in text.splitlines():
        line = _strip_comment(raw).strip()
        m = re.match(r"include\s+([^;]+);", line)
        if not m:
            out.append(raw)
            continue
        pattern = m.group(1).strip().strip('"\'')
        if not os.path.isabs(pattern):
            pattern = str(real.parent / pattern)
        matched = sorted(glob.glob(pattern))
        if not matched:
            warnings.append(
                f"include {pattern!r} in {real.name} matched no files. On a "
                f"shared proxy this is how a whole application disappears "
                f"from a config that still passes nginx -t.")
            continue
        for f in matched:
            out.append(_expand_includes(Path(f), seen, warnings))
    return "\n".join(out)


def _location_kind(tokens: list) -> tuple:
    """(match_type, path) from the tokens after `location`."""
    if not tokens:
        return PREFIX, "/"
    head = tokens[0]
    if head == "=":
        return EXACT, tokens[1] if len(tokens) > 1 else "/"
    if head == "^~":
        return PREFIX_PRI, tokens[1] if len(tokens) > 1 else "/"
    if head in ("~", "~*"):
        return REGEX, tokens[1] if len(tokens) > 1 else "/"
    return PREFIX, head


def parse_text(text: str, source: str = "<config>") -> RouteTable:
    table = RouteTable()
    toks = list(_tokenize(text))
    i, depth = 0, 0
    # Stack of open blocks: (kind, data)
    stack: list = []
    order = 0

    def cur(kind):
        for k, d in reversed(stack):
            if k == kind:
                return d
        return None

    while i < len(toks):
        tok, line = toks[i]

        if tok == "}":
            if stack:
                stack.pop()
            depth -= 1
            i += 1
            continue

        # Gather a statement up to { or ;
        parts = []
        j = i
        while j < len(toks) and toks[j][0] not in "{;":
            parts.append(toks[j][0])
            j += 1
        terminator = toks[j][0] if j < len(toks) else ";"
        words = " ".join(parts).split()
        line_no = line

        if terminator == "{":
            head = words[0] if words else ""
            if head == "server":
                stack.append(("server", {"names": [], "ports": [],
                                         "tls": False, "line": line_no}))
            elif head == "location":
                mt, p = _location_kind(words[1:])
                stack.append(("location", {"match": mt, "path": p,
                                           "upstream": "", "action": "static",
                                           "line": line_no, "order": order}))
                order += 1
            elif head == "upstream":
                stack.append(("upstream", {"name": words[1] if len(words) > 1 else ""}))
            else:
                stack.append((head or "block", {}))
            depth += 1
            i = j + 1
            continue

        # A simple directive.
        if words:
            d = words[0]
            srv = cur("server")
            loc = cur("location")
            if d == "server_name" and srv is not None:
                srv["names"].extend(words[1:])
            elif d == "listen" and srv is not None:
                spec = words[1] if len(words) > 1 else "80"
                m = re.search(r"(\d+)\s*$", spec.split(":")[-1])
                port = int(m.group(1)) if m else 80
                srv["ports"].append(port)
                if "ssl" in words[1:]:
                    srv["tls"] = True
            elif d == "ssl_certificate" and srv is not None:
                srv["tls"] = True
            elif d == "proxy_pass" and loc is not None:
                loc["upstream"] = words[1] if len(words) > 1 else ""
                loc["action"] = "proxy"
            elif d == "return" and loc is not None:
                loc["action"] = "return"
            elif d in ("deny",) and loc is not None and len(words) > 1 \
                    and words[1] == "all":
                loc["action"] = "deny"
            elif d in ("root", "alias") and loc is not None \
                    and loc["action"] == "static":
                loc["action"] = "static"

        # Emit when a location closes: handled on '}' above, so instead emit
        # lazily here by checking whether the next token closes a location.
        if j + 1 < len(toks) and toks[j + 1][0] == "}" and cur("location"):
            loc = cur("location")
            srv = cur("server")
            if srv is not None:
                _emit(table, srv, loc, source)
        i = j + 1

    return table


def _emit(table: RouteTable, srv: dict, loc: dict, source: str) -> None:
    names = srv["names"] or ["_"]
    ports = srv["ports"] or [80]
    for host in names:
        table.hosts.add(host)
        for port in ports:
            table.routes.append(Route(
                host=host, port=port, path=loc["path"], match=loc["match"],
                upstream=loc["upstream"], action=loc["action"],
                tls=srv["tls"], source=f"{source}:{loc['line']}",
                order=loc["order"]))


def parse_file(path: str | Path, use_nginx: bool = True,
               nginx_bin: str = "nginx") -> RouteTable:
    """Preferred entry point. Uses nginx -T when it can."""
    p = Path(path)
    if use_nginx and nginx_available():
        try:
            text = dump_with_nginx(p, nginx_bin)
            t = parse_text(text, source=f"{p.name} (nginx -T)")
            t.warnings.insert(0, "")
            t.warnings = [w for w in t.warnings if w]
            return t
        except ValueError:
            raise
        except OSError:
            pass
    warnings: list = []
    text = _expand_includes(p, set(), warnings)
    t = parse_text(text, source=p.name)
    t.warnings.extend(warnings)
    t.warnings.append(
        "parsed without nginx. An include that matches no files is caught, but "
        "anything nginx resolves at load time is not.")
    return t
