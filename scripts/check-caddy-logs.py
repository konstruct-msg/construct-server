#!/usr/bin/env python3
"""Caddy's log keeps no client address and no request header.

On an upstream error Caddy logs the whole request. On 2026-12-06 production's Caddy log held 108
lines of client IP with the X-User-Id and X-Device-Id headers, written by every connected client
while messaging restarted during a deploy: an IP-to-account map, which the privacy policy (2.10)
says we do not keep (vault security/server-metadata-per-message-2026-12.md, task 391).

Every Caddyfile under ops/ must, in its global options block, filter the default log:

    log default {
        format filter {
            request>headers delete
            request>remote_ip delete
            request>client_ip delete
            request>remote_port delete
        }
    }

and must have no `log` directive inside a site (an access log would log every request, filtered
or not, which is more than the server needs to keep). Verified against caddy:alpine 2.11.4 with
ops/Caddyfile and a dead upstream that this filter reaches the `http.log.error` lines; the run is
in the PR that added this check.

Run:  python3 scripts/check-caddy-logs.py            (pre-push, CI)
      python3 scripts/check-caddy-logs.py FILE...    (only these, used by the self-test)
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REQUIRED = ("request>headers", "request>remote_ip", "request>client_ip", "request>remote_port")


def strip_comments(text: str) -> str:
    """Comments out, and placeholders (`{$INSTANCE_DOMAIN}`, `{http.request.host}`) made plain
    words, so that their braces are not read as blocks."""
    text = "\n".join(re.sub(r"(^|\s)#.*$", "", line) for line in text.split("\n"))
    return re.sub(r"\{[^\s{}]+\}", "placeholder", text)


def blocks(text: str):
    """Top-level blocks as (head, body): the global options block has an empty head."""
    i, n = 0, len(text)
    while i < n:
        j = text.find("{", i)
        if j < 0:
            return
        head = text[i:j].strip().split("\n")[-1].strip()
        depth, k = 0, j
        while k < n:
            if text[k] == "{":
                depth += 1
            elif text[k] == "}":
                depth -= 1
                if depth == 0:
                    break
            k += 1
        yield head, text[j + 1:k]
        i = k + 1


def inner(body: str, opener: str) -> str | None:
    """The body of the first `opener {` block inside `body`."""
    m = re.search(r"(^|\n)\s*" + opener + r"\s*\{", body)
    if not m:
        return None
    depth, k = 0, m.end() - 1
    start = k + 1
    while k < len(body):
        if body[k] == "{":
            depth += 1
        elif body[k] == "}":
            depth -= 1
            if depth == 0:
                return body[start:k]
        k += 1
    return None


def problems_in(path: Path) -> list[str]:
    name = str(path.relative_to(ROOT)) if ROOT in path.parents else str(path)
    text = strip_comments(path.read_text(encoding="utf-8"))
    out: list[str] = []
    found_global = False
    for head, body in blocks(text):
        if head == "":
            found_global = True
            log = inner(body, r"log\s+default")
            filt = inner(log, r"format\s+filter") if log is not None else None
            if filt is None:
                out.append(f"{name}: the global options have no `log default {{ format filter {{ … }} }}`")
                continue
            for field in REQUIRED:
                if not re.search(r"(^|\n)\s*" + re.escape(field) + r"\s+delete\s*(\n|$)", filt):
                    out.append(f"{name}: the default log does not delete `{field}`")
        elif re.search(r"(^|\n)\s*log(\s+[^\s{]+)?\s*(\{|\n|$)", body):
            out.append(f"{name}: site `{head}` has a `log` directive (an access log)")
    if not found_global:
        out.append(f"{name}: no global options block")
    return out


def main(argv: list[str]) -> int:
    files = [Path(a).resolve() for a in argv] if argv else sorted((ROOT / "ops").glob("Caddyfile*"))
    if not files:
        print("[caddy-logs] no Caddyfile under ops/")
        return 1
    problems = [p for f in files for p in problems_in(f)]
    if problems:
        print("\n[caddy-logs] Caddy would log a client's address or headers:\n")
        for p in problems:
            print("  " + p)
        print("\n  See the `log default` block at the top of ops/Caddyfile.\n")
        return 1
    print(f"[caddy-logs] {len(files)} Caddyfiles: no client address or header in the log")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
