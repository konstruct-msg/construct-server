#!/usr/bin/env python3
"""Caddy does not cut a stream because the client is silent, and does not lose a refusal.

Since 2.11.6 Caddy ends a request whose body has brought nothing for a minute, unless
`servers { timeouts { read_body_idle … } }` says otherwise. MessageStream is one long request in
which the client may say nothing for much longer: on 2026-12-22 both phones on a stand with Caddy
2.11.7 lost the stream every 60 s (vault task 390). Production ran 2.11.4 from the floating tag
`caddy:alpine`, so the next pull would have brought it there.

Reads the files (pre-push, CI):
  - every ops/Caddyfile* sets `read_body_idle` to at least an hour in its global options;
  - no ops/Caddyfile* sets `flush_interval`: streams are forwarded at once without it, and with it
    a refusal (headers only) sometimes reaches the client without its grpc-status;
  - every compose file, and the CI step that borrows the binary, names the same full Caddy release.

What a silent stream really lives through is `scripts/test-rpc-routes.py --silent` (CI): run it
with the new binary when the release moves.
"""

from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("caddy_logs", ROOT / "scripts/check-caddy-logs.py")
caddy_logs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(caddy_logs)

UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}
LEAST = 3600
IMAGE = re.compile(r"\bcaddy:([\w.\-]+)")
RELEASE = re.compile(r"\d+\.\d+\.\d+-alpine")


def servers_block(path: Path) -> str | None:
    """The body of `servers { }` in the global options, comments out."""
    for head, body in caddy_logs.blocks(caddy_logs.strip_comments(path.read_text(encoding="utf-8"))):
        if head == "":
            return caddy_logs.inner(body, "servers")
    return None


def idle_seconds(path: Path) -> int | None:
    timeouts = caddy_logs.inner(servers_block(path) or "", "timeouts")
    m = re.search(r"(^|\n)\s*read_body_idle\s+(\d+)([smhd])\s*(\n|$)", timeouts or "")
    return int(m[2]) * UNITS[m[3]] if m else None


def images() -> dict[str, set[str]]:
    """Tag → files naming it, in what runs Caddy: compose files and the workflows."""
    found: dict[str, set[str]] = {}
    for path in [*(ROOT / "ops").glob("*.yml"), *(ROOT / ".github/workflows").glob("*.yml")]:
        for line in path.read_text(encoding="utf-8").split("\n"):
            if line.lstrip().startswith("#") or not re.search(r"image:|docker run", line):
                continue
            for tag in IMAGE.findall(line):
                found.setdefault(tag, set()).add(str(path.relative_to(ROOT)))
    return found


def static() -> list[str]:
    out = []
    files = sorted((ROOT / "ops").glob("Caddyfile*"))
    if not files:
        out.append("no Caddyfile under ops/")
    for path in files:
        seconds = idle_seconds(path)
        if seconds is None or seconds < LEAST:
            out.append(f"{path.relative_to(ROOT)}: `servers {{ timeouts {{ read_body_idle }} }}` is "
                       f"{'not set' if seconds is None else f'{seconds} s'}; a silent client is cut")
        if re.search(r"\bflush_interval\b", caddy_logs.strip_comments(path.read_text(encoding="utf-8"))):
            out.append(f"{path.relative_to(ROOT)}: `flush_interval` is set; refusals lose their grpc-status")
    tags = images()
    if not tags:
        out.append("no Caddy image found in the compose files or workflows")
    for tag, where in sorted(tags.items()):
        if not RELEASE.fullmatch(tag):
            out.append(f"caddy:{tag} is not a full release ({', '.join(sorted(where))})")
    if len(tags) > 1:
        out.append(f"more than one Caddy release: {', '.join(sorted(tags))}")
    return out


def main() -> int:
    problems = static()
    if problems:
        print("\n[caddy-streams] Caddy would cut a silent stream or lose a refusal:\n")
        for p in problems:
            print("  " + p)
        print("\n  See the `servers` block and the note above `(messaging_grpc)` in ops/Caddyfile.\n")
        return 1
    print("[caddy-streams] silent clients keep their stream, refusals their status; Caddy release " + ", ".join(images()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
