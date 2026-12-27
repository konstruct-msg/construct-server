#!/usr/bin/env python3
"""Every container a deployment runs has its log rotated.

Docker's json-file driver keeps a container's whole log until the container is recreated, so
without rotation how long the server keeps its lines is decided by how often it is deployed.
On 2026-12-06 production had no `logging:` anywhere and no daemon default (vault
security/server-metadata-per-message-2026-12.md, task 391).

Each compose file named below defines `x-logging: &logging` with a size bound and a file
count, and every service under `services:` says `logging: *logging`. Read as text, without a
YAML library, because CI does not install one; `docker compose config` agrees with it (checked
when this was written).

Run:  python3 scripts/check-log-retention.py               (pre-push, CI)
      python3 scripts/check-log-retention.py FILE...       (only these, used by the self-test)
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# The compose files a deployment runs. dev, smoke and quicprobe stay on a developer's machine.
DEPLOYED = [
    "ops/docker-compose.prod.yml",
    "ops/docker-compose.relay.yml",
    "ops/docker-compose.data.yml",
    "ops/docker-compose.observability.yml",
    "ops/docker-compose.monitor.yml",
]
LOCAL_ONLY = {"ops/docker-compose.dev.yml", "ops/docker-compose.smoke.yml", "ops/docker-compose.quicprobe.yml"}

SERVICE = re.compile(r"^  ([A-Za-z0-9_.-]+):\s*(#.*)?$")
TOP = re.compile(r"^[A-Za-z0-9_.-]+:")


def problems_in(path: Path) -> list[str]:
    name = str(path.relative_to(ROOT)) if path.is_absolute() and ROOT in path.parents else str(path)
    lines = path.read_text(encoding="utf-8").split("\n")
    out: list[str] = []

    anchor = None
    for i, line in enumerate(lines):
        if re.match(r"^x-logging:\s*&logging\s*$", line):
            block = []
            for nxt in lines[i + 1:]:
                if nxt and not nxt.startswith(" ") and not nxt.startswith("#"):
                    break
                block.append(nxt)
            anchor = "\n".join(block)
            break
    if anchor is None:
        out.append(f"{name}: no `x-logging: &logging` anchor")
    else:
        if not re.search(r"^\s+max-size:\s*\"?\d+[kmg]\"?\s*$", anchor, re.M):
            out.append(f"{name}: `x-logging` has no max-size")
        if not re.search(r"^\s+max-file:\s*\"?\d+\"?\s*$", anchor, re.M):
            out.append(f"{name}: `x-logging` has no max-file")

    in_services, service, has_logging, services = False, None, False, 0

    def close():
        if service is not None and not has_logging:
            out.append(f"{name}: service `{service}` has no `logging: *logging`")

    for line in lines:
        if TOP.match(line):
            close()
            service, has_logging = None, False
            in_services = line.startswith("services:")
            continue
        if not in_services:
            continue
        m = SERVICE.match(line)
        if m:
            close()
            service, has_logging = m.group(1), False
            services += 1
        elif service is not None and re.match(r"^    logging:\s*\*logging\s*$", line):
            has_logging = True
    close()
    if services == 0:
        out.append(f"{name}: no services found under `services:`")
    return out


def main(argv: list[str]) -> int:
    if argv:
        files = [Path(a).resolve() for a in argv]
    else:
        files = [ROOT / f for f in DEPLOYED]
        named = set(DEPLOYED) | LOCAL_ONLY
        unnamed = sorted(str(p.relative_to(ROOT)) for p in (ROOT / "ops").glob("docker-compose*.y*ml")
                         if str(p.relative_to(ROOT)) not in named)
        if unnamed:
            print("[log-retention] a compose file this check does not name: " + ", ".join(unnamed))
            print("  Add it to DEPLOYED (and rotate its logs) or to LOCAL_ONLY in scripts/check-log-retention.py.")
            return 1
    problems = []
    for f in files:
        if not f.is_file():
            problems.append(f"{f}: file not found")
            continue
        problems += problems_in(f)
    if problems:
        print("\n[log-retention] a container whose log is never rotated:\n")
        for p in problems:
            print("  " + p)
        print("\n  See the `x-logging` anchor in ops/docker-compose.prod.yml.\n")
        return 1
    print(f"[log-retention] {len(files)} compose files: every service rotates its log")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
