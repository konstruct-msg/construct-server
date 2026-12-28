#!/usr/bin/env python3
"""Every third-party image we run names one exact build, and the same one everywhere.

`postgres:16-alpine` and `construct-transport:latest` are whatever the registry holds on the day a
host pulls: a deploy could take the database to another version, and nothing said which transport was
running. A full version alone is not one build either: on 2026-12-28 production ran the June build of
`postgres:16.14-alpine` while the registry served the July one under the same tag.

- An image is written with a full version (`caddy:2.11.9-alpine`) or with a digest.
- The images whose tags moved under us, FLOATED, carry a digest.
- One image is written the same way in every file: tests run on what production runs.

Our own server image comes with the deploy (`${IMAGE_TAG}`) and is not covered.

To update: `docker buildx imagetools inspect postgres:16.16-alpine`, then change every file at once.
A changed line recreates the container on the next deploy.

Run:  python3 scripts/check-image-pins.py            (CI)
      python3 scripts/check-image-pins.py FILE...    (only these, used by the self-test)
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FLOATED = {"postgres", "redis", "ghcr.io/konstruct-msg/construct-transport"}
OWN = "ghcr.io/konstruct-msg/construct-server"

IMAGE_LINE = re.compile(r"^\s*(?:-\s+)?image:\s*[\"']?([^\s\"'#]+)")
# In a shell script or a workflow step an image is a word of a command; `@postgres:5432` is an address.
ARGUMENT = re.compile(r"(?<!\S)((?:postgres|redis|caddy|prom/[\w-]+):[\w.-]+(?:@sha256:\w+)?)(?!\S)")
REFERENCE = re.compile(r"^(?P<name>[^:@]+(?::\d+/[^:@]+)?)(?::(?P<tag>[^@]+))?(?:@(?P<digest>.+))?$")
FULL_VERSION = re.compile(r"^v?\d+\.\d+\.\d+(-[\w.]+)?$")
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")


def default_files() -> list[Path]:
    return [
        *sorted((ROOT / "ops").glob("docker-compose*.yml")),
        *sorted((ROOT / "ops").glob("*.sh")),
        *sorted((ROOT / ".github/workflows").glob("*.yml")),
    ]


def images_in(text: str) -> list[tuple[int, str]]:
    found = []
    for number, line in enumerate(text.split("\n"), 1):
        if line.lstrip().startswith("#"):
            continue
        key = IMAGE_LINE.match(line)
        found += [(number, image) for image in ([key[1]] if key else ARGUMENT.findall(line))]
    return found


def problems(files: list[Path]) -> tuple[list[str], int]:
    out: list[str] = []
    first: dict[str, tuple[str, str]] = {}
    seen = 0
    for path in files:
        for number, image in images_in(path.read_text(encoding="utf-8")):
            where = f"{path.relative_to(ROOT) if ROOT in path.parents else path}:{number}"
            if image.startswith((OWN, "${CONSTRUCT_IMAGE")):
                continue
            seen += 1
            parts = REFERENCE.match(image)
            if parts is None:
                out.append(f"{where}: cannot read the image {image!r}")
                continue
            name, tag, digest = parts["name"], parts["tag"] or "", parts["digest"]
            if digest is not None and not DIGEST.match(digest):
                out.append(f"{where}: {image}: not a sha256 digest")
            elif digest is None and name in FLOATED:
                out.append(f"{where}: {image}: write its digest too (name:version@sha256:…)")
            elif digest is None and not FULL_VERSION.match(tag):
                out.append(f"{where}: {image}: a moving tag; write the full version or a digest")
            known, at = first.setdefault(name, (image, where))
            if known != image:
                out.append(f"{where}: {image}, but {known} at {at}")
    return out, seen


def main() -> int:
    named = [Path(a).resolve() for a in sys.argv[1:]]
    found, seen = problems(named or default_files())
    if not named and seen < 20:
        found.append(f"only {seen} images found: the files were not read")
    print("\n".join(found) if found else f"OK: {seen} images, each one exact build")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
