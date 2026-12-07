#!/usr/bin/env python3
"""The hash under which a person's lines appear in a day's log.

A log line at info and above names an account, device or group only as
`SHA-256(LOG_HASH_SALT || YYYY-MM-DD || NUL || id)[:4]` in hex, the day in UTC
(`construct_config::LogRedactor::id_on`). The same id is another hash the next day, so to read
someone's lines you compute the hash for each day you look at.

The salt is a secret: it is read from the environment (LOG_HASH_SALT) or, if unset, from stdin,
never from the command line, where it would land in shell history and `ps`.

    LOG_HASH_SALT=… python3 scripts/log-hash.py <id> [YYYY-MM-DD ...]   (default: today, UTC)
    python3 scripts/log-hash.py --self-test

Self-test vectors are the ones `a_log_hash_is_pinned_by_salt_day_and_id` pins in
crates/construct-config/src/logging.rs: if one side changes, both must.
"""

from __future__ import annotations

import datetime
import hashlib
import os
import sys

VECTORS = [
    ("salt", "2026-12-07", "alice", "720740b8"),
    ("salt", "2026-12-08", "alice", "85bacb47"),
    ("salt", "2026-12-07", "用户", "a9e97163"),
    ("🔐", "2026-12-07", "alice", "3b5936fe"),
]


def log_hash(salt: str, day: str, ident: str) -> str:
    return hashlib.sha256(salt.encode() + day.encode() + b"\0" + ident.encode()).hexdigest()[:8]


def main(argv: list[str]) -> int:
    if argv == ["--self-test"]:
        bad = [(v, log_hash(*v[:3])) for v in VECTORS if log_hash(*v[:3]) != v[3]]
        for v, got in bad:
            print(f"[log-hash] {v[:3]}: expected {v[3]}, got {got}")
        print("[log-hash] self-test " + ("failed" if bad else "ok"))
        return 1 if bad else 0
    if not argv or argv[0].startswith("-"):
        print(__doc__)
        return 2
    salt = os.environ.get("LOG_HASH_SALT") or sys.stdin.readline().rstrip("\n")
    if not salt.strip():
        print("[log-hash] no salt: set LOG_HASH_SALT or pipe it on stdin")
        return 2
    ident, days = argv[0], argv[1:] or [datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")]
    for day in days:
        datetime.date.fromisoformat(day)
        print(f"{day} {log_hash(salt, day, ident)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
