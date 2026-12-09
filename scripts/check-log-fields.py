#!/usr/bin/env python3
"""What a log line at info, warn or error may say about a person.

Production runs at `info`, and Docker keeps every line until the log is rotated. On 2026-12-06
the messaging log held, for every message delivered, the recipient's raw account id and the
message id, while another line held the sender's and recipient's hashes with that same message
id. The message id joined the two, so the hashes hid nothing: the log was a readable record of
who writes to whom, which the database itself is built not to keep (vault
security/server-metadata-per-message-2026-12.md, task 391).

Rules, for `info!`, `warn!` and `error!` outside test code:

  1. An identifier of a person, device, group or address is written only as a hash: the field
     is named `*_hash` and its value passes through `log_id(…)` or `redactor.id(…)`. A raw id
     under any name, as a field, a shorthand (`%user_id`), a format argument or an inline
     `{user_id}`, is refused.
  2. A key that joins lines about different people — `message_id`, `call_id`, `stream_key`,
     `jti` — is refused at these levels. It belongs at `debug`.
  3. A line names at most one person. `sender_hash` with `recipient_hash` is an edge of the
     social graph even when both are hashed. A device of the person named is not a second
     person.

  4. A binary's log filter is `EnvFilter::new(construct_config::log_filter())`, nothing else:
     that is where production's `debug` is bounded by LOG_DEBUG_UNTIL. `from_default_env` and
     a literal fallback bypass it (group and signaling fell back to their own `=debug`).

  5. An error's text names no one: `anyhow!`, `bail!`, `ensure!`, and `Status::*`, `AppError::*`,
     `.context` / `.with_context` built with `format!`, carry no identifier and no key of
     rule 2. Callers log errors whole (`error = %e`), so an id in the text is an id in the
     log, past rules 1–3. (2026-12-07, production: "Call <id> not found" beside a user_hash.)

A line that has to break a rule says why on the line above it:

    // log-fields: <reason>

Run:  python3 scripts/check-log-fields.py             (also run by .githooks/pre-push and CI)
      python3 scripts/check-log-fields.py FILE...     (only these files, used by the self-test)
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Where server code lives. tools/ is client-side (the load generator) and is not deployed.
SOURCE_DIRS = [
    "crates", "shared", "gateway", "identity-service", "messaging-service", "key-service",
    "group-service", "media-service", "signaling-service", "veil-service", "construct-node",
]

LEVELS = ("info", "warn", "error")
MACRO = re.compile(r"\b(?:tracing::|log::)?(info|warn|error|debug|trace)!\s*\(")

# Rule 1. A name is an identifier when one of its words is one of these.
ID_WORDS = {
    "user", "users", "device", "sender", "recipient", "caller", "callee", "peer", "creator",
    "accepter", "approver", "owner", "blocker", "blocked", "member", "account", "media",
    "group", "channel", "invite", "ip", "sub",
}
ID_EXACT = {"from", "to", "to_user", "client_ip", "remote_addr"}
# Words that make a name a count, a flag or a mode rather than an identifier.
NOT_ID_WORDS = {"count", "only", "has", "len", "mode", "kind", "type", "online", "limit",
                "size", "max", "total", "devices", "members", "users", "accounts", "ms",
                "secs", "label", "filter", "config"}

# Rule 2.
LINK_KEYS = {"message_id", "message_ids", "call_id", "stream_key", "jti"}

REDACTED_VALUE = re.compile(r"\blog_id\s*\(|\bredactor\s*\.\s*id\s*\(")
# A value computed earlier into a `*_hash` binding (`let user_id_hash = redactor.id(…)`).
HASH_BINDING = re.compile(r"^[%?]?\s*&?[A-Za-z_][A-Za-z0-9_]*_hash\s*$")
ALLOW = re.compile(r"//\s*log-fields:\s*\S")
# Only `device` itself: `target_device`, `admin_device`, `owner_device` are other people's.
DEVICE = re.compile(r"^device(_id)?$")


def words(name: str) -> set[str]:
    return set(name.lower().replace(".", "_").split("_"))


def is_identifier(name: str) -> bool:
    if name in ID_EXACT:
        return True
    w = words(name)
    if w & NOT_ID_WORDS:
        return False
    return bool(w & ID_WORDS)


def is_test_path(path: Path) -> bool:
    parts = path.parts
    name = path.name
    return (
        "tests" in parts or "examples" in parts or "benches" in parts
        or name in ("tests.rs", "test_support.rs") or name.endswith("_tests.rs")
        or name.startswith("test_") or "test_support" in parts
    )


def strip_test_modules(src: str) -> str:
    """Blank out `#[cfg(test)]` items (by brace matching) so line numbers stay put."""
    out = list(src)
    for m in re.finditer(r"#\[cfg\(test\)\]", src):
        i = src.find("{", m.end())
        semi = src.find(";", m.end())
        if i < 0 or (0 <= semi < i):
            continue
        depth, j = 0, i
        while j < len(src):
            if src[j] == "{":
                depth += 1
            elif src[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        for k in range(m.start(), min(j + 1, len(src))):
            if out[k] != "\n":
                out[k] = " "
    return "".join(out)


def skip_string(s: str, i: int) -> int:
    """Index just past the string literal starting at s[i] (plain or raw)."""
    if s[i] == "r":
        m = re.match(r'r(#*)"', s[i:])
        end = s.find('"' + m.group(1), i + len(m.group(0)))
        return end + 1 + len(m.group(1))
    k = i + 1
    while k < len(s) and s[k] != '"':
        k += 2 if s[k] == "\\" else 1
    return k + 1


def calls(src: str):
    for m in MACRO.finditer(src):
        j, depth, buf = m.end(), 1, []
        while j < len(src) and depth:
            c = src[j]
            if c == '"' or (c == "r" and re.match(r'r#*"', src[j:j + 3] or "")):
                k = skip_string(src, j)
                buf.append(src[j:k])
                j = k
                continue
            if c == "/" and src[j:j + 2] == "//":
                j = src.find("\n", j)
                continue
            if c in "([{":
                depth += 1
            elif c in ")]}":
                depth -= 1
            if depth:
                buf.append(c)
            j += 1
        line = src.count("\n", 0, m.start()) + 1
        yield m.group(1), line, "".join(buf)


def top_args(body: str) -> list[str]:
    args, depth, cur, i = [], 0, "", 0
    while i < len(body):
        c = body[i]
        if c == '"' or (c == "r" and re.match(r'r#*"', body[i:i + 3])):
            k = skip_string(body, i)
            cur += body[i:k]
            i = k
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        if c == "," and depth == 0:
            args.append(cur.strip())
            cur = ""
        else:
            cur += c
        i += 1
    if cur.strip():
        args.append(cur.strip())
    return args


FIELD = re.compile(r"^([A-Za-z_][A-Za-z0-9_.]*)\s*=(?!=)\s*(.*)$", re.S)
SHORTHAND = re.compile(r"^[%?]?\s*&?([A-Za-z_][A-Za-z0-9_.]*)$")
INLINE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)(?:[:}])")


def findings_in(level: str, body: str) -> list[str]:
    problems: list[str] = []
    people: list[str] = []
    seen_message = False
    for arg in top_args(body):
        if arg.startswith('"') or arg.startswith("r\"") or arg.startswith("r#"):
            seen_message = True
            for name in INLINE.findall(arg):
                last = name.split(".")[-1]
                if last in LINK_KEYS:
                    problems.append(f"`{{{name}}}` joins lines about different people")
                elif is_identifier(last):
                    problems.append(f"raw identifier `{{{name}}}` in the message")
            continue
        field = FIELD.match(arg) if not seen_message else None
        if field:
            name, value = field.group(1), field.group(2)
        else:
            short = SHORTHAND.match(arg)
            if not short:
                continue
            name, value = short.group(1), None
        last = name.split(".")[-1]
        if last in LINK_KEYS:
            problems.append(f"`{name}` joins lines about different people")
            continue
        if last.endswith("_hash"):
            if value is not None and not (REDACTED_VALUE.search(value) or HASH_BINDING.match(value)):
                problems.append(f"`{name}` is not computed by log_id()/redactor.id()")
            if not DEVICE.match(last[: -len("_hash")]):
                people.append(name)
            continue
        if is_identifier(last):
            where = "format argument" if seen_message else "field"
            problems.append(f"raw identifier `{name}` as a {where}")
            if not DEVICE.match(last):
                people.append(name)
    if len(people) > 1:
        problems.append("names more than one person or object: " + ", ".join(people))
    return problems


ENV_FILTER = re.compile(r"\bEnvFilter::(\w+)\s*\(|\bwith_env_filter\s*\(\s*(?!tracing_subscriber::EnvFilter::|EnvFilter::)")
SHARED_FILTER = re.compile(r"\s*construct_config::log_filter\(\s*\)\s*,?\s*\)")


def filter_findings(src: str) -> list[tuple[int, str]]:
    """Rule 4: every EnvFilter is built from construct_config::log_filter()."""
    out = []
    for m in ENV_FILTER.finditer(src):
        if m.group(1) == "new" and SHARED_FILTER.match(src, m.end()):
            continue
        line = src.count("\n", 0, m.start()) + 1
        out.append((line, "log filter not built from construct_config::log_filter() (production debug needs LOG_DEBUG_UNTIL)"))
    return out


ERROR_CTOR = re.compile(
    r"\b(anyhow!|bail!|ensure!|Status::[a-z_]+|AppError::[A-Za-z_]+|\.context|\.with_context)\s*\((?:\s*(?:move\s*)?\|\|)?"
)
FORMAT = re.compile(r"\s*format!\s*\(")
CONSTANT = re.compile(r"^[A-Z][A-Z0-9_]*$")


def balanced(src: str, i: int) -> str:
    """The text from `i` up to the parenthesis that closes the one just before `i`."""
    depth, j = 1, i
    while j < len(src) and depth:
        if src[j] == '"':
            j = skip_string(src, j)
            continue
        depth += src[j] == "("
        depth -= src[j] == ")"
        j += 1
    return src[i:j - 1]


def named_in_format(args: str) -> list[str]:
    """Identifiers a format argument list (`"text {x}", y`) writes into its text."""
    parts = top_args(args)
    if not parts:
        return []
    names = [n for n in INLINE.findall(parts[0])]
    for arg in parts[1:]:
        arg = arg.strip()
        m = FIELD.match(arg)
        if m:
            arg = m.group(2).strip()
        s = SHORTHAND.match(arg)
        names.append((s.group(1) if s else arg).split(".")[-1])
    return sorted({n for n in names
                   if (is_identifier(n) or n in LINK_KEYS) and not n.endswith("_hash") and not CONSTANT.match(n)})


def error_findings(src: str) -> list[tuple[int, str]]:
    """Rule 5: no identifier in the text of an error."""
    out = []
    for m in ERROR_CTOR.finditer(src):
        args = balanced(src, m.end())
        f = FORMAT.match(args)
        if f:
            args = balanced(args, f.end())
        elif m.group(1) not in ("anyhow!", "bail!", "ensure!"):
            continue
        elif m.group(1) == "ensure!":
            # ensure!(condition, "text", args…): the text starts at the second argument.
            parts = top_args(args)
            args = ",".join(parts[1:])
        names = named_in_format(args)
        if names:
            line = src.count("\n", 0, m.start()) + 1
            out.append((line, f"{m.group(1).lstrip('.')}: an error text names {', '.join(names)} (errors are logged whole)"))
    return out


def check_file(path: Path) -> list[str]:
    src = path.read_text(encoding="utf-8", errors="replace")
    src = strip_test_modules(src)
    lines = src.split("\n")
    out = []
    for line, problem in filter_findings(src) + error_findings(src):
        if not ALLOW.search(lines[line - 2] if line >= 2 else ""):
            shown = path.relative_to(ROOT) if ROOT in path.parents else path
            out.append(f"{shown}:{line}: {problem}")
    for level, line, body in calls(src):
        if level not in LEVELS:
            continue
        above = lines[line - 2] if line >= 2 else ""
        if ALLOW.search(above):
            continue
        for problem in findings_in(level, body):
            shown = path.relative_to(ROOT) if ROOT in path.parents else path
            out.append(f"{shown}:{line}: {level}!: {problem}")
    return out


def main(argv: list[str]) -> int:
    if argv:
        files = [Path(a).resolve() for a in argv]
    else:
        files = [
            p for d in SOURCE_DIRS if (ROOT / d).is_dir()
            for p in sorted((ROOT / d).rglob("*.rs"))
            if "target" not in p.parts and not is_test_path(p.relative_to(ROOT))
        ]
    problems = [p for f in files for p in check_file(f)]
    if problems:
        print("\n[log-fields] a log line says more about a person than it may:\n")
        for p in problems:
            print("  " + p)
        print(
            "\n  At info/warn/error an identifier is written as `*_hash = %log_id(&id)`, a line names"
            "\n  one person, and message_id / call_id / stream_key / jti go to debug. See the top of"
            "\n  scripts/check-log-fields.py; vault security/server-metadata-per-message-2026-12.md.\n"
        )
        return 1
    print(f"[log-fields] {len(files)} files: no person identified in info/warn/error lines")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
