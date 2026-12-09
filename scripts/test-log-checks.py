#!/usr/bin/env python3
"""The two log checks fail on what they exist to refuse and pass what they allow.

check-log-fields.py: what an info/warn/error line may say about a person.
check-log-fields.py rule 5: an error's text names no one.
check-log-fields.py rule 4: a log filter comes only from construct_config::log_filter().
check-log-retention.py: every deployed container rotates its log.
check-caddy-logs.py: Caddy's log keeps no client address and no request header.
Vault security/server-metadata-per-message-2026-12.md, task 391.
"""
import importlib.util
import tempfile
import textwrap
import unittest
from pathlib import Path

HERE = Path(__file__).parent


def load(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), HERE / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


fields = load("check-log-fields")
retention = load("check-log-retention")
caddy = load("check-caddy-logs")


def rust_findings(body: str) -> list[str]:
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "sample.rs"
        path.write_text(textwrap.dedent(body))
        return fields.check_file(path)


class LogFields(unittest.TestCase):
    def refused(self, body, why):
        self.assertTrue(rust_findings(body), f"should be refused: {why}")

    def allowed(self, body, why):
        self.assertEqual(rust_findings(body), [], f"should pass: {why}")

    def test_a_raw_account_id_is_refused_in_every_spelling(self):
        self.refused('fn f() { tracing::info!(user_id = %uid, "opened"); }', "field")
        self.refused('fn f() { info!(%user_id, "opened"); }', "shorthand")
        self.refused('fn f() { warn!(user_id, "opened"); }', "bare shorthand")
        self.refused('fn f() { error!("failed for {}", user_id); }', "format argument")
        self.refused('fn f() { error!("failed for {user_id}"); }', "inline argument")
        self.refused('fn f() { error!("failed for {message_id}"); }', "inline linking key")
        self.refused('fn f() { info!(callee_user_id = %c, "ring"); }', "role-prefixed id")
        self.refused('fn f() { warn!(ip = %addr, "limited"); }', "address")

    def test_a_hash_must_come_from_the_redactor(self):
        self.refused('fn f() { info!(user_hash = %uid, "opened"); }', "named hash, raw value")
        self.allowed('fn f() { info!(user_hash = %construct_config::log_id(&uid), "opened"); }', "log_id")
        self.allowed('fn f() { info!(user_hash = %redactor.id(uid), "opened"); }', "redactor")
        self.allowed('fn f() { info!(user_hash = %user_id_hash, "opened"); }', "precomputed binding")

    def test_keys_that_join_lines_are_refused(self):
        for key in ("message_id", "call_id", "stream_key", "jti", "message_ids"):
            self.refused(f'fn f() {{ info!({key} = %k, "x"); }}', key)

    def test_a_line_names_one_person(self):
        self.refused('fn f() { info!(sender_hash = %log_id(&a), recipient_hash = %log_id(&b), "sent"); }', "two people")
        self.refused('fn f() { info!(group_hash = %log_id(&g), user_hash = %log_id(&u), "joined"); }', "membership")
        self.refused('fn f() { info!(user_hash = %log_id(&u), target_device_hash = %log_id(&d), "x"); }',
                     "another person's device")
        self.allowed('fn f() { info!(user_hash = %log_id(&u), device_hash = %log_id(&d), "opened"); }',
                     "a person and their own device")

    def test_what_is_not_an_identifier_passes(self):
        self.allowed('fn f() { info!(devices = ids.len(), user_only = n, has_username = b, "x"); }', "counts and flags")
        self.allowed('fn f() { info!(origin = %domain, elapsed_ms = t, "x"); }', "server names and timings")

    def test_debug_test_code_and_a_stated_reason_are_outside_the_rule(self):
        self.allowed('fn f() { tracing::debug!(user_id = %u, message_id = %m, "x"); }', "debug")
        self.allowed('''
            #[cfg(test)]
            mod tests {
                fn t() { info!(user_id = %u, "x"); }
            }
            ''', "test module")
        self.allowed('''
            fn f() {
                // log-fields: the operator's own account, printed once at boot
                info!(user_id = %u, "x");
            }
            ''', "reason on the line above")

    def test_a_string_with_parentheses_does_not_hide_a_field(self):
        self.refused('fn f() { info!("a (b) c", ); info!(user_id = %u, "d)"); }', "parens in strings")

    def test_an_error_text_names_no_one(self):
        self.refused('fn f() { anyhow::bail!("no device {device_id}"); }', "inline in bail!")
        self.refused('fn f() { let e = anyhow::anyhow!("user {} gone", user_id); }', "positional in anyhow!")
        self.refused('fn f() { anyhow::ensure!(ok, "group {}", req.group_id); }', "ensure! with a field path")
        self.refused('fn f() { Err(Status::not_found(format!("media {media_id}"))) }', "Status with format!")
        self.refused('fn f() { Err(AppError::Internal(format!("for {}", recipient_id))) }', "AppError with format!")
        self.refused('fn f() { x.context(format!("caller {caller_id}"))?; }', ".context with format!")
        self.refused('fn f() { x.with_context(|| format!("peer {}", peer))?; }', ".with_context with format!")
        self.refused('fn f() { Err(Status::not_found(format!("Call {} not found", call_id))) }', "a joining key")
        self.refused('fn f() { anyhow::bail!("lost {message_id}"); }', "a joining key, inline")
        self.allowed('fn f() { anyhow::bail!("Device not found or inactive"); }', "no id")
        self.allowed('fn f() { anyhow::bail!("{} device writes failed: {e}", device_ids.len()); }', "a count, an error")
        self.allowed('fn f() { anyhow::bail!("set {}", INSECURE_MEDIA_HMAC_DEFAULT); }', "a constant")
        self.allowed('fn f() { let k = format!("rate:{user_id}"); }', "a Redis key is not an error")
        self.allowed('fn f() { Err(Status::internal("x")) }', "a plain status")
        self.allowed('fn f() {\n    // log-fields: sent to the member, not logged\n    Status::unavailable(format!("group {group_id}"));\n}', "a stated reason")

    def test_a_log_filter_comes_only_from_log_filter(self):
        self.allowed("fn main() { registry().with(tracing_subscriber::EnvFilter::new(\n    construct_config::log_filter(),\n)); }", "shared")
        self.allowed("fn main() { fmt().with_env_filter(tracing_subscriber::EnvFilter::new(construct_config::log_filter())); }", "veil's shape")
        self.refused("fn main() { registry().with(tracing_subscriber::EnvFilter::from_default_env()); }", "from_default_env")
        self.refused('fn main() { registry().with(EnvFilter::try_from_default_env().unwrap_or_else(|_| "x=debug".into())); }', "own fallback")
        self.refused('fn main() { registry().with(EnvFilter::new("debug")); }', "a literal")
        self.refused('fn main() { registry().with(EnvFilter::new(std::env::var("RUST_LOG").unwrap())); }', "RUST_LOG read directly")
        self.refused('fn main() { fmt().with_env_filter("debug").init(); }', "with_env_filter of a string")
        self.allowed('#[cfg(test)]\nmod tests {\n fn t() { EnvFilter::new("debug"); }\n}\n', "test code")


COMPOSE_GOOD = """\
x-logging: &logging
  driver: json-file
  options:
    max-size: "10m"
    max-file: "3"

services:
  redis:
    logging: *logging
    image: redis
  app:
    logging: *logging
    image: app

volumes:
  data:
"""


def compose_findings(text: str) -> list[str]:
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "docker-compose.yml"
        path.write_text(text)
        return retention.problems_in(path)


class LogRetention(unittest.TestCase):
    def test_a_rotated_file_passes(self):
        self.assertEqual(compose_findings(COMPOSE_GOOD), [])

    def test_a_service_without_rotation_is_named(self):
        text = COMPOSE_GOOD.replace("  app:\n    logging: *logging\n", "  app:\n")
        found = compose_findings(text)
        self.assertTrue(any("`app`" in p for p in found), found)

    def test_the_anchor_needs_both_bounds(self):
        self.assertTrue(compose_findings(COMPOSE_GOOD.replace('    max-size: "10m"\n', "")))
        self.assertTrue(compose_findings(COMPOSE_GOOD.replace('    max-file: "3"\n', "")))
        self.assertTrue(compose_findings(COMPOSE_GOOD.replace("x-logging: &logging", "x-other: &other")))

    def test_a_volume_is_not_a_service(self):
        # `data:` under volumes must not be read as a service without logging.
        self.assertEqual(compose_findings(COMPOSE_GOOD), [])


CADDY_GOOD = """\
{
\tadmin 127.0.0.1:2019
\tlog default {
\t\tformat filter {
\t\t\trequest>headers delete
\t\t\trequest>remote_ip delete
\t\t\trequest>client_ip delete
\t\t\trequest>remote_port delete
\t\t}
\t}
}

(snippet) {
\treverse_proxy h2c://messaging:50053
}

{$INSTANCE_DOMAIN} {
\timport snippet
\theader {
\t\t-Server
\t}
}
"""


def caddy_findings(text: str) -> list[str]:
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "Caddyfile"
        path.write_text(text)
        return caddy.problems_in(path)


class CaddyLogs(unittest.TestCase):
    def test_the_filtered_file_passes(self):
        self.assertEqual(caddy_findings(CADDY_GOOD), [])

    def test_each_field_must_be_deleted(self):
        # Listed here, not read from caddy.REQUIRED: a field dropped from that list must fail this.
        for field in ("request>headers", "request>remote_ip", "request>client_ip", "request>remote_port"):
            found = caddy_findings(CADDY_GOOD.replace(f"\t\t\t{field} delete\n", ""))
            self.assertTrue(any(field in p for p in found), (field, found))

    def test_a_masked_ip_is_not_a_deleted_one(self):
        found = caddy_findings(CADDY_GOOD.replace("request>client_ip delete", "request>client_ip ip_mask 16 32"))
        self.assertTrue(found)

    def test_no_filter_at_all_is_refused(self):
        start = CADDY_GOOD.index("\tlog default")
        end = CADDY_GOOD.index("\t}\n}\n") + 3
        self.assertTrue(caddy_findings(CADDY_GOOD[:start] + CADDY_GOOD[end:]))

    def test_an_access_log_in_a_site_is_refused(self):
        text = CADDY_GOOD.replace("\timport snippet\n", "\timport snippet\n\tlog\n")
        self.assertTrue(any("access log" in p for p in caddy_findings(text)))
        text = CADDY_GOOD.replace("\timport snippet\n", "\timport snippet\n\tlog {\n\t\toutput stdout\n\t}\n")
        self.assertTrue(any("access log" in p for p in caddy_findings(text)))

    def test_comments_neither_break_the_parse_nor_hide_a_line(self):
        # A trailing comment on a filter line, and a brace inside a comment, are just comments.
        text = CADDY_GOOD.replace("request>headers delete", "request>headers delete # every one of them")
        text = text.replace("\theader {", "\t# a stray { in a comment\n\theader {")
        self.assertEqual(caddy_findings(text), [])

    def test_a_filter_in_a_comment_does_not_count(self):
        commented = "\n".join("# " + l if "delete" in l else l for l in CADDY_GOOD.split("\n"))
        self.assertTrue(caddy_findings(commented))


if __name__ == "__main__":
    unittest.main()
