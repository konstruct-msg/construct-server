#!/usr/bin/env python3
"""The two log checks fail on what they exist to refuse and pass what they allow.

check-log-fields.py: what an info/warn/error line may say about a person.
check-log-retention.py: every deployed container rotates its log.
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


if __name__ == "__main__":
    unittest.main()
