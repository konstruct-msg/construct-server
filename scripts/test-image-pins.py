#!/usr/bin/env python3
"""check-image-pins.py refuses a moving image and passes one exact build."""
import importlib.util
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).parent
spec = importlib.util.spec_from_file_location("check_image_pins", HERE / "check-image-pins.py")
pins = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pins)

A, B = "sha256:" + "a" * 64, "sha256:" + "b" * 64


def check(*files: str) -> list[str]:
    with tempfile.TemporaryDirectory() as d:
        paths = []
        for i, text in enumerate(files):
            paths.append(Path(d) / f"{i}.yml")
            paths[-1].write_text(text)
        return pins.problems(paths)[0]


class ImagePins(unittest.TestCase):
    def refused(self, why: str, *files: str):
        found = check(*files)
        self.assertEqual(len(found), 1, found)
        self.assertIn(why, found[0])

    def test_one_exact_build_passes(self):
        for image in (
            f"postgres:16.14-alpine@{A}",
            f"redis@{A}",
            "caddy:2.11.9-alpine",
            "prom/prometheus:v3.2.1",
            f"localhost:5000/tool:1.2.3@{A}",
        ):
            self.assertEqual(check(f"    image: {image}\n"), [], image)

    def test_a_moving_tag_is_refused(self):
        for image in ("caddy", "caddy:latest", "caddy:2", "caddy:2.11-alpine", "grafana/grafana:main"):
            self.refused("a moving tag", f"    image: {image}\n")

    def test_what_floated_before_needs_its_digest(self):
        for name in sorted(pins.FLOATED):
            self.refused("write its digest too", f"    image: {name}:16.14.1\n")

    def test_a_digest_is_a_whole_one(self):
        self.refused("not a sha256 digest", "    image: postgres:16.14-alpine@sha256:e013e867\n")

    def test_files_agree(self):
        one = f"    image: postgres:16.14-alpine@{A}\n"
        self.assertEqual(check(one, one), [])
        self.refused("but postgres:16.14-alpine", one, f"    image: postgres:16.14-alpine@{B}\n")

    def test_a_word_of_a_command_is_an_image_and_an_address_is_not(self):
        self.refused("a moving tag", "        run: docker run --rm caddy:2 validate\n")
        self.assertEqual(check("  URL: postgres://u:p@postgres:5432/db\n  CADDY=http://caddy:8080\n"), [])

    def test_a_comment_and_our_own_image_are_not_covered(self):
        self.assertEqual(
            check(f"    # image: caddy:latest\n    image: {pins.OWN}:${{IMAGE_TAG:-latest}}\n"), []
        )


if __name__ == "__main__":
    unittest.main()
