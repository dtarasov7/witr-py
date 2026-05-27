#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import witr  # noqa: E402


WITR = os.path.join(ROOT, "witr.py")


def run_witr(*args):
    env = dict(os.environ)
    env.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    return subprocess.run(
        [sys.executable, WITR] + list(args),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        cwd=ROOT,
        env=env,
    )


class CliBasicsTests(unittest.TestCase):
    def test_help_lists_recent_flags(self):
        proc = run_witr("--help")
        self.assertEqual(proc.returncode, witr.EXIT_OK, proc.stderr)
        self.assertIn("Usage:", proc.stdout)
        self.assertIn("witr.py [process name...] [flags]", proc.stdout)
        for flag in ("--runtime", "--incus-project", "--incus-remote", "--dot", "--risk"):
            self.assertIn(flag, proc.stdout)

    def test_version_output(self):
        proc = run_witr("--version")
        self.assertEqual(proc.returncode, witr.EXIT_OK, proc.stderr)
        self.assertEqual(proc.stdout, "witr.py %s\n" % witr.__VERSION__)
        self.assertEqual(proc.stderr, "")

    def test_parser_accepts_runtime_and_incus_options(self):
        parser = witr.build_parser()
        args = parser.parse_args([
            "--container", "web",
            "--runtime", "incus",
            "--incus-remote", "prod",
            "--incus-project", "default",
        ])
        self.assertEqual(args.container, ["web"])
        self.assertEqual(args.runtime, "incus")
        self.assertEqual(args.incus_remote, "prod")
        self.assertEqual(args.incus_project, "default")

    def test_collect_targets_skips_value_flags(self):
        raw = [
            "nginx",
            "--pid", "1234",
            "--port=8080",
            "--container", "web",
            "--runtime", "incus",
            "--incus-project", "prod",
            "--output", "out.json",
            "--graph-preset", "security",
        ]
        parser = witr.build_parser()
        args = parser.parse_args(raw)
        targets = witr.collect_targets_in_order(raw, args.names)
        self.assertEqual(
            [(item.Type, item.Value) for item in targets],
            [
                (witr.TARGET_NAME, "nginx"),
                (witr.TARGET_PID, "1234"),
                (witr.TARGET_PORT, "8080"),
                (witr.TARGET_CONTAINER, "web"),
            ],
        )

    def test_graph_flags_are_mutually_exclusive(self):
        proc = run_witr("--pid", str(os.getpid()), "--dot", "--mermaid")
        self.assertEqual(proc.returncode, witr.EXIT_INVALID_INPUT)
        self.assertIn("choose only one of --dot, --plantuml, or --mermaid", proc.stderr)

    def test_output_writes_utf8_file_for_version(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            path = os.path.join(tmpdir, "version.txt")
            proc = run_witr("--version", "--output", path)
            self.assertEqual(proc.returncode, witr.EXIT_OK, proc.stderr)
            self.assertEqual(proc.stdout, "")
            with open(path, "r", encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "witr.py %s\n" % witr.__VERSION__)

    @unittest.skipUnless(sys.platform.startswith("linux"), "requires Linux /proc")
    def test_output_writes_target_json_file(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            path = os.path.join(tmpdir, "pid.json")
            proc = run_witr("--pid", str(os.getpid()), "--json", "--output", path)
            self.assertIn(proc.returncode, (witr.EXIT_OK, witr.EXIT_WARNINGS), proc.stderr)
            self.assertEqual(proc.stdout, "")
            with open(path, "r", encoding="utf-8") as fh:
                payload = json.load(fh)
            self.assertEqual(payload["Process"]["PID"], os.getpid())

    def test_output_is_rejected_for_interactive_mode(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            path = os.path.join(tmpdir, "out.txt")
            proc = run_witr("--interactive", "--output", path)
            self.assertEqual(proc.returncode, witr.EXIT_INVALID_INPUT)
            self.assertIn("--output is not supported with --interactive", proc.stderr)
            self.assertFalse(os.path.exists(path))


if __name__ == "__main__":
    unittest.main()
