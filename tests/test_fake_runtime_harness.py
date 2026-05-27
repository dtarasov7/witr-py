#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import json
import os
import sys
import tempfile
import unittest

TESTS = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(TESTS)
if TESTS not in sys.path:
    sys.path.insert(0, TESTS)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import witr  # noqa: E402
from fake_runtime import FakeRuntimeEnvironment  # noqa: E402


class FakeRuntimeHarnessTests(unittest.TestCase):
    def test_fake_docker_outputs_fixture_and_logs_call(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            fake = FakeRuntimeEnvironment(tmpdir).install("docker")
            proc = fake.run(["docker", "ps", "--no-trunc", "--format", "ignored"])
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("nginx:1.27-alpine", proc.stdout)
            self.assertEqual(fake.calls(), [{
                "cmd": "docker",
                "argv": ["ps", "--no-trunc", "--format", "ignored"],
            }])

    def test_fake_crictl_outputs_json_fixture(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            fake = FakeRuntimeEnvironment(tmpdir).install("crictl")
            proc = fake.run(["crictl", "ps", "-o", "json"])
            self.assertEqual(proc.returncode, 0, proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["containers"][0]["metadata"]["name"], "api")

            inspect = fake.run(["crictl", "inspect", payload["containers"][0]["id"]])
            self.assertEqual(inspect.returncode, 0, inspect.stderr)
            inspected = json.loads(inspect.stdout)
            self.assertEqual(inspected["info"]["pid"], 2442)

    def test_fake_incus_preserves_remote_project_args_in_call_log(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            fake = FakeRuntimeEnvironment(tmpdir).install("incus")
            proc = fake.run(["incus", "list", "prod:", "--project", "default", "--format=json"])
            self.assertEqual(proc.returncode, 0, proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload[0]["name"], "web")
            self.assertEqual(fake.calls()[0]["argv"], [
                "list", "prod:", "--project", "default", "--format=json",
            ])

    def test_fake_lxc_and_lxc_info_outputs_fixtures(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            fake = FakeRuntimeEnvironment(tmpdir).install("lxc", "lxc-info")
            lxc = fake.run(["lxc", "info", "db"])
            self.assertEqual(lxc.returncode, 0, lxc.stderr)
            self.assertIn("Name: db", lxc.stdout)

            legacy = fake.run(["lxc-info", "-n", "legacy"])
            self.assertEqual(legacy.returncode, 0, legacy.stderr)
            self.assertIn("Name: legacy", legacy.stdout)

    def test_fake_runtime_env_can_drive_witr_container_fallback(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            fake = FakeRuntimeEnvironment(tmpdir).install("incus")
            proc = fake.run_witr(
                "--container", "web",
                "--runtime", "incus",
                "--incus-remote", "prod",
                "--incus-project", "default",
                "--json",
                extra_env={"WITR_FAKE_INCUS_PID": "0"},
            )
            self.assertEqual(proc.returncode, witr.EXIT_OK, proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["Runtime"], "incus")
            self.assertEqual(payload["ContainerName"], "web")
            self.assertEqual(payload["Project"], "default")
            self.assertEqual(payload["Remote"], "prod")
            self.assertIn("before-upgrade", payload["Snapshots"])
            self.assertTrue(any(call["cmd"] == "incus" for call in fake.calls()))


if __name__ == "__main__":
    unittest.main()
