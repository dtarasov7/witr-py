#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import witr  # noqa: E402


FIXTURES = os.path.join(ROOT, "tests", "fixtures", "runtimes")


def fixture(name):
    with open(os.path.join(FIXTURES, name), "r", encoding="utf-8") as fh:
        return fh.read()


class RuntimeFixtureTests(unittest.TestCase):
    def test_docker_like_ps_fixture(self):
        original = witr.run_cmd
        try:
            witr.run_cmd = lambda args, **kwargs: fixture("docker_ps_format.txt")
            matches = witr.docker_like_list("docker", "docker")
        finally:
            witr.run_cmd = original
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0].Runtime, "docker")
        self.assertEqual(matches[0].Name, "nginx")
        self.assertEqual(matches[0].ComposeService, "nginx")

    def test_cri_fixture(self):
        original = witr.run_cmd

        def fake_run_cmd(args, **kwargs):
            if args[:3] == ["crictl", "ps", "-o"]:
                return fixture("crictl_ps.json")
            if args[:2] == ["crictl", "inspect"]:
                return fixture("crictl_inspect.json")
            return ""

        try:
            witr.run_cmd = fake_run_cmd
            matches = witr.crictl_list()
            witr.crictl_enrich(matches[0])
        finally:
            witr.run_cmd = original
        self.assertEqual(matches[0].Runtime, "cri")
        self.assertEqual(matches[0].Name, "api")
        self.assertIn("--listen", matches[0].Command)
        self.assertIn("/data", matches[0].Mounts)

    def test_incus_list_fixture(self):
        payload = json.loads(fixture("incus_list.json"))
        witr.configure_container_query("incus", "prod-remote", "prod")
        match = witr.lxc_payload_from_list_item("incus", "incus", payload[0])
        witr.configure_container_query("", "", "")
        self.assertEqual(match.Runtime, "incus")
        self.assertEqual(match.Project, "prod")
        self.assertEqual(match.Remote, "prod-remote")
        self.assertEqual(match.StoragePool, "/=default")
        self.assertIn("before-upgrade", match.Snapshots)
        self.assertTrue(match.ImageFingerprint.startswith("012345"))

    def test_lxd_and_legacy_lxc_text_fixtures(self):
        lxd_info = witr.parse_lxc_info_text(fixture("lxd_info.txt"))
        lxc_info = witr.parse_lxc_info_text(fixture("lxc_info.txt"))
        self.assertEqual(lxd_info["name"], "db")
        self.assertEqual(lxd_info["pid"], "1667")
        self.assertEqual(lxc_info["name"], "legacy")
        self.assertEqual(lxc_info["pid"], "1888")

    def test_snapshot_fixture(self):
        self.assertEqual(
            witr.parse_lxc_snapshot_list(fixture("incus_snapshot_list.json")),
            "before-upgrade, golden",
        )


if __name__ == "__main__":
    unittest.main()
