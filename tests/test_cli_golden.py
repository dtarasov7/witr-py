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


UTC_ENV = {"TZ": "UTC"}


def load_json(stdout):
    return json.loads(stdout)


def command_names(calls):
    return [call["cmd"] for call in calls]


def proc_net_ports():
    ports = set()
    for path in ("/proc/net/tcp", "/proc/net/tcp6", "/proc/net/udp", "/proc/net/udp6"):
        try:
            with open(path, "r", encoding="utf-8") as fh:
                lines = fh.read().splitlines()
        except OSError:
            continue
        is_tcp = path.endswith("tcp") or path.endswith("tcp6")
        for line in lines[1:]:
            parts = line.split()
            if len(parts) < 4:
                continue
            if is_tcp and parts[3] != "0A":
                continue
            local = parts[1].split(":")
            if len(local) != 2:
                continue
            try:
                ports.add(int(local[1], 16))
            except ValueError:
                pass
    return ports


def choose_unused_fixture_port():
    used = proc_net_ports()
    start = 30000 + (os.getpid() % 20000)
    candidates = list(range(start, 61000)) + list(range(30000, start))
    for port in candidates:
        if port not in used:
            return port
    raise AssertionError("could not find an unused fixture port")


class CliGoldenTests(unittest.TestCase):
    def test_docker_container_json_golden(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            fake = FakeRuntimeEnvironment(tmpdir).install("docker")
            proc = fake.run_witr(
                "--container", "nginx",
                "--runtime", "docker",
                "--json",
                extra_env=UTC_ENV,
            )
            self.assertEqual(proc.returncode, witr.EXIT_OK, proc.stderr)
            payload = load_json(proc.stdout)
            expected = {
                "Target": "container nginx",
                "Runtime": "docker",
                "ContainerName": "nginx",
                "Image": "nginx:1.27-alpine",
                "Command": "nginx -g 'daemon off;'",
                "Ports": "0.0.0.0:8081->80/tcp",
                "CreatedAt": "Sun 2026-05-24 05:42:52 +00:00",
                "StartedAt": "Sun 2026-05-24 05:43:10 +00:00",
                "ComposeProject": "web",
                "ComposeService": "nginx",
                "Source": "docker-compose: web/nginx",
            }
            for key, value in expected.items():
                self.assertEqual(payload[key], value, key)
            self.assertEqual(payload["Chain"], ["docker", "web (docker-compose)", "nginx"])
            self.assertEqual(set(command_names(fake.calls())), {"docker"})

    def test_incus_container_json_golden_with_project_remote(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            fake = FakeRuntimeEnvironment(tmpdir).install("incus")
            proc = fake.run_witr(
                "--container", "web",
                "--runtime", "incus",
                "--incus-remote", "prod",
                "--incus-project", "default",
                "--json",
                extra_env=dict(UTC_ENV, WITR_FAKE_INCUS_PID="0"),
            )
            self.assertEqual(proc.returncode, witr.EXIT_OK, proc.stderr)
            payload = load_json(proc.stdout)
            self.assertEqual(payload["Runtime"], "incus")
            self.assertEqual(payload["ContainerName"], "web")
            self.assertEqual(payload["Project"], "default")
            self.assertEqual(payload["Remote"], "prod")
            self.assertEqual(payload["Profiles"], "default, prod")
            self.assertEqual(payload["Snapshots"], "before-upgrade")
            self.assertEqual(payload["StoragePool"], "/=default")
            self.assertEqual(payload["Ports"], "tcp:0.0.0.0:8080 -> tcp:127.0.0.1:80")
            self.assertTrue(payload["ImageFingerprint"].startswith("0123456789abcdef"))
            self.assertEqual(payload["Chain"], ["incus", "web"])
            self.assertIn(
                ["list", "prod:", "--project", "default", "--format=json"],
                [call["argv"] for call in fake.calls() if call["cmd"] == "incus"],
            )

    def test_lxd_container_json_golden(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            fake = FakeRuntimeEnvironment(tmpdir).install("lxc")
            proc = fake.run_witr(
                "--container", "db",
                "--runtime", "lxd",
                "--json",
                extra_env=dict(UTC_ENV, WITR_FAKE_LXC_PID="0"),
            )
            self.assertEqual(proc.returncode, witr.EXIT_OK, proc.stderr)
            payload = load_json(proc.stdout)
            self.assertEqual(payload["Runtime"], "lxd")
            self.assertEqual(payload["ContainerName"], "db")
            self.assertEqual(payload["Image"], "Ubuntu 24.04 LTS")
            self.assertEqual(payload["Profiles"], "default")
            self.assertEqual(payload["Snapshots"], "nightly, before-maintenance")
            self.assertEqual(payload["StoragePool"], "/=fast-zfs")
            self.assertEqual(payload["Source"], "lxd/lxc instance")
            self.assertEqual(set(command_names(fake.calls())), {"lxc"})

    def test_cri_container_json_golden(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            fake = FakeRuntimeEnvironment(tmpdir).install("crictl")
            proc = fake.run_witr(
                "--container", "api",
                "--runtime", "cri",
                "--json",
                extra_env=UTC_ENV,
            )
            self.assertEqual(proc.returncode, witr.EXIT_OK, proc.stderr)
            payload = load_json(proc.stdout)
            self.assertEqual(payload["Runtime"], "cri")
            self.assertEqual(payload["ContainerName"], "api")
            self.assertEqual(payload["Image"], "registry.example.local/team/api:1.4.2")
            self.assertEqual(payload["Command"], "/usr/local/bin/api --listen :8080")
            self.assertEqual(payload["Mounts"], "/var/lib/app -> /data")
            self.assertEqual(payload["Source"], "CRI container")
            self.assertEqual(set(command_names(fake.calls())), {"crictl"})

    def test_runtime_filter_invokes_only_selected_runtime(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            fake = FakeRuntimeEnvironment(tmpdir).install_all()
            proc = fake.run_witr(
                "--container", "web",
                "--runtime", "incus",
                "--json",
                extra_env=dict(UTC_ENV, WITR_FAKE_INCUS_PID="0"),
            )
            self.assertEqual(proc.returncode, witr.EXIT_OK, proc.stderr)
            self.assertEqual(set(command_names(fake.calls())), {"incus"})

    def test_port_container_fallback_json_golden(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            fake = FakeRuntimeEnvironment(tmpdir).install("podman")
            port = choose_unused_fixture_port()
            proc = fake.run_witr(
                "--port", str(port),
                "--runtime", "podman",
                "--json",
                extra_env=dict(UTC_ENV, WITR_FAKE_PODMAN_PORT=str(port)),
            )
            self.assertEqual(proc.returncode, witr.EXIT_OK, proc.stderr)
            payload = load_json(proc.stdout)
            self.assertEqual(payload["Target"], "port %d" % port)
            self.assertEqual(payload["Runtime"], "podman")
            self.assertEqual(payload["ContainerName"], "nt")
            self.assertEqual(payload["Ports"], "0.0.0.0:%d->443/tcp" % port)
            self.assertEqual(payload["Chain"], ["podman", "nt"])

    def test_docker_container_dot_graph_golden(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            fake = FakeRuntimeEnvironment(tmpdir).install("docker")
            proc = fake.run_witr(
                "--container", "nginx",
                "--runtime", "docker",
                "--dot",
                extra_env=UTC_ENV,
            )
            self.assertEqual(proc.returncode, witr.EXIT_OK, proc.stderr)
            expected = """\
digraph "container_nginx" {
  rankdir=LR;
  node [shape=box, style="rounded"];
  runtime [shape=component, label="docker"];
  container [shape=box3d, label="docker: nginx (id fbb128cee7b4)"];
  runtime -> container [label="manages"];
  image [shape=note, label="Image\\nnginx:1.27-alpine"];
  container -> image [style=dotted, label="uses"];
  ports [shape=note, label="Ports\\n0.0.0.0:8081->80/tcp"];
  container -> ports [style=dotted, label="publishes"];
}
"""
            self.assertEqual(proc.stdout, expected)

    def test_incus_container_mermaid_graph_golden(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            fake = FakeRuntimeEnvironment(tmpdir).install("incus")
            proc = fake.run_witr(
                "--container", "web",
                "--runtime", "incus",
                "--mermaid",
                extra_env=dict(UTC_ENV, WITR_FAKE_INCUS_PID="0"),
            )
            self.assertEqual(proc.returncode, witr.EXIT_OK, proc.stderr)
            expected = """\
flowchart LR
  runtime["incus"]
  container["incus: web (id web)"]
  runtime -->|manages| container
  image["Image<br/>Debian bookworm amd64"]
  container -. uses .-> image
  ports["Ports<br/>tcp:0.0.0.0:8080 -> tcp:127.0.0.1:80"]
  container -. publishes .-> ports
"""
            self.assertEqual(proc.stdout, expected)

    def test_multi_target_aggregate_dot_graph_contains_both_runtimes(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            fake = FakeRuntimeEnvironment(tmpdir).install("docker", "crictl")
            proc = fake.run_witr(
                "--container", "nginx",
                "--container", "api",
                "--dot",
                extra_env=UTC_ENV,
            )
            self.assertEqual(proc.returncode, witr.EXIT_OK, proc.stderr)
            self.assertIn('digraph "witr_aggregate"', proc.stdout)
            self.assertIn('runtime_docker [shape=component, label="docker"]', proc.stdout)
            self.assertIn('runtime_cri [shape=component, label="cri"]', proc.stdout)
            self.assertIn("nginx:1.27-alpine", proc.stdout)
            self.assertIn("registry.example.local/team/api:1.4.2", proc.stdout)
            self.assertEqual(set(command_names(fake.calls())), {"docker", "crictl"})


if __name__ == "__main__":
    unittest.main()
