#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import json
import os
import shutil
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import witr  # noqa: E402


WITR = os.path.join(ROOT, "witr.py")
OPTIONAL_HOST_ENABLED = os.environ.get("WITR_RUN_OPTIONAL_HOST_TESTS", "").lower() in (
    "1", "true", "yes", "on",
)


def run_witr(*args, timeout=30):
    env = dict(os.environ)
    env.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    return subprocess.run(
        [sys.executable, WITR] + list(args),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        cwd=ROOT,
        env=env,
        timeout=timeout,
    )


def json_success(testcase, proc):
    testcase.assertIn(proc.returncode, (witr.EXIT_OK, witr.EXIT_WARNINGS), proc.stderr)
    try:
        return json.loads(proc.stdout)
    except ValueError:
        testcase.fail("stdout is not JSON: %r\nstderr=%r" % (proc.stdout, proc.stderr))


def assert_valid_multi_match(testcase, proc, pids):
    testcase.assertEqual(proc.returncode, witr.EXIT_INVALID_INPUT, proc.stderr)
    testcase.assertIn("Multiple matching processes found", proc.stdout)
    testcase.assertTrue(
        any("pid %d" % pid in proc.stdout for pid in pids),
        "multi-match output did not mention expected pids %r: %r" % (pids, proc.stdout),
    )
    testcase.assertIn("witr.py --pid <pid>", proc.stdout)


def is_container_multi_match(proc):
    return (
        proc.returncode == witr.EXIT_INVALID_INPUT
        and "Multiple matching containers found" in proc.stdout
    )


def runtime_command_available(runtime):
    commands = {
        "docker": ("docker",),
        "podman": ("podman",),
        "cri": ("crictl",),
        "incus": ("incus",),
        "lxd": ("lxc",),
        "lxc": ("lxc-info", "lxc"),
    }
    return any(shutil.which(cmd) for cmd in commands.get(runtime, ()))


def container_cli_args(runtime, name):
    args = ["--container", name, "--runtime", runtime, "--json", "--exact"]
    if runtime in ("incus", "lxd"):
        remote = os.environ.get("WITR_TEST_INCUS_REMOTE", "")
        project = os.environ.get("WITR_TEST_INCUS_PROJECT", "")
        if remote:
            args.extend(["--incus-remote", remote])
        if project:
            args.extend(["--incus-project", project])
    return args


@unittest.skipUnless(OPTIONAL_HOST_ENABLED, "set WITR_RUN_OPTIONAL_HOST_TESTS=1 to run host-dependent tests")
class OptionalHostTests(unittest.TestCase):
    def test_current_pid_verbose_json_exposes_real_host_context(self):
        if not sys.platform.startswith("linux"):
            self.skipTest("requires Linux")
        proc = run_witr("--pid", str(os.getpid()), "--json", "--verbose")
        payload = json_success(self, proc)
        self.assertEqual(payload["Process"]["PID"], os.getpid())
        self.assertIn("SecurityContext", payload)
        self.assertIn("NamespaceContext", payload)
        self.assertIn("CgroupContext", payload)

    def test_real_systemd_properties_if_available(self):
        if not sys.platform.startswith("linux"):
            self.skipTest("requires Linux")
        if not os.path.isdir("/run/systemd/system") or not shutil.which("systemctl"):
            self.skipTest("systemd is not available on this host")
        props = witr.query_systemd_properties(["Id", "LoadState", "ActiveState"], "basic.target")
        if not props:
            self.skipTest("systemctl did not return properties for basic.target")
        self.assertTrue(props.get("Id") or props.get("LoadState") or props.get("ActiveState"))
        self.assertIsInstance(witr.systemd_status_summary("basic.target"), str)

    def test_real_runtime_list_smoke_for_available_runtimes(self):
        runtimes = ["docker", "podman", "cri", "incus", "lxd", "lxc"]
        available = [runtime for runtime in runtimes if runtime_command_available(runtime)]
        if not available:
            self.skipTest("no supported runtime CLI found")
        for runtime in available:
            with self.subTest(runtime=runtime):
                matches = witr.list_all_containers(runtime)
                self.assertIsInstance(matches, list)
                for match in matches:
                    self.assertTrue(
                        witr.runtime_matches_filter(match.Runtime, runtime),
                        "%s did not match filter %s" % (match.Runtime, runtime),
                    )

    def test_real_container_targets_from_environment(self):
        env_map = {
            "docker": "WITR_TEST_DOCKER_CONTAINER",
            "podman": "WITR_TEST_PODMAN_CONTAINER",
            "cri": "WITR_TEST_CRI_CONTAINER",
            "incus": "WITR_TEST_INCUS_CONTAINER",
            "lxd": "WITR_TEST_LXD_CONTAINER",
            "lxc": "WITR_TEST_LXC_CONTAINER",
        }
        selected = [(runtime, os.environ.get(env_name, "")) for runtime, env_name in env_map.items()]
        selected = [(runtime, name) for runtime, name in selected if name]
        if not selected:
            self.skipTest("set WITR_TEST_*_CONTAINER to run real container target checks")
        for runtime, name in selected:
            with self.subTest(runtime=runtime, name=name):
                if not runtime_command_available(runtime):
                    self.skipTest("runtime CLI for %s is not available" % runtime)
                proc = run_witr(*container_cli_args(runtime, name))
                if is_container_multi_match(proc):
                    self.assertIn("witr.py -c <container-name> --exact", proc.stdout)
                    return
                payload = json_success(self, proc)
                if "Runtime" in payload:
                    self.assertTrue(witr.runtime_matches_filter(payload["Runtime"], runtime))
                    self.assertTrue(payload.get("ContainerName") or payload.get("ContainerID"))
                else:
                    self.assertIn("Process", payload)
                    self.assertEqual(payload["Target"]["Type"], witr.TARGET_CONTAINER)

    def test_real_open_ports_scan_if_any(self):
        if not sys.platform.startswith("linux"):
            self.skipTest("requires Linux")
        try:
            ports = witr.list_open_ports()
        except Exception as exc:
            self.skipTest("open port scan failed on this host: %s" % exc)
        if not ports:
            self.skipTest("no open ports visible to this user")
        for item in ports[:20]:
            self.assertGreaterEqual(item.PID, 0)
            self.assertGreater(item.Port, 0)
            self.assertTrue(item.Protocol)
            self.assertTrue(item.State)
            if item.IsolatedNetNS:
                self.assertTrue(item.NetNSInode)

    def test_real_port_target_from_environment(self):
        raw_port = os.environ.get("WITR_TEST_HOST_PORT", "")
        if not raw_port:
            self.skipTest("set WITR_TEST_HOST_PORT to run real port target check")
        try:
            port = int(raw_port)
        except ValueError:
            self.fail("WITR_TEST_HOST_PORT must be an integer")
        self.assertGreater(port, 0)
        self.assertLessEqual(port, 65535)
        pids = witr.resolve_port(port)
        self.assertTrue(pids)
        proc = run_witr("--port", str(port), "--json")
        if len(pids) > 1:
            assert_valid_multi_match(self, proc, pids)
            return
        payload = json_success(self, proc)
        self.assertIn(payload["Process"]["PID"], pids)

    def test_real_isolated_namespace_pid_from_environment(self):
        raw_pid = os.environ.get("WITR_TEST_ISOLATED_PID", "")
        if not raw_pid:
            self.skipTest("set WITR_TEST_ISOLATED_PID to run real namespace isolation check")
        try:
            pid = int(raw_pid)
        except ValueError:
            self.fail("WITR_TEST_ISOLATED_PID must be an integer")
        ctx = witr.read_namespace_context(pid)
        self.assertIsNotNone(ctx)
        self.assertGreater(ctx.IsolatedCount, 0)
        self.assertTrue(any(item.Isolated for item in ctx.Namespaces))


if __name__ == "__main__":
    unittest.main()
