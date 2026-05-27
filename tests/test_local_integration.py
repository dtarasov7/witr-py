#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import json
import os
import select
import subprocess
import sys
import tempfile
import time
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
        timeout=15,
    )


def terminate_process(proc):
    try:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)
    finally:
        for stream in (proc.stdout, proc.stderr):
            if stream:
                stream.close()


class LocalIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not sys.platform.startswith("linux"):
            raise unittest.SkipTest("requires Linux /proc")
        if not os.path.isdir("/proc/self"):
            raise unittest.SkipTest("requires /proc")

    def start_child(self, code, args=None, env=None):
        child_env = dict(os.environ)
        child_env.setdefault("PYTHONDONTWRITEBYTECODE", "1")
        if env:
            child_env.update(env)
        proc = subprocess.Popen(
            [sys.executable, "-c", code] + list(args or []),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=child_env,
        )
        self.addCleanup(terminate_process, proc)
        return proc

    def read_ready_line(self, proc, timeout=5.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if proc.poll() is not None:
                stdout, stderr = proc.communicate()
                if "PermissionError" in stderr and "Operation not permitted" in stderr:
                    raise unittest.SkipTest("sandbox disallows required child operation")
                self.fail("child exited before ready line; stdout=%r stderr=%r" % (stdout, stderr))
            ready, _, _ = select.select([proc.stdout], [], [], 0.1)
            if ready:
                line = proc.stdout.readline()
                if line:
                    return line.strip()
        self.fail("child did not print ready line within %.1fs" % timeout)

    def assert_json_success(self, proc):
        self.assertIn(proc.returncode, (witr.EXIT_OK, witr.EXIT_WARNINGS), proc.stderr)
        self.assertEqual(proc.stderr, "")
        try:
            return json.loads(proc.stdout)
        except ValueError:
            self.fail("stdout is not JSON: %r" % proc.stdout)

    def test_current_pid_process_and_ancestry_are_read_from_proc(self):
        pid = os.getpid()
        proc = witr.read_process(pid)
        self.assertEqual(proc.PID, pid)
        self.assertGreater(proc.PPID, 0)
        self.assertTrue(proc.Command)
        self.assertIsInstance(proc.Env, list)

        ancestry = witr.resolve_ancestry(pid)
        self.assertGreaterEqual(len(ancestry), 1)
        self.assertEqual(ancestry[-1].PID, pid)

    def test_current_pid_namespace_and_cgroup_context_are_visible(self):
        pid = os.getpid()
        ns_ctx = witr.read_namespace_context(pid)
        self.assertIsNotNone(ns_ctx)
        self.assertEqual(ns_ctx.ObservedPID, pid)
        self.assertTrue({item.Name for item in ns_ctx.Namespaces}.intersection({"pid", "mnt", "net"}))

        entries = witr.read_cgroup_entries(pid)
        if not entries:
            self.skipTest("no cgroup entries visible for current process")
        cg_ctx = witr.read_cgroup_context(pid)
        self.assertIsNotNone(cg_ctx)
        self.assertIn(cg_ctx.Version, ("v1", "v2"))
        self.assertTrue(cg_ctx.Path)

    def test_cli_env_reads_child_environment(self):
        token = "WITR_LOCAL_ENV_%d" % os.getpid()
        value = "visible-from-proc"
        proc = self.start_child(
            "import os, sys, time\n"
            "print(os.getpid(), flush=True)\n"
            "time.sleep(30)\n",
            env={token: value},
        )
        pid = int(self.read_ready_line(proc))

        result = run_witr("--pid", str(pid), "--env", "--json")
        payload = self.assert_json_success(result)
        self.assertEqual(payload["PID"], pid)
        self.assertIn("%s=%s" % (token, value), payload["Env"])

    def test_resolve_name_exact_finds_child_cmdline_token(self):
        marker = "witr-local-exact-%d" % os.getpid()
        proc = self.start_child(
            "import os, sys, time\n"
            "print(os.getpid(), flush=True)\n"
            "time.sleep(30)\n",
            args=[marker],
        )
        pid = int(self.read_ready_line(proc))

        matches = witr.resolve_name(marker, exact=True)
        self.assertIn(pid, matches)

    def test_cli_file_lookup_finds_child_holding_temp_file(self):
        with tempfile.NamedTemporaryFile(prefix="witr-local-file-", delete=False) as fh:
            path = fh.name
            fh.write(b"held by child\n")
        self.addCleanup(lambda: os.path.exists(path) and os.unlink(path))

        proc = self.start_child(
            "import os, sys, time\n"
            "fh = open(sys.argv[1], 'rb')\n"
            "print(os.getpid(), flush=True)\n"
            "time.sleep(30)\n",
            args=[path],
        )
        pid = int(self.read_ready_line(proc))

        result = run_witr("--file", path, "--json")
        payload = self.assert_json_success(result)
        self.assertEqual(payload["Process"]["PID"], pid)

    def test_cli_port_lookup_finds_child_listener(self):
        proc = self.start_child(
            "import os, socket, time\n"
            "sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
            "sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
            "sock.bind(('127.0.0.1', 0))\n"
            "sock.listen(1)\n"
            "print('%d %d' % (os.getpid(), sock.getsockname()[1]), flush=True)\n"
            "time.sleep(30)\n",
        )
        ready = self.read_ready_line(proc)
        pid, port = [int(item) for item in ready.split()]

        result = run_witr("--port", str(port), "--json")
        payload = self.assert_json_success(result)
        self.assertEqual(payload["Process"]["PID"], pid)


if __name__ == "__main__":
    unittest.main()
