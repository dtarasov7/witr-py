#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import witr  # noqa: E402


class PatchAttr:
    def __init__(self, obj, name, value):
        self.obj = obj
        self.name = name
        self.value = value
        self.original = None

    def __enter__(self):
        self.original = getattr(self.obj, self.name)
        setattr(self.obj, self.name, self.value)
        return self

    def __exit__(self, exc_type, exc, tb):
        setattr(self.obj, self.name, self.original)


class PatchMany:
    def __init__(self, *patches):
        self.patches = patches

    def __enter__(self):
        for patch in self.patches:
            patch.__enter__()
        return self

    def __exit__(self, exc_type, exc, tb):
        for patch in reversed(self.patches):
            patch.__exit__(exc_type, exc, tb)


class SecurityContextTests(unittest.TestCase):
    def test_decode_capabilities_maps_known_bits(self):
        caps = witr.decode_capabilities("%x" % ((1 << 10) | (1 << 13) | (1 << 21)))
        self.assertIn("CAP_NET_BIND_SERVICE", caps)
        self.assertIn("CAP_NET_RAW", caps)
        self.assertIn("CAP_SYS_ADMIN", caps)

    def test_read_security_context_from_synthetic_proc_status(self):
        status = "\n".join([
            "Name:\tnginx",
            "Uid:\t0\t0\t0\t0",
            "Gid:\t0\t10\t20\t30",
            "CapEff:\t0000000000002400",
            "CapPrm:\t0000000000002400",
            "CapBnd:\t0000000000002400",
            "NoNewPrivs:\t0",
            "Seccomp:\t2",
            "Seccomp_filters:\t1",
        ])
        proc = witr.Process(
            PID=4242,
            User="root",
            WorkingDir="/srv/app",
            Exe="/srv/app/nginx",
            ExeDeleted=True,
        )

        def fake_read_text(path, default="", errors="replace"):
            if path == "/proc/4242/status":
                return status
            return default

        def fake_read_proc_attr(pid, name):
            if name == "current":
                return "system_u:system_r:container_t:s0"
            if name == "apparmor/current":
                return "docker-default"
            return ""

        def fake_path_writable(path, uid, gids):
            return path == "/srv/app/nginx"

        with PatchMany(
            PatchAttr(witr, "read_text", fake_read_text),
            PatchAttr(witr, "read_proc_attr", fake_read_proc_attr),
            PatchAttr(witr, "path_writable_by_ids", fake_path_writable),
        ):
            ctx = witr.read_security_context(4242, proc)

        self.assertIsNotNone(ctx)
        self.assertEqual(ctx.User, "root")
        self.assertEqual(ctx.Uid, 0)
        self.assertEqual(ctx.Gids, [0, 10, 20, 30])
        self.assertIn("CAP_NET_BIND_SERVICE", ctx.CapEff)
        self.assertIn("CAP_NET_RAW", ctx.CapEff)
        self.assertEqual(ctx.NoNewPrivs, "0")
        self.assertEqual(ctx.Seccomp, "2")
        self.assertEqual(ctx.SeccompFilters, "1")
        self.assertEqual(ctx.SELinuxLabel, "system_u:system_r:container_t:s0")
        self.assertEqual(ctx.AppArmorLabel, "docker-default")
        self.assertTrue(ctx.ExeDeleted)
        self.assertFalse(ctx.CwdWritable)
        self.assertTrue(ctx.ExeWritable)

    def test_security_requirement_helpers(self):
        result = witr.Result(
            Process=witr.Process(User="app"),
            SecurityContext=witr.SecurityContext(
                Uid=1000,
                NoNewPrivs="1",
                Seccomp="2",
                AppArmorLabel="docker-default",
                SELinuxLabel="system_u:system_r:container_t:s0",
            ),
        )
        self.assertFalse(witr.result_runs_as_root(result))
        self.assertTrue(witr.result_has_seccomp(result))
        self.assertTrue(witr.result_has_no_new_privs(result))
        self.assertTrue(witr.result_has_apparmor(result))
        self.assertTrue(witr.result_has_lsm_label(result))


if __name__ == "__main__":
    unittest.main()
