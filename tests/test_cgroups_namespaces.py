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


class CgroupNamespaceTests(unittest.TestCase):
    def test_parse_cgroup_pressure_and_io_table(self):
        pressure = witr.parse_cgroup_pressure(
            "some avg10=12.50 avg60=3.00 avg300=0.50 total=99\n"
            "full avg10=6.00 avg60=1.00 avg300=0.10 total=12\n"
        )
        self.assertEqual(pressure["some"], "avg10=12.50 avg60=3.00 avg300=0.50 total=99")
        self.assertEqual(witr.pressure_avg(pressure, "some", "avg10"), 12.5)
        self.assertEqual(witr.pressure_avg(pressure, "full", "avg10"), 6.0)

        io_table = witr.parse_cgroup_io_table("8:0 rbytes=10 wbytes=20 rios=1 wios=2\n")
        self.assertEqual(io_table["8:0"]["rbytes"], 10)
        self.assertEqual(io_table["8:0"]["wbytes"], 20)
        self.assertEqual(io_table["8:0"]["rios"], 1)

    def test_read_cgroup_context_v2_from_synthetic_files(self):
        entries = [witr.CgroupEntry(Hierarchy="0", Controllers=[], Path="/system.slice/docker-abcdef1234567890.scope")]
        values = {
            "cpu.max": "200000 100000",
            "cpu.weight": "100",
            "cpu.stat": "usage_usec 12345\n",
            "memory.current": "900",
            "memory.max": "1000",
            "memory.high": "950",
            "pids.current": "9",
            "pids.max": "10",
            "memory.events": "oom 3\noom_kill 2\n",
            "memory.pressure": "some avg10=11.00 avg60=1.00 avg300=0.10 total=1\n",
            "cpu.pressure": "some avg10=55.00 avg60=1.00 avg300=0.10 total=1\n",
            "io.pressure": "some avg10=12.00 avg60=1.00 avg300=0.10 total=1\nfull avg10=6.00 avg60=1.00 avg300=0.10 total=1\n",
            "io.max": "8:0 rbps=1048576 wbps=max\n",
            "io.stat": "8:0 rbytes=10 wbytes=20 rios=1 wios=2\n",
        }

        def fake_read_cgroup_value(_entries, _version, _controller, filename):
            return values.get(filename, "")

        with PatchMany(
            PatchAttr(witr, "read_cgroup_entries", lambda pid: entries),
            PatchAttr(witr, "cgroup_version", lambda _entries: "v2"),
            PatchAttr(witr, "all_cgroup_controllers", lambda _entries, _version: ["cpu", "io", "memory", "pids"]),
            PatchAttr(witr, "read_cgroup_value", fake_read_cgroup_value),
        ):
            ctx = witr.read_cgroup_context(4242)

        self.assertIsNotNone(ctx)
        self.assertEqual(ctx.Version, "v2")
        self.assertEqual(ctx.Runtime, "docker")
        self.assertEqual(ctx.ContainerID, "abcdef1234567890")
        self.assertEqual(ctx.SystemdUnit, "docker-abcdef1234567890.scope")
        self.assertEqual(ctx.CPUQuotaUS, 200000)
        self.assertEqual(ctx.CPUPeriodUS, 100000)
        self.assertEqual(ctx.CPUUsageUS, 12345)
        self.assertEqual(ctx.MemoryCurrent, 900)
        self.assertEqual(ctx.MemoryMax, 1000)
        self.assertEqual(ctx.PidsCurrent, 9)
        self.assertEqual(ctx.PidsMax, 10)
        self.assertEqual(ctx.MemoryEvents["oom_kill"], 2)
        self.assertEqual(ctx.IOMax["8:0"]["rbps"], 1048576)
        self.assertEqual(ctx.IOStat["8:0"]["wbytes"], 20)

    def test_context_warnings_for_cgroup_pressure_and_limits(self):
        proc = witr.Process(PID=4242, Command="nginx", User="root")
        cg = witr.CgroupContext(
            Runtime="docker",
            ContainerID="abcdef1234567890",
            MemoryCurrent=95,
            MemoryMax=100,
            PidsCurrent=9,
            PidsMax=10,
            MemoryEvents={"oom_kill": 2},
            MemoryPressure={"some": "avg10=11.00 avg60=1.00 avg300=0.10 total=1"},
            CPUPressure={"some": "avg10=55.00 avg60=1.00 avg300=0.10 total=1"},
            IOPressure={"some": "avg10=12.00 avg60=1.00 avg300=0.10 total=1", "full": "avg10=6.00 avg60=1.00 avg300=0.10 total=1"},
            IOMax={"8:0": {"rbps": 1048576}},
            IOStat={"8:0": {"rbytes": 10, "wbytes": 20}},
        )
        warnings = witr.context_warnings(proc, None, cg)
        self.assertTrue(any("container cgroup: docker abcdef123456" in item for item in warnings))
        self.assertIn("Cgroup memory usage is over 90% of its limit", warnings)
        self.assertIn("Cgroup PID usage is over 90% of its limit", warnings)
        self.assertIn("Cgroup reports 2 memory OOM kill event(s)", warnings)
        self.assertIn("Cgroup memory pressure avg10 is elevated", warnings)
        self.assertIn("Cgroup CPU pressure avg10 is elevated", warnings)
        self.assertTrue(any("Cgroup I/O pressure avg10 is elevated" in item for item in warnings))
        self.assertTrue(any("Cgroup has explicit I/O throttle limit" in item for item in warnings))

    def test_read_namespace_context_from_synthetic_proc(self):
        target_links = {
            "pid": "pid:[4026533001]",
            "pid_for_children": "pid:[4026533001]",
            "mnt": "mnt:[4026533002]",
            "net": "net:[4026533003]",
            "user": "user:[4026531837]",
            "ipc": "ipc:[4026531839]",
            "uts": "uts:[4026531838]",
            "cgroup": "cgroup:[4026531835]",
            "time": "time:[4026531834]",
            "time_for_children": "time:[4026531834]",
        }
        host_links = {
            "pid": "pid:[4026531836]",
            "pid_for_children": "pid:[4026531836]",
            "mnt": "mnt:[4026531840]",
            "net": "net:[4026531992]",
            "user": "user:[4026531837]",
            "ipc": "ipc:[4026531839]",
            "uts": "uts:[4026531838]",
            "cgroup": "cgroup:[4026531835]",
            "time": "time:[4026531834]",
            "time_for_children": "time:[4026531834]",
        }

        def fake_readlink(path):
            if path.startswith("/proc/4242/ns/"):
                return target_links[path.rsplit("/", 1)[1]]
            if path.startswith("/proc/1/ns/"):
                return host_links[path.rsplit("/", 1)[1]]
            raise OSError(path)

        def fake_read_text(path, default="", errors="replace"):
            if path == "/proc/4242/status":
                return "Name:\tnginx\nNSpid:\t4242\t1\n"
            return default

        with PatchMany(
            PatchAttr(os.path, "isdir", lambda path: path == "/proc/4242/ns"),
            PatchAttr(os, "readlink", fake_readlink),
            PatchAttr(witr, "read_text", fake_read_text),
        ):
            ctx = witr.read_namespace_context(4242)

        self.assertIsNotNone(ctx)
        self.assertEqual(ctx.NSpid, [4242, 1])
        self.assertEqual(ctx.NamespacePID, 1)
        isolated = {item.Name for item in ctx.Namespaces if item.Isolated}
        self.assertIn("pid", isolated)
        self.assertIn("mnt", isolated)
        self.assertIn("net", isolated)
        self.assertNotIn("user", isolated)
        self.assertEqual(ctx.IsolatedCount, 4)

    def test_internal_only_port_warning_for_isolated_netns(self):
        proc = witr.Process(
            PID=4242,
            Command="nginx",
            Sockets=[
                witr.Socket(
                    Port=8080,
                    Address="0.0.0.0",
                    Protocol="TCP",
                    State="LISTEN",
                    NetNS="ns:1234",
                    NetNSInode="1234",
                    IsolatedNetNS=True,
                )
            ],
        )
        ns_ctx = witr.NamespaceContext(
            Namespaces=[witr.NamespaceInfo(Name="net", Inode="1234", HostInode="5678", Isolated=True)],
            IsolatedCount=1,
        )
        with PatchAttr(witr, "host_listening_port_keys", lambda: set()):
            warnings = witr.context_warnings(proc, ns_ctx, None)
        self.assertIn("Process listens publicly inside an isolated network namespace", warnings)
        self.assertIn("Port(s) listen only inside an isolated network namespace: 8080/TCP", warnings)


if __name__ == "__main__":
    unittest.main()
