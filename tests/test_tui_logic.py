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


class FakeCurses:
    KEY_DOWN = 258
    KEY_UP = 259
    KEY_LEFT = 260
    KEY_RIGHT = 261
    KEY_NPAGE = 338
    KEY_PPAGE = 339
    KEY_BACKSPACE = 263
    A_BOLD = 0x10000

    class error(Exception):
        pass

    @staticmethod
    def color_pair(pair):
        return pair << 8


class FakeScreen:
    def __init__(self, height=24, width=120):
        self.height = height
        self.width = width
        self.calls = []

    def getmaxyx(self):
        return self.height, self.width

    def addnstr(self, y, x, text, width, attr=0):
        self.calls.append((y, x, str(text)[:width], width, attr))

    def rendered_text(self):
        return "\n".join(call[2] for call in self.calls)


class TUILogicTests(unittest.TestCase):
    def test_hotkeys_normalize_caps_and_russian_layout(self):
        cases = {
            "Q": "q",
            "Й": "q",
            "Ф": "a",
            "К": "r",
            "О": "j",
            "Л": "k",
            "Е": "t",
            "Т": "n",
            "С": "c",
            "\t": "\t",
            "\n": "\n",
            "\x1b": "\x1b",
        }
        for raw, expected in cases.items():
            self.assertEqual(witr.tui_hotkey(raw), expected)

    def test_list_key_handler_supports_tabs_help_navigation_and_toggles(self):
        state = witr.TUIState(data={
            "processes": [
                witr.Process(PID=100, Command="init"),
                witr.Process(PID=200, Command="nginx"),
            ],
            "ports": [
                witr.OpenPort(PID=200, Port=80, Protocol="TCP", Address="127.0.0.1", State="LISTEN"),
                witr.OpenPort(PID=201, Port=443, Protocol="TCP", Address="127.0.0.1", State="ESTABLISHED"),
            ],
        })
        screen = FakeScreen()

        self.assertFalse(witr.handle_tui_list_key(screen, FakeCurses, state, FakeCurses.KEY_DOWN))
        self.assertEqual(state.cursor, 1)
        self.assertFalse(witr.handle_tui_list_key(screen, FakeCurses, state, "Л"))
        self.assertEqual(state.cursor, 0)

        self.assertFalse(witr.handle_tui_list_key(screen, FakeCurses, state, "?"))
        self.assertTrue(state.help_overlay)
        witr.handle_tui_help_key(state, "Й")
        self.assertFalse(state.help_overlay)

        self.assertFalse(witr.handle_tui_list_key(screen, FakeCurses, state, "\t"))
        self.assertEqual(state.tab, 1)
        self.assertEqual(state.cursor, 0)
        self.assertFalse(state.show_all_ports)
        self.assertFalse(witr.handle_tui_list_key(screen, FakeCurses, state, "Ф"))
        self.assertTrue(state.show_all_ports)

        self.assertFalse(witr.handle_tui_list_key(screen, FakeCurses, state, "6"))
        self.assertEqual(state.tab, 5)
        self.assertTrue(witr.handle_tui_list_key(screen, FakeCurses, state, "Й"))

    def test_detail_and_help_key_handlers_support_caps_and_russian_layout(self):
        state = witr.TUIState(detail=True, detail_pid=1234)
        screen = FakeScreen(height=20, width=100)

        self.assertFalse(witr.handle_tui_detail_key(screen, FakeCurses, state, "\t"))
        self.assertEqual(state.detail_tab, 1)
        self.assertFalse(witr.handle_tui_detail_key(screen, FakeCurses, state, "4"))
        self.assertEqual(state.detail_tab, 3)
        self.assertFalse(witr.handle_tui_detail_key(screen, FakeCurses, state, FakeCurses.KEY_DOWN))
        self.assertEqual(state.detail_scroll, 1)
        self.assertFalse(witr.handle_tui_detail_key(screen, FakeCurses, state, "Л"))
        self.assertEqual(state.detail_scroll, 0)

        self.assertFalse(witr.handle_tui_detail_key(screen, FakeCurses, state, "?"))
        self.assertTrue(state.help_overlay)
        witr.handle_tui_help_key(state, "J")
        self.assertEqual(state.help_scroll, 1)
        witr.handle_tui_help_key(state, "Л")
        self.assertEqual(state.help_scroll, 0)
        witr.handle_tui_help_key(state, "Й")
        self.assertFalse(state.help_overlay)

        self.assertFalse(witr.handle_tui_detail_key(screen, FakeCurses, state, "Й"))
        self.assertFalse(state.detail)
        self.assertEqual(state.detail_pid, 0)

    def test_filters_and_sorting_for_all_main_tabs(self):
        state = witr.TUIState(data={
            "processes": [
                witr.Process(PID=2, User="root", Command="sshd", Cmdline="/usr/sbin/sshd", MemoryRSS=10),
                witr.Process(PID=1, User="www", Command="nginx", Cmdline="nginx: worker", MemoryRSS=20),
            ],
            "ports": [
                witr.OpenPort(PID=1, Port=443, Protocol="TCP", Address="0.0.0.0", State="LISTEN", NetNS="host"),
                witr.OpenPort(PID=2, Port=22, Protocol="TCP", Address="127.0.0.1", State="ESTABLISHED", NetNS="host"),
            ],
            "containers": [
                witr.ContainerMatch(ID="bbb", Name="db", Runtime="docker", Image="postgres", Status="Up"),
                witr.ContainerMatch(ID="aaa", Name="web", Runtime="incus", Image="nginx", Status="RUNNING"),
            ],
            "locks": [
                witr.LockedFile(PID=20, Process="cron", Type="FLOCK", Mode="WRITE", Path="/run/cron.pid"),
                witr.LockedFile(PID=10, Process="atop", Type="POSIX", Mode="READ", Path="/run/atop.pid"),
            ],
            "cgroups": [
                witr.CgroupRow(PID=2, Process="sshd", Runtime="systemd", Path="/system.slice/sshd.service", MemoryCurrent=10),
                witr.CgroupRow(PID=1, Process="nginx", Runtime="docker", Path="/kubepods/podabc", QoSClass="burstable", MemoryCurrent=20),
            ],
            "namespaces": [
                witr.NamespaceRow(PID=1, Process="nginx", IsolatedCount=3, Isolated="pid, net, mnt", PIDMap="1 -> 10", NetNS="isolated:111"),
                witr.NamespaceRow(PID=2, Process="sshd", IsolatedCount=0, Isolated="host", PIDMap="2", NetNS="host:222"),
            ],
        })

        state.tab = 0
        state.filter_text = "nginx"
        self.assertEqual([p.PID for p in witr.filtered_processes(state)], [1])
        state.filter_text = "!nginx"
        self.assertEqual([p.PID for p in witr.filtered_processes(state)], [2])
        state.data["processes"].append(witr.Process(PID=3, User="ops", Command="!worker", Cmdline="!worker", MemoryRSS=5))
        state.filter_text = "!!worker"
        self.assertEqual([p.PID for p in witr.filtered_processes(state)], [3])

        state.tab = 1
        state.filter_text = ""
        self.assertEqual([p.Port for p in witr.filtered_ports(state)], [443])
        state.show_all_ports = True
        self.assertEqual([p.Port for p in witr.filtered_ports(state)], [22, 443])

        state.tab = 2
        state.filter_text = "incus"
        self.assertEqual([c.Name for c in witr.filtered_containers(state)], ["web"])

        state.tab = 3
        state.filter_text = "write"
        self.assertEqual([l.Process for l in witr.filtered_locks(state)], ["cron"])

        state.tab = 4
        state.filter_text = "burstable"
        self.assertEqual([c.Process for c in witr.filtered_cgroups(state)], ["nginx"])

        state.tab = 5
        state.filter_text = "isolated"
        self.assertEqual([n.Process for n in witr.filtered_namespaces(state)], ["nginx"])

    def test_sort_hotkeys_cover_new_tabs_and_reset_position(self):
        state = witr.TUIState(cursor=9, offset=5)

        state.tab = 4
        witr.handle_tui_sort_key(state, "Щ")
        self.assertEqual(state.sort_cols[4], "io")
        self.assertTrue(state.sort_desc[4])
        self.assertEqual((state.cursor, state.offset), (0, 0))
        witr.handle_tui_sort_key(state, "Щ")
        self.assertFalse(state.sort_desc[4])

        state.tab = 5
        state.cursor = 3
        state.offset = 2
        witr.handle_tui_sort_key(state, "С")
        self.assertEqual(state.sort_cols[5], "count")
        self.assertTrue(state.sort_desc[5])
        self.assertEqual((state.cursor, state.offset), (0, 0))

    def test_open_detail_for_process_cgroup_namespace_and_container_without_host_pid(self):
        state = witr.TUIState(data={"processes": [witr.Process(PID=101, Command="python")]})
        witr.open_tui_detail(state)
        self.assertTrue(state.detail)
        self.assertEqual(state.detail_pid, 101)
        self.assertIsNone(state.detail_container)

        state = witr.TUIState(tab=4, data={"cgroups": [witr.CgroupRow(PID=202, Process="nginx")]})
        witr.open_tui_detail(state)
        self.assertTrue(state.detail)
        self.assertEqual(state.detail_pid, 202)

        state = witr.TUIState(tab=5, data={"namespaces": [witr.NamespaceRow(PID=303, Process="sshd")]})
        witr.open_tui_detail(state)
        self.assertTrue(state.detail)
        self.assertEqual(state.detail_pid, 303)

        match = witr.ContainerMatch(Runtime="incus", ID="abc123", Name="web", Status="RUNNING")
        state = witr.TUIState(tab=2, data={"containers": [match]})
        with PatchMany(
            PatchAttr(witr, "enrich_container", lambda item: None),
            PatchAttr(witr, "resolve_container_host_pid", lambda runtime, container_id: 0),
        ):
            witr.open_tui_detail(state)
        self.assertTrue(state.detail)
        self.assertEqual(state.detail_pid, 0)
        self.assertIs(state.detail_container, match)
        self.assertIn("Host PID    : not visible", witr.container_detail_tab_lines(match, 0))

    def test_detail_tab_line_builders_include_runtime_env_and_fds(self):
        result = witr.Result(
            Process=witr.Process(
                PID=42,
                Command="nginx",
                Cmdline="nginx -g daemon off;",
                Env=["WITR_TEST=1"],
                FDCount=2,
                FDLimit=1024,
                FileDescs=["0 -> /dev/null"],
                Sockets=[witr.Socket(Port=8080, Address="127.0.0.1", Protocol="TCP", State="LISTEN")],
            ),
            Ancestry=[witr.Process(PID=1, Command="systemd"), witr.Process(PID=42, Command="nginx")],
            Source=witr.Source(Type=witr.SOURCE_SYSTEMD, Name="nginx.service"),
            FileContext=witr.FileContext(OpenFiles=2, FileLimit=1024, LockedFiles=["/run/nginx.pid"]),
            SecurityContext=witr.SecurityContext(User="root", Uid=0, Seccomp="2", NoNewPrivs="1"),
            NamespaceContext=witr.NamespaceContext(
                Namespaces=[witr.NamespaceInfo(Name="net", Inode="111", HostInode="222", Isolated=True)],
                IsolatedCount=1,
            ),
            CgroupContext=witr.CgroupContext(Version="v2", Path="/system.slice/nginx.service", MemoryCurrent=1),
        )

        self.assertTrue(any(line.startswith("Target") for line in witr.detail_tab_lines(result, 0)))
        self.assertTrue(any(line.startswith("Security") for line in witr.detail_tab_lines(result, 1)))
        self.assertIn("  WITR_TEST=1", witr.detail_tab_lines(result, 2))
        self.assertTrue(any(line.startswith("Sockets") for line in witr.detail_tab_lines(result, 3)))

    def test_tui_render_smoke_for_new_tabs_and_help_overlay(self):
        state = witr.TUIState(tab=4, data={
            "cgroups": [witr.CgroupRow(PID=1, Process="nginx", Runtime="docker", Path="/docker/abc", Memory="1 MB")],
            "namespaces": [witr.NamespaceRow(PID=1, Process="nginx", IsolatedCount=1, Isolated="net", NetNS="isolated:111")],
        })
        screen = FakeScreen(height=24, width=170)
        witr.render_tui_list(screen, FakeCurses, state, 24, 170)
        text = screen.rendered_text()
        self.assertIn("5. Cgroups", text)
        self.assertIn("nginx", text)

        state.tab = 5
        screen = FakeScreen(height=24, width=170)
        witr.render_tui_list(screen, FakeCurses, state, 24, 170)
        text = screen.rendered_text()
        self.assertIn("6. Namespaces", text)
        self.assertIn("isolated:111", text)

        state.help_overlay = True
        screen = FakeScreen(height=24, width=100)
        witr.render_tui_help_overlay(screen, FakeCurses, state, 24, 100)
        text = screen.rendered_text()
        self.assertIn("witr.py TUI Help", text)
        self.assertIn("┌", text)

    def test_process_side_panel_highlights_selected_pid_in_ancestry_tree(self):
        selected = witr.Process(PID=737, Command="dockerd", Cmdline="/usr/bin/dockerd")
        result = witr.Result(
            Process=selected,
            Ancestry=[
                witr.Process(PID=1, Command="systemd"),
                selected,
            ],
            Children=[
                witr.Process(PID=1585, Command="docker-proxy"),
            ],
        )
        screen = FakeScreen(height=30, width=120)

        with PatchAttr(witr, "analyze_pid", lambda pid, verbose=False, tree=False: result):
            witr.render_process_side_panel(screen, FakeCurses, selected, 0, 0, 80, 20)

        selected_attr = FakeCurses.color_pair(11) | FakeCurses.A_BOLD
        selected_calls = [call for call in screen.calls if "dockerd (pid 737)" in call[2]]
        parent_calls = [call for call in screen.calls if "systemd (pid 1)" in call[2]]
        self.assertTrue(selected_calls)
        self.assertEqual(selected_calls[0][4], selected_attr)
        self.assertTrue(parent_calls)
        self.assertNotEqual(parent_calls[0][4], selected_attr)

    def test_process_side_panel_focus_navigates_tree_and_opens_tree_pid_detail(self):
        selected = witr.Process(PID=737, Command="dockerd", Cmdline="/usr/bin/dockerd")
        result = witr.Result(
            Process=selected,
            Ancestry=[
                witr.Process(PID=1, Command="systemd"),
                selected,
            ],
            Children=[
                witr.Process(PID=1585, Command="docker-proxy"),
                witr.Process(PID=1591, Command="docker-proxy"),
            ],
        )
        state = witr.TUIState(data={"processes": [selected]})
        screen = FakeScreen(height=28, width=150)

        with PatchAttr(witr, "analyze_pid", lambda pid, verbose=False, tree=False, target=None, policy=None: result):
            self.assertFalse(witr.handle_tui_list_key(screen, FakeCurses, state, FakeCurses.KEY_RIGHT))
            self.assertTrue(state.process_side_focus)
            self.assertEqual(state.process_tree_cursor, 1)

            self.assertFalse(witr.handle_tui_list_key(screen, FakeCurses, state, FakeCurses.KEY_DOWN))
            self.assertEqual(state.process_tree_cursor, 2)

            self.assertFalse(witr.handle_tui_list_key(screen, FakeCurses, state, FakeCurses.KEY_LEFT))
            self.assertFalse(state.process_side_focus)

            self.assertFalse(witr.handle_tui_list_key(screen, FakeCurses, state, FakeCurses.KEY_RIGHT))
            self.assertFalse(witr.handle_tui_list_key(screen, FakeCurses, state, FakeCurses.KEY_DOWN))
            self.assertFalse(witr.handle_tui_list_key(screen, FakeCurses, state, "\n"))

        self.assertTrue(state.detail)
        self.assertEqual(state.detail_pid, 1585)

    def test_side_panels_for_cgroups_namespaces_and_container_signals(self):
        proc = witr.Process(PID=202, Command="nginx", Cmdline="nginx -g daemon off;", User="www")
        cgroup_ctx = witr.CgroupContext(
            Version="v2",
            Path="/kubepods/podabc/container.scope",
            Runtime="docker",
            SystemdUnit="nginx.service",
            MemoryCurrent=1024 * 1024,
            MemoryMax=8 * 1024 * 1024,
            PidsCurrent=3,
            PidsMax=32,
        )
        namespace_ctx = witr.NamespaceContext(
            Namespaces=[
                witr.NamespaceInfo(Name="net", Inode="111", HostInode="222", Isolated=True),
                witr.NamespaceInfo(Name="mnt", Inode="333", HostInode="333", Isolated=False),
            ],
            NSpid=[202, 1],
            ObservedPID=202,
            NamespacePID=1,
            IsolatedCount=1,
        )

        state = witr.TUIState(tab=4, data={
            "cgroups": [witr.CgroupRow(PID=202, User="www", Process="nginx", Runtime="docker")],
        })
        with PatchMany(
            PatchAttr(witr, "read_process", lambda pid: proc),
            PatchAttr(witr, "read_cgroup_context", lambda pid: cgroup_ctx),
        ):
            screen = FakeScreen(height=28, width=180)
            witr.render_tui_list(screen, FakeCurses, state, 28, 180)
        text = screen.rendered_text()
        self.assertIn("Cgroup Detail", text)
        self.assertIn("nginx.service", text)
        self.assertIn("/kubepods/podabc/container.scope", text)

        state = witr.TUIState(tab=5, data={
            "namespaces": [witr.NamespaceRow(PID=202, User="www", Process="nginx", IsolatedCount=1, Isolated="net")],
        })
        with PatchMany(
            PatchAttr(witr, "read_process", lambda pid: proc),
            PatchAttr(witr, "read_namespace_context", lambda pid: namespace_ctx),
        ):
            screen = FakeScreen(height=28, width=180)
            witr.render_tui_list(screen, FakeCurses, state, 28, 180)
        text = screen.rendered_text()
        self.assertIn("Namespace Detail", text)
        self.assertIn("net", text)
        self.assertIn("isolated inode 111", text)

        container = witr.ContainerMatch(
            Runtime="docker",
            ID="abc123",
            Name="web",
            Status="Up",
            HostPID=202,
            Ports="0.0.0.0:8080->80/tcp",
            InternalPorts="80/TCP",
        )
        result = witr.Result(Process=proc, Ancestry=[proc], Warnings=["Runs as root"])
        risk = witr.RiskAssessment(Level="medium", Score=42, Reasons=["Runs as root"])
        state = witr.TUIState(tab=2, data={"containers": [container]})
        with PatchMany(
            PatchAttr(witr, "pid_belongs_to_container", lambda pid, container_id: True),
            PatchAttr(witr, "analyze_pid", lambda pid, verbose=False, tree=False, target=None, policy=None: result),
            PatchAttr(witr, "build_timeline_context", lambda result, container=None, policy=None: witr.TimelineContext()),
            PatchAttr(witr, "timeline_warnings", lambda timeline: []),
            PatchAttr(witr, "assess_risk", lambda result, policy=None: risk),
        ):
            screen = FakeScreen(height=28, width=180)
            witr.render_tui_list(screen, FakeCurses, state, 28, 180)
        text = screen.rendered_text()
        self.assertIn("Warnings / Risk", text)
        self.assertIn("0.0.0.0:8080->80/tcp", text)
        self.assertIn("80/TCP", text)
        self.assertIn("medium (42/100)", text)
        self.assertIn("Runs as root", text)

    def test_list_processes_uses_proc_start_time_when_ps_lstart_parse_fails(self):
        fields = ["S", "1"] + ["0"] * 17 + ["250"]
        proc_stat = "123 (nginx) " + " ".join(fields)

        def fake_read_text(path):
            if path == "/proc/stat":
                return "cpu  0 0 0 0\nbtime 1000\n"
            if path == "/proc/123/stat":
                return proc_stat
            return ""

        ps_output = "\n".join([
            "PID PPID USER STARTED %CPU RSS %MEM COMMAND",
            "123 1 www bad date tokens here now 0.0 1024 1.0 /usr/sbin/nginx",
        ])

        with PatchMany(
            PatchAttr(witr, "is_linux", lambda: True),
            PatchAttr(witr, "read_text", fake_read_text),
            PatchAttr(witr, "ticks_per_second", lambda: 100),
            PatchAttr(witr, "run_cmd", lambda *args, **kwargs: ps_output),
            PatchAttr(witr, "_BOOT_TIME", None),
        ):
            processes = witr.list_processes()

        self.assertEqual(len(processes), 1)
        self.assertIsNotNone(processes[0].StartedAt)
        self.assertAlmostEqual(processes[0].StartedAt.timestamp(), 1002.5, places=3)


if __name__ == "__main__":
    unittest.main()
