#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import json
import os
import subprocess
import sys


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURES = os.path.join(ROOT, "tests", "fixtures", "runtimes")
WITR = os.path.join(ROOT, "witr.py")


FAKE_RUNTIME_SCRIPT = r'''#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import json
import os
import sys


COMMAND = os.path.basename(sys.argv[0])
ARGV = sys.argv[1:]
FIXTURES = os.environ.get("WITR_FAKE_RUNTIME_FIXTURES", "")
LOG_PATH = os.environ.get("WITR_FAKE_RUNTIME_LOG", "")


def log_call():
    if not LOG_PATH:
        return
    record = {"cmd": COMMAND, "argv": ARGV}
    with open(LOG_PATH, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")


def fixture_path(name):
    return os.path.join(FIXTURES, name)


def read_fixture(name):
    with open(fixture_path(name), "r", encoding="utf-8") as fh:
        return fh.read()


def maybe_rewrite_podman_fixture(text):
    port = os.environ.get("WITR_FAKE_PODMAN_PORT", "")
    if COMMAND == "podman" and port:
        return text.replace("19443", port)
    return text


def emit(text):
    sys.stdout.write(text)
    if text and not text.endswith("\n"):
        sys.stdout.write("\n")
    return 0


def emit_fixture(name):
    return emit(maybe_rewrite_podman_fixture(read_fixture(name)))


def emit_json_fixture(name, updates=None):
    payload = json.loads(read_fixture(name))
    if updates:
        payload.update(updates)
    return emit(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")


def arg_after(flag):
    try:
        idx = ARGV.index(flag)
    except ValueError:
        return ""
    return ARGV[idx + 1] if idx + 1 < len(ARGV) else ""


def docker_like_fixture():
    if COMMAND == "podman":
        return "podman_ps_format.txt"
    return "docker_ps_format.txt"


def handle_docker_like():
    if ARGV and ARGV[0] == "ps":
        return emit_fixture(docker_like_fixture())
    if ARGV and ARGV[0] == "inspect":
        fmt = arg_after("-f") or arg_after("--format")
        if "State.Pid" in fmt:
            value = os.environ.get("WITR_FAKE_%s_PID" % COMMAND.upper(), "0")
            return emit(value)
        if "State.StartedAt" in fmt:
            return emit("2026-05-24T05:43:10.000000000Z")
        if ".Name" in fmt:
            if COMMAND == "podman":
                return emit("nt")
            return emit("/nginx|web|nginx")
        return emit("{}")
    return 2


def handle_crictl():
    if ARGV[:3] == ["ps", "-o", "json"]:
        return emit_fixture("crictl_ps.json")
    if ARGV and ARGV[0] == "inspect":
        return emit_fixture("crictl_inspect.json")
    return 2


def handle_incus():
    if ARGV and ARGV[0] == "list":
        return emit_fixture("incus_list.json")
    if ARGV and ARGV[0] == "info":
        if "--format=json" in ARGV:
            pid = os.environ.get("WITR_FAKE_INCUS_PID")
            updates = {"pid": int(pid)} if pid not in (None, "") else None
            return emit_json_fixture("incus_info.json", updates)
        return emit("Name: web\nStatus: Running\nType: container\nPID: %s\n" % os.environ.get("WITR_FAKE_INCUS_PID", "1525"))
    if len(ARGV) >= 3 and ARGV[:3] == ["config", "show", ARGV[2]]:
        return emit_fixture("incus_config_show.json")
    if len(ARGV) >= 3 and ARGV[:3] == ["snapshot", "list", ARGV[2]]:
        return emit_fixture("incus_snapshot_list.json")
    return 2


def handle_lxc():
    if ARGV and ARGV[0] == "list":
        return emit_fixture("lxd_list.json")
    if ARGV and ARGV[0] == "info":
        if "--format=json" in ARGV:
            pid = os.environ.get("WITR_FAKE_LXC_PID", "0")
            return emit_json_fixture("lxd_info.json", {"pid": int(pid)})
        text = read_fixture("lxd_info.txt")
        pid = os.environ.get("WITR_FAKE_LXC_PID")
        if pid:
            lines = []
            for line in text.splitlines():
                if line.lower().startswith("pid:"):
                    line = "PID: " + pid
                lines.append(line)
            text = "\n".join(lines) + "\n"
        return emit(text)
    if len(ARGV) >= 3 and ARGV[:3] == ["config", "show", ARGV[2]]:
        return emit_fixture("lxd_config_show.json")
    if len(ARGV) >= 3 and ARGV[:3] == ["snapshot", "list", ARGV[2]]:
        return emit_fixture("incus_snapshot_list.json")
    return 2


def handle_lxc_info():
    return emit_fixture("lxc_info.txt")


def main():
    log_call()
    if COMMAND in ("docker", "podman", "nerdctl"):
        return handle_docker_like()
    if COMMAND == "crictl":
        return handle_crictl()
    if COMMAND == "incus":
        return handle_incus()
    if COMMAND == "lxc":
        return handle_lxc()
    if COMMAND == "lxc-info":
        return handle_lxc_info()
    return 127


if __name__ == "__main__":
    sys.exit(main())
'''


class FakeRuntimeEnvironment:
    def __init__(self, tmpdir, fixtures_dir=FIXTURES):
        self.tmpdir = tmpdir
        self.fixtures_dir = fixtures_dir
        self.bin_dir = os.path.join(tmpdir, "fakebin")
        self.log_path = os.path.join(tmpdir, "runtime-calls.jsonl")
        os.makedirs(self.bin_dir, exist_ok=True)

    def install(self, *commands):
        for command in commands:
            self.install_command(command)
        return self

    def install_all(self):
        return self.install("docker", "podman", "nerdctl", "crictl", "incus", "lxc", "lxc-info")

    def install_command(self, command):
        path = os.path.join(self.bin_dir, command)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(FAKE_RUNTIME_SCRIPT)
        os.chmod(path, 0o755)
        return path

    def env(self, extra=None):
        env = dict(os.environ)
        env["PATH"] = self.bin_dir + os.pathsep + env.get("PATH", "")
        env["WITR_FAKE_RUNTIME_FIXTURES"] = self.fixtures_dir
        env["WITR_FAKE_RUNTIME_LOG"] = self.log_path
        env.setdefault("PYTHONDONTWRITEBYTECODE", "1")
        if extra:
            env.update(extra)
        return env

    def run(self, args, extra_env=None, cwd=ROOT):
        return subprocess.run(
            list(args),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            cwd=cwd,
            env=self.env(extra_env),
        )

    def run_witr(self, *args, **kwargs):
        extra_env = kwargs.pop("extra_env", None)
        return self.run([sys.executable, WITR] + list(args), extra_env=extra_env, cwd=ROOT)

    def calls(self):
        if not os.path.exists(self.log_path):
            return []
        out = []
        with open(self.log_path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    out.append(json.loads(line))
        return out
