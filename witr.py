#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
witr.py - Python 3.8 implementation of the Go witr CLI.

EN: The implementation intentionally depends only on the Python standard
library. On Linux it uses /proc directly for the core features. Container
support uses runtime CLIs when they are already available on PATH.

RU: Реализация намеренно использует только стандартную библиотеку Python.
В Linux основные данные читаются напрямую из /proc. Поддержка контейнеров
использует CLI рантаймов, если они доступны в PATH.
"""

from __future__ import annotations, print_function

import argparse
import contextlib
import datetime as _dt
import fnmatch
import io
import ipaddress
import json
import locale
import os
import pwd
import re
import resource
import shutil
import signal
import stat as statmod
import subprocess
import sys
import time
from dataclasses import dataclass, field, fields, is_dataclass
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

__VERSION__ = "v1.0.0"
__AUTHOR__ = "Tarasov Dmitry"

EXIT_OK = 0
EXIT_WARNINGS = 1
EXIT_INTERNAL_ERROR = 1
EXIT_NOT_FOUND = 2
EXIT_PERMISSION = 3
EXIT_INVALID_INPUT = 4

MAX_DISPLAY_ITEMS = 10
CGROUP_IO_HIGH_USAGE_BYTES = 10 * 1024 * 1024 * 1024
CGROUP_CONTAINER_IO_HIGH_USAGE_BYTES = 1024 * 1024 * 1024

SOURCE_CONTAINER = "container"
SOURCE_SYSTEMD = "systemd"
SOURCE_LAUNCHD = "launchd"
SOURCE_BSDRC = "bsdrc"
SOURCE_SUPERVISOR = "supervisor"
SOURCE_CRON = "cron"
SOURCE_SSH = "ssh"
SOURCE_SHELL = "shell"
SOURCE_WINDOWS_SERVICE = "windows_service"
SOURCE_INIT = "init"
SOURCE_UNKNOWN = "unknown"

TARGET_NAME = "name"
TARGET_PID = "pid"
TARGET_PORT = "port"
TARGET_FILE = "file"
TARGET_CONTAINER = "container"

COLOR_RESET = "\033[0m"
COLOR_RED = "\033[31m"
COLOR_GREEN = "\033[32m"
COLOR_BLUE = "\033[34m"
COLOR_CYAN = "\033[36m"
COLOR_MAGENTA = "\033[35m"
COLOR_DIM = "\033[2m"
COLOR_DIM_YELLOW = "\033[2;33m"

TCP_STATE_MAP = {
    "01": "ESTABLISHED",
    "02": "SYN_SENT",
    "03": "SYN_RECV",
    "04": "FIN_WAIT1",
    "05": "FIN_WAIT2",
    "06": "TIME_WAIT",
    "07": "CLOSE",
    "08": "CLOSE_WAIT",
    "09": "LAST_ACK",
    "0A": "LISTEN",
    "0B": "CLOSING",
}

CAP_NAMES = {
    0: "CAP_CHOWN",
    1: "CAP_DAC_OVERRIDE",
    2: "CAP_DAC_READ_SEARCH",
    3: "CAP_FOWNER",
    4: "CAP_FSETID",
    5: "CAP_KILL",
    6: "CAP_SETGID",
    7: "CAP_SETUID",
    8: "CAP_SETPCAP",
    9: "CAP_LINUX_IMMUTABLE",
    10: "CAP_NET_BIND_SERVICE",
    11: "CAP_NET_BROADCAST",
    12: "CAP_NET_ADMIN",
    13: "CAP_NET_RAW",
    14: "CAP_IPC_LOCK",
    15: "CAP_IPC_OWNER",
    16: "CAP_SYS_MODULE",
    17: "CAP_SYS_RAWIO",
    18: "CAP_SYS_CHROOT",
    19: "CAP_SYS_PTRACE",
    20: "CAP_SYS_PACCT",
    21: "CAP_SYS_ADMIN",
    22: "CAP_SYS_BOOT",
    23: "CAP_SYS_NICE",
    24: "CAP_SYS_RESOURCE",
    25: "CAP_SYS_TIME",
    26: "CAP_SYS_TTY_CONFIG",
    27: "CAP_MKNOD",
    28: "CAP_LEASE",
    29: "CAP_AUDIT_WRITE",
    30: "CAP_AUDIT_CONTROL",
    31: "CAP_SETFCAP",
    32: "CAP_MAC_OVERRIDE",
    33: "CAP_MAC_ADMIN",
    34: "CAP_SYSLOG",
    35: "CAP_WAKE_ALARM",
    36: "CAP_BLOCK_SUSPEND",
    37: "CAP_AUDIT_READ",
    38: "CAP_PERFMON",
    39: "CAP_BPF",
    40: "CAP_CHECKPOINT_RESTORE",
}

DANGEROUS_CAPABILITIES = {
    "CAP_SYS_ADMIN",
    "CAP_SYS_PTRACE",
    "CAP_NET_RAW",
    "CAP_DAC_OVERRIDE",
    "CAP_DAC_READ_SEARCH",
    "CAP_FOWNER",
    "CAP_SYS_MODULE",
    "CAP_SYS_RAWIO",
}

SUSPICIOUS_DIRS = {"/", "/tmp", "/var/tmp"}

SHELLS = {
    "bash",
    "zsh",
    "sh",
    "fish",
    "csh",
    "tcsh",
    "ksh",
    "dash",
    "ash",
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "explorer.exe",
}

USER_TOOLS = {
    "python",
    "python3",
    "node",
    "ruby",
    "perl",
    "php",
    "go",
    "java",
    "cargo",
    "npm",
    "yarn",
    "make",
    "code",
    "cursor",
    "vim",
    "nvim",
    "emacs",
    "nano",
    "gnome-terminal-",
    "kitty",
    "alacritty",
    "wezterm",
    "konsole",
}

KNOWN_SUPERVISORS = {
    "pm2": "pm2",
    "supervisord": "supervisord",
    "supervisor": "supervisord",
    "gunicorn": "gunicorn",
    "uwsgi": "uwsgi",
    "s6-supervise": "s6",
    "s6": "s6",
    "s6-svscan": "s6",
    "runsv": "runit",
    "runit": "runit",
    "runit-init": "runit",
    "openrc": "openrc",
    "openrc-init": "openrc",
    "monit": "monit",
    "circusd": "circus",
    "circus": "circus",
    "systemd": "systemd service",
    "systemctl": "systemd service",
    "daemontools": "daemontools",
    "initctl": "upstart",
    "tini": "tini",
    "docker-init": "docker-init",
    "podman-init": "podman-init",
    "smf": "smf",
    "launchd": "launchd",
    "god": "god",
    "forever": "forever",
    "nssm": "nssm",
}


@dataclass
class Target:
    """Store a lookup target selected by CLI or TUI input.
    EN: Type selects the resolver; Value keeps the raw user value.
    RU: Type выбирает resolver; Value хранит исходное значение пользователя.
    """

    Type: str = ""
    Value: str = ""


@dataclass
class Socket:
    """Represent one socket entry from procfs network tables.
    EN: NetNS fields keep namespace provenance for host and container ports.
    RU: Поля NetNS сохраняют происхождение namespace для host/container портов.
    """

    Inode: str = ""
    Port: int = 0
    Address: str = ""
    State: str = ""
    Protocol: str = ""
    NetNS: str = ""
    NetNSInode: str = ""
    IsolatedNetNS: bool = False


@dataclass
class SocketInfo:
    """Describe a resolved socket state for human output.
    EN: Explanation and Workaround are optional user-facing hints.
    RU: Explanation и Workaround содержат необязательные подсказки для вывода.
    """

    Port: int = 0
    State: str = ""
    LocalAddr: str = ""
    RemoteAddr: str = ""
    Explanation: str = ""
    Workaround: str = ""


@dataclass
class MemoryInfo:
    """Hold memory counters collected for a process.
    EN: Byte fields mirror procfs values; MB fields are presentation helpers.
    RU: Поля в байтах повторяют procfs; MB поля нужны для отображения.
    """

    VMS: int = 0
    RSS: int = 0
    VMSMB: float = 0.0
    RSSMB: float = 0.0
    Shared: int = 0
    Text: int = 0
    Lib: int = 0
    Data: int = 0
    Dirty: int = 0


@dataclass
class IOStats:
    """Hold process I/O counters.
    EN: Values are best-effort and may stay zero when procfs denies access.
    RU: Значения читаются best-effort и могут быть нулевыми без доступа к procfs.
    """

    ReadBytes: int = 0
    WriteBytes: int = 0
    ReadOps: int = 0
    WriteOps: int = 0


@dataclass
class ResourceContext:
    """Store platform resource signals used in verbose output.
    EN: Some fields are meaningful only on platforms that expose them.
    RU: Часть полей имеет смысл только на платформах, где они доступны.
    """

    EnergyImpact: str = ""
    PreventsSleep: bool = False
    ThermalState: str = ""
    AppNapped: bool = False
    CPUUsage: float = 0.0
    MemoryUsage: int = 0


@dataclass
class FileContext:
    """Summarize open-file state for a process.
    EN: LockedFiles and WatchedDirs are sampled from procfs and advisory locks.
    RU: LockedFiles и WatchedDirs собираются из procfs и advisory locks.
    """

    OpenFiles: int = 0
    FileLimit: int = 0
    LockedFiles: List[str] = field(default_factory=list)
    WatchedDirs: List[str] = field(default_factory=list)


@dataclass
class SecurityContext:
    """Capture Linux identity, capability, seccomp, and LSM state.
    EN: Empty strings mean the kernel or permissions did not expose a value.
    RU: Пустые строки означают, что ядро или права не дали значение.
    """

    User: str = ""
    Uid: int = -1
    Gids: List[int] = field(default_factory=list)
    CapEff: List[str] = field(default_factory=list)
    CapPrm: List[str] = field(default_factory=list)
    CapBnd: List[str] = field(default_factory=list)
    CapEffRaw: str = ""
    CapPrmRaw: str = ""
    CapBndRaw: str = ""
    NoNewPrivs: str = ""
    Seccomp: str = ""
    SeccompFilters: str = ""
    SELinuxLabel: str = ""
    AppArmorLabel: str = ""
    ExeDeleted: bool = False
    CwdWritable: bool = False
    ExeWritable: bool = False
    CwdPath: str = ""
    ExePath: str = ""


@dataclass
class RiskReason:
    """Store one scored risk reason.
    EN: Suppressed marks policy-muted warnings that still remain auditable.
    RU: Suppressed помечает предупреждения, скрытые policy, но оставленные для аудита.
    """

    Category: str = ""
    Score: int = 0
    Reason: str = ""
    Suppressed: bool = False
    SuppressedBy: str = ""


@dataclass
class RiskRequirement:
    """Define one policy requirement applied to matching targets.
    EN: Target lists narrow the requirement; booleans describe required controls.
    RU: Списки targets сужают правило; флаги описывают требуемые контроли.
    """

    Name: str = ""
    Services: List[str] = field(default_factory=list)
    Processes: List[str] = field(default_factory=list)
    Containers: List[str] = field(default_factory=list)
    RequireSeccomp: bool = False
    RequireNoNewPrivs: bool = False
    RequireNonRoot: bool = False
    RequireMemoryLimit: bool = False
    RequireIOLimit: bool = False
    RequirePIDLimit: bool = False
    RequireAppArmor: bool = False
    RequireLSM: bool = False
    Score: int = 25


@dataclass
class RiskPolicy:
    """Configure risk thresholds, allowlists, denylists, and requirements.
    EN: Values are loaded from JSON or built from defaults.
    RU: Значения загружаются из JSON или берутся из default policy.
    """

    Name: str = "default"
    MediumScore: int = 25
    HighScore: int = 60
    MemoryUsageRatio: float = 0.90
    PidsUsageRatio: float = 0.90
    MemoryPressureSomeAvg10: float = 10.0
    CPUPressureSomeAvg10: float = 50.0
    IOPressureSomeAvg10: float = 10.0
    IOPressureFullAvg10: float = 5.0
    RecentRestartSeconds: int = 10 * 60
    MultipleRestarts: int = 2
    FrequentRestarts: int = 5
    HighIOUsageBytes: int = CGROUP_IO_HIGH_USAGE_BYTES
    HighContainerIOUsageBytes: int = CGROUP_CONTAINER_IO_HIGH_USAGE_BYTES
    AllowlistedSuppressCategories: List[str] = field(default_factory=lambda: [
        "identity", "baseline", "filesystem", "cgroup-limit"
    ])
    AllowedServices: List[str] = field(default_factory=list)
    AllowedProcesses: List[str] = field(default_factory=list)
    AllowedContainers: List[str] = field(default_factory=list)
    AllowedWarnings: List[str] = field(default_factory=list)
    DeniedServices: List[str] = field(default_factory=list)
    DeniedProcesses: List[str] = field(default_factory=list)
    DeniedContainers: List[str] = field(default_factory=list)
    DeniedWarnings: List[str] = field(default_factory=list)
    DenylistScore: int = 40
    RequirementScore: int = 25
    Requirements: List[RiskRequirement] = field(default_factory=list)


@dataclass
class RiskAssessment:
    """Hold the final risk level and policy evaluation details.
    EN: Breakdown preserves scored reasons before and after suppression.
    RU: Breakdown сохраняет scored reasons до и после suppression.
    """

    Level: str = "low"
    Score: int = 0
    BaseScore: int = 0
    Reasons: List[str] = field(default_factory=list)
    SuppressedReasons: List[str] = field(default_factory=list)
    Breakdown: List[RiskReason] = field(default_factory=list)
    PolicyName: str = ""
    MediumThreshold: int = 25
    HighThreshold: int = 60
    PolicyThresholds: Dict[str, str] = field(default_factory=dict)
    PolicyAllowed: bool = False
    PolicyMatches: List[str] = field(default_factory=list)
    PolicyDenied: bool = False
    PolicyDenyMatches: List[str] = field(default_factory=list)
    PolicyRequirementMatches: List[str] = field(default_factory=list)


@dataclass
class TimelineEvent:
    """Represent one timestamped process or service event.
    EN: Timestamp may be absent when the source cannot provide reliable time.
    RU: Timestamp может отсутствовать, если источник не дает надежное время.
    """

    Label: str = ""
    PID: int = 0
    Command: str = ""
    Timestamp: Optional[_dt.datetime] = None
    Detail: str = ""


@dataclass
class TimelineContext:
    """Collect lifecycle timestamps for process, service, and container views.
    EN: Warnings explain inconsistencies such as parent started after child.
    RU: Warnings объясняют несостыковки, например parent позже child.
    """

    ProcessStartedAt: Optional[_dt.datetime] = None
    ParentStarts: List[TimelineEvent] = field(default_factory=list)
    SystemdUnit: str = ""
    SystemdActivatedAt: Optional[_dt.datetime] = None
    SystemdExecStartedAt: Optional[_dt.datetime] = None
    SystemdRestartCount: int = 0
    ContainerName: str = ""
    ContainerCreatedAt: Optional[_dt.datetime] = None
    ContainerStartedAt: Optional[_dt.datetime] = None
    Warnings: List[str] = field(default_factory=list)


@dataclass
class NamespaceInfo:
    """Describe one Linux namespace link and whether it differs from host.
    EN: Inode and HostInode are compared to compute Isolated.
    RU: Inode и HostInode сравниваются для вычисления Isolated.
    """

    Name: str = ""
    Inode: str = ""
    HostInode: str = ""
    Isolated: bool = False
    Link: str = ""


@dataclass
class NamespaceContext:
    """Summarize namespace isolation for a process.
    EN: NSpid keeps host-to-namespace PID mapping when the kernel exposes it.
    RU: NSpid хранит mapping host-to-namespace PID, если ядро его показывает.
    """

    Namespaces: List[NamespaceInfo] = field(default_factory=list)
    NSpid: List[int] = field(default_factory=list)
    ObservedPID: int = 0
    NamespacePID: int = 0
    IsolatedCount: int = 0


@dataclass
class CgroupEntry:
    """Store one raw /proc/<pid>/cgroup entry.
    EN: Controllers are empty for cgroup v2 unified hierarchy.
    RU: Controllers пустой для unified hierarchy в cgroup v2.
    """

    Hierarchy: str = ""
    Controllers: List[str] = field(default_factory=list)
    Path: str = ""


@dataclass
class CgroupContext:
    """Hold parsed cgroup identity, limits, pressure, and I/O metrics.
    EN: Runtime fields are inferred from cgroup paths and may be empty.
    RU: Runtime поля выводятся из cgroup paths и могут быть пустыми.
    """

    Version: str = ""
    Path: str = ""
    Controllers: List[str] = field(default_factory=list)
    Entries: List[CgroupEntry] = field(default_factory=list)
    Runtime: str = ""
    ContainerID: str = ""
    PodUID: str = ""
    QoSClass: str = ""
    KubernetesContainerID: str = ""
    SystemdUnit: str = ""
    Slice: str = ""
    Scope: str = ""
    CPUQuotaUS: int = 0
    CPUPeriodUS: int = 0
    CPUWeight: int = 0
    CPUUsageUS: int = 0
    MemoryCurrent: int = 0
    MemoryMax: int = 0
    MemoryHigh: int = 0
    PidsCurrent: int = 0
    PidsMax: int = 0
    MemoryEvents: Dict[str, int] = field(default_factory=dict)
    MemoryPressure: Dict[str, str] = field(default_factory=dict)
    CPUPressure: Dict[str, str] = field(default_factory=dict)
    IOPressure: Dict[str, str] = field(default_factory=dict)
    IOMax: Dict[str, Dict[str, int]] = field(default_factory=dict)
    IOStat: Dict[str, Dict[str, int]] = field(default_factory=dict)


@dataclass
class Process:
    """Store the process snapshot used by CLI, graph, and TUI output.
    EN: Values are best-effort because /proc entries can disappear while read.
    RU: Значения best-effort, так как /proc entries могут исчезнуть при чтении.
    """

    PID: int = 0
    PPID: int = 0
    Command: str = ""
    Cmdline: str = ""
    Exe: str = ""
    StartedAt: Optional[_dt.datetime] = None
    User: str = ""
    CPUPercent: float = 0.0
    MemoryRSS: int = 0
    MemoryPercent: float = 0.0
    WorkingDir: str = ""
    GitRepo: str = ""
    GitBranch: str = ""
    Container: str = ""
    Service: str = ""
    Sockets: List[Socket] = field(default_factory=list)
    Health: str = ""
    Forked: str = ""
    Env: List[str] = field(default_factory=list)
    ExeDeleted: bool = False
    Capabilities: List[str] = field(default_factory=list)
    Memory: MemoryInfo = field(default_factory=MemoryInfo)
    IO: IOStats = field(default_factory=IOStats)
    FileDescs: List[str] = field(default_factory=list)
    FDCount: int = 0
    FDLimit: int = 0
    Children: List[int] = field(default_factory=list)
    ThreadCount: int = 0


@dataclass
class Source:
    """Describe the inferred launch source for a process.
    EN: Type is normalized; Details carries source-specific key/value facts.
    RU: Type нормализован; Details хранит source-specific факты key/value.
    """

    Type: str = SOURCE_UNKNOWN
    Name: str = ""
    Description: str = ""
    UnitFile: str = ""
    Details: Dict[str, str] = field(default_factory=dict)


@dataclass
class Result:
    """Bundle all analysis data for a resolved target.
    EN: Optional contexts are filled only when supported and requested.
    RU: Optional contexts заполняются только если поддержаны и запрошены.
    """

    Target: Target = field(default_factory=Target)
    ResolvedTarget: str = ""
    Process: Process = field(default_factory=Process)
    RestartCount: int = 0
    Ancestry: List[Process] = field(default_factory=list)
    Children: List[Process] = field(default_factory=list)
    Source: Source = field(default_factory=Source)
    Warnings: List[str] = field(default_factory=list)
    SocketInfo: Optional[SocketInfo] = None
    ResourceContext: Optional[ResourceContext] = None
    FileContext: Optional[FileContext] = None
    SecurityContext: Optional[SecurityContext] = None
    Risk: Optional[RiskAssessment] = None
    TimelineContext: Optional[TimelineContext] = None
    NamespaceContext: Optional[NamespaceContext] = None
    CgroupContext: Optional[CgroupContext] = None


@dataclass
class OpenPort:
    """Represent one listening or connected socket shown in the Ports tab.
    EN: IsolatedNetNS marks ports that belong to a non-host network namespace.
    RU: IsolatedNetNS помечает порты из network namespace, отличного от host.
    """

    PID: int = 0
    Port: int = 0
    Address: str = ""
    Protocol: str = ""
    State: str = ""
    Inode: str = ""
    NetNS: str = ""
    NetNSInode: str = ""
    IsolatedNetNS: bool = False


@dataclass
class LockedFile:
    """Represent a locked or interesting open file.
    EN: Type distinguishes kernel locks from sampled file descriptors.
    RU: Type отличает kernel locks от найденных file descriptors.
    """

    PID: int = 0
    Process: str = ""
    Path: str = ""
    Type: str = ""
    Mode: str = ""


@dataclass
class CgroupRow:
    """Flatten cgroup context for the TUI Cgroups table.
    EN: String fields are display-ready; numeric fields support sorting.
    RU: Строковые поля готовы к выводу; числовые поля нужны для сортировки.
    """

    PID: int = 0
    User: str = ""
    Process: str = ""
    Version: str = ""
    Runtime: str = ""
    Unit: str = ""
    Slice: str = ""
    Scope: str = ""
    Path: str = ""
    Memory: str = ""
    MemoryCurrent: int = 0
    Pids: str = ""
    PidsCurrent: int = 0
    Pressure: str = ""
    IO: str = ""
    IOBytes: int = 0
    PodUID: str = ""
    QoSClass: str = ""


@dataclass
class NamespaceRow:
    """Flatten namespace context for the TUI Namespaces table.
    EN: PIDMap and namespace columns are compact display summaries.
    RU: PIDMap и namespace колонки являются краткими summaries для TUI.
    """

    PID: int = 0
    User: str = ""
    Process: str = ""
    IsolatedCount: int = 0
    Isolated: str = ""
    PIDMap: str = ""
    NetNS: str = ""
    MntNS: str = ""
    UserNS: str = ""


@dataclass
class ContainerMatch:
    """Store container identity and enriched runtime metadata.
    EN: Fields are shared across Docker, Podman, CRI, LXC, LXD, and Incus.
    RU: Поля общие для Docker, Podman, CRI, LXC, LXD и Incus.
    """

    Runtime: str = ""
    ID: str = ""
    Name: str = ""
    Type: str = ""
    Image: str = ""
    Command: str = ""
    State: str = ""
    Status: str = ""
    Health: str = ""
    HostPID: int = 0
    CreatedAt: Optional[_dt.datetime] = None
    StartedAt: Optional[_dt.datetime] = None
    Networks: str = ""
    Mounts: str = ""
    Ports: str = ""
    Profiles: str = ""
    Snapshots: str = ""
    StoragePool: str = ""
    ImageFingerprint: str = ""
    InternalPorts: str = ""
    Remote: str = ""
    Project: str = ""
    ConfigSummary: str = ""
    ComposeProject: str = ""
    ComposeService: str = ""
    ComposeConfigFile: str = ""
    ComposeWorkingDir: str = ""


@dataclass
class ContainerQueryOptions:
    """Keep global container-query filters.
    EN: Incus/LXD remote and project options are applied by runtime helpers.
    RU: Incus/LXD remote и project применяются runtime helpers.
    """

    Runtime: str = ""
    IncusRemote: str = ""
    IncusProject: str = ""


CONTAINER_QUERY_OPTIONS = ContainerQueryOptions()


class WitrError(Exception):
    """Base error for expected witr failures.
    EN: Raised for invalid input, unavailable data, or resolver failures.
    RU: Используется для invalid input, недоступных данных и ошибок resolver.
    """

    pass


class PermissionWitrError(WitrError):
    """Signal that target data exists but permissions block access.
    EN: Callers map this to the permission-specific exit code.
    RU: Вызывающий код преобразует это в permission-specific exit code.
    """

    pass


def normalize_runtime_filter(value: str) -> str:
    """Normalize runtime aliases used by container queries.
    EN: value is a user/runtime label; returns the canonical runtime name.
    RU: value - label от пользователя/runtime; возвращает canonical runtime name.
    """

    runtime = (value or "").strip().lower()
    aliases = {
        "crictl": "cri",
        "k8s": "cri",
        "kubernetes": "cri",
        "containerd-cri": "cri",
        "lxd": "lxd",
        "incus": "incus",
        "lxc": "lxc",
        "docker": "docker",
        "podman": "podman",
    }
    return aliases.get(runtime, runtime)


def runtime_matches_filter(runtime: str, runtime_filter: str) -> bool:
    """Check whether a runtime satisfies the active filter.
    EN: runtime_filter may be empty or an alias such as k8s/crictl.
    RU: runtime_filter может быть пустым или alias вроде k8s/crictl.
    """

    wanted = normalize_runtime_filter(runtime_filter)
    if not wanted:
        return True
    current = normalize_runtime_filter(runtime)
    if wanted == "cri":
        return current in ("cri", "k8s")
    return current == wanted


def configure_container_query(runtime: str = "", incus_remote: str = "",
                              incus_project: str = "") -> None:
    """Store container-query options for later runtime helpers.
    EN: Parameters are raw CLI values; no value is returned.
    RU: Параметры приходят из CLI; функция ничего не возвращает.
    """

    CONTAINER_QUERY_OPTIONS.Runtime = normalize_runtime_filter(runtime)
    CONTAINER_QUERY_OPTIONS.IncusRemote = (incus_remote or "").strip()
    CONTAINER_QUERY_OPTIONS.IncusProject = (incus_project or "").strip()


def is_linux() -> bool:
    """EN: Check whether linux.
    RU: Проверяет, выполняется ли linux.
    """

    return sys.platform.startswith("linux")


def now_local() -> _dt.datetime:
    """EN: Helper for now local.
    RU: Вспомогательная функция для now local.
    """

    return _dt.datetime.now(_dt.datetime.now().astimezone().tzinfo)


def read_text(path: str, default: str = "", errors: str = "replace") -> str:
    """Read a UTF-8 text file with a fallback value.
    EN: path is read as bytes; default is returned on OS or decode errors.
    RU: path читается как bytes; default возвращается при OS/decode errors.
    """

    try:
        with open(path, "rb") as f:
            return f.read().decode("utf-8", errors)
    except (OSError, UnicodeError):
        return default


def read_bytes(path: str) -> Optional[bytes]:
    """Read a file as bytes.
    EN: path is the file to read; returns None when the OS denies or misses it.
    RU: path - файл для чтения; возвращает None при отказе ОС или отсутствии.
    """

    try:
        with open(path, "rb") as f:
            return f.read()
    except OSError:
        return None


def run_cmd(args: Sequence[str], timeout: float = 3.0, env: Optional[Dict[str, str]] = None,
            rootless: bool = False) -> Optional[str]:
    """Run an external command and return UTF-8 stdout.
    EN: args is the argv list; timeout bounds execution; env overrides the environment.
    RU: args - argv; timeout ограничивает выполнение; env переопределяет environment.
    Returns/Возвращает: stdout text, or None on missing binary, timeout, non-zero exit, or OS error.
    """

    if not args or shutil.which(args[0]) is None:
        return None
    preexec_fn = None
    cmd_env = env
    if rootless and hasattr(os, "geteuid") and os.geteuid() == 0:
        sudo_uid = os.environ.get("SUDO_UID")
        sudo_gid = os.environ.get("SUDO_GID")
        sudo_user = os.environ.get("SUDO_USER")
        if sudo_uid and sudo_gid and sudo_user and sudo_uid != "0":
            try:
                uid = int(sudo_uid)
                gid = int(sudo_gid)
                home = pwd.getpwnam(sudo_user).pw_dir

                def drop_privileges() -> None:
                    """EN: Drop root privileges before running a user runtime CLI.
                    RU: Сбрасывает root-права перед запуском пользовательского runtime CLI.
                    """

                    os.setgid(gid)
                    os.setuid(uid)

                preexec_fn = drop_privileges
                cmd_env = dict(os.environ)
                cmd_env.update({
                    "HOME": home,
                    "USER": sudo_user,
                    "LOGNAME": sudo_user,
                    "XDG_RUNTIME_DIR": "/run/user/%s" % sudo_uid,
                })
            except (KeyError, ValueError, OSError):
                preexec_fn = None
                cmd_env = env
    try:
        proc = subprocess.run(
            list(args),
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            env=cmd_env,
            preexec_fn=preexec_fn,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout.decode("utf-8", "replace")


def sanitize_terminal(value: Any) -> str:
    """Make arbitrary text safe for terminal display.
    EN: value is converted to str; control bytes become visible escape text.
    RU: value преобразуется в str; control bytes становятся видимым escape text.
    """

    s = "" if value is None else str(value)
    out = []
    for ch in s:
        code = ord(ch)
        if ch in ("\n", "\t"):
            out.append(ch)
        elif code < 32 or code == 127:
            out.append("\\x%02x" % code)
        else:
            out.append(ch)
    return "".join(out)


def c(text: str, color: str, enabled: bool) -> str:
    """EN: Apply ANSI color when color output is enabled.
    RU: Добавляет ANSI-цвет, если цветной вывод включен.
    """

    if not enabled:
        return text
    return color + text + COLOR_RESET


def split_cmdline(cmdline: str) -> List[str]:
    """Split a command line using lightweight shell-like quoting.
    EN: cmdline is not executed; returns parsed tokens for display heuristics.
    RU: cmdline не выполняется; возвращает tokens для display heuristics.
    """

    args = []
    cur = []
    quote = None
    escaped = False
    for ch in cmdline:
        if escaped:
            cur.append(ch)
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch in ("'", '"'):
            if quote is None:
                quote = ch
            elif quote == ch:
                quote = None
            else:
                cur.append(ch)
        elif ch.isspace() and quote is None:
            if cur:
                args.append("".join(cur))
                cur = []
        else:
            cur.append(ch)
    if cur:
        args.append("".join(cur))
    return args


def extract_executable_name(cmdline: str) -> str:
    """EN: Extract executable name.
    RU: Извлекает executable name.
    """

    for arg in split_cmdline(cmdline):
        if not arg:
            continue
        if "=" in arg and "/" not in arg:
            continue
        clean = arg.strip("\"'")
        if not clean:
            continue
        base = os.path.basename(clean)
        if base not in ("", ".", "/"):
            return base
    return ""


def derive_display_command(comm: str, cmdline: str) -> str:
    """Choose a compact process name for tables.
    EN: comm is preferred unless cmdline reveals a more specific executable.
    RU: comm предпочтителен, если cmdline не показывает более точный executable.
    """

    trimmed = comm.strip()
    exe = extract_executable_name(cmdline)
    if not trimmed:
        return exe
    if not exe:
        return trimmed
    if exe.startswith(trimmed) and len(trimmed) < len(exe):
        return exe
    return trimmed


def contains_whole_word(s: str, word: str) -> bool:
    """EN: Check whether whole word is contained.
    RU: Проверяет наличие whole word.
    """

    for match in re.finditer(re.escape(word), s):
        start, end = match.span()
        left_ok = start == 0 or not (s[start - 1].isalnum() or s[start - 1] == "_")
        right_ok = end == len(s) or not (s[end].isalnum() or s[end] == "_")
        if left_ok and right_ok:
            return True
    return False


def parse_proc_stat(raw: str) -> Tuple[str, List[str]]:
    """Parse /proc/<pid>/stat without breaking on spaces in comm.
    EN: raw is the full stat line; returns (comm, fields_after_comm).
    RU: raw - полная строка stat; возвращает (comm, fields_after_comm).
    Raises/Исключения: WitrError when the stat line is malformed.
    """

    open_idx = raw.find("(")
    close_idx = raw.rfind(")")
    if open_idx == -1 or close_idx == -1 or close_idx <= open_idx:
        raise WitrError("invalid stat format")
    return raw[open_idx + 1:close_idx], raw[close_idx + 2:].split()


def boot_time() -> _dt.datetime:
    """Read Linux boot time from /proc/stat.
    EN: Returns local boot datetime, or current time if btime cannot be parsed.
    RU: Возвращает local boot datetime или current time, если btime не разобран.
    """

    data = read_text("/proc/stat")
    for line in data.splitlines():
        if line.startswith("btime"):
            parts = line.split()
            if len(parts) >= 2:
                try:
                    return _dt.datetime.fromtimestamp(int(parts[1])).astimezone()
                except (ValueError, OSError):
                    break
    return now_local()


_BOOT_TIME = None  # type: Optional[_dt.datetime]


def get_boot_time() -> _dt.datetime:
    """EN: Get boot time.
    RU: Получает boot time.
    """

    global _BOOT_TIME
    if _BOOT_TIME is None:
        _BOOT_TIME = boot_time()
    return _BOOT_TIME


def ticks_per_second() -> int:
    """EN: Helper for ticks per second.
    RU: Вспомогательная функция для ticks per second.
    """

    try:
        return int(os.sysconf(os.sysconf_names.get("SC_CLK_TCK", "SC_CLK_TCK")))
    except (OSError, ValueError, TypeError):
        return 100


def proc_started_at(start_ticks: int) -> _dt.datetime:
    """EN: Helper for proc started at.
    RU: Вспомогательная функция для proc started at.
    """

    return get_boot_time() + _dt.timedelta(seconds=float(start_ticks) / float(ticks_per_second()))


def read_proc_started_at(pid: int) -> Optional[_dt.datetime]:
    """Read a process start timestamp from /proc/<pid>/stat.
    EN: pid is a host PID; returns None for missing, invalid, or non-Linux data.
    RU: pid - host PID; возвращает None для missing, invalid или non-Linux data.
    """

    if not is_linux() or pid <= 0:
        return None
    raw = read_text("/proc/%d/stat" % pid)
    if not raw:
        return None
    try:
        _comm, fields_after = parse_proc_stat(raw)
        if len(fields_after) <= 19:
            return None
        return proc_started_at(int(fields_after[19]))
    except (TypeError, ValueError, WitrError):
        return None


def get_cmdline(pid: int) -> str:
    """EN: Get cmdline.
    RU: Получает cmdline.
    """

    data = read_bytes("/proc/%d/cmdline" % pid)
    if not data:
        return "(unknown)"
    cmd = data.replace(b"\x00", b" ").decode("utf-8", "replace").strip()
    return cmd or "(unknown)"


def read_user(pid: int) -> str:
    """EN: Read user.
    RU: Читает user.
    """

    try:
        uid = os.stat("/proc/%d" % pid).st_uid
    except OSError:
        return "unknown"
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


def detect_git_info(cwd: str) -> Tuple[str, str]:
    """EN: Detect git info.
    RU: Определяет git info.
    """

    if not cwd or cwd == "unknown":
        return "", ""
    search = cwd
    for _ in range(10):
        git_dir = os.path.join(search, ".git")
        if os.path.isdir(git_dir):
            branch = ""
            head = read_text(os.path.join(git_dir, "HEAD")).strip()
            if head.startswith("ref: "):
                branch = head[5:].replace("refs/heads/", "", 1)
            return os.path.basename(search), branch
        parent = os.path.dirname(search)
        if parent == search:
            break
        search = parent
    return "", ""


def find_long_hex_id(s: str) -> str:
    """EN: Find long hex id.
    RU: Находит long hex id.
    """

    m = re.search(r"(?i)([0-9a-f]{64})", s)
    return m.group(1) if m else ""


def short_id(value: str) -> str:
    """EN: Shorten id.
    RU: Сокращает id.
    """

    return value[:12] if len(value) > 12 else value


def extract_container_id(cgroup: str, dash_prefix: str, slash_prefix: str) -> str:
    """EN: Extract container id.
    RU: Извлекает container id.
    """

    idx = cgroup.find(dash_prefix)
    if idx != -1:
        rest = cgroup[idx + len(dash_prefix):]
        dot = rest.find(".scope")
        if dot != -1:
            return rest[:dot]
    idx = cgroup.find(slash_prefix)
    if idx != -1:
        rest = cgroup[idx + len(slash_prefix):]
        if len(rest) >= 64:
            return rest[:64]
    return ""


def parse_label_string(s: str) -> Dict[str, str]:
    """EN: Parse label string.
    RU: Разбирает label string.
    """

    labels = {}
    for item in (s or "").split(","):
        item = item.strip()
        if "=" in item:
            key, val = item.split("=", 1)
            labels[key] = val
    return labels


def health_from_status(status: str) -> str:
    """EN: Helper for health from status.
    RU: Вспомогательная функция для health from status.
    """

    m = re.search(r"\(([^)]+)\)\s*$", status or "")
    if not m:
        return ""
    val = m.group(1).strip().lower()
    if val in ("healthy", "unhealthy", "health: starting", "starting"):
        return val.replace("health: ", "", 1)
    return ""


def parse_datetime_flexible(s: str) -> Optional[_dt.datetime]:
    """EN: Parse datetime flexible.
    RU: Разбирает datetime flexible.
    """

    s = (s or "").strip()
    if not s or s.startswith("0001-01-01T00:00:00"):
        return None

    # Docker/CRI often emit RFC3339Nano. Python 3.8 accepts microseconds, so
    # trim any extra fractional digits before parsing.
    def trim_fraction(value: str) -> str:
        """EN: Trim timestamp fractions to Python-supported precision.
        RU: Обрезает дробную часть timestamp до точности Python.
        """

        return re.sub(r"(\.\d{6})\d+", r"\1", value, count=1)

    candidates = [trim_fraction(s)]
    if s.endswith("Z"):
        candidates.append(trim_fraction(s[:-1] + "+00:00"))

    parts = s.split()
    if len(parts) >= 3 and re.match(r"^[+-]\d{4}$", parts[-2]):
        candidates.append(trim_fraction(" ".join(parts[:-1])))
    if len(parts) >= 3 and re.match(r"^[+-]\d{4}$", parts[-1]) and re.match(r"^[+-]\d{4}$", parts[-2]):
        candidates.append(trim_fraction(" ".join(parts[:-1])))
    if len(parts) >= 3 and re.match(r"^[A-Za-z_+/:-]+$", parts[-1]):
        candidates.append(trim_fraction(" ".join(parts[:-1])))

    seen = set()
    for value in candidates:
        if value in seen:
            continue
        seen.add(value)
        try:
            return _dt.datetime.fromisoformat(value).astimezone()
        except ValueError:
            pass

    layouts = [
        "%a %Y-%m-%d %H:%M:%S %z",
        "%a %Y-%m-%d %H:%M:%S %Z",
        "%a %Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M:%S.%f %z %Z",
        "%Y-%m-%d %H:%M:%S %z %Z",
        "%Y-%m-%d %H:%M:%S.%f %z",
        "%Y-%m-%d %H:%M:%S %z",
    ]
    for value in candidates:
        for layout in layouts:
            try:
                parsed = _dt.datetime.strptime(value, layout)
                if parsed.tzinfo is None:
                    parsed = parsed.astimezone()
                return parsed.astimezone()
            except (ValueError, re.error):
                pass
    iso = trim_fraction(s).replace("Z", "+00:00")
    try:
        return _dt.datetime.fromisoformat(iso).astimezone()
    except ValueError:
        return None


def resolve_container_name(container_id: str, runtime: str) -> str:
    """EN: Resolve container name.
    RU: Определяет container name.
    """

    if runtime == "docker":
        out = run_cmd([
            "docker", "inspect", container_id, "--format",
            "{{.Name}}|{{index .Config.Labels \"com.docker.compose.project\"}}|{{index .Config.Labels \"com.docker.compose.service\"}}",
        ])
        if not out:
            return ""
        parts = out.strip().split("|")
        if len(parts) == 3:
            name = parts[0].lstrip("/")
            project = parts[1]
            service = parts[2]
            if project and service:
                return "docker: %s/%s (%s)" % (project, service, name)
            if name:
                return "docker: " + name
        return ""
    if runtime == "podman":
        out = run_cmd(["podman", "inspect", container_id, "--format", "{{.Name}}"], rootless=True)
        prefix = "podman: "
    elif runtime in ("cri", "crictl", "k8s"):
        out = run_cmd(["crictl", "inspect", container_id, "-o", "go-template", "--template", "{{.status.metadata.name}}"])
        prefix = ""
    elif runtime == "nerdctl":
        out = run_cmd(["nerdctl", "inspect", container_id, "--format", "{{.Name}}"], rootless=True)
        prefix = "containerd: "
    elif runtime in ("incus", "lxd", "lxc"):
        bin_name = "incus" if runtime == "incus" else "lxc"
        out = run_cmd(lxc_info_args(bin_name, container_id, False), timeout=3.0, rootless=True)
        prefix = runtime + ": "
    else:
        return ""
    if runtime in ("incus", "lxd", "lxc") and out:
        for line in out.splitlines():
            if line.strip().lower().startswith("name:"):
                name = line.split(":", 1)[1].strip()
                return (prefix + name) if name else ""
    name = (out or "").strip().lstrip("/")
    return (prefix + name) if name else ""


def extract_lxc_name_from_cgroup(cgroup: str) -> str:
    """EN: Extract LXC name from cgroup.
    RU: Извлекает LXC name from cgroup.
    """

    for line in cgroup.splitlines():
        path = line.split(":", 2)[-1]
        parts = [p for p in path.split("/") if p]
        for idx, part in enumerate(parts):
            if part in ("lxc.payload", "lxc.monitor", "incus", "lxc") and idx + 1 < len(parts):
                name = parts[idx + 1]
                return name.split(".scope", 1)[0]
            if part.startswith("lxc.payload."):
                return part[len("lxc.payload."):].split(".scope", 1)[0]
            if part.startswith("lxc.monitor."):
                return part[len("lxc.monitor."):].split(".scope", 1)[0]
            if part.startswith("incus-") and part.endswith(".scope"):
                return part[len("incus-"):-len(".scope")]
    return ""


def detect_container_label(pid: int, env: Sequence[str]) -> str:
    """EN: Detect container label.
    RU: Определяет container label.
    """

    cgroup = read_text("/proc/%d/cgroup" % pid)
    if cgroup:
        if "docker" in cgroup:
            cid = extract_container_id(cgroup, "docker-", "docker/")
            if cid:
                name = resolve_container_name(cid, "docker")
                return name or "docker (%s)" % short_id(cid)
            return "docker"
        if "podman" in cgroup or "libpod" in cgroup:
            cid = extract_container_id(cgroup, "libpod-", "libpod/")
            if cid:
                name = resolve_container_name(cid, "podman")
                return name or "podman (%s)" % short_id(cid)
            return "podman"
        if "kubepods" in cgroup:
            cid = find_long_hex_id(cgroup)
            if cid:
                name = resolve_container_name(cid, "crictl")
                return ("k8s: " + name) if name else "k8s (%s)" % short_id(cid)
            return "kubernetes"
        if "containerd" in cgroup:
            cid = find_long_hex_id(cgroup)
            if cid:
                name = resolve_container_name(cid, "nerdctl")
                return name or "containerd (%s)" % short_id(cid)
            return "containerd"
        if "incus" in cgroup or "lxc.payload" in cgroup or "/lxc/" in cgroup:
            name = extract_lxc_name_from_cgroup(cgroup)
            if name:
                runtime = "incus" if "incus" in cgroup else "lxc"
                return "%s: %s" % (runtime, name)
            return "lxc/incus"
        if "colima" in cgroup:
            idx = cgroup.find("colima-")
            if idx != -1:
                rest = cgroup[idx + 7:]
                dot = rest.find(".scope")
                if dot != -1:
                    return "colima: " + rest[:dot]
            return "colima: default"

    for entry in env:
        if entry.startswith("SNAP_NAME="):
            return "snap: " + entry[len("SNAP_NAME="):]
        if entry.startswith("FLATPAK_ID="):
            return "flatpak: " + entry[len("FLATPAK_ID="):]
    return ""


def resolve_docker_proxy_container(cmdline: str) -> str:
    """EN: Resolve Docker proxy container.
    RU: Определяет Docker proxy container.
    """

    args = cmdline.split()
    container_ip = ""
    for i, part in enumerate(args):
        if part == "-container-ip" and i + 1 < len(args):
            container_ip = args[i + 1]
            break
    if not container_ip:
        return ""
    out = run_cmd([
        "docker", "network", "inspect", "bridge", "--format",
        "{{range .Containers}}{{.Name}}:{{.IPv4Address}}{{\"\\n\"}}{{end}}",
    ])
    if not out:
        return ""
    for line in out.strip().splitlines():
        if ":" not in line:
            continue
        name, ip = line.split(":", 1)
        if ip.split("/", 1)[0] == container_ip:
            return "target: " + name
    return ""


def decode_capabilities(raw: str) -> List[str]:
    """EN: Decode capabilities.
    RU: Декодирует capabilities.
    """

    try:
        val = int((raw or "").strip(), 16)
    except ValueError:
        return []
    caps = []
    for bit in range(64):
        if val & (1 << bit) and bit in CAP_NAMES:
            caps.append(CAP_NAMES[bit])
    return caps


def status_value(status: str, key: str) -> str:
    """EN: Helper for status value.
    RU: Вспомогательная функция для status value.
    """

    prefix = key + ":"
    for line in status.splitlines():
        if line.startswith(prefix):
            return line.split(":", 1)[1].strip()
    return ""


def read_capabilities(pid: int) -> List[str]:
    """EN: Read capabilities.
    RU: Читает capabilities.
    """

    status = read_text("/proc/%d/status" % pid)
    raw = status_value(status, "CapEff")
    if raw:
        return decode_capabilities(raw)
    return []


def parse_status_ids(value: str) -> List[int]:
    """EN: Parse status ids.
    RU: Разбирает status ids.
    """

    out = []
    for item in (value or "").split():
        try:
            out.append(int(item))
        except ValueError:
            pass
    return out


def path_writable_by_ids(path: str, uid: int, gids: Sequence[int]) -> bool:
    """EN: Helper for path writable by ids.
    RU: Вспомогательная функция для path writable by ids.
    """

    if not path:
        return False
    clean = path[:-10] if path.endswith(" (deleted)") else path
    try:
        st = os.stat(clean)
    except OSError:
        return False
    mode = st.st_mode
    if uid == 0:
        return bool(mode & (statmod.S_IWUSR | statmod.S_IWGRP | statmod.S_IWOTH))
    if st.st_uid == uid and mode & statmod.S_IWUSR:
        return True
    if st.st_gid in gids and mode & statmod.S_IWGRP:
        return True
    return bool(mode & statmod.S_IWOTH)


def read_proc_attr(pid: int, name: str) -> str:
    """EN: Read proc attr.
    RU: Читает proc attr.
    """

    value = read_text("/proc/%d/attr/%s" % (pid, name)).strip()
    if value in ("", "unconfined", "kernel"):
        return value
    return value


def read_security_context(pid: int, proc: Optional[Process] = None) -> Optional[SecurityContext]:
    """Read Linux security attributes for one process.
    EN: pid is a host PID; proc can provide already-read cwd/exe/user fields.
    RU: pid - host PID; proc может передать уже прочитанные cwd/exe/user.
    Returns/Возвращает: SecurityContext or None for unsupported/missing process data.
    """

    if not is_linux() or pid <= 0:
        return None
    status = read_text("/proc/%d/status" % pid)
    if not status:
        return None
    uid_values = parse_status_ids(status_value(status, "Uid"))
    gid_values = parse_status_ids(status_value(status, "Gid"))
    uid = uid_values[0] if uid_values else -1
    gids = gid_values or []
    cap_eff_raw = status_value(status, "CapEff")
    cap_prm_raw = status_value(status, "CapPrm")
    cap_bnd_raw = status_value(status, "CapBnd")
    cwd = proc.WorkingDir if proc else ""
    exe = proc.Exe if proc else ""
    ctx = SecurityContext(
        User=(proc.User if proc else read_user(pid)),
        Uid=uid,
        Gids=gids,
        CapEff=decode_capabilities(cap_eff_raw),
        CapPrm=decode_capabilities(cap_prm_raw),
        CapBnd=decode_capabilities(cap_bnd_raw),
        CapEffRaw=cap_eff_raw,
        CapPrmRaw=cap_prm_raw,
        CapBndRaw=cap_bnd_raw,
        NoNewPrivs=status_value(status, "NoNewPrivs"),
        Seccomp=status_value(status, "Seccomp"),
        SeccompFilters=status_value(status, "Seccomp_filters"),
        SELinuxLabel=read_proc_attr(pid, "current"),
        AppArmorLabel=read_proc_attr(pid, "apparmor/current"),
        ExeDeleted=(proc.ExeDeleted if proc else is_binary_deleted(pid)),
        CwdWritable=path_writable_by_ids(cwd, uid, gids),
        ExeWritable=path_writable_by_ids(exe, uid, gids),
        CwdPath=cwd,
        ExePath=exe,
    )
    return ctx


def seccomp_label(raw: str) -> str:
    """EN: Helper for seccomp label.
    RU: Вспомогательная функция для seccomp label.
    """

    return {"0": "disabled", "1": "strict", "2": "filter"}.get(raw or "", raw or "unknown")


def default_risk_policy() -> RiskPolicy:
    """EN: Helper for default risk policy.
    RU: Вспомогательная функция для default risk policy.
    """

    return RiskPolicy()


def policy_match_value(pattern: str, value: str) -> bool:
    """EN: Helper for policy match value.
    RU: Вспомогательная функция для policy match value.
    """

    pattern = (pattern or "").strip().lower()
    value = (value or "").strip().lower()
    if not pattern or not value:
        return False
    return fnmatch.fnmatchcase(value, pattern)


def policy_match_any(patterns: Sequence[str], values: Sequence[str]) -> List[str]:
    """EN: Helper for policy match any.
    RU: Вспомогательная функция для policy match any.
    """

    matches = []
    for pattern in patterns:
        for value in values:
            if policy_match_value(pattern, value):
                matches.append("%s <= %s" % (value, pattern))
                break
    return matches


def policy_target_values(result: Result) -> Tuple[List[str], List[str], List[str]]:
    """EN: Helper for policy target values.
    RU: Вспомогательная функция для policy target values.
    """

    proc = result.Process
    cg = result.CgroupContext
    service_values = [
        result.Source.Name,
        result.Source.UnitFile,
        os.path.basename(result.Source.UnitFile or ""),
        proc.Service,
    ]
    if cg:
        service_values.extend([cg.SystemdUnit, cg.Scope, cg.Slice])
    process_values = [
        proc.Command,
        os.path.basename(proc.Exe or ""),
        (proc.Cmdline or "").split(" ", 1)[0],
    ]
    container_values = [proc.Container]
    if cg:
        container_values.extend([
            cg.Runtime,
            cg.ContainerID,
            short_container_id(cg.ContainerID),
            cg.PodUID,
            cg.KubernetesContainerID,
            short_container_id(cg.KubernetesContainerID),
        ])
    return service_values, process_values, container_values


def policy_target_matches(result: Result, services: Sequence[str], processes: Sequence[str],
                          containers: Sequence[str]) -> List[str]:
    """EN: Helper for policy target matches.
    RU: Вспомогательная функция для policy target matches.
    """

    service_values, process_values, container_values = policy_target_values(result)
    matches = []
    matches.extend("service:" + item for item in policy_match_any(services, service_values))
    matches.extend("process:" + item for item in policy_match_any(processes, process_values))
    matches.extend("container:" + item for item in policy_match_any(containers, container_values))
    return dedupe_preserve(matches)


def risk_policy_matches(policy: RiskPolicy, result: Result) -> List[str]:
    """EN: Helper for risk policy matches.
    RU: Вспомогательная функция для risk policy matches.
    """

    return policy_target_matches(
        result, policy.AllowedServices, policy.AllowedProcesses, policy.AllowedContainers,
    )


def risk_policy_deny_matches(policy: RiskPolicy, result: Result) -> List[str]:
    """EN: Helper for risk policy deny matches.
    RU: Вспомогательная функция для risk policy deny matches.
    """

    matches = policy_target_matches(
        result, policy.DeniedServices, policy.DeniedProcesses, policy.DeniedContainers,
    )
    for pattern in policy.DeniedWarnings:
        for warning in result.Warnings:
            if policy_match_value(pattern, warning):
                matches.append("warning:%s <= %s" % (warning, pattern))
                break
    return dedupe_preserve(matches)


def requirement_target_matches(req: RiskRequirement, result: Result) -> List[str]:
    """EN: Helper for requirement target matches.
    RU: Вспомогательная функция для requirement target matches.
    """

    selectors = req.Services or req.Processes or req.Containers
    if not selectors:
        return ["global"]
    return policy_target_matches(result, req.Services, req.Processes, req.Containers)


def result_runs_as_root(result: Result) -> bool:
    """EN: Helper for result runs as root.
    RU: Вспомогательная функция для result runs as root.
    """

    sec = result.SecurityContext
    return result.Process.User == "root" or bool(sec and sec.Uid == 0)


def result_has_seccomp(result: Result) -> bool:
    """EN: Helper for result has seccomp.
    RU: Вспомогательная функция для result has seccomp.
    """

    sec = result.SecurityContext
    return bool(sec and sec.Seccomp not in ("", "0"))


def result_has_no_new_privs(result: Result) -> bool:
    """EN: Helper for result has no new privs.
    RU: Вспомогательная функция для result has no new privs.
    """

    sec = result.SecurityContext
    return bool(sec and sec.NoNewPrivs == "1")


def result_has_memory_limit(result: Result) -> bool:
    """EN: Helper for result has memory limit.
    RU: Вспомогательная функция для result has memory limit.
    """

    cg = result.CgroupContext
    return bool(cg and cg.MemoryMax > 0 and cg.MemoryMax < (1 << 60))


def result_has_pid_limit(result: Result) -> bool:
    """EN: Helper for result has PID limit.
    RU: Вспомогательная функция для result has PID limit.
    """

    cg = result.CgroupContext
    return bool(cg and cg.PidsMax > 0)


def result_has_io_limit(result: Result) -> bool:
    """EN: Helper for result has I/O limit.
    RU: Вспомогательная функция для result has I/O limit.
    """

    cg = result.CgroupContext
    return bool(cg and cgroup_has_io_limit(cg))


def result_has_apparmor(result: Result) -> bool:
    """EN: Helper for result has AppArmor.
    RU: Вспомогательная функция для result has AppArmor.
    """

    sec = result.SecurityContext
    return bool(sec and sec.AppArmorLabel and sec.AppArmorLabel != "unconfined")


def result_has_lsm_label(result: Result) -> bool:
    """EN: Helper for result has LSM label.
    RU: Вспомогательная функция для result has LSM label.
    """

    sec = result.SecurityContext
    return bool(sec and (
        (sec.AppArmorLabel and sec.AppArmorLabel != "unconfined")
        or (sec.SELinuxLabel and sec.SELinuxLabel != "unconfined")
    ))


def reason_allowed_by_warning_policy(policy: RiskPolicy, reason: str) -> str:
    """EN: Helper for reason allowed by warning policy.
    RU: Вспомогательная функция для reason allowed by warning policy.
    """

    for pattern in policy.AllowedWarnings:
        if policy_match_value(pattern, reason):
            return "warning allowlist: " + pattern
    return ""


def risk_add(reasons: List[RiskReason], score: int, reason: str, category: str = "general") -> None:
    """EN: Helper for risk add.
    RU: Вспомогательная функция для risk add.
    """

    if reason:
        reasons.append(RiskReason(Category=category, Score=score, Reason=reason))


def assess_risk(result: Result, policy: Optional[RiskPolicy] = None) -> RiskAssessment:
    """Score process risk from security, namespace, cgroup, and warning signals.
    EN: result contains collected context; policy overrides default thresholds.
    RU: result содержит собранный context; policy заменяет default thresholds.
    Returns/Возвращает: RiskAssessment with level, score, reasons, and policy matches.
    """

    policy = policy or default_risk_policy()
    proc = result.Process
    sec = result.SecurityContext
    ns_ctx = result.NamespaceContext
    cg_ctx = result.CgroupContext
    reasons = []  # type: List[RiskReason]

    if proc.User == "root" or (sec and sec.Uid == 0):
        risk_add(reasons, 30, "Runs as root", "identity")
    if sec:
        powerful = [
            cap for cap in sec.CapEff
            if cap in ("CAP_SYS_ADMIN", "CAP_SYS_PTRACE", "CAP_SYS_MODULE", "CAP_SYS_RAWIO",
                       "CAP_NET_ADMIN", "CAP_NET_RAW", "CAP_DAC_OVERRIDE", "CAP_SYS_CHROOT")
        ]
        if powerful:
            risk_add(reasons, 20, "Has powerful effective capabilities: " + ", ".join(powerful[:6]), "capabilities")
        elif sec.CapEff:
            risk_add(reasons, 8, "Has effective capabilities: " + ", ".join(sec.CapEff[:6]), "capabilities")
        prm_extra = [cap for cap in sec.CapPrm if cap not in sec.CapEff]
        if prm_extra:
            risk_add(reasons, 6, "Has permitted capabilities not currently effective", "capabilities")
        if sec.NoNewPrivs == "0":
            risk_add(reasons, 6, "NoNewPrivs is disabled", "baseline")
        if sec.Seccomp in ("", "0"):
            risk_add(reasons, 12, "Seccomp is disabled or unavailable", "baseline")
        if sec.ExeDeleted:
            risk_add(reasons, 25, "Executable has been deleted on disk", "critical")
        if sec.CwdWritable:
            risk_add(reasons, 8, "Working directory is writable by the process", "filesystem")
        if sec.ExeWritable:
            risk_add(reasons, 15, "Executable path is writable by the process", "filesystem")
        if sec.AppArmorLabel == "unconfined":
            risk_add(reasons, 4, "AppArmor profile is not confined", "baseline")
    for warning in result.Warnings:
        if "suspicious" in warning.lower() or "deleted binary" in warning.lower():
            risk_add(reasons, 12, warning, "warning")
        elif "oom" in warning.lower() or "pressure" in warning.lower():
            risk_add(reasons, 10, warning, "warning")
        elif "root" in warning.lower():
            risk_add(reasons, 8, warning, "warning")
        elif "i/o" in warning.lower() or "throttle" in warning.lower():
            risk_add(reasons, 6, warning, "cgroup-limit")
    if ns_ctx and ns_ctx.IsolatedCount:
        isolated = [item.Name for item in ns_ctx.Namespaces if item.Isolated]
        risk_add(reasons, 4, "Uses isolated namespaces: " + ", ".join(isolated[:8]), "namespace")
        if "mnt" in isolated and "user" not in isolated and proc.User == "root":
            risk_add(reasons, 15, "Isolated mount namespace with host/root user context", "namespace")
    if cg_ctx:
        if cg_ctx.MemoryEvents.get("oom_kill", 0) > 0:
            risk_add(reasons, 20, "Cgroup has memory OOM kill events", "cgroup-critical")
        if cg_ctx.Runtime and not proc.Container:
            risk_add(reasons, 5, "Container-like cgroup without explicit process container label", "cgroup")

    # EN: Denylist hits are never suppressed by allowlist logic below.
    # RU: Совпадения denylist не скрываются последующей allowlist logic.
    deny_matches = risk_policy_deny_matches(policy, result)
    for match in deny_matches:
        risk_add(reasons, policy.DenylistScore, "Policy denylist matched: " + match, "policy-deny")

    requirement_matches = []  # type: List[str]
    for req in policy.Requirements:
        matches = requirement_target_matches(req, result)
        if not matches:
            continue
        req_name = req.Name or "requirement"
        requirement_matches.extend("%s:%s" % (req_name, match) for match in matches)
        score = req.Score if req.Score > 0 else policy.RequirementScore
        prefix = "Policy requirement '%s' failed: " % req_name
        if req.RequireSeccomp and not result_has_seccomp(result):
            risk_add(reasons, score, prefix + "seccomp must be enabled", "policy-requirement")
        if req.RequireNoNewPrivs and not result_has_no_new_privs(result):
            risk_add(reasons, score, prefix + "NoNewPrivs must be enabled", "policy-requirement")
        if req.RequireNonRoot and result_runs_as_root(result):
            risk_add(reasons, score, prefix + "process must not run as root", "policy-requirement")
        if req.RequireMemoryLimit and not result_has_memory_limit(result):
            risk_add(reasons, score, prefix + "memory limit must be configured", "policy-requirement")
        if req.RequireIOLimit and not result_has_io_limit(result):
            risk_add(reasons, score, prefix + "I/O limit must be configured", "policy-requirement")
        if req.RequirePIDLimit and not result_has_pid_limit(result):
            risk_add(reasons, score, prefix + "PID limit must be configured", "policy-requirement")
        if req.RequireAppArmor and not result_has_apparmor(result):
            risk_add(reasons, score, prefix + "AppArmor profile must be confined", "policy-requirement")
        if req.RequireLSM and not result_has_lsm_label(result):
            risk_add(reasons, score, prefix + "LSM label/profile must be configured", "policy-requirement")

    policy_matches = risk_policy_matches(policy, result)
    allowlisted_categories = set(policy.AllowlistedSuppressCategories or [])
    for reason in reasons:
        if reason.Category in ("policy-deny", "policy-requirement"):
            continue
        warning_allow = reason_allowed_by_warning_policy(policy, reason.Reason)
        if warning_allow:
            reason.Suppressed = True
            reason.SuppressedBy = warning_allow
        elif policy_matches and reason.Category in allowlisted_categories:
            reason.Suppressed = True
            reason.SuppressedBy = "target allowlist"

    base_total = min(100, sum(reason.Score for reason in reasons))
    total = min(100, sum(reason.Score for reason in reasons if not reason.Suppressed))
    if total >= policy.HighScore:
        level = "high"
    elif total >= policy.MediumScore:
        level = "medium"
    else:
        level = "low"
    seen = set()
    ordered = []
    suppressed = []
    for reason in sorted(reasons, key=lambda item: item.Score, reverse=True):
        if reason.Reason in seen:
            continue
        seen.add(reason.Reason)
        if reason.Suppressed:
            suppressed.append(reason.Reason)
        else:
            ordered.append(reason.Reason)
    return RiskAssessment(
        Level=level,
        Score=total,
        BaseScore=base_total,
        Reasons=ordered,
        SuppressedReasons=suppressed,
        Breakdown=sorted(reasons, key=lambda item: item.Score, reverse=True),
        PolicyName=policy.Name,
        MediumThreshold=policy.MediumScore,
        HighThreshold=policy.HighScore,
        PolicyThresholds={
            "risk_medium": str(policy.MediumScore),
            "risk_high": str(policy.HighScore),
            "memory_usage_ratio": "%.2f" % policy.MemoryUsageRatio,
            "pids_usage_ratio": "%.2f" % policy.PidsUsageRatio,
            "memory_pressure_some_avg10": "%.1f" % policy.MemoryPressureSomeAvg10,
            "cpu_pressure_some_avg10": "%.1f" % policy.CPUPressureSomeAvg10,
            "io_pressure_some_avg10": "%.1f" % policy.IOPressureSomeAvg10,
            "io_pressure_full_avg10": "%.1f" % policy.IOPressureFullAvg10,
            "recent_restart_seconds": str(policy.RecentRestartSeconds),
            "multiple_restarts": str(policy.MultipleRestarts),
            "frequent_restarts": str(policy.FrequentRestarts),
            "high_io_usage": format_current_bytes(policy.HighIOUsageBytes),
            "high_container_io_usage": format_current_bytes(policy.HighContainerIOUsageBytes),
        },
        PolicyAllowed=bool(policy_matches),
        PolicyMatches=policy_matches,
        PolicyDenied=bool(deny_matches),
        PolicyDenyMatches=deny_matches,
        PolicyRequirementMatches=dedupe_preserve(requirement_matches),
    )


def policy_list(value: Any) -> List[str]:
    """EN: Helper for policy list.
    RU: Вспомогательная функция для policy list.
    """

    if value is None:
        return []
    if isinstance(value, str):
        return [item.strip() for item in value.split(",") if item.strip()]
    if isinstance(value, (list, tuple)):
        return [str(item).strip() for item in value if str(item).strip()]
    return []


def policy_float(value: Any, default: float) -> float:
    """EN: Helper for policy float.
    RU: Вспомогательная функция для policy float.
    """

    if value is None:
        return default
    try:
        return float(str(value).strip())
    except (TypeError, ValueError):
        return default


def policy_int(value: Any, default: int) -> int:
    """EN: Helper for policy int.
    RU: Вспомогательная функция для policy int.
    """

    if value is None:
        return default
    try:
        return int(float(str(value).strip()))
    except (TypeError, ValueError):
        return default


def policy_bool(value: Any, default: bool = False) -> bool:
    """EN: Helper for policy bool.
    RU: Вспомогательная функция для policy bool.
    """

    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    text = str(value).strip().lower()
    if text in ("1", "true", "yes", "y", "on", "required", "require"):
        return True
    if text in ("0", "false", "no", "n", "off", "disabled"):
        return False
    return default


def policy_bytes(value: Any, default: int) -> int:
    """EN: Helper for policy bytes.
    RU: Вспомогательная функция для policy bytes.
    """

    if value is None:
        return default
    if isinstance(value, (int, float)):
        return int(value)
    text = str(value).strip().lower()
    match = re.match(r"^([0-9]+(?:\.[0-9]+)?)\s*([kmgt]?i?b?|bytes?)?$", text)
    if not match:
        return default
    num = float(match.group(1))
    unit = (match.group(2) or "b").lower()
    multipliers = {
        "": 1, "b": 1, "byte": 1, "bytes": 1,
        "k": 1024, "kb": 1024, "kib": 1024,
        "m": 1024 ** 2, "mb": 1024 ** 2, "mib": 1024 ** 2,
        "g": 1024 ** 3, "gb": 1024 ** 3, "gib": 1024 ** 3,
        "t": 1024 ** 4, "tb": 1024 ** 4, "tib": 1024 ** 4,
    }
    return int(num * multipliers.get(unit, 1))


def normalize_requirement_name(value: str) -> str:
    """EN: Normalize requirement name.
    RU: Нормализует requirement name.
    """

    return re.sub(r"[^a-z0-9]+", "_", (value or "").strip().lower()).strip("_")


def requirement_has(requirements: Sequence[str], *names: str) -> bool:
    """EN: Helper for requirement has.
    RU: Вспомогательная функция для requirement has.
    """

    normalized = {normalize_requirement_name(item) for item in requirements}
    return any(normalize_requirement_name(name) in normalized for name in names)


def load_risk_requirement(item: Any, default_score: int) -> Optional[RiskRequirement]:
    """EN: Helper for load risk requirement.
    RU: Вспомогательная функция для load risk requirement.
    """

    if not isinstance(item, dict):
        return None
    raw_require = policy_list(item.get("require", item.get("requires")))
    req = RiskRequirement(
        Name=str(item.get("name") or item.get("id") or "requirement"),
        Services=policy_list(item.get("services", item.get("service"))),
        Processes=policy_list(item.get("processes", item.get("process"))),
        Containers=policy_list(item.get("containers", item.get("container"))),
        Score=policy_int(item.get("score"), default_score),
    )
    req.RequireSeccomp = policy_bool(item.get("require_seccomp", item.get("seccomp"))) or requirement_has(raw_require, "seccomp")
    req.RequireNoNewPrivs = (
        policy_bool(item.get("require_no_new_privs", item.get("no_new_privs")))
        or requirement_has(raw_require, "no_new_privs", "nonewprivs")
    )
    req.RequireNonRoot = (
        policy_bool(item.get("require_non_root", item.get("non_root")))
        or requirement_has(raw_require, "non_root", "not_root")
    )
    req.RequireMemoryLimit = (
        policy_bool(item.get("require_memory_limit", item.get("memory_limit")))
        or requirement_has(raw_require, "memory_limit", "mem_limit")
    )
    req.RequireIOLimit = (
        policy_bool(item.get("require_io_limit", item.get("io_limit")))
        or requirement_has(raw_require, "io_limit", "i_o_limit")
    )
    req.RequirePIDLimit = (
        policy_bool(item.get("require_pid_limit", item.get("pid_limit")))
        or requirement_has(raw_require, "pid_limit", "pids_limit")
    )
    req.RequireAppArmor = (
        policy_bool(item.get("require_apparmor", item.get("apparmor")))
        or requirement_has(raw_require, "apparmor", "apparmor_profile")
    )
    req.RequireLSM = (
        policy_bool(item.get("require_lsm", item.get("lsm")))
        or requirement_has(raw_require, "lsm", "lsm_label", "security_label")
    )
    if not (
        req.RequireSeccomp or req.RequireNoNewPrivs or req.RequireNonRoot
        or req.RequireMemoryLimit or req.RequireIOLimit or req.RequirePIDLimit
        or req.RequireAppArmor or req.RequireLSM
    ):
        return None
    return req


def policy_value(payload: Dict[str, Any], thresholds: Dict[str, Any], names: Sequence[str]) -> Any:
    """EN: Helper for policy value.
    RU: Вспомогательная функция для policy value.
    """

    for name in names:
        if name in thresholds:
            return thresholds[name]
        if name in payload:
            return payload[name]
    return None


def load_risk_policy(path: str) -> RiskPolicy:
    """Load risk policy JSON and merge it with defaults.
    EN: path may be empty for defaults; raises WitrError for unreadable or invalid JSON.
    RU: path может быть пустым для defaults; WitrError при unreadable/invalid JSON.
    Returns/Возвращает: a fully populated RiskPolicy.
    """

    policy = default_risk_policy()
    if not path:
        return policy
    if not os.path.exists(path):
        raise WitrError("cannot read policy file: %s does not exist" % path)
    raw = read_text(path)
    if not raw:
        raise WitrError("policy file is empty or unreadable")
    try:
        payload = json.loads(raw)
    except ValueError as exc:
        raise WitrError("invalid policy JSON: %s" % exc)
    if not isinstance(payload, dict):
        raise WitrError("policy JSON must be an object")
    thresholds = payload.get("thresholds", {})
    if not isinstance(thresholds, dict):
        thresholds = {}
    allowlist = payload.get("allowlist", {})
    if not isinstance(allowlist, dict):
        allowlist = {}
    denylist = payload.get("denylist", {})
    if not isinstance(denylist, dict):
        denylist = {}
    policy.Name = str(payload.get("name") or payload.get("policy") or os.path.basename(path))
    numeric_fields = [
        (("risk_medium", "medium_score", "medium"), "MediumScore", policy_int),
        (("risk_high", "high_score", "high"), "HighScore", policy_int),
        (("memory_usage_ratio", "memory_ratio"), "MemoryUsageRatio", policy_float),
        (("pids_usage_ratio", "pids_ratio"), "PidsUsageRatio", policy_float),
        (("memory_pressure_some_avg10", "memory_pressure"), "MemoryPressureSomeAvg10", policy_float),
        (("cpu_pressure_some_avg10", "cpu_pressure"), "CPUPressureSomeAvg10", policy_float),
        (("io_pressure_some_avg10", "io_pressure_some"), "IOPressureSomeAvg10", policy_float),
        (("io_pressure_full_avg10", "io_pressure_full"), "IOPressureFullAvg10", policy_float),
        (("recent_restart_seconds", "recent_restart"), "RecentRestartSeconds", policy_int),
        (("multiple_restarts",), "MultipleRestarts", policy_int),
        (("frequent_restarts",), "FrequentRestarts", policy_int),
        (("denylist_score", "deny_score"), "DenylistScore", policy_int),
        (("requirement_score", "require_score"), "RequirementScore", policy_int),
    ]
    for names, attr, parser in numeric_fields:
        current = getattr(policy, attr)
        val = policy_value(payload, thresholds, names)
        setattr(policy, attr, parser(val, current))
    for attr in ("MemoryUsageRatio", "PidsUsageRatio"):
        val = getattr(policy, attr)
        if val > 1.0 and val <= 100.0:
            setattr(policy, attr, val / 100.0)
    high_io = policy_value(payload, thresholds, ("high_io_usage_bytes", "high_io_usage"))
    policy.HighIOUsageBytes = policy_bytes(high_io, policy.HighIOUsageBytes)
    high_container_io = policy_value(
        payload, thresholds,
        ("high_container_io_usage_bytes", "high_container_io_usage"),
    )
    policy.HighContainerIOUsageBytes = policy_bytes(high_container_io, policy.HighContainerIOUsageBytes)
    policy.AllowedServices = policy_list(
        allowlist.get("services", payload.get("allowed_services"))
    )
    policy.AllowedProcesses = policy_list(
        allowlist.get("processes", payload.get("allowed_processes"))
    )
    policy.AllowedContainers = policy_list(
        allowlist.get("containers", payload.get("allowed_containers"))
    )
    policy.AllowedWarnings = policy_list(
        allowlist.get("warnings", payload.get("allowed_warnings"))
    )
    suppress_categories = (
        allowlist.get("suppress_categories")
        if "suppress_categories" in allowlist
        else payload.get("allowlisted_suppress_categories")
    )
    if suppress_categories is not None:
        policy.AllowlistedSuppressCategories = policy_list(suppress_categories)
    policy.DeniedServices = policy_list(
        denylist.get("services", payload.get("denied_services"))
    )
    policy.DeniedProcesses = policy_list(
        denylist.get("processes", payload.get("denied_processes"))
    )
    policy.DeniedContainers = policy_list(
        denylist.get("containers", payload.get("denied_containers"))
    )
    policy.DeniedWarnings = policy_list(
        denylist.get("warnings", payload.get("denied_warnings"))
    )
    raw_requirements = payload.get("requirements", [])
    if isinstance(raw_requirements, dict):
        raw_requirements = [
            dict({"name": name}, **value) if isinstance(value, dict) else value
            for name, value in raw_requirements.items()
        ]
    if isinstance(raw_requirements, list):
        for item in raw_requirements:
            req = load_risk_requirement(item, policy.RequirementScore)
            if req:
                policy.Requirements.append(req)
    if policy.HighScore < policy.MediumScore:
        raise WitrError("policy risk_high must be greater than or equal to risk_medium")
    return policy


def parse_namespace_inode(link: str) -> str:
    """EN: Parse namespace inode.
    RU: Разбирает namespace inode.
    """

    match = re.search(r"\[(\d+)\]", link or "")
    return match.group(1) if match else ""


def read_namespace_context(pid: int) -> Optional[NamespaceContext]:
    """Read namespace links and PID mapping for a process.
    EN: pid is a host PID; returns None when Linux namespace data is unavailable.
    RU: pid - host PID; возвращает None, если namespace data недоступна.
    """

    if not is_linux() or pid <= 0:
        return None
    ns_dir = "/proc/%d/ns" % pid
    if not os.path.isdir(ns_dir):
        return None
    ns_names = [
        "pid",
        "pid_for_children",
        "mnt",
        "net",
        "user",
        "ipc",
        "uts",
        "cgroup",
        "time",
        "time_for_children",
    ]
    entries = []
    for name in ns_names:
        path = os.path.join(ns_dir, name)
        try:
            link = os.readlink(path)
        except OSError:
            continue
        inode = parse_namespace_inode(link)
        host_inode = ""
        try:
            host_inode = parse_namespace_inode(os.readlink("/proc/1/ns/%s" % name))
        except OSError:
            pass
        entries.append(NamespaceInfo(
            Name=name,
            Inode=inode,
            HostInode=host_inode,
            Isolated=bool(inode and host_inode and inode != host_inode),
            Link=link,
        ))
    status = read_text("/proc/%d/status" % pid)
    nspid = []
    for line in status.splitlines():
        if line.startswith("NSpid:"):
            nspid = [int_or_zero(x) for x in line.split(":", 1)[1].split() if int_or_zero(x) > 0]
            break
    isolated_count = sum(1 for item in entries if item.Isolated)
    return NamespaceContext(
        Namespaces=entries,
        NSpid=nspid,
        ObservedPID=pid,
        NamespacePID=nspid[-1] if nspid else pid,
        IsolatedCount=isolated_count,
    )


def read_cgroup_entries(pid: int) -> List[CgroupEntry]:
    """EN: Read cgroup entries.
    RU: Читает cgroup entries.
    """

    data = read_text("/proc/%d/cgroup" % pid)
    entries = []
    for line in data.splitlines():
        parts = line.split(":", 2)
        if len(parts) != 3:
            continue
        controllers = [item for item in parts[1].split(",") if item]
        entries.append(CgroupEntry(Hierarchy=parts[0], Controllers=controllers, Path=parts[2] or "/"))
    return entries


def cgroup_version(entries: Sequence[CgroupEntry]) -> str:
    """EN: Helper for cgroup version.
    RU: Вспомогательная функция для cgroup version.
    """

    if os.path.exists("/sys/fs/cgroup/cgroup.controllers"):
        return "v2"
    if any(not entry.Controllers for entry in entries):
        return "v2"
    return "v1" if entries else ""


def primary_cgroup_path(entries: Sequence[CgroupEntry]) -> str:
    """EN: Helper for primary cgroup path.
    RU: Вспомогательная функция для primary cgroup path.
    """

    if not entries:
        return ""
    for entry in entries:
        if entry.Hierarchy == "0" or not entry.Controllers:
            return entry.Path or "/"
    return max((entry.Path or "/" for entry in entries), key=len)


def all_cgroup_controllers(entries: Sequence[CgroupEntry], version: str) -> List[str]:
    """EN: Helper for all cgroup controllers.
    RU: Вспомогательная функция для all cgroup controllers.
    """

    controllers = set()
    for entry in entries:
        controllers.update(entry.Controllers)
    if version == "v2" and not controllers:
        data = read_text("/sys/fs/cgroup/cgroup.controllers")
        controllers.update(data.split())
    return sorted(controllers)


def cgroup_fs_path(entry: CgroupEntry, version: str, controller: str = "") -> str:
    """EN: Helper for cgroup fs path.
    RU: Вспомогательная функция для cgroup fs path.
    """

    cg_path = (entry.Path or "/").lstrip("/")
    if version == "v2":
        return os.path.join("/sys/fs/cgroup", cg_path)
    base = "/sys/fs/cgroup"
    if controller:
        candidate = os.path.join(base, controller, cg_path)
        if os.path.exists(candidate):
            return candidate
    if entry.Controllers:
        candidate = os.path.join(base, ",".join(entry.Controllers), cg_path)
        if os.path.exists(candidate):
            return candidate
    for ctrl in entry.Controllers:
        candidate = os.path.join(base, ctrl, cg_path)
        if os.path.exists(candidate):
            return candidate
    return os.path.join(base, cg_path)


def find_cgroup_entry(entries: Sequence[CgroupEntry], version: str, controller: str = "") -> Optional[CgroupEntry]:
    """EN: Find cgroup entry.
    RU: Находит cgroup entry.
    """

    if not entries:
        return None
    if version == "v2":
        for entry in entries:
            if entry.Hierarchy == "0" or not entry.Controllers:
                return entry
        return entries[0]
    for entry in entries:
        if controller in entry.Controllers:
            return entry
    return None


def read_cgroup_value(entries: Sequence[CgroupEntry], version: str, controller: str, filename: str) -> str:
    """EN: Read cgroup value.
    RU: Читает cgroup value.
    """

    entry = find_cgroup_entry(entries, version, controller)
    if not entry:
        return ""
    root = cgroup_fs_path(entry, version, controller)
    return read_text(os.path.join(root, filename)).strip()


def parse_cgroup_kv_ints(data: str) -> Dict[str, int]:
    """EN: Parse cgroup kv ints.
    RU: Разбирает cgroup kv ints.
    """

    out = {}  # type: Dict[str, int]
    for line in (data or "").splitlines():
        parts = line.split()
        if len(parts) == 2:
            out[parts[0]] = int_or_zero(parts[1])
    return out


def parse_cgroup_pressure(data: str) -> Dict[str, str]:
    """EN: Parse cgroup pressure.
    RU: Разбирает cgroup pressure.
    """

    out = {}  # type: Dict[str, str]
    for line in (data or "").splitlines():
        parts = line.split(None, 1)
        if len(parts) == 2:
            out[parts[0]] = parts[1]
    return out


def parse_cgroup_io_table(data: str) -> Dict[str, Dict[str, int]]:
    """EN: Parse cgroup I/O table.
    RU: Разбирает cgroup I/O table.
    """

    out = {}  # type: Dict[str, Dict[str, int]]
    for line in (data or "").splitlines():
        parts = line.split()
        if not parts:
            continue
        dev = parts[0]
        values = {}  # type: Dict[str, int]
        for item in parts[1:]:
            if "=" not in item:
                continue
            key, raw = item.split("=", 1)
            values[key] = parse_cgroup_int(raw)
        if values:
            out[dev] = values
    return out


def merge_cgroup_io_value(out: Dict[str, Dict[str, int]], data: str, metric: str) -> None:
    """EN: Merge cgroup I/O value.
    RU: Объединяет cgroup I/O value.
    """

    for line in (data or "").splitlines():
        parts = line.split()
        if len(parts) < 2 or ":" not in parts[0]:
            continue
        out.setdefault(parts[0], {})[metric] = int_or_zero(parts[1])


def merge_cgroup_io_stat(out: Dict[str, Dict[str, int]], data: str,
                         read_metric: str, write_metric: str) -> None:
    """EN: Merge cgroup I/O stat.
    RU: Объединяет cgroup I/O stat.
    """

    for line in (data or "").splitlines():
        parts = line.split()
        if len(parts) < 3 or ":" not in parts[0]:
            continue
        op = parts[1].lower()
        if op == "read":
            metric = read_metric
        elif op == "write":
            metric = write_metric
        else:
            continue
        out.setdefault(parts[0], {})[metric] = int_or_zero(parts[2])


_CGROUP_BLOCK_DEVICE_CACHE = {}  # type: Dict[str, str]


def cgroup_block_device_name(dev: str) -> str:
    """EN: Helper for cgroup block device name.
    RU: Вспомогательная функция для cgroup block device name.
    """

    dev = dev or ""
    if not dev or not re.match(r"^\d+:\d+$", dev):
        return ""
    if dev in _CGROUP_BLOCK_DEVICE_CACHE:
        return _CGROUP_BLOCK_DEVICE_CACHE[dev]
    name = ""
    uevent = read_text("/sys/dev/block/%s/uevent" % dev)
    for line in uevent.splitlines():
        if line.startswith("DEVNAME="):
            name = line.split("=", 1)[1].strip()
            break
    if not name:
        sys_path = "/sys/dev/block/%s" % dev
        try:
            resolved = os.path.realpath(sys_path)
            if os.path.exists(resolved):
                name = os.path.basename(resolved)
        except OSError:
            name = ""
    if name and not name.startswith("/dev/"):
        name = "/dev/" + name
    _CGROUP_BLOCK_DEVICE_CACHE[dev] = name
    return name


def cgroup_device_label(dev: str) -> str:
    """EN: Helper for cgroup device label.
    RU: Вспомогательная функция для cgroup device label.
    """

    if not dev:
        return "unknown"
    name = cgroup_block_device_name(dev)
    if name:
        return "%s (%s)" % (name, dev)
    return dev


def pressure_avg(pressure: Dict[str, str], level: str = "some", window: str = "avg10") -> float:
    """EN: Helper for pressure avg.
    RU: Вспомогательная функция для pressure avg.
    """

    raw = pressure.get(level, "")
    match = re.search(r"(?:^|\s)%s=([0-9.]+)" % re.escape(window), raw)
    return float_or_zero(match.group(1)) if match else 0.0


def parse_cgroup_int(value: str) -> int:
    """EN: Parse cgroup int.
    RU: Разбирает cgroup int.
    """

    value = (value or "").strip()
    if not value or value == "max":
        return 0
    return int_or_zero(value)


def normalize_kubernetes_pod_uid(value: str) -> str:
    """EN: Normalize kubernetes pod uid.
    RU: Нормализует kubernetes pod uid.
    """

    return (value or "").replace("_", "-")


def detect_kubernetes_cgroup(path: str) -> Tuple[str, str, str]:
    """EN: Detect kubernetes cgroup.
    RU: Определяет kubernetes cgroup.
    """

    lower = path.lower()
    if "kubepods" not in lower:
        return "", "", ""
    qos = ""
    for item in ("besteffort", "burstable", "guaranteed"):
        if item in lower:
            qos = item
            break
    pod_uid = ""
    pod_match = re.search(r"pod([0-9a-f][0-9a-f_.-]{20,})", lower)
    if pod_match:
        raw_uid = pod_match.group(1)
        if raw_uid.endswith(".slice"):
            raw_uid = raw_uid[:-6]
        raw_uid = raw_uid.rstrip(".")
        pod_uid = normalize_kubernetes_pod_uid(raw_uid)
    container_id = ""
    container_patterns = [
        r"(?:cri-containerd-|crio-|cri-o-|docker-)([0-9a-f]{12,64})(?:\.scope)?",
        r"/([0-9a-f]{64})(?:$|[./])",
    ]
    for pattern in container_patterns:
        match = re.search(pattern, lower)
        if match:
            container_id = match.group(1)
            break
    return pod_uid, qos, container_id


def detect_cgroup_runtime(path: str) -> Tuple[str, str]:
    """EN: Detect cgroup runtime.
    RU: Определяет cgroup runtime.
    """

    lower = path.lower()
    if "kubepods" in lower:
        _, _, container_id = detect_kubernetes_cgroup(path)
        return "kubernetes", container_id
    patterns = [
        ("docker", r"(?:docker[-/]|docker-)([0-9a-f]{12,64})(?:\.scope)?"),
        ("podman", r"(?:libpod[-/]|libpod-)([0-9a-f]{12,64})(?:\.scope)?"),
        ("containerd", r"(?:cri-containerd-|containerd[-/])([0-9a-f]{12,64})(?:\.scope)?"),
        ("cri-o", r"(?:crio-|cri-o[-/])([0-9a-f]{12,64})(?:\.scope)?"),
    ]
    for runtime, pattern in patterns:
        match = re.search(pattern, lower)
        if match:
            return runtime, match.group(1)
    if "incus" in lower or "lxc.payload" in lower or "/lxc/" in lower:
        name = extract_lxc_name_from_cgroup(path)
        runtime = "incus" if "incus" in lower else "lxc"
        return runtime, name
    return "", ""


def detect_cgroup_systemd(path: str) -> Tuple[str, str, str]:
    """EN: Detect cgroup systemd.
    RU: Определяет cgroup systemd.
    """

    unit = ""
    slice_name = ""
    scope = ""
    for part in [p for p in path.split("/") if p]:
        if part.endswith(".service") or part.endswith(".timer") or part.endswith(".socket"):
            unit = part
        elif part.endswith(".slice"):
            slice_name = part
        elif part.endswith(".scope"):
            scope = part
            if not unit:
                unit = part
    return unit, slice_name, scope


def read_cgroup_context(pid: int) -> Optional[CgroupContext]:
    """Read cgroup identity, limits, pressure, and I/O data for a process.
    EN: pid is a host PID; returns None when cgroup files are unavailable.
    RU: pid - host PID; возвращает None, если cgroup files недоступны.
    """

    if not is_linux() or pid <= 0:
        return None
    entries = read_cgroup_entries(pid)
    if not entries:
        return None
    version = cgroup_version(entries)
    path = primary_cgroup_path(entries)
    runtime, container_id = detect_cgroup_runtime(path)
    pod_uid, qos_class, k8s_container_id = detect_kubernetes_cgroup(path)
    if runtime == "kubernetes" and k8s_container_id and not container_id:
        container_id = k8s_container_id
    unit, slice_name, scope = detect_cgroup_systemd(path)
    ctx = CgroupContext(
        Version=version,
        Path=path,
        Controllers=all_cgroup_controllers(entries, version),
        Entries=entries,
        Runtime=runtime,
        ContainerID=container_id,
        PodUID=pod_uid,
        QoSClass=qos_class,
        KubernetesContainerID=k8s_container_id,
        SystemdUnit=unit,
        Slice=slice_name,
        Scope=scope,
    )
    if version == "v2":
        cpu_max = read_cgroup_value(entries, version, "cpu", "cpu.max").split()
        if len(cpu_max) >= 2:
            ctx.CPUQuotaUS = parse_cgroup_int(cpu_max[0])
            ctx.CPUPeriodUS = parse_cgroup_int(cpu_max[1])
        ctx.CPUWeight = parse_cgroup_int(read_cgroup_value(entries, version, "cpu", "cpu.weight"))
        cpu_stat = read_cgroup_value(entries, version, "cpu", "cpu.stat")
        for line in cpu_stat.splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[0] == "usage_usec":
                ctx.CPUUsageUS = int_or_zero(parts[1])
        ctx.MemoryCurrent = parse_cgroup_int(read_cgroup_value(entries, version, "memory", "memory.current"))
        ctx.MemoryMax = parse_cgroup_int(read_cgroup_value(entries, version, "memory", "memory.max"))
        ctx.MemoryHigh = parse_cgroup_int(read_cgroup_value(entries, version, "memory", "memory.high"))
        ctx.PidsCurrent = parse_cgroup_int(read_cgroup_value(entries, version, "pids", "pids.current"))
        ctx.PidsMax = parse_cgroup_int(read_cgroup_value(entries, version, "pids", "pids.max"))
        ctx.MemoryEvents = parse_cgroup_kv_ints(read_cgroup_value(entries, version, "memory", "memory.events"))
        ctx.MemoryPressure = parse_cgroup_pressure(read_cgroup_value(entries, version, "memory", "memory.pressure"))
        ctx.CPUPressure = parse_cgroup_pressure(read_cgroup_value(entries, version, "cpu", "cpu.pressure"))
        ctx.IOPressure = parse_cgroup_pressure(read_cgroup_value(entries, version, "io", "io.pressure"))
        ctx.IOMax = parse_cgroup_io_table(read_cgroup_value(entries, version, "io", "io.max"))
        ctx.IOStat = parse_cgroup_io_table(read_cgroup_value(entries, version, "io", "io.stat"))
    else:
        quota = read_cgroup_value(entries, version, "cpu", "cpu.cfs_quota_us")
        period = read_cgroup_value(entries, version, "cpu", "cpu.cfs_period_us")
        ctx.CPUQuotaUS = int_or_zero(quota) if quota and quota != "-1" else 0
        ctx.CPUPeriodUS = int_or_zero(period)
        usage_ns = int_or_zero(read_cgroup_value(entries, version, "cpuacct", "cpuacct.usage"))
        ctx.CPUUsageUS = usage_ns // 1000 if usage_ns else 0
        ctx.MemoryCurrent = parse_cgroup_int(read_cgroup_value(entries, version, "memory", "memory.usage_in_bytes"))
        ctx.MemoryMax = parse_cgroup_int(read_cgroup_value(entries, version, "memory", "memory.limit_in_bytes"))
        ctx.PidsCurrent = parse_cgroup_int(read_cgroup_value(entries, version, "pids", "pids.current"))
        ctx.PidsMax = parse_cgroup_int(read_cgroup_value(entries, version, "pids", "pids.max"))
        ctx.MemoryEvents = parse_cgroup_kv_ints(read_cgroup_value(entries, version, "memory", "memory.oom_control"))
        merge_cgroup_io_value(ctx.IOMax, read_cgroup_value(entries, version, "blkio", "blkio.throttle.read_bps_device"), "rbps")
        merge_cgroup_io_value(ctx.IOMax, read_cgroup_value(entries, version, "blkio", "blkio.throttle.write_bps_device"), "wbps")
        merge_cgroup_io_value(ctx.IOMax, read_cgroup_value(entries, version, "blkio", "blkio.throttle.read_iops_device"), "riops")
        merge_cgroup_io_value(ctx.IOMax, read_cgroup_value(entries, version, "blkio", "blkio.throttle.write_iops_device"), "wiops")
        io_bytes = (
            read_cgroup_value(entries, version, "blkio", "blkio.throttle.io_service_bytes")
            or read_cgroup_value(entries, version, "blkio", "blkio.io_service_bytes")
        )
        io_ops = (
            read_cgroup_value(entries, version, "blkio", "blkio.throttle.io_serviced")
            or read_cgroup_value(entries, version, "blkio", "blkio.io_serviced")
        )
        merge_cgroup_io_stat(ctx.IOStat, io_bytes, "rbytes", "wbytes")
        merge_cgroup_io_stat(ctx.IOStat, io_ops, "rios", "wios")
    return ctx


def is_binary_deleted(pid: int) -> bool:
    """EN: Check whether binary deleted.
    RU: Проверяет, выполняется ли binary deleted.
    """

    try:
        return os.readlink("/proc/%d/exe" % pid).endswith(" (deleted)")
    except OSError:
        return False


def is_dual_stack_enabled() -> bool:
    """EN: Check whether dual stack enabled.
    RU: Проверяет, выполняется ли dual stack enabled.
    """

    data = read_text("/proc/sys/net/ipv6/bindv6only", "0").strip()
    return data == "0"


def parse_addr(raw: str, ipv6: bool) -> Tuple[str, int]:
    """EN: Parse addr.
    RU: Разбирает addr.
    """

    parts = raw.split(":")
    if len(parts) < 2:
        return "", 0
    try:
        port = int(parts[1], 16)
    except ValueError:
        port = 0
    ip_hex = parts[0]
    try:
        b = bytes.fromhex(ip_hex)
    except ValueError:
        return ("::" if ipv6 else ""), port
    if ipv6:
        if len(b) != 16:
            return "::", port
        fixed = b"".join(b[i:i + 4][::-1] for i in range(0, 16, 4))
        try:
            return str(ipaddress.IPv6Address(fixed)), port
        except ipaddress.AddressValueError:
            return "::", port
    if len(b) < 4:
        return "", port
    return "%d.%d.%d.%d" % (b[3], b[2], b[1], b[0]), port


_SOCKET_CACHE = None  # type: Optional[Tuple[float, str, Dict[str, Socket]]]


def read_netns_inode(pid: int) -> str:
    """EN: Read netns inode.
    RU: Читает netns inode.
    """

    try:
        return parse_namespace_inode(os.readlink("/proc/%d/ns/net" % pid))
    except OSError:
        return ""


def netns_label(inode: str, host_inode: str) -> str:
    """EN: Helper for netns label.
    RU: Вспомогательная функция для netns label.
    """

    if not inode:
        return "unknown"
    if host_inode and inode == host_inode:
        return "host"
    return "ns:%s" % inode[-8:]


def read_sockets_from_net_dir(net_dir: str, netns_inode: str = "", host_netns_inode: str = "") -> Dict[str, Socket]:
    """Read tcp/udp socket tables from one procfs network directory.
    EN: net_dir is /proc/net or /proc/<pid>/net; namespace IDs annotate results.
    RU: net_dir - /proc/net или /proc/<pid>/net; namespace IDs помечают результат.
    """

    sockets = {}  # type: Dict[str, Socket]

    def parse(path: str, proto: str, ipv6: bool) -> None:
        """EN: Parse one procfs socket table.
        RU: Разбирает одну таблицу сокетов procfs.
        """

        data = read_text(path)
        if not data:
            return
        for line in data.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 10:
                continue
            addr, port = parse_addr(parts[1], ipv6)
            sockets[parts[9]] = Socket(
                Inode=parts[9],
                Port=port,
                Address=addr,
                State=TCP_STATE_MAP.get(parts[3], "UNKNOWN"),
                Protocol=proto,
                NetNS=netns_label(netns_inode, host_netns_inode),
                NetNSInode=netns_inode,
                IsolatedNetNS=bool(netns_inode and host_netns_inode and netns_inode != host_netns_inode),
            )

    parse(os.path.join(net_dir, "tcp"), "TCP", False)
    parse(os.path.join(net_dir, "tcp6"), "TCP6", True)
    parse(os.path.join(net_dir, "udp"), "UDP", False)
    parse(os.path.join(net_dir, "udp6"), "UDP6", True)
    return sockets


def read_sockets(cached: bool = False) -> Dict[str, Socket]:
    """EN: Read sockets.
    RU: Читает sockets.
    """

    global _SOCKET_CACHE
    host_inode = read_netns_inode(1)
    if cached and _SOCKET_CACHE and _SOCKET_CACHE[1] == host_inode and time.time() - _SOCKET_CACHE[0] < 2.0:
        return _SOCKET_CACHE[2]
    sockets = read_sockets_from_net_dir("/proc/net", host_inode, host_inode)
    if cached:
        _SOCKET_CACHE = (time.time(), host_inode, sockets)
    return sockets


def read_sockets_for_pid_netns(pid: int, host_netns_inode: str = "") -> Dict[str, Socket]:
    """Read sockets visible from a process network namespace.
    EN: pid selects /proc/<pid>/net; host_netns_inode avoids repeated host lookups.
    RU: pid выбирает /proc/<pid>/net; host_netns_inode избегает повторного чтения host.
    """

    # EN: Host /proc/net does not show sockets isolated in another netns.
    # RU: Host /proc/net не показывает сокеты, изолированные в другом netns.
    inode = read_netns_inode(pid)
    return read_sockets_from_net_dir("/proc/%d/net" % pid, inode, host_netns_inode or read_netns_inode(1))


def sockets_for_pid(pid: int) -> List[str]:
    """EN: Helper for sockets for PID.
    RU: Вспомогательная функция для sockets for PID.
    """

    fd_dir = "/proc/%d/fd" % pid
    out = []
    seen = set()
    try:
        names = os.listdir(fd_dir)
    except OSError:
        return out
    for name in names:
        try:
            link = os.readlink(os.path.join(fd_dir, name))
        except OSError:
            continue
        if link.startswith("socket:[") and link.endswith("]"):
            inode = link[len("socket:["):-1]
            if inode not in seen:
                seen.add(inode)
                out.append(inode)
    return out


def read_process(pid: int) -> Process:
    """Build a process snapshot from procfs or ps fallback.
    EN: pid is a host PID; raises WitrError if the process vanishes or cannot be parsed.
    RU: pid - host PID; WitrError если процесс исчез или его нельзя разобрать.
    Returns/Возвращает: Process populated with best-effort metadata.
    """

    if not is_linux():
        return read_process_ps(pid)
    proc_dir = "/proc/%d" % pid
    if not os.path.exists(proc_dir):
        raise WitrError("process %d does not exist" % pid)
    raw_stat = read_text(os.path.join(proc_dir, "stat"))
    if not raw_stat:
        raise WitrError("process %d disappeared during read" % pid)
    try:
        comm, fields_after = parse_proc_stat(raw_stat)
    except WitrError:
        raise WitrError("invalid stat format for pid %d" % pid)
    if len(fields_after) < 22:
        raise WitrError("unexpected stat format for pid %d: got %d fields" % (pid, len(fields_after)))

    env = []
    env_bytes = read_bytes(os.path.join(proc_dir, "environ"))
    if env_bytes:
        env = [x.decode("utf-8", "replace") for x in env_bytes.split(b"\x00") if x]

    try:
        cwd = os.readlink(os.path.join(proc_dir, "cwd"))
    except OSError:
        cwd = "unknown"
    try:
        exe = os.readlink(os.path.join(proc_dir, "exe"))
    except OSError:
        exe = ""

    ppid = int(fields_after[1])
    state = fields_after[0][:1] if fields_after[0] else ""
    start_ticks = int(fields_after[19])
    started_at = proc_started_at(start_ticks)
    health = "healthy"
    if state == "Z":
        health = "zombie"
    elif state == "T":
        health = "stopped"

    utime = float(fields_after[11])
    stime = float(fields_after[12])
    total_cpu = (utime + stime) / float(ticks_per_second())
    rss_pages = float(fields_after[21])
    mem_bytes = int(rss_pages * os.sysconf("SC_PAGE_SIZE"))
    if total_cpu > 60 * 60 * 2:
        health = "high-cpu"
    if mem_bytes / (1024 * 1024) > 1024:
        health = "high-mem"

    forked = "forked" if ppid != 1 and comm != "systemd" else "not-forked"
    cmdline_bytes = read_bytes(os.path.join(proc_dir, "cmdline"))
    cmdline = ""
    if cmdline_bytes:
        cmdline = cmdline_bytes.replace(b"\x00", b" ").decode("utf-8", "replace").strip()
    display_name = derive_display_command(comm, cmdline) or comm

    host_netns = read_netns_inode(1)
    proc_netns = read_netns_inode(pid)
    # EN: For containers, socket inode lookup must use the process netns table.
    # RU: Для контейнеров socket inode lookup должен читать таблицу netns процесса.
    if proc_netns and host_netns and proc_netns != host_netns:
        sockets = read_sockets_for_pid_netns(pid, host_netns)
    else:
        sockets = read_sockets(cached=True)
    inodes = sockets_for_pid(pid)
    proc_sockets = []
    ipv4_listeners = set()
    for inode in inodes:
        s = sockets.get(inode)
        if s and s.State == "LISTEN" and s.Address == "0.0.0.0":
            ipv4_listeners.add(s.Port)
    dual_stack = is_dual_stack_enabled()
    for inode in inodes:
        s = sockets.get(inode)
        if not s:
            continue
        proc_sockets.append(s)
        if dual_stack and s.State == "LISTEN" and s.Address == "::" and s.Port not in ipv4_listeners:
            proto = s.Protocol[:-1] if s.Protocol.endswith("6") else s.Protocol
            proc_sockets.append(Socket(Inode=s.Inode, Port=s.Port, Address="0.0.0.0",
                                       State=s.State, Protocol=proto, NetNS=s.NetNS,
                                       NetNSInode=s.NetNSInode, IsolatedNetNS=s.IsolatedNetNS))

    container = detect_container_label(pid, env)
    if comm == "docker-proxy" and not container:
        container = resolve_docker_proxy_container(cmdline)
    service = detect_process_service(pid)
    git_repo, git_branch = detect_git_info(cwd)

    return Process(
        PID=pid,
        PPID=ppid,
        Command=display_name,
        Cmdline=cmdline,
        Exe=exe,
        StartedAt=started_at,
        User=read_user(pid),
        MemoryRSS=mem_bytes,
        WorkingDir=cwd,
        GitRepo=git_repo,
        GitBranch=git_branch,
        Container=container,
        Service=service,
        Sockets=proc_sockets,
        Health=health,
        Forked=forked,
        Env=env,
        ExeDeleted=is_binary_deleted(pid),
        Capabilities=read_capabilities(pid),
    )


def read_process_ps(pid: int) -> Process:
    """EN: Read process ps.
    RU: Читает process ps.
    """

    ps_env = dict(os.environ)
    ps_env.update({"LC_ALL": "C", "LANG": "C"})
    out = run_cmd(["ps", "-p", str(pid), "-o", "pid=,ppid=,user=,lstart=,pcpu=,rss=,pmem=,args="], env=ps_env)
    if not out or not out.strip():
        raise WitrError("process %d does not exist" % pid)
    line = out.strip().splitlines()[0]
    parts = line.split()
    if len(parts) < 11:
        raise WitrError("could not parse process %d" % pid)
    cmdline = " ".join(parts[11:]) if len(parts) > 11 else ""
    started = read_proc_started_at(pid)
    try:
        started = started or _dt.datetime.strptime(" ".join(parts[3:8]), "%a %b %d %H:%M:%S %Y").astimezone()
    except ValueError:
        pass
    return Process(
        PID=int(parts[0]),
        PPID=int(parts[1]),
        User=parts[2],
        StartedAt=started,
        CPUPercent=float_or_zero(parts[8]),
        MemoryRSS=int(float_or_zero(parts[9]) * 1024),
        MemoryPercent=float_or_zero(parts[10]),
        Command=extract_executable_name(cmdline) or (parts[11] if len(parts) > 11 else ""),
        Cmdline=cmdline,
        WorkingDir="unknown",
        Health="healthy",
        Forked="forked",
        Env=[],
    )


def detect_process_service(pid: int) -> str:
    """EN: Detect process service.
    RU: Определяет process service.
    """

    out = run_cmd(["systemctl", "status", str(pid)], timeout=2.0)
    if not out or "Loaded: loaded" not in out:
        return ""
    for line in out.splitlines():
        stripped = line.strip()
        if stripped.startswith("Loaded:") and ".service" in stripped:
            for part in stripped.split():
                if part.endswith(".service"):
                    return part
    return ""


def resolve_ancestry(pid: int) -> List[Process]:
    """Walk parent processes from a PID up to init.
    EN: pid is the starting host PID; returns root-to-leaf ancestry.
    RU: pid - начальный host PID; возвращает ancestry от root к leaf.
    Raises/Исключения: WitrError when no ancestry can be collected.
    """

    chain = []
    seen = set()
    current = pid
    while current > 0 and current not in seen:
        seen.add(current)
        try:
            proc = read_process(current)
        except WitrError:
            break
        chain.append(proc)
        if proc.PPID == 0 or proc.PID == 1:
            break
        current = proc.PPID
    if not chain:
        raise WitrError("no process ancestry found")
    chain.reverse()
    return chain


def list_process_snapshot() -> List[Process]:
    """EN: List process snapshot.
    RU: Строит список process snapshot.
    """

    if is_linux():
        out = []
        try:
            entries = os.listdir("/proc")
        except OSError as exc:
            raise WitrError("read /proc: %s" % exc)
        for name in entries:
            if not name.isdigit():
                continue
            pid = int(name)
            raw = read_text("/proc/%d/stat" % pid)
            if not raw:
                continue
            try:
                comm, rest = parse_proc_stat(raw)
            except WitrError:
                continue
            if len(rest) < 2:
                continue
            try:
                ppid = int(rest[1])
            except ValueError:
                continue
            out.append(Process(PID=pid, PPID=ppid, Command=comm))
        return out
    procs = list_processes()
    return [Process(PID=p.PID, PPID=p.PPID, Command=p.Command) for p in procs]


def list_processes() -> List[Process]:
    """List running processes for CLI resolution and TUI tables.
    EN: Uses ps for rich columns and falls back to procfs snapshots.
    RU: Использует ps для богатых колонок и fallback на procfs snapshots.
    """

    ps_env = dict(os.environ)
    ps_env.update({"LC_ALL": "C", "LANG": "C"})
    out = run_cmd(["ps", "-axo", "pid,ppid,user,lstart,%cpu,rss,%mem,args"], timeout=4.0, env=ps_env)
    if not out:
        return list_process_snapshot()
    lines = out.strip().splitlines()
    processes = []
    for line in lines[1:]:
        parts = line.split()
        if len(parts) < 11:
            continue
        try:
            pid = int(parts[0])
            ppid = int(parts[1])
            cpu = float_or_zero(parts[8])
            rss = int(float_or_zero(parts[9])) * 1024
            mem = float_or_zero(parts[10])
        except ValueError:
            continue
        started = read_proc_started_at(pid)
        try:
            started = started or _dt.datetime.strptime(" ".join(parts[3:8]), "%a %b %d %H:%M:%S %Y").astimezone()
        except ValueError:
            pass
        cmdline = " ".join(parts[11:]) if len(parts) > 11 else ""
        command = extract_executable_name(cmdline) or (parts[11] if len(parts) > 11 else "")
        if not command:
            continue
        processes.append(Process(
            PID=pid,
            PPID=ppid,
            User=parts[2],
            StartedAt=started,
            CPUPercent=cpu,
            MemoryRSS=rss,
            MemoryPercent=mem,
            Command=command,
            Cmdline=cmdline or command,
        ))
    return processes


def float_or_zero(s: str) -> float:
    """EN: Helper for float or zero.
    RU: Вспомогательная функция для float or zero.
    """

    try:
        return float(s)
    except (TypeError, ValueError):
        return 0.0


def matches_exact_token(cmdline: str, name: str) -> bool:
    """EN: Check whether exact token matches.
    RU: Проверяет совпадение exact token.
    """

    for part in cmdline.split():
        if part == name:
            return True
        normalized = part.replace("\\", "/")
        for seg in normalized.split("/"):
            if seg == name:
                return True
    return False


def resolve_systemd_service_main_pid(name: str) -> int:
    """EN: Resolve systemd service main PID.
    RU: Определяет systemd service main PID.
    """

    svc = name if name.endswith(".service") else name + ".service"
    out = run_cmd(["systemctl", "show", "-p", "MainPID", "--value", "--", svc], timeout=2.0)
    if not out:
        return 0
    try:
        pid = int(out.strip())
    except ValueError:
        return 0
    return pid if pid > 0 else 0


def resolve_name(name: str, exact: bool) -> List[int]:
    """Resolve a process or systemd service name to PIDs.
    EN: name is matched exactly or fuzzily depending on exact.
    RU: name сопоставляется exact или fuzzy в зависимости от exact.
    Raises/Исключения: WitrError when no process or service matches.
    """

    if not name.strip():
        raise WitrError('no running process or service named "%s"' % name)
    lower_name = name.lower()
    matches = []
    self_pid = os.getpid()
    ignored = None  # type: Optional[set]

    def is_ignored(pid: int) -> bool:
        """EN: Check whether ignored.
        RU: Проверяет, выполняется ли ignored.
        """

        nonlocal ignored
        if pid == self_pid:
            return True
        if ignored is None:
            ignored = {self_pid}
            try:
                for p in resolve_ancestry(self_pid):
                    ignored.add(p.PID)
            except WitrError:
                pass
        return pid in ignored

    if is_linux():
        try:
            entries = os.listdir("/proc")
        except OSError:
            entries = []
        for entry in entries:
            if not entry.isdigit():
                continue
            pid = int(entry)
            if lower_name == str(pid) or is_ignored(pid):
                continue
            comm = read_text("/proc/%s/comm" % entry).strip().lower()
            if comm:
                ok = comm == lower_name if exact else lower_name in comm
                if ok and "grep" not in comm:
                    matches.append(pid)
                    continue
            cmd = get_cmdline(pid)
            cmd_lower = cmd.lower()
            ok = matches_exact_token(cmd_lower, lower_name) if exact else lower_name in cmd_lower
            if ok and "grep" not in cmd_lower:
                matches.append(pid)
    else:
        for p in list_processes():
            if lower_name == str(p.PID) or p.PID == self_pid:
                continue
            hay = "%s %s" % (p.Command.lower(), p.Cmdline.lower())
            ok = (p.Command.lower() == lower_name or matches_exact_token(p.Cmdline.lower(), lower_name)) if exact else lower_name in hay
            if ok:
                matches.append(p.PID)

    service_pid = resolve_systemd_service_main_pid(name)
    unique = []
    seen = set()
    for pid in matches:
        if pid == service_pid or pid in seen:
            continue
        seen.add(pid)
        unique.append(pid)
    unique.sort()
    pids = ([service_pid] if service_pid > 0 else []) + unique
    if not pids:
        raise WitrError('no running process or service named "%s"' % name)
    return pids


def find_socket_inodes(port: int, listeners_only: bool) -> Dict[str, bool]:
    """EN: Find socket inodes.
    RU: Находит socket inodes.
    """

    inodes = {}
    target_hex = "%04X" % port
    specs = [
        ("/proc/net/tcp", True),
        ("/proc/net/tcp6", True),
        ("/proc/net/udp", False),
        ("/proc/net/udp6", False),
    ]
    for path, is_tcp in specs:
        data = read_text(path)
        if not data:
            continue
        for line in data.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 10:
                continue
            local = parts[1].split(":")
            remote = parts[2].split(":")
            if len(local) != 2:
                continue
            state = parts[3]
            if is_tcp:
                if listeners_only and state != "0A":
                    continue
            else:
                if state not in ("07", "01"):
                    continue
            matched = local[1] == target_hex
            if not listeners_only and not matched and len(remote) == 2:
                matched = remote[1] == target_hex
            if matched:
                inodes[parts[9]] = True
    if not inodes:
        if listeners_only:
            raise WitrError("no process listening on port %d" % port)
        raise WitrError("no process bound to or connected on port %d" % port)
    return inodes


def resolve_port(port: int) -> List[int]:
    """Resolve a TCP/UDP port to owning PIDs.
    EN: port is numeric; listeners are preferred and external tools fill gaps.
    RU: port - число; listeners приоритетны, external tools дополняют пробелы.
    Raises/Исключения: WitrError when the port is not owned by any process.
    """

    if not is_linux():
        return resolve_port_external(port)
    ports = list_open_ports()
    matches = [item for item in ports if item.Port == port and item.State == "LISTEN"]
    first_err = WitrError("no process listening on port %d" % port)
    if not matches:
        matches = [item for item in ports if item.Port == port]
    if not matches:
        raise first_err
    pids = set(item.PID for item in matches)
    result = [pid for pid in pids if not (len(pids) > 1 and pid == 1)]
    result.sort()
    if not result:
        raise WitrError("socket found but owning process not detected")
    return result


def resolve_port_external(port: int) -> List[int]:
    """EN: Resolve port external.
    RU: Определяет port external.
    """

    out = run_cmd(["lsof", "-nP", "-iTCP:%d" % port, "-sTCP:LISTEN", "-t"], timeout=3.0)
    pids = []
    if out:
        for line in out.splitlines():
            try:
                pids.append(int(line.strip()))
            except ValueError:
                pass
    if not pids:
        out = run_cmd(["netstat", "-anv"], timeout=4.0) or run_cmd(["netstat", "-ano"], timeout=4.0)
        if out:
            rx = re.compile(r"[:.]%d\s+.*\bLISTEN\w*\b.*?(\d+)\s*$" % port)
            for line in out.splitlines():
                m = rx.search(line)
                if m:
                    try:
                        pids.append(int(m.group(1)))
                    except ValueError:
                        pass
    if not pids:
        raise WitrError("no process listening on port %d" % port)
    return sorted(set(pids))


def resolve_file(path: str) -> List[int]:
    """Resolve a file path to PIDs that currently reference it.
    EN: path is normalized with realpath; raises WitrError when not found in fds.
    RU: path нормализуется realpath; WitrError если файл не найден в fds.
    """

    if not is_linux():
        out = run_cmd(["lsof", "-t", "--", path], timeout=4.0)
        pids = []
        if out:
            for line in out.splitlines():
                try:
                    pids.append(int(line.strip()))
                except ValueError:
                    pass
        if not pids:
            raise WitrError("no process found holding file: %s" % os.path.abspath(path))
        return sorted(set(pids))

    abs_path = os.path.abspath(path)
    try:
        real_path = os.path.realpath(abs_path)
    except OSError:
        real_path = abs_path
    pids = []
    try:
        entries = os.listdir("/proc")
    except OSError as exc:
        raise WitrError("failed to read /proc: %s" % exc)
    for entry in entries:
        if not entry.isdigit():
            continue
        fd_dir = "/proc/%s/fd" % entry
        try:
            fds = os.listdir(fd_dir)
        except OSError:
            continue
        for fd in fds:
            try:
                link = os.readlink(os.path.join(fd_dir, fd))
            except OSError:
                continue
            if link == real_path or link == abs_path:
                pids.append(int(entry))
                break
    if not pids:
        raise WitrError("no process found holding file: %s" % abs_path)
    return sorted(set(pids))


def resolve_target(target: Target, exact: bool) -> List[int]:
    """Dispatch a target to the matching resolver.
    EN: target.Type selects PID, port, file, or name resolution.
    RU: target.Type выбирает resolution по PID, port, file или name.
    Raises/Исключения: WitrError for unsupported target types or invalid values.
    """

    val = target.Value.strip()
    if target.Type == TARGET_PID:
        try:
            pid = int(val)
        except ValueError:
            raise WitrError("invalid pid")
        if pid <= 0:
            raise WitrError("invalid pid: must be a positive integer")
        return [pid]
    if target.Type == TARGET_PORT:
        try:
            port = int(val)
        except ValueError:
            raise WitrError("invalid port")
        if port < 1 or port > 65535:
            raise WitrError("invalid port: must be between 1 and 65535")
        return resolve_port(port)
    if target.Type == TARGET_NAME:
        return resolve_name(val, exact)
    if target.Type == TARGET_FILE:
        return resolve_file(val)
    raise WitrError("unknown target")


def is_systemd_running() -> bool:
    """EN: Check whether systemd running.
    RU: Проверяет, выполняется ли systemd running.
    """

    return os.path.exists("/run/systemd/system")


def get_unit_name_from_cgroup(pid: int) -> str:
    """EN: Get unit name from cgroup.
    RU: Получает unit name from cgroup.
    """

    data = read_text("/proc/%d/cgroup" % pid)
    for line in data.splitlines():
        parts = line.split(":", 2)
        if len(parts) < 3:
            continue
        controllers, path = parts[1], parts[2].strip()
        if controllers == "" or "systemd" in controllers:
            for part in reversed(path.split("/")):
                if part.endswith(".service") or part.endswith(".scope"):
                    return part
    return ""


def query_systemd_properties(props: Sequence[str], target: str) -> Dict[str, str]:
    """EN: Query systemd properties.
    RU: Запрашивает systemd properties.
    """

    args = ["systemctl", "show"]
    for prop in props:
        args.extend(["-p", prop])
    args.extend(["--", target])
    out = run_cmd(args, timeout=2.0)
    result = {}
    if not out:
        return result
    for line in out.strip().splitlines():
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        val = val.strip()
        if val and val.lower() not in ("n/a", "not-found") and "not set" not in val:
            result[key] = val
    return result


def systemd_status_summary(unit: str) -> str:
    """EN: Helper for systemd status summary.
    RU: Вспомогательная функция для systemd status summary.
    """

    if not unit:
        return ""
    out = run_cmd(["systemctl", "--no-pager", "--lines=3", "status", unit], timeout=2.0)
    if not out:
        return ""
    lines = []
    for raw in out.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("Docs:") or line.startswith("Tasks:") or line.startswith("Memory:"):
            continue
        lines.append(line)
        if len(lines) >= 4:
            break
    return " | ".join(lines)


def resolve_systemd_properties(pid: int) -> Dict[str, str]:
    """EN: Resolve systemd properties.
    RU: Определяет systemd properties.
    """

    result = {}
    unit = get_unit_name_from_cgroup(pid)
    if unit:
        result["UnitName"] = unit
    targets = []
    if unit:
        targets.append(unit)
    targets.append(str(pid))
    props = [
        "Description", "FragmentPath", "SourcePath", "LoadState", "ActiveState",
        "SubState", "UnitFileState", "Type", "MainPID", "ExecMainPID",
        "ControlGroup", "Slice", "NRestarts", "Restart", "RestartUSec",
        "User", "Group", "DynamicUser", "WorkingDirectory", "RootDirectory",
        "ExecStart", "ExecStartPre", "ExecStartPost", "EnvironmentFiles",
        "TriggeredBy", "Triggers", "InvocationID", "ActiveEnterTimestamp",
        "ExecMainStartTimestamp",
    ]
    for target in targets:
        values = query_systemd_properties(props, target)
        if not result.get("Description") and values.get("Description"):
            result["Description"] = values["Description"]
        if not result.get("UnitFile"):
            if values.get("FragmentPath"):
                result["UnitFile"] = values["FragmentPath"]
            elif values.get("SourcePath"):
                result["UnitFile"] = values["SourcePath"]
        if not result.get("NRestarts") and values.get("NRestarts"):
            result["NRestarts"] = values["NRestarts"]
        for key in (
            "LoadState", "ActiveState", "SubState", "UnitFileState", "Type",
            "MainPID", "ExecMainPID", "ControlGroup", "Slice", "Restart",
            "RestartUSec", "User", "Group", "DynamicUser", "WorkingDirectory",
            "RootDirectory", "ExecStart", "ExecStartPre", "ExecStartPost",
            "EnvironmentFiles", "TriggeredBy", "Triggers", "InvocationID",
            "ActiveEnterTimestamp", "ExecMainStartTimestamp",
        ):
            if not result.get(key) and values.get(key):
                result[key] = values[key]
    if result.get("UnitName"):
        summary = systemd_status_summary(result["UnitName"])
        if summary:
            result["StatusSummary"] = summary
    return result


def extract_timer_spec(raw: str) -> str:
    """EN: Extract timer spec.
    RU: Извлекает timer spec.
    """

    if not raw:
        return ""
    for prefix in ("OnCalendar=", "OnUnitActiveUSec=", "OnBootUSec=", "OnUnitInactiveUSec="):
        idx = raw.find(prefix)
        if idx == -1:
            continue
        after = raw[idx + len(prefix):]
        cut = len(after)
        for ch in (";", "}"):
            pos = after.find(ch)
            if pos != -1:
                cut = min(cut, pos)
        after = after[:cut].strip()
        if not after:
            continue
        if prefix.startswith("OnBoot"):
            return "every boot + " + after
        if prefix.startswith("OnUnitActive"):
            return "every " + after
        if prefix.startswith("OnUnitInactive"):
            return "every " + after + " after idle"
        return after
    return ""


def format_relative_time(value: _dt.datetime) -> str:
    """EN: Format relative time.
    RU: Форматирует relative time.
    """

    delta = now_local() - value
    future = delta.total_seconds() < 0
    seconds = abs(delta.total_seconds())
    if seconds < 60:
        return "in <1 min" if future else "<1 min ago"
    if seconds < 3600:
        n = int(seconds // 60)
        return "in %d min" % n if future else "%d min ago" % n
    if seconds < 86400:
        n = int(seconds // 3600)
        return "in %dh" % n if future else "%dh ago" % n
    n = int(seconds // 86400)
    return "in %dd" % n if future else "%dd ago" % n


def resolve_timer_schedule(timer_unit: str) -> str:
    """EN: Resolve timer schedule.
    RU: Определяет timer schedule.
    """

    props = query_systemd_properties(
        ["TimersCalendar", "TimersMonotonic", "LastTriggerUSec", "NextElapseUSecRealtime"],
        timer_unit,
    )
    if not props:
        return ""
    schedule = extract_timer_spec(props.get("TimersCalendar", "")) or extract_timer_spec(props.get("TimersMonotonic", ""))
    if not schedule:
        return ""
    parts = [schedule]
    return ", ".join(parts)


def detect_container_source(ancestry: Sequence[Process]) -> Optional[Source]:
    """EN: Detect container source.
    RU: Определяет container source.
    """

    for proc in ancestry:
        data = read_text("/proc/%d/cgroup" % proc.PID)
        if not data:
            continue
        if "docker" in data:
            return Source(Type=SOURCE_CONTAINER, Name="docker")
        if "podman" in data or "libpod" in data:
            return Source(Type=SOURCE_CONTAINER, Name="podman")
        if "kubepods" in data:
            return Source(Type=SOURCE_CONTAINER, Name="kubernetes")
        if "colima" in data:
            return Source(Type=SOURCE_CONTAINER, Name="colima")
        if "containerd" in data:
            return Source(Type=SOURCE_CONTAINER, Name="containerd")
    if ancestry:
        for entry in ancestry[-1].Env:
            if entry.startswith("SNAP_NAME="):
                return Source(Type=SOURCE_CONTAINER, Name="snap")
            if entry.startswith("FLATPAK_ID="):
                return Source(Type=SOURCE_CONTAINER, Name="flatpak")
    return None


def detect_ssh(ancestry: Sequence[Process]) -> Optional[Source]:
    """EN: Detect SSH.
    RU: Определяет SSH.
    """

    if len(ancestry) < 2:
        return None
    has_sshd = False
    for proc in ancestry[:-1]:
        base = os.path.basename(proc.Command)
        if base in ("sshd", "sshd.exe") or base.startswith("sshd:"):
            has_sshd = True
            break
    if not has_sshd:
        return None
    target = ancestry[-1]
    remote_ip = ""
    tty = ""
    for proc in reversed(ancestry):
        if remote_ip:
            break
        for entry in proc.Env:
            if "=" not in entry:
                continue
            key, val = entry.split("=", 1)
            if key == "SSH_CLIENT" and val.split():
                remote_ip = val.split()[0]
            elif key == "SSH_CONNECTION" and not remote_ip and val.split():
                remote_ip = val.split()[0]
            elif key == "SSH_TTY" and not tty:
                tty = val
    desc = "SSH session"
    if remote_ip:
        if tty:
            desc = "SSH session from %s (%s@%s)" % (remote_ip, target.User, tty.replace("/dev/", "", 1))
        elif target.User:
            desc = "SSH session from %s (%s)" % (remote_ip, target.User)
        else:
            desc = "SSH session from %s" % remote_ip
    return Source(Type=SOURCE_SSH, Name="sshd", Description=desc)


def find_env_var(ancestry: Sequence[Process], key: str) -> str:
    """EN: Find env var.
    RU: Находит env var.
    """

    for proc in reversed(ancestry):
        for entry in proc.Env:
            if "=" not in entry:
                continue
            k, v = entry.split("=", 1)
            if k == key:
                return v
    return ""


def enrich_multiplexer(src: Source, ancestry: Sequence[Process]) -> None:
    """EN: Enrich multiplexer.
    RU: Дополняет multiplexer.
    """

    for proc in ancestry[:-1]:
        base = os.path.basename(proc.Command)
        if base == "tmux" or base.startswith("tmux:"):
            session = find_env_var(ancestry, "TMUX")
            desc = "tmux session"
            if session:
                path = session.split(",", 1)[0]
                desc = "tmux session '%s'" % os.path.basename(path)
            src.Description = desc
            return
        if base == "screen" or base.startswith("SCREEN"):
            session = find_env_var(ancestry, "STY")
            src.Description = "screen session '%s'" % session if session else "screen session"
            return


def detect_shell(ancestry: Sequence[Process]) -> Optional[Source]:
    """EN: Detect shell.
    RU: Определяет shell.
    """

    for i in range(len(ancestry) - 2, -1, -1):
        base = os.path.basename(ancestry[i].Command)
        lower_base = base.lower()
        if base in SHELLS:
            src = Source(Type=SOURCE_SHELL, Name=base)
            enrich_multiplexer(src, ancestry)
            return src
        lookup = lower_base
        for ext in (".exe", ".cmd", ".bat", ".com"):
            if lookup.endswith(ext):
                lookup = lookup[:-len(ext)]
                break
        if lookup in USER_TOOLS:
            src = Source(Type=SOURCE_SHELL, Name=base)
            enrich_multiplexer(src, ancestry)
            return src
        if base.startswith("python") or base.startswith("node"):
            src = Source(Type=SOURCE_SHELL, Name=base)
            enrich_multiplexer(src, ancestry)
            return src
    return None


def detect_systemd(ancestry: Sequence[Process]) -> Optional[Source]:
    """EN: Detect systemd.
    RU: Определяет systemd.
    """

    if not is_linux() or not is_systemd_running():
        return None
    if not any(proc.PID == 1 for proc in ancestry):
        return None
    target = ancestry[-1]
    props = resolve_systemd_properties(target.PID)
    details = {}
    for key in (
        "LoadState", "ActiveState", "SubState", "UnitFileState", "Type",
        "MainPID", "ExecMainPID", "ControlGroup", "Slice", "NRestarts",
        "Restart", "RestartUSec", "User", "Group", "DynamicUser",
        "WorkingDirectory", "RootDirectory", "ExecStart", "ExecStartPre",
        "ExecStartPost", "EnvironmentFiles", "TriggeredBy", "Triggers",
        "InvocationID", "ActiveEnterTimestamp", "ExecMainStartTimestamp",
        "StatusSummary",
    ):
        if props.get(key):
            details[key] = props[key]
    src = Source(
        Type=SOURCE_SYSTEMD,
        Name=props.get("UnitName", ""),
        Description=props.get("Description", ""),
        UnitFile=props.get("UnitFile", ""),
        Details=details,
    )
    unit = props.get("UnitName", "")
    if unit.endswith(".service"):
        schedule = resolve_timer_schedule(unit[:-8] + ".timer")
        if schedule:
            src.Details["schedule"] = schedule
    return src


def detect_supervisor(ancestry: Sequence[Process]) -> Optional[Source]:
    """EN: Detect supervisor.
    RU: Определяет supervisor.
    """

    has_shell = any(os.path.basename(proc.Command) in SHELLS for proc in ancestry)
    for proc in ancestry:
        base = os.path.basename(proc.Command)
        lower_base = base.lower()
        if base == "init" and not has_shell:
            return Source(Type=SOURCE_SUPERVISOR, Name="init")
        label = KNOWN_SUPERVISORS.get(lower_base)
        if label:
            if label == "init" and has_shell:
                continue
            return Source(Type=SOURCE_SUPERVISOR, Name=label)
        for token in proc.Cmdline.lower().split():
            if token.startswith("-") or "=" in token:
                continue
            label = KNOWN_SUPERVISORS.get(os.path.basename(token))
            if label:
                if label == "init" and has_shell:
                    continue
                return Source(Type=SOURCE_SUPERVISOR, Name=label)
    return None


def detect_cron(ancestry: Sequence[Process]) -> Optional[Source]:
    """EN: Detect cron.
    RU: Определяет cron.
    """

    for proc in ancestry:
        base = os.path.basename(proc.Command)
        if base in ("cron", "crond"):
            return Source(Type=SOURCE_CRON, Name="cron")
    return None


def detect_init(ancestry: Sequence[Process]) -> Optional[Source]:
    """EN: Detect init.
    RU: Определяет init.
    """

    if not ancestry or ancestry[0].PID != 1:
        return None
    has_shell = False
    for proc in ancestry[1:-1]:
        if os.path.basename(proc.Command).lower() in SHELLS:
            has_shell = True
            break
    if has_shell:
        return None
    root = ancestry[0]
    return Source(Type=SOURCE_INIT, Name=root.Command or "init", Details={"pid": "1", "comm": root.Command})


def detect_source(ancestry: Sequence[Process]) -> Source:
    """Infer how a process was launched from its ancestry.
    EN: ancestry must be ordered root-to-target; returns SOURCE_UNKNOWN if no detector matches.
    RU: ancestry должен идти root-to-target; возвращает SOURCE_UNKNOWN без совпадений.
    """

    for fn in (
        detect_container_source,
        detect_ssh,
        detect_shell,
        detect_systemd,
        detect_supervisor,
        detect_cron,
        detect_init,
    ):
        src = fn(ancestry)
        if src:
            return src
    return Source(Type=SOURCE_UNKNOWN)


def is_public_bind(sockets: Sequence[Socket]) -> bool:
    """EN: Check whether public bind.
    RU: Проверяет, выполняется ли public bind.
    """

    return any(s.State == "LISTEN" and s.Address in ("0.0.0.0", "::") for s in sockets)


def host_listening_port_keys() -> set:
    """EN: Helper for host listening port keys.
    RU: Вспомогательная функция для host listening port keys.
    """

    keys = set()
    try:
        sockets = read_sockets(cached=True)
    except Exception:
        return keys
    for sock in sockets.values():
        if sock.State == "LISTEN" and sock.Port > 0:
            proto = sock.Protocol[:-1] if sock.Protocol.endswith("6") else sock.Protocol
            keys.add((proto, sock.Port))
    return keys


def internal_only_listeners(proc: Process) -> List[Socket]:
    """EN: Helper for internal only listeners.
    RU: Вспомогательная функция для internal only listeners.
    """

    host_keys = host_listening_port_keys()
    out = []
    seen = set()
    for sock in proc.Sockets:
        if sock.State != "LISTEN" or sock.Port <= 0 or not sock.IsolatedNetNS:
            continue
        proto = sock.Protocol[:-1] if sock.Protocol.endswith("6") else sock.Protocol
        key = (proto, sock.Port)
        if key not in host_keys and key not in seen:
            seen.add(key)
            out.append(sock)
    return out


def env_suspicious_warnings(env: Sequence[str]) -> List[str]:
    """EN: Helper for env suspicious warnings.
    RU: Вспомогательная функция для env suspicious warnings.
    """

    has_ld = False
    dyld_keys = set()
    for entry in env:
        if "=" not in entry:
            continue
        key, value = entry.split("=", 1)
        if not value:
            continue
        if key == "LD_PRELOAD":
            has_ld = True
        if key.startswith("DYLD_"):
            dyld_keys.add(key)
    out = []
    if has_ld:
        out.append("Process sets LD_PRELOAD (potential library injection)")
    if dyld_keys:
        out.append("Process sets DYLD_* variables (potential library injection): " + ", ".join(sorted(dyld_keys)))
    return out


def warnings_for(ancestry: Sequence[Process], src_type: Optional[str] = None) -> List[str]:
    """Generate ancestry and environment warnings.
    EN: ancestry is root-to-target; src_type can suppress source-specific false positives.
    RU: ancestry идет root-to-target; src_type помогает убрать source-specific false positives.
    """

    if not ancestry:
        return []
    out = []
    last = ancestry[-1]
    restart_count = 0
    last_cmd = ""
    for proc in ancestry:
        if proc.Command == last_cmd:
            restart_count += 1
        last_cmd = proc.Command
    if restart_count > 5:
        out.append("Process or ancestor restarted more than 5 times")
    if last.Health == "zombie":
        out.append("Process is a zombie (defunct)")
    elif last.Health == "stopped":
        out.append("Process is stopped (T state)")
    elif last.Health == "high-cpu":
        out.append("Process is using high CPU (>2h total)")
    elif last.Health == "high-mem":
        out.append("Process is using high memory (>1GB RSS)")
    if is_public_bind(last.Sockets):
        out.append("Process is listening on a public interface")
    if last.User == "root":
        out.append("Process is running as root")
    elif last.Capabilities:
        dangerous = [cap for cap in last.Capabilities if cap in DANGEROUS_CAPABILITIES]
        if dangerous:
            out.append("Process has dangerous capabilities: " + ", ".join(dangerous))
    st = src_type or detect_source(ancestry).Type
    if st == SOURCE_UNKNOWN:
        out.append("No known supervisor or service manager detected")
    if last.StartedAt and (now_local() - last.StartedAt).total_seconds() > 90 * 24 * 3600:
        out.append("Process has been running for over 90 days")
    if last.WorkingDir in SUSPICIOUS_DIRS:
        out.append("Process is running from a suspicious working directory: " + last.WorkingDir)
    if last.Container and not last.Container.startswith("snap:") and not last.Container.startswith("flatpak:"):
        out.append("No healthcheck detected for container (best effort)")
    if last.Service and last.Command:
        svc_core = last.Service
        for suffix in (".service", ".socket", ".timer", ".scope", ".slice", ".plist"):
            if svc_core.endswith(suffix):
                svc_core = svc_core[:-len(suffix)]
        svc_core = svc_core.lower()
        cmd_base = last.Command.lower()
        if svc_core and cmd_base and svc_core not in cmd_base and cmd_base not in svc_core:
            out.append("Service name and process name do not match")
    if last.ExeDeleted:
        out.append("Process is running from a deleted binary (potential library injection or pending update)")
    out.extend(env_suspicious_warnings(last.Env))
    return out


def context_warnings(proc: Process, ns_ctx: Optional[NamespaceContext],
                     cg_ctx: Optional[CgroupContext],
                     policy: Optional[RiskPolicy] = None) -> List[str]:
    """Generate warnings from collected runtime contexts.
    EN: proc is the target process; optional contexts add namespace/cgroup checks.
    RU: proc - целевой процесс; optional contexts добавляют namespace/cgroup checks.
    """

    policy = policy or default_risk_policy()
    out = []
    if ns_ctx and ns_ctx.IsolatedCount:
        isolated_names = [item.Name for item in ns_ctx.Namespaces if item.Isolated]
        if "pid" in isolated_names and ns_ctx.NSpid and ns_ctx.NSpid[-1] == 1:
            out.append("Process is PID 1 inside an isolated PID namespace")
        if "net" in isolated_names and is_public_bind(proc.Sockets):
            out.append("Process listens publicly inside an isolated network namespace")
        internal = internal_only_listeners(proc) if "net" in isolated_names else []
        if internal:
            ports = ", ".join("%s/%s" % (sock.Port, sock.Protocol) for sock in internal[:6])
            if len(internal) > 6:
                ports += ", ... +%d" % (len(internal) - 6)
            out.append("Port(s) listen only inside an isolated network namespace: " + ports)
    if cg_ctx:
        if cg_ctx.Runtime and not proc.Container:
            label = cg_ctx.Runtime
            if cg_ctx.ContainerID:
                label += " " + short_container_id(cg_ctx.ContainerID)
            out.append("Process appears to run inside a container cgroup: " + label)
        if cg_ctx.MemoryCurrent > 0 and 0 < cg_ctx.MemoryMax < (1 << 60):
            if cg_ctx.MemoryCurrent / float(cg_ctx.MemoryMax) >= policy.MemoryUsageRatio:
                out.append("Cgroup memory usage is over %.0f%% of its limit" % (policy.MemoryUsageRatio * 100))
        if cg_ctx.PidsCurrent > 0 and cg_ctx.PidsMax > 0:
            if cg_ctx.PidsCurrent / float(cg_ctx.PidsMax) >= policy.PidsUsageRatio:
                out.append("Cgroup PID usage is over %.0f%% of its limit" % (policy.PidsUsageRatio * 100))
        oom_kill = cg_ctx.MemoryEvents.get("oom_kill", 0)
        oom = cg_ctx.MemoryEvents.get("oom", 0)
        under_oom = cg_ctx.MemoryEvents.get("under_oom", 0)
        if oom_kill > 0:
            out.append("Cgroup reports %d memory OOM kill event(s)" % oom_kill)
        elif oom > 0 or under_oom > 0:
            out.append("Cgroup reports memory OOM pressure/events")
        if pressure_avg(cg_ctx.MemoryPressure, "some", "avg10") >= policy.MemoryPressureSomeAvg10:
            out.append("Cgroup memory pressure avg10 is elevated")
        if pressure_avg(cg_ctx.CPUPressure, "some", "avg10") >= policy.CPUPressureSomeAvg10:
            out.append("Cgroup CPU pressure avg10 is elevated")
        io_some_avg10 = pressure_avg(cg_ctx.IOPressure, "some", "avg10")
        io_full_avg10 = pressure_avg(cg_ctx.IOPressure, "full", "avg10")
        if io_some_avg10 >= policy.IOPressureSomeAvg10 or io_full_avg10 >= policy.IOPressureFullAvg10:
            out.append("Cgroup I/O pressure avg10 is elevated (some %.1f%%, full %.1f%%)" % (
                io_some_avg10, io_full_avg10,
            ))
        io_total = cgroup_io_total_bytes(cg_ctx)
        has_io_limit = cgroup_has_io_limit(cg_ctx)
        if has_io_limit:
            out.append("Cgroup has explicit I/O throttle limit: " + format_cgroup_io_limit(cg_ctx, max_devices=2))
        if (cg_ctx.Runtime or cg_ctx.PodUID) and not has_io_limit:
            out.append("Container cgroup has no explicit I/O throttle limit")
        high_io_threshold = (
            policy.HighContainerIOUsageBytes
            if (cg_ctx.Runtime or cg_ctx.PodUID)
            else policy.HighIOUsageBytes
        )
        if io_total >= high_io_threshold and not has_io_limit:
            out.append("Cgroup has high cumulative I/O usage without an explicit throttle limit: " + format_current_bytes(io_total))
    return out


def build_timeline_context(result: Result, container: Optional[ContainerMatch] = None,
                           policy: Optional[RiskPolicy] = None) -> TimelineContext:
    """Build a lifecycle timeline for process, service, and container data.
    EN: result provides process/source data; container adds runtime timestamps.
    RU: result дает process/source data; container добавляет runtime timestamps.
    """

    policy = policy or default_risk_policy()
    proc = result.Process
    ctx = TimelineContext(
        ProcessStartedAt=proc.StartedAt,
        SystemdUnit=result.Source.Name if result.Source.Type == SOURCE_SYSTEMD else "",
        SystemdRestartCount=result.RestartCount,
    )
    for parent in result.Ancestry[:-1]:
        ctx.ParentStarts.append(TimelineEvent(
            Label="parent",
            PID=parent.PID,
            Command=parent.Command,
            Timestamp=parent.StartedAt,
        ))
    if result.Source.Type == SOURCE_SYSTEMD:
        ctx.SystemdActivatedAt = parse_datetime_flexible(result.Source.Details.get("ActiveEnterTimestamp", ""))
        ctx.SystemdExecStartedAt = parse_datetime_flexible(result.Source.Details.get("ExecMainStartTimestamp", ""))
    if container:
        ctx.ContainerName = format_container_line(container)
        ctx.ContainerCreatedAt = container.CreatedAt
        ctx.ContainerStartedAt = container.StartedAt
    warnings = []
    if policy.FrequentRestarts > 0 and ctx.SystemdRestartCount >= policy.FrequentRestarts:
        warnings.append("Systemd unit restarted frequently (%d restarts)" % ctx.SystemdRestartCount)
    elif policy.MultipleRestarts > 0 and ctx.SystemdRestartCount >= policy.MultipleRestarts:
        warnings.append("Systemd unit has multiple restarts (%d)" % ctx.SystemdRestartCount)
    restart_time = ctx.SystemdExecStartedAt or ctx.ProcessStartedAt
    if ctx.SystemdRestartCount > 0 and restart_time:
        age = (now_local() - restart_time).total_seconds()
        if policy.RecentRestartSeconds > 0 and 0 <= age <= policy.RecentRestartSeconds:
            warnings.append("Process or systemd unit restarted recently")
    if ctx.ContainerStartedAt:
        age = (now_local() - ctx.ContainerStartedAt).total_seconds()
        if policy.RecentRestartSeconds > 0 and 0 <= age <= policy.RecentRestartSeconds:
            warnings.append("Container started recently")
    ctx.Warnings = dedupe_preserve(warnings)
    return ctx


def timeline_warnings(ctx: Optional[TimelineContext]) -> List[str]:
    """EN: Helper for timeline warnings.
    RU: Вспомогательная функция для timeline warnings.
    """

    return list(ctx.Warnings) if ctx else []


def dedupe_preserve(items: Sequence[str]) -> List[str]:
    """EN: Helper for dedupe preserve.
    RU: Вспомогательная функция для dedupe preserve.
    """

    out = []
    seen = set()
    for item in items:
        if item and item not in seen:
            seen.add(item)
            out.append(item)
    return out


def read_extended_info(pid: int) -> Tuple[MemoryInfo, IOStats, List[str], int, int, int]:
    """EN: Read extended info.
    RU: Читает extended info.
    """

    mem = MemoryInfo()
    io = IOStats()
    fds = []
    fd_count = 0
    fd_limit = get_file_limit(pid)
    thread_count = 0
    page_size = os.sysconf("SC_PAGE_SIZE") if hasattr(os, "sysconf") else 4096
    statm = read_text("/proc/%d/statm" % pid)
    parts = statm.split()
    if len(parts) >= 7:
        vals = [int_or_zero(x) for x in parts[:7]]
        total, resident, shared, text, lib, data, dirty = vals
        mem = MemoryInfo(
            VMS=total * page_size,
            RSS=resident * page_size,
            VMSMB=(total * page_size) / (1024 * 1024),
            RSSMB=(resident * page_size) / (1024 * 1024),
            Shared=shared * page_size,
            Text=text * page_size,
            Lib=lib * page_size,
            Data=data * page_size,
            Dirty=dirty * page_size,
        )
    io_data = read_text("/proc/%d/io" % pid)
    for line in io_data.splitlines():
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        num = int_or_zero(val.strip())
        if key == "read_bytes":
            io.ReadBytes = num
        elif key == "write_bytes":
            io.WriteBytes = num
        elif key == "syscr":
            io.ReadOps = num
        elif key == "syscw":
            io.WriteOps = num
    fd_dir = "/proc/%d/fd" % pid
    try:
        names = os.listdir(fd_dir)
    except OSError:
        names = []
    fd_count = len(names)
    for name in names:
        try:
            fds.append("%s -> %s" % (name, os.readlink(os.path.join(fd_dir, name))))
        except OSError:
            continue
    status = read_text("/proc/%d/status" % pid)
    for line in status.splitlines():
        if line.startswith("Threads:"):
            thread_count = int_or_zero(line.split(":", 1)[1].strip())
            break
    return mem, io, fds, fd_count, fd_limit, thread_count


def int_or_zero(s: Any) -> int:
    """EN: Helper for int or zero.
    RU: Вспомогательная функция для int or zero.
    """

    try:
        return int(str(s).strip())
    except (TypeError, ValueError):
        return 0


def get_default_max_open_files() -> int:
    """EN: Get default max open files.
    RU: Получает default max open files.
    """

    try:
        return int(resource.getrlimit(resource.RLIMIT_NOFILE)[1])
    except (ValueError, OSError):
        return 1024


def get_file_limit(pid: int) -> int:
    """EN: Get file limit.
    RU: Получает file limit.
    """

    default = get_default_max_open_files()
    data = read_text("/proc/%d/limits" % pid)
    for line in data.splitlines():
        if not line.startswith("Max open files"):
            continue
        parts = line.split()
        if len(parts) < 4:
            return default
        if parts[3] == "unlimited":
            return 0
        return int_or_zero(parts[3]) or default
    return default


def get_locked_files_proc(pid: int) -> List[str]:
    """EN: Get locked files proc.
    RU: Получает locked files proc.
    """

    data = read_text("/proc/locks")
    result = []
    seen = set()
    for line in data.splitlines():
        parts = line.split()
        if len(parts) < 8:
            continue
        if parts[4] == str(pid) and parts[5] not in seen:
            seen.add(parts[5])
            result.append(parts[5])
    return result


def get_locked_files(pid: int) -> List[str]:
    """EN: Get locked files.
    RU: Получает locked files.
    """

    out = run_cmd(["lslocks", "-o", "PATH", "-p", str(pid)], timeout=3.0)
    if out is not None:
        lines = out.splitlines()
        return [line.strip() for line in lines[1:] if line.strip()]
    return get_locked_files_proc(pid)


def get_watched_dirs(fd_dir: str, entries: Sequence[str]) -> List[str]:
    """EN: Get watched dirs.
    RU: Получает watched dirs.
    """

    result = []
    seen = set()
    for entry in entries:
        path = os.path.join(fd_dir, entry)
        try:
            target = os.readlink(path)
            if os.path.isdir(target) and target not in seen:
                seen.add(target)
                result.append(target)
        except OSError:
            continue
    return result


def get_file_context(pid: int) -> Optional[FileContext]:
    """EN: Get file context.
    RU: Получает file context.
    """

    fd_dir = "/proc/%d/fd" % pid
    try:
        entries = os.listdir(fd_dir)
    except OSError:
        return None
    return FileContext(
        OpenFiles=len(entries),
        FileLimit=get_file_limit(pid),
        LockedFiles=get_locked_files(pid),
        WatchedDirs=get_watched_dirs(fd_dir, entries),
    )


def get_cpu_percent(pid: int) -> float:
    """EN: Get CPU percent.
    RU: Получает CPU percent.
    """

    out = run_cmd(["ps", "-p", str(pid), "-o", "pcpu="], timeout=2.0)
    return float_or_zero(out.strip()) if out else 0.0


def get_thermal_state() -> str:
    """EN: Get thermal state.
    RU: Получает thermal state.
    """

    path = "/sys/class/thermal/thermal_zone0/temp"
    if not os.path.exists(path):
        return ""
    temp = int_or_zero(read_text(path).strip())
    if not temp:
        return ""
    temp_c = temp // 1000
    if temp_c > 90:
        return "Critical thermal pressure %d" % temp_c
    if temp_c > 70:
        return "High thermal pressure %d" % temp_c
    if temp_c > 60:
        return "Warm thermal state %d" % temp_c
    return "Normal thermal state %d" % temp_c


def check_prevents_sleep(pid: int) -> bool:
    """EN: Helper for check prevents sleep.
    RU: Вспомогательная функция для check prevents sleep.
    """

    out = run_cmd(["systemd-inhibit", "--list"], timeout=2.0)
    if not out:
        return False
    pid_str = str(pid)
    for line in out.splitlines():
        if contains_whole_word(line, pid_str):
            lower = line.lower()
            if "sleep" in lower or "idle" in lower or "shutdown" in lower:
                return True
    return False


def get_app_napped(pid: int) -> bool:
    """EN: Get app napped.
    RU: Получает app napped.
    """

    raw = read_text("/proc/%d/stat" % pid)
    if not raw:
        return False
    try:
        _, rest = parse_proc_stat(raw)
    except WitrError:
        return False
    return bool(rest and rest[0] in ("T", "t"))


def get_energy_impact(pid: int) -> str:
    """EN: Get energy impact.
    RU: Получает energy impact.
    """

    cpu = get_cpu_percent(pid)
    if cpu > 50:
        return "Very High"
    if cpu > 25:
        return "High"
    if cpu > 10:
        return "Medium"
    if cpu > 2:
        return "Low"
    if cpu > 0:
        return "Very Low"
    return ""


def get_resource_context(pid: int) -> ResourceContext:
    """EN: Get resource context.
    RU: Получает resource context.
    """

    return ResourceContext(
        EnergyImpact=get_energy_impact(pid),
        PreventsSleep=check_prevents_sleep(pid),
        ThermalState=get_thermal_state(),
        AppNapped=get_app_napped(pid),
        CPUUsage=get_cpu_percent(pid),
    )


def analyze_pid(pid: int, verbose: bool, tree: bool, target: Optional[Target] = None,
                policy: Optional[RiskPolicy] = None) -> Result:
    """Analyze one process and assemble a Result.
    EN: verbose/tree enable expensive contexts and children; target keeps original input.
    RU: verbose/tree включают дорогие contexts и children; target хранит исходный input.
    Raises/Исключения: WitrError from process or ancestry collection.
    """

    policy = policy or default_risk_policy()
    ancestry = resolve_ancestry(pid)
    src = detect_source(ancestry)
    proc = ancestry[-1] if ancestry else Process()
    resolved = proc.Command or "unknown"
    namespace_context = read_namespace_context(pid)
    cgroup_context = read_cgroup_context(pid)
    security_context = None

    child_pids = []
    child_processes = []
    if (verbose or tree) and proc.PID > 0:
        try:
            for p in list_process_snapshot():
                if p.PPID == proc.PID:
                    child_pids.append(p.PID)
                    child_processes.append(p)
        except WitrError:
            pass
        child_pids.sort()
        child_processes.sort(key=lambda p: p.PID)

    if verbose and ancestry:
        mem, io, fds, fd_count, fd_limit, thread_count = read_extended_info(pid)
        proc.Memory = mem
        proc.IO = io
        proc.FileDescs = fds
        proc.FDCount = fd_count
        proc.FDLimit = fd_limit
        proc.Children = child_pids
        proc.ThreadCount = thread_count
        ancestry[-1] = proc

    security_context = read_security_context(pid, proc)
    restart_count = int_or_zero(src.Details.get("NRestarts", "0")) if src.Type == SOURCE_SYSTEMD else 0
    result = Result(
        Target=target or Target(),
        ResolvedTarget=resolved,
        Process=proc,
        RestartCount=restart_count,
        Ancestry=ancestry,
        Children=child_processes,
        Source=src,
        Warnings=[],
        ResourceContext=get_resource_context(pid) if verbose else None,
        FileContext=get_file_context(pid) if verbose else None,
        SecurityContext=security_context,
        NamespaceContext=namespace_context,
        CgroupContext=cgroup_context,
    )
    result.TimelineContext = build_timeline_context(result, policy=policy)
    warnings = warnings_for(ancestry, src.Type)
    warnings.extend(context_warnings(proc, namespace_context, cgroup_context, policy))
    warnings.extend(timeline_warnings(result.TimelineContext))
    result.Warnings = dedupe_preserve(warnings)
    result.Risk = assess_risk(result, policy)
    return result


def get_socket_state_for_port(port: int) -> Optional[SocketInfo]:
    """EN: Get socket state for port.
    RU: Получает socket state for port.
    """

    try:
        matches = [item for item in list_open_ports() if item.Port == port]
    except Exception:
        matches = []
    if matches:
        matches.sort(key=lambda item: (item.State != "LISTEN", item.Protocol, item.PID))
        first = matches[0]
        local = first.Address
        if first.NetNS and first.NetNS != "host":
            local = "%s (%s)" % (local, first.NetNS)
        info = SocketInfo(Port=port, State=first.State, LocalAddr=local, RemoteAddr="")
        add_state_explanation(info)
        enrich_socket_info(info)
        return info
    states = []
    for path in ("/proc/net/tcp", "/proc/net/tcp6"):
        data = read_text(path)
        if not data:
            continue
        ipv6 = path.endswith("tcp6")
        for line in data.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 10:
                continue
            local_addr, local_port = parse_addr(parts[1], ipv6)
            if local_port != port:
                continue
            remote_addr, _ = parse_addr(parts[2], ipv6)
            state = TCP_STATE_MAP.get(parts[3], "UNKNOWN")
            info = SocketInfo(Port=port, State=state, LocalAddr=local_addr, RemoteAddr=remote_addr)
            add_state_explanation(info)
            states.append(info)
    if not states:
        return None
    for s in states:
        if s.State in ("TIME_WAIT", "CLOSE_WAIT", "FIN_WAIT1", "FIN_WAIT2"):
            enrich_socket_info(s)
            return s
    for s in states:
        if s.State == "LISTEN":
            enrich_socket_info(s)
            return s
    enrich_socket_info(states[0])
    return states[0]


def add_state_explanation(info: SocketInfo) -> None:
    """EN: Helper for add state explanation.
    RU: Вспомогательная функция для add state explanation.
    """

    if info.State == "LISTEN":
        info.Explanation = "Actively listening for connections"
    elif info.State == "TIME_WAIT":
        info.Explanation = "Connection closed, waiting for delayed packets"
        info.Workaround = "Wait for timeout (usually 60s) or use SO_REUSEADDR"
    elif info.State == "CLOSE_WAIT":
        info.Explanation = "Remote side closed connection, local side has not closed yet"
        info.Workaround = "The application should call close() on the socket"
    elif info.State == "FIN_WAIT1":
        info.Explanation = "Local side initiated close, waiting for acknowledgment"
    elif info.State == "FIN_WAIT2":
        info.Explanation = "Local close acknowledged, waiting for remote close"
    elif info.State == "ESTABLISHED":
        info.Explanation = "Active connection"
    elif info.State == "SYN_SENT":
        info.Explanation = "Connection request sent, waiting for response"
    elif info.State == "SYN_RECV":
        info.Explanation = "Connection request received, sending acknowledgment"
    elif info.State == "CLOSING":
        info.Explanation = "Both sides initiated close simultaneously"
    elif info.State == "LAST_ACK":
        info.Explanation = "Waiting for final acknowledgment of close"
    else:
        info.Explanation = "Socket in %s state" % info.State


def enrich_socket_info(info: SocketInfo) -> None:
    """EN: Enrich socket info.
    RU: Дополняет socket info.
    """

    if info.State == "TIME_WAIT":
        info.Explanation = "The local OS is holding the port in a protocol-wait state to ensure all packets are received."
        info.Workaround = "Wait ~60s for the OS to release it, or enable SO_REUSEADDR in your code."
    elif info.State == "CLOSE_WAIT":
        info.Explanation = "The remote end has closed the connection, but the local application hasn't responded."
        info.Workaround = "This usually indicates a resource leak in the application. Restart the process."
    elif info.State in ("FIN_WAIT1", "FIN_WAIT2"):
        info.Explanation = "The connection is in the process of being closed."
    elif info.State == "ESTABLISHED":
        info.Explanation = "The connection is active and data can be transferred."
    elif info.State == "LISTEN":
        info.Explanation = "The process is actively waiting for incoming connections."


def list_open_ports() -> List[OpenPort]:
    """List visible open sockets across host and process network namespaces.
    EN: Returns TUI-ready OpenPort rows; inaccessible processes are skipped.
    RU: Возвращает TUI-ready OpenPort rows; недоступные процессы пропускаются.
    """

    if not is_linux():
        return []
    ports = []
    host_netns = read_netns_inode(1)
    socket_cache = {}  # type: Dict[str, Dict[str, Socket]]
    seen = set()
    try:
        entries = os.listdir("/proc")
    except OSError:
        entries = []
    for entry in entries:
        if not entry.isdigit():
            continue
        pid = int(entry)
        netns_inode = read_netns_inode(pid)
        if not netns_inode:
            continue
        sockets = socket_cache.get(netns_inode)
        if sockets is None:
            # EN: Cache per netns inode so many processes in one container share one scan.
            # RU: Кэшируем по netns inode, чтобы процессы одного контейнера делили один scan.
            if host_netns and netns_inode == host_netns:
                sockets = read_sockets(cached=True)
            else:
                sockets = read_sockets_for_pid_netns(pid, host_netns)
            socket_cache[netns_inode] = sockets
        fd_dir = "/proc/%s/fd" % entry
        try:
            fds = os.listdir(fd_dir)
        except OSError:
            continue
        for fd in fds:
            try:
                link = os.readlink(os.path.join(fd_dir, fd))
            except OSError:
                continue
            if link.startswith("socket:[") and link.endswith("]"):
                inode = link[len("socket:["):-1]
                s = sockets.get(inode)
                if s:
                    key = (pid, inode, s.Port, s.Protocol, netns_inode)
                    if key in seen:
                        continue
                    seen.add(key)
                    ports.append(OpenPort(
                        PID=pid,
                        Port=s.Port,
                        Address=s.Address,
                        Protocol=s.Protocol,
                        State=s.State,
                        Inode=s.Inode,
                        NetNS=s.NetNS,
                        NetNSInode=s.NetNSInode,
                        IsolatedNetNS=s.IsolatedNetNS,
                    ))
    return ports


def stat_inode(path: str) -> str:
    """EN: Helper for stat inode.
    RU: Вспомогательная функция для stat inode.
    """

    try:
        return str(os.stat(path).st_ino)
    except OSError:
        return ""


def lock_process_name(pid: int, cache: Dict[int, str]) -> str:
    """EN: Helper for lock process name.
    RU: Вспомогательная функция для lock process name.
    """

    if pid in cache:
        return cache[pid]
    name = read_text("/proc/%d/comm" % pid).strip()
    cache[pid] = name
    return name


def resolve_lock_path(pid: int, dev_inode: str, cache: Dict[int, Dict[str, str]]) -> str:
    """EN: Resolve lock path.
    RU: Определяет lock path.
    """

    inode = dev_inode.rsplit(":", 1)[-1]
    if pid not in cache:
        mapping = {}
        fd_dir = "/proc/%d/fd" % pid
        try:
            entries = os.listdir(fd_dir)
        except OSError:
            entries = []
        for entry in entries:
            try:
                target = os.readlink(os.path.join(fd_dir, entry))
                key = stat_inode(target)
                if key:
                    mapping[key] = target
            except OSError:
                continue
        cache[pid] = mapping
    return cache[pid].get(inode, "")


def list_locked_files() -> List[LockedFile]:
    """EN: List locked files.
    RU: Строит список locked files.
    """

    data = read_text("/proc/locks")
    if not data:
        return []
    path_cache = {}
    comm_cache = {}
    out = []
    for line in data.splitlines():
        parts = line.split()
        if len(parts) < 8:
            continue
        pid = int_or_zero(parts[4])
        if pid <= 0:
            continue
        path = resolve_lock_path(pid, parts[5], path_cache) or parts[5]
        out.append(LockedFile(PID=pid, Process=lock_process_name(pid, comm_cache),
                              Path=path, Type=parts[1], Mode=parts[3]))
    return out


def is_interesting_file(target: str) -> bool:
    """EN: Check whether interesting file.
    RU: Проверяет, выполняется ли interesting file.
    """

    if target.startswith("socket:["):
        return False
    if target.startswith("pipe:["):
        return False
    if target.startswith("anon_inode:"):
        return False
    if target.startswith("/memfd:"):
        return False
    if target.startswith("/proc/") or target.startswith("/sys/"):
        return False
    if target == "/dev/null":
        return False
    if target.startswith("/dev/tty") or target.startswith("/dev/pts/"):
        return False
    return True


def fd_mode(pid: int, fd: str) -> str:
    """EN: Helper for FD mode.
    RU: Вспомогательная функция для FD mode.
    """

    data = read_text("/proc/%d/fdinfo/%s" % (pid, fd))
    for line in data.splitlines():
        if line.startswith("flags:"):
            try:
                flags = int(line.split(":", 1)[1].strip(), 8)
            except ValueError:
                return ""
            mode = flags & 3
            if mode == 0:
                return "R"
            if mode == 1:
                return "W"
            if mode == 2:
                return "RW"
    return ""


def list_all_open_files() -> List[LockedFile]:
    """EN: List all open files.
    RU: Строит список all open files.
    """

    out = []
    comm_cache = {}
    try:
        entries = os.listdir("/proc")
    except OSError:
        return out
    for entry in entries:
        if not entry.isdigit():
            continue
        pid = int(entry)
        fd_dir = "/proc/%d/fd" % pid
        try:
            fds = os.listdir(fd_dir)
        except OSError:
            continue
        for fd in fds:
            try:
                target = os.readlink(os.path.join(fd_dir, fd))
            except OSError:
                continue
            if not is_interesting_file(target):
                continue
            out.append(LockedFile(PID=pid, Process=lock_process_name(pid, comm_cache),
                                  Path=target, Type="OPEN", Mode=fd_mode(pid, fd)))
    return out


def merge_locks_and_open_files(locks: Sequence[LockedFile], opens: Sequence[LockedFile]) -> List[LockedFile]:
    """EN: Merge locks and open files.
    RU: Объединяет locks and open files.
    """

    merged = list(locks)
    seen = set((l.PID, l.Path) for l in locks)
    for item in opens:
        key = (item.PID, item.Path)
        if key not in seen:
            seen.add(key)
            merged.append(item)
    return merged


def docker_like_list(bin_name: str, runtime: str) -> List[ContainerMatch]:
    """EN: Helper for Docker like list.
    RU: Вспомогательная функция для Docker like list.
    """

    fmt = "|".join([
        "{{.ID}}", "{{.Names}}", "{{.Image}}", "{{.Command}}", "{{.State}}",
        "{{.Status}}", "{{.CreatedAt}}", "{{.Networks}}", "{{.Mounts}}",
        "{{.Ports}}", "{{.Labels}}",
    ])
    out = run_cmd([bin_name, "ps", "--no-trunc", "--format", fmt], rootless=bin_name in ("podman", "nerdctl"))
    matches = []
    if not out:
        return matches
    for line in out.strip().splitlines():
        if not line.strip():
            continue
        parts = line.split("|", 10)
        if len(parts) < 11:
            continue
        labels = parse_label_string(parts[10])
        matches.append(ContainerMatch(
            Runtime=runtime,
            ID=parts[0],
            Name=parts[1],
            Image=parts[2],
            Command=parts[3].strip('"'),
            State=parts[4],
            Status=parts[5],
            Health=health_from_status(parts[5]),
            CreatedAt=parse_datetime_flexible(parts[6]),
            Networks=parts[7],
            Mounts=parts[8],
            Ports=parts[9],
            ComposeProject=labels.get("com.docker.compose.project", ""),
            ComposeService=labels.get("com.docker.compose.service", ""),
            ComposeConfigFile=labels.get("com.docker.compose.project.config_files", ""),
            ComposeWorkingDir=labels.get("com.docker.compose.project.working_dir", ""),
        ))
    return matches


def docker_like_host_pid(bin_name: str, container_id: str) -> int:
    """EN: Helper for Docker like host PID.
    RU: Вспомогательная функция для Docker like host PID.
    """

    out = run_cmd([bin_name, "inspect", "-f", "{{.State.Pid}}", container_id], rootless=bin_name in ("podman", "nerdctl"))
    return int_or_zero(out.strip()) if out else 0


def docker_like_enrich(bin_name: str, match: ContainerMatch) -> None:
    """EN: Helper for Docker like enrich.
    RU: Вспомогательная функция для Docker like enrich.
    """

    if not match.ID:
        return
    out = run_cmd([bin_name, "inspect", "-f", "{{.State.StartedAt}}", match.ID], rootless=bin_name in ("podman", "nerdctl"))
    if out:
        started = parse_datetime_flexible(out.strip())
        if started:
            match.StartedAt = started


def crictl_list() -> List[ContainerMatch]:
    """EN: Helper for crictl list.
    RU: Вспомогательная функция для crictl list.
    """

    out = run_cmd(["crictl", "ps", "-o", "json"])
    if not out:
        return []
    try:
        payload = json.loads(out)
    except ValueError:
        return []
    matches = []
    for ctn in payload.get("containers", []):
        image = ctn.get("image", {}).get("image", "") if isinstance(ctn.get("image"), dict) else ""
        meta = ctn.get("metadata", {}) if isinstance(ctn.get("metadata"), dict) else {}
        state = str(ctn.get("state", "")).replace("CONTAINER_", "", 1)
        matches.append(ContainerMatch(
            Runtime="cri",
            ID=ctn.get("id", ""),
            Name=meta.get("name", ""),
            Image=image,
            State=state,
            Status=state,
            StartedAt=parse_datetime_flexible(ctn.get("createdAt", "")),
        ))
    return matches


def crictl_inspect(container_id: str) -> Optional[Dict[str, Any]]:
    """EN: Helper for crictl inspect.
    RU: Вспомогательная функция для crictl inspect.
    """

    out = run_cmd(["crictl", "inspect", container_id])
    if not out:
        return None
    try:
        payload = json.loads(out)
    except ValueError:
        return None
    if isinstance(payload.get("info"), str):
        try:
            payload["info"] = json.loads(payload["info"])
        except ValueError:
            payload["info"] = {}
    return payload


def crictl_host_pid(container_id: str) -> int:
    """EN: Helper for crictl host PID.
    RU: Вспомогательная функция для crictl host PID.
    """

    payload = crictl_inspect(container_id)
    if not payload:
        return 0
    return int_or_zero(payload.get("info", {}).get("pid", 0))


def crictl_enrich(match: ContainerMatch) -> None:
    """EN: Helper for crictl enrich.
    RU: Вспомогательная функция для crictl enrich.
    """

    payload = crictl_inspect(match.ID)
    if not payload:
        return
    info = payload.get("info", {})
    status = payload.get("status", {})
    args = info.get("runtimeSpec", {}).get("process", {}).get("args", [])
    if args:
        match.Command = " ".join(args)
    mounts = []
    for m in status.get("mounts", []) or []:
        entry = "%s -> %s" % (m.get("hostPath", ""), m.get("containerPath", ""))
        if m.get("readonly"):
            entry += " (ro)"
        mounts.append(entry)
    if mounts:
        match.Mounts = ", ".join(mounts)
    if status.get("startedAt"):
        started = parse_datetime_flexible(status["startedAt"])
        if started:
            match.StartedAt = started


def recursive_find_key(obj: Any, names: Sequence[str]) -> Any:
    """EN: Helper for recursive find key.
    RU: Вспомогательная функция для recursive find key.
    """

    wanted = {name.lower() for name in names}
    if isinstance(obj, dict):
        for key, value in obj.items():
            if str(key).lower() in wanted:
                return value
        for value in obj.values():
            found = recursive_find_key(value, names)
            if found not in (None, "", 0):
                return found
    elif isinstance(obj, list):
        for value in obj:
            found = recursive_find_key(value, names)
            if found not in (None, "", 0):
                return found
    return None


def parse_lxc_info_text(text: str) -> Dict[str, str]:
    """EN: Parse LXC info text.
    RU: Разбирает LXC info text.
    """

    info = {}
    for line in (text or "").splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower().replace(" ", "_")
        value = value.strip()
        if key and value:
            info[key] = value
    return info


def lxc_project_args() -> List[str]:
    """EN: Helper for LXC project args.
    RU: Вспомогательная функция для LXC project args.
    """

    project = CONTAINER_QUERY_OPTIONS.IncusProject
    return ["--project", project] if project else []


def lxc_remote_prefix() -> str:
    """EN: Helper for LXC remote prefix.
    RU: Вспомогательная функция для LXC remote prefix.
    """

    remote = CONTAINER_QUERY_OPTIONS.IncusRemote
    if not remote:
        return ""
    return remote if remote.endswith(":") else remote + ":"


def lxc_instance_ref(name: str) -> str:
    """EN: Helper for LXC instance ref.
    RU: Вспомогательная функция для LXC instance ref.
    """

    return lxc_remote_prefix() + name


def lxc_list_args(bin_name: str) -> List[str]:
    """EN: Helper for LXC list args.
    RU: Вспомогательная функция для LXC list args.
    """

    args = [bin_name, "list"]
    remote = lxc_remote_prefix()
    if remote:
        args.append(remote)
    args.extend(lxc_project_args())
    args.append("--format=json")
    return args


def lxc_info_args(bin_name: str, name: str, json_output: bool) -> List[str]:
    """EN: Helper for LXC info args.
    RU: Вспомогательная функция для LXC info args.
    """

    args = [bin_name, "info", lxc_instance_ref(name)]
    args.extend(lxc_project_args())
    if json_output:
        args.append("--format=json")
    return args


def lxc_config_args(bin_name: str, name: str, expanded: bool) -> List[str]:
    """EN: Helper for LXC config args.
    RU: Вспомогательная функция для LXC config args.
    """

    args = [bin_name, "config", "show", lxc_instance_ref(name)]
    if expanded:
        args.append("--expanded")
    args.extend(lxc_project_args())
    args.append("--format=json")
    return args


def lxc_snapshot_args(bin_name: str, name: str) -> List[str]:
    """EN: Helper for LXC snapshot args.
    RU: Вспомогательная функция для LXC snapshot args.
    """

    args = [bin_name, "snapshot", "list", lxc_instance_ref(name)]
    args.extend(lxc_project_args())
    args.append("--format=json")
    return args


def lxc_incus_info_json(bin_name: str, name: str) -> Optional[Dict[str, Any]]:
    """EN: Helper for LXC Incus info JSON.
    RU: Вспомогательная функция для LXC Incus info JSON.
    """

    out = run_cmd(lxc_info_args(bin_name, name, True), timeout=4.0, rootless=True)
    if not out:
        return None
    try:
        payload = json.loads(out)
    except ValueError:
        return None
    return payload if isinstance(payload, dict) else None


def lxc_incus_info_text(bin_name: str, name: str) -> str:
    """EN: Helper for LXC Incus info text.
    RU: Вспомогательная функция для LXC Incus info text.
    """

    return run_cmd(lxc_info_args(bin_name, name, False), timeout=4.0, rootless=True) or ""


def summarize_config(config: Dict[str, Any], limit: int = 6) -> str:
    """EN: Summarize config.
    RU: Суммирует config.
    """

    if not config:
        return ""
    interesting = []
    preferred = [
        "image.description",
        "image.os",
        "image.release",
        "limits.cpu",
        "limits.memory",
        "security.privileged",
        "security.nesting",
    ]
    for key in preferred:
        val = config.get(key)
        if val not in (None, ""):
            interesting.append("%s=%s" % (key, val))
    if len(interesting) < limit:
        for key in sorted(config):
            if key.startswith("volatile."):
                continue
            val = config.get(key)
            item = "%s=%s" % (key, val)
            if val not in (None, "") and item not in interesting:
                interesting.append(item)
            if len(interesting) >= limit:
                break
    return ", ".join(interesting[:limit])


def summarize_lxc_devices(devices: Dict[str, Any]) -> Tuple[str, str, str]:
    """EN: Summarize LXC devices.
    RU: Суммирует LXC devices.
    """

    networks = []
    mounts = []
    ports = []
    for name, dev in sorted((devices or {}).items()):
        if not isinstance(dev, dict):
            continue
        typ = dev.get("type", "")
        if typ == "nic":
            detail = dev.get("network") or dev.get("parent") or dev.get("nictype") or ""
            networks.append("%s%s" % (name, ("=" + detail) if detail else ""))
        elif typ == "disk":
            path = dev.get("path", "")
            source = dev.get("source", "")
            if source or path:
                mounts.append("%s -> %s" % (source or name, path or name))
        elif typ == "proxy":
            listen = dev.get("listen", "")
            connect = dev.get("connect", "")
            ports.append("%s -> %s" % (listen or name, connect or "?"))
    return ", ".join(networks), ", ".join(mounts), ", ".join(ports)


def summarize_lxc_storage_pool(devices: Dict[str, Any]) -> str:
    """EN: Summarize LXC storage pool.
    RU: Суммирует LXC storage pool.
    """

    pools = []
    for name, dev in sorted((devices or {}).items()):
        if not isinstance(dev, dict) or dev.get("type") != "disk":
            continue
        pool = dev.get("pool") or dev.get("source") or ""
        if not pool:
            continue
        path = dev.get("path") or name
        item = "%s=%s" % (path, pool)
        if item not in pools:
            pools.append(item)
    return ", ".join(pools)


def lxc_image_fingerprint(config: Dict[str, Any]) -> str:
    """EN: Helper for LXC image fingerprint.
    RU: Вспомогательная функция для LXC image fingerprint.
    """

    for key in ("image.fingerprint", "volatile.base_image", "image.serial"):
        value = config.get(key)
        if value:
            return str(value)
    return ""


def parse_lxc_snapshot_list(text: str) -> str:
    """EN: Parse LXC snapshot list.
    RU: Разбирает LXC snapshot list.
    """

    if not text:
        return ""
    try:
        payload = json.loads(text)
    except ValueError:
        payload = None
    names = []
    if isinstance(payload, list):
        for item in payload:
            if not isinstance(item, dict):
                continue
            name = item.get("name") or item.get("Name")
            if name:
                names.append(str(name))
    else:
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith(("+", "|")):
                continue
            if ":" in stripped:
                key, value = stripped.split(":", 1)
                if key.strip().lower() in ("snapshot", "name"):
                    names.append(value.strip())
    return ", ".join(names)


def lxc_snapshot_list(bin_name: str, name: str) -> str:
    """EN: Helper for LXC snapshot list.
    RU: Вспомогательная функция для LXC snapshot list.
    """

    out = run_cmd(lxc_snapshot_args(bin_name, name), timeout=4.0, rootless=True)
    return parse_lxc_snapshot_list(out or "")


def format_internal_port(port: OpenPort) -> str:
    """EN: Format internal port.
    RU: Форматирует internal port.
    """

    return "%s/%s %s %s" % (
        port.Port,
        port.Protocol,
        port.Address or "*",
        port.NetNS or "netns",
    )


def container_internal_ports_for_pid(pid: int, limit: int = 12) -> str:
    """EN: Helper for container internal ports for PID.
    RU: Вспомогательная функция для container internal ports for PID.
    """

    if not is_linux() or pid <= 0:
        return ""
    netns_inode = read_netns_inode(pid)
    if not netns_inode:
        return ""
    ports = []
    seen = set()
    try:
        candidates = list_open_ports()
    except Exception:
        candidates = []
    for item in candidates:
        if item.NetNSInode != netns_inode or item.State != "LISTEN" or item.Port <= 0:
            continue
        proto = item.Protocol[:-1] if item.Protocol.endswith("6") else item.Protocol
        key = (item.Port, proto, item.Address)
        if key in seen:
            continue
        seen.add(key)
        ports.append(item)
    ports.sort(key=lambda item: (item.Port, item.Protocol, item.Address))
    labels = [format_internal_port(item) for item in ports[:limit]]
    if len(ports) > limit:
        labels.append("... +%d" % (len(ports) - limit))
    return ", ".join(labels)


def lxc_payload_from_list_item(bin_name: str, runtime: str, item: Dict[str, Any]) -> ContainerMatch:
    """EN: Helper for LXC payload from list item.
    RU: Вспомогательная функция для LXC payload from list item.
    """

    name = str(item.get("name", ""))
    config = item.get("expanded_config") if isinstance(item.get("expanded_config"), dict) else item.get("config", {})
    devices = item.get("expanded_devices") if isinstance(item.get("expanded_devices"), dict) else item.get("devices", {})
    if not isinstance(config, dict):
        config = {}
    if not isinstance(devices, dict):
        devices = {}
    networks, mounts, ports = summarize_lxc_devices(devices)
    storage_pool = summarize_lxc_storage_pool(devices)
    profiles = item.get("profiles", [])
    snapshots = item.get("snapshots", [])
    image = (
        config.get("image.description")
        or config.get("volatile.base_image")
        or config.get("image.os")
        or ""
    )
    status = str(item.get("status") or item.get("state") or "")
    typ = str(item.get("type") or "container")
    return ContainerMatch(
        Runtime=runtime,
        ID=name,
        Name=name,
        Type=typ,
        Image=image,
        State=status,
        Status=status,
        CreatedAt=parse_datetime_flexible(str(item.get("created_at", ""))),
        StartedAt=parse_datetime_flexible(str(item.get("last_used_at", ""))),
        Networks=networks,
        Mounts=mounts,
        Ports=ports,
        Profiles=", ".join(str(x) for x in profiles) if isinstance(profiles, list) else str(profiles or ""),
        Snapshots=", ".join(str(x.get("name", x)) if isinstance(x, dict) else str(x) for x in snapshots)
        if isinstance(snapshots, list) else str(snapshots or ""),
        StoragePool=storage_pool,
        ImageFingerprint=lxc_image_fingerprint(config),
        Remote=CONTAINER_QUERY_OPTIONS.IncusRemote,
        Project=CONTAINER_QUERY_OPTIONS.IncusProject,
        ConfigSummary=summarize_config(config),
    )


def lxc_incus_list(bin_name: str, runtime: str) -> List[ContainerMatch]:
    """EN: Helper for LXC Incus list.
    RU: Вспомогательная функция для LXC Incus list.
    """

    out = run_cmd(lxc_list_args(bin_name), timeout=5.0, rootless=True)
    if not out:
        return []
    try:
        payload = json.loads(out)
    except ValueError:
        return []
    if not isinstance(payload, list):
        return []
    matches = []
    for item in payload:
        if isinstance(item, dict):
            match = lxc_payload_from_list_item(bin_name, runtime, item)
            if match.Name:
                matches.append(match)
    return matches


def lxc_config_show(bin_name: str, name: str) -> Optional[Dict[str, Any]]:
    """EN: Helper for LXC config show.
    RU: Вспомогательная функция для LXC config show.
    """

    commands = [
        lxc_config_args(bin_name, name, True),
        lxc_config_args(bin_name, name, False),
    ]
    for args in commands:
        out = run_cmd(args, timeout=4.0, rootless=True)
        if not out:
            continue
        try:
            payload = json.loads(out)
        except ValueError:
            continue
        if isinstance(payload, dict):
            return payload
    return None


def legacy_lxc_info(name: str) -> Dict[str, str]:
    """EN: Helper for legacy LXC info.
    RU: Вспомогательная функция для legacy LXC info.
    """

    out = run_cmd(["lxc-info", "-n", name], timeout=4.0)
    return parse_lxc_info_text(out or "")


def legacy_lxc_host_pid(name: str) -> int:
    """EN: Helper for legacy LXC host PID.
    RU: Вспомогательная функция для legacy LXC host PID.
    """

    info = legacy_lxc_info(name)
    for key in ("pid", "init_pid"):
        if key in info:
            return int_or_zero(info[key])
    return 0


def legacy_lxc_match(name: str) -> Optional[ContainerMatch]:
    """EN: Helper for legacy LXC match.
    RU: Вспомогательная функция для legacy LXC match.
    """

    info = legacy_lxc_info(name)
    if not info:
        return None
    pid = 0
    for key in ("pid", "init_pid"):
        pid = int_or_zero(info.get(key, ""))
        if pid > 0:
            break
    return ContainerMatch(
        Runtime="lxc",
        ID=name,
        Name=info.get("name", name),
        Type="container",
        State=info.get("state", ""),
        Status=info.get("state", ""),
        HostPID=pid,
        Networks=info.get("ip", "") or info.get("ips", ""),
    )


def lxc_incus_match_by_name(bin_name: str, runtime: str, name: str) -> Optional[ContainerMatch]:
    """EN: Helper for LXC Incus match by name.
    RU: Вспомогательная функция для LXC Incus match by name.
    """

    payload = lxc_incus_info_json(bin_name, name)
    text_info = {}
    if not payload:
        text = lxc_incus_info_text(bin_name, name)
        if not text:
            return None
        text_info = parse_lxc_info_text(text)
    match = ContainerMatch(
        Runtime=runtime,
        ID=name,
        Name=name,
        Type="container",
        Remote=CONTAINER_QUERY_OPTIONS.IncusRemote,
        Project=CONTAINER_QUERY_OPTIONS.IncusProject,
    )
    if payload:
        match.Name = str(payload.get("name") or name)
        match.State = str(payload.get("status") or payload.get("state") or "")
        match.Status = match.State
        match.Type = str(payload.get("type") or "container")
        match.HostPID = int_or_zero(recursive_find_key(payload, ("pid", "init_pid", "initPid", "host_pid", "hostPid")))
    else:
        match.Name = text_info.get("name", name)
        match.State = text_info.get("state", "")
        match.Status = match.State
        match.HostPID = int_or_zero(text_info.get("pid", ""))
        match.Networks = text_info.get("ip", "") or text_info.get("ips", "")
    lxc_incus_enrich(bin_name, match)
    return match


def scan_lxc_names_from_proc(runtime_hint: str = "") -> List[ContainerMatch]:
    """EN: Helper for scan LXC names from proc.
    RU: Вспомогательная функция для scan LXC names from proc.
    """

    if not is_linux():
        return []
    runtime_hint = normalize_runtime_filter(runtime_hint or CONTAINER_QUERY_OPTIONS.Runtime)
    found = {}
    try:
        entries = os.listdir("/proc")
    except OSError:
        return []
    for entry in entries:
        if not entry.isdigit():
            continue
        pid = int(entry)
        cgroup = read_text("/proc/%d/cgroup" % pid)
        name = extract_lxc_name_from_cgroup(cgroup)
        if not name:
            continue
        runtime = "incus" if "incus" in cgroup.lower() else ("lxd" if runtime_hint == "lxd" else "lxc")
        current = found.get((runtime, name))
        ns_ctx = read_namespace_context(pid)
        preferred = bool(ns_ctx and ns_ctx.NSpid and ns_ctx.NSpid[-1] == 1)
        if current is None or preferred or (current.HostPID <= 0 or pid < current.HostPID):
            found[(runtime, name)] = ContainerMatch(
                Runtime=runtime,
                ID=name,
                Name=name,
                Type="container",
                State="RUNNING",
                Status="RUNNING",
                HostPID=pid,
            )
    matches = list(found.values())
    for match in matches:
        if match.HostPID > 0:
            match.InternalPorts = container_internal_ports_for_pid(match.HostPID)
    return matches


def lxc_incus_host_pid(bin_name: str, name: str) -> int:
    """EN: Helper for LXC Incus host PID.
    RU: Вспомогательная функция для LXC Incus host PID.
    """

    payload = lxc_incus_info_json(bin_name, name)
    if payload:
        val = recursive_find_key(payload, ("pid", "init_pid", "initPid", "host_pid", "hostPid"))
        pid = int_or_zero(val)
        if pid > 0:
            return pid
    info = parse_lxc_info_text(lxc_incus_info_text(bin_name, name))
    for key in ("pid", "init_pid"):
        pid = int_or_zero(info.get(key, ""))
        if pid > 0:
            return pid
    if bin_name == "lxc" and shutil.which("lxc-info"):
        pid = legacy_lxc_host_pid(name)
        if pid > 0:
            return pid
    return find_lxc_host_pid_by_name(name)


def find_lxc_host_pid_by_name(name: str) -> int:
    """EN: Find LXC host PID by name.
    RU: Находит LXC host PID by name.
    """

    if not is_linux() or not name:
        return 0
    best = 0
    try:
        entries = os.listdir("/proc")
    except OSError:
        return 0
    for entry in entries:
        if not entry.isdigit():
            continue
        pid = int(entry)
        cgroup = read_text("/proc/%d/cgroup" % pid)
        if extract_lxc_name_from_cgroup(cgroup) != name:
            continue
        ns_ctx = read_namespace_context(pid)
        if ns_ctx and ns_ctx.NSpid and ns_ctx.NSpid[-1] == 1:
            return pid
        if best == 0 or pid < best:
            best = pid
    return best


def lxc_incus_enrich(bin_name: str, match: ContainerMatch) -> None:
    """EN: Helper for LXC Incus enrich.
    RU: Вспомогательная функция для LXC Incus enrich.
    """

    if not match.Name:
        return
    payload = lxc_incus_info_json(bin_name, match.Name)
    if payload:
        status = payload.get("status") or payload.get("state") or payload.get("Status")
        if status:
            match.Status = str(status)
            match.State = str(status)
        pid = int_or_zero(recursive_find_key(payload, ("pid", "init_pid", "initPid", "host_pid", "hostPid")))
        if pid > 0:
            match.HostPID = pid
        started = recursive_find_key(payload, ("last_used_at", "started_at", "start_time"))
        if started:
            parsed = parse_datetime_flexible(str(started))
            if parsed:
                match.StartedAt = parsed
        snapshots = payload.get("snapshots")
        if isinstance(snapshots, list) and not match.Snapshots:
            match.Snapshots = ", ".join(
                str(x.get("name", x)) if isinstance(x, dict) else str(x)
                for x in snapshots
            )
    else:
        info = parse_lxc_info_text(lxc_incus_info_text(bin_name, match.Name))
        if info.get("state"):
            match.State = info["state"]
            match.Status = info["state"]
        if info.get("pid"):
            match.HostPID = int_or_zero(info["pid"])
        if info.get("ips"):
            match.Networks = info["ips"]
        if info.get("profiles") and not match.Profiles:
            match.Profiles = info["profiles"]
        if info.get("snapshots") and not match.Snapshots:
            match.Snapshots = info["snapshots"]
    config = lxc_config_show(bin_name, match.Name)
    if config:
        cfg = config.get("expanded_config") if isinstance(config.get("expanded_config"), dict) else config.get("config", {})
        dev = config.get("expanded_devices") if isinstance(config.get("expanded_devices"), dict) else config.get("devices", {})
        if isinstance(cfg, dict):
            match.ConfigSummary = summarize_config(cfg)
            match.ImageFingerprint = match.ImageFingerprint or lxc_image_fingerprint(cfg)
            if not match.Image:
                match.Image = cfg.get("image.description") or cfg.get("image.os") or ""
        if isinstance(dev, dict):
            networks, mounts, ports = summarize_lxc_devices(dev)
            match.Networks = networks or match.Networks
            match.Mounts = mounts or match.Mounts
            match.Ports = ports or match.Ports
            match.StoragePool = summarize_lxc_storage_pool(dev) or match.StoragePool
        profiles = config.get("profiles", [])
        if isinstance(profiles, list):
            match.Profiles = ", ".join(str(x) for x in profiles)
    if match.HostPID <= 0:
        match.HostPID = find_lxc_host_pid_by_name(match.Name)
    if not match.Snapshots:
        match.Snapshots = lxc_snapshot_list(bin_name, match.Name)
    if match.HostPID > 0 and not match.InternalPorts:
        match.InternalPorts = container_internal_ports_for_pid(match.HostPID)
    match.Remote = match.Remote or CONTAINER_QUERY_OPTIONS.IncusRemote
    match.Project = match.Project or CONTAINER_QUERY_OPTIONS.IncusProject


def list_all_containers(runtime_filter: str = "") -> List[ContainerMatch]:
    """Discover containers across supported runtimes.
    EN: runtime_filter limits probes; returns de-duplicated ContainerMatch items.
    RU: runtime_filter ограничивает probes; возвращает deduplicated ContainerMatch items.
    """

    runtime_filter = normalize_runtime_filter(runtime_filter or CONTAINER_QUERY_OPTIONS.Runtime)
    all_matches = []
    seen = set()
    runtime_specs = [
        ("docker", "docker", docker_like_list),
        ("podman", "podman", docker_like_list),
        ("nerdctl", "containerd", docker_like_list),
        ("incus", "incus", lxc_incus_list),
        ("lxc", "lxd", lxc_incus_list),
    ]
    for bin_name, runtime, fn in runtime_specs:
        if not runtime_matches_filter(runtime, runtime_filter):
            continue
        if shutil.which(bin_name):
            for item in fn(bin_name, runtime):
                key = (item.Runtime, item.ID)
                if key not in seen:
                    seen.add(key)
                    all_matches.append(item)
    if runtime_matches_filter("cri", runtime_filter) and shutil.which("crictl"):
        for item in crictl_list():
            key = (item.Runtime, item.ID)
            if key not in seen:
                seen.add(key)
                all_matches.append(item)
    for item in scan_lxc_names_from_proc(runtime_filter):
        if not runtime_matches_filter(item.Runtime, runtime_filter):
            continue
        key = (item.Runtime, item.ID)
        if key not in seen:
            seen.add(key)
            all_matches.append(item)
    return all_matches


def match_container(match: ContainerMatch, query: str, exact: bool) -> bool:
    """EN: Helper for match container.
    RU: Вспомогательная функция для match container.
    """

    q = query.lower()
    values = [
        match.ID,
        match.Name,
        match.Runtime,
        match.Type,
        match.Image,
        match.Command,
        match.Status,
        match.ComposeProject,
        match.ComposeService,
    ]
    for val in values:
        lower = (val or "").lower()
        if not lower:
            continue
        if exact and lower == q:
            return True
        if not exact and q in lower:
            return True
    return False


def resolve_container(query: str, exact: bool, runtime_filter: str = "") -> List[ContainerMatch]:
    """Find containers by ID, name, runtime, image, command, or compose labels.
    EN: query is user input; exact controls equality versus substring matching.
    RU: query - ввод пользователя; exact выбирает equality или substring matching.
    """

    runtime_filter = normalize_runtime_filter(runtime_filter or CONTAINER_QUERY_OPTIONS.Runtime)
    matches = [m for m in list_all_containers(runtime_filter) if match_container(m, query, exact)]
    if matches:
        return matches
    direct = []
    if runtime_matches_filter("incus", runtime_filter) and shutil.which("incus"):
        item = lxc_incus_match_by_name("incus", "incus", query)
        if item:
            direct.append(item)
    if runtime_matches_filter("lxd", runtime_filter) and shutil.which("lxc"):
        item = lxc_incus_match_by_name("lxc", "lxd", query)
        if item:
            direct.append(item)
    if runtime_matches_filter("lxc", runtime_filter) and shutil.which("lxc-info"):
        item = legacy_lxc_match(query)
        if item:
            direct.append(item)
    seen = set()
    out = []
    for item in direct:
        key = (item.Runtime, item.ID)
        if key not in seen and (exact or match_container(item, query, exact=False)):
            seen.add(key)
            out.append(item)
    return out


def enrich_container(match: ContainerMatch) -> None:
    """EN: Enrich container.
    RU: Дополняет container.
    """

    if match.Runtime == "docker":
        docker_like_enrich("docker", match)
    elif match.Runtime == "podman":
        docker_like_enrich("podman", match)
    elif match.Runtime == "containerd":
        docker_like_enrich("nerdctl", match)
    elif match.Runtime in ("cri", "k8s"):
        crictl_enrich(match)
    elif match.Runtime == "incus":
        lxc_incus_enrich("incus", match)
    elif match.Runtime in ("lxd", "lxc"):
        lxc_incus_enrich("lxc", match)


def resolve_container_host_pid(runtime: str, container_id: str) -> int:
    """Resolve a container to its host-side init PID.
    EN: runtime/container_id identify the container; returns 0 when unavailable.
    RU: runtime/container_id идентифицируют container; возвращает 0 если недоступно.
    """

    if runtime == "docker" and shutil.which("docker"):
        return docker_like_host_pid("docker", container_id)
    if runtime == "podman" and shutil.which("podman"):
        return docker_like_host_pid("podman", container_id)
    if runtime == "containerd" and shutil.which("nerdctl"):
        return docker_like_host_pid("nerdctl", container_id)
    if runtime in ("cri", "k8s") and shutil.which("crictl"):
        return crictl_host_pid(container_id)
    if runtime == "incus" and shutil.which("incus"):
        return lxc_incus_host_pid("incus", container_id)
    if runtime in ("lxd", "lxc") and shutil.which("lxc"):
        return lxc_incus_host_pid("lxc", container_id)
    if runtime == "lxc" and shutil.which("lxc-info"):
        return legacy_lxc_host_pid(container_id)
    return 0


def pid_belongs_to_container(pid: int, container_id: str) -> bool:
    """Check whether a host PID belongs to a container cgroup.
    EN: pid is a host PID; container_id may be a long ID or LXC/Incus name.
    RU: pid - host PID; container_id может быть long ID или LXC/Incus name.
    """

    if not is_linux() or pid <= 0 or not container_id:
        return False
    cgroup = read_text("/proc/%d/cgroup" % pid)
    if container_id in cgroup:
        return True
    return extract_lxc_name_from_cgroup(cgroup) == container_id


def container_has_port(match: ContainerMatch, port: int) -> bool:
    """EN: Helper for container has port.
    RU: Вспомогательная функция для container has port.
    """

    if port <= 0:
        return False
    pattern = re.compile(r"(?<!\d)%d(?!\d)" % port)
    return bool(pattern.search(match.Ports or "") or pattern.search(match.InternalPorts or ""))


def resolve_container_by_port(port: int, runtime_filter: str = "") -> Optional[ContainerMatch]:
    """Find a container that publishes or internally exposes a port.
    EN: port is numeric; runtime_filter limits runtime scans.
    RU: port - число; runtime_filter ограничивает runtime scans.
    Returns/Возвращает: ContainerMatch or None when no match is found.
    """

    runtime_filter = normalize_runtime_filter(runtime_filter or CONTAINER_QUERY_OPTIONS.Runtime)
    if runtime_matches_filter("docker", runtime_filter) and shutil.which("docker"):
        fmt = "|".join([
            "{{.ID}}", "{{.Names}}", "{{.Image}}", "{{.Command}}", "{{.State}}",
            "{{.Status}}", "{{.CreatedAt}}", "{{.Networks}}", "{{.Mounts}}",
            "{{.Ports}}", "{{.Labels}}",
        ])
        out = run_cmd(["docker", "ps", "--no-trunc", "--filter", "publish=%d" % port, "--format", fmt])
        if out and out.strip():
            line = out.strip().splitlines()[0]
            parts = line.split("|", 10)
            if len(parts) >= 11:
                labels = parse_label_string(parts[10])
                return ContainerMatch(
                    Runtime="docker",
                    ID=parts[0],
                    Name=parts[1],
                    Image=parts[2],
                    Command=parts[3].strip('"'),
                    State=parts[4],
                    Status=parts[5],
                    Health=health_from_status(parts[5]),
                    CreatedAt=parse_datetime_flexible(parts[6]),
                    Networks=parts[7],
                    Mounts=parts[8],
                    Ports=parts[9],
                    ComposeProject=labels.get("com.docker.compose.project", ""),
                    ComposeService=labels.get("com.docker.compose.service", ""),
                    ComposeConfigFile=labels.get("com.docker.compose.project.config_files", ""),
                    ComposeWorkingDir=labels.get("com.docker.compose.project.working_dir", ""),
                )
    for match in list_all_containers(runtime_filter):
        try:
            enrich_container(match)
        except Exception:
            pass
        if container_has_port(match, port):
            return match
    return None


def format_started_at(value: Optional[_dt.datetime]) -> Tuple[str, str]:
    """EN: Format started at.
    RU: Форматирует started at.
    """

    if value is None:
        return "unknown", ""
    delta = now_local() - value
    minutes = int(delta.total_seconds() // 60)
    hours = int(delta.total_seconds() // 3600)
    if hours >= 48:
        rel = "%d days ago" % (hours // 24)
    elif hours >= 24:
        rel = "1 day ago"
    elif hours >= 2:
        rel = "%d hours ago" % hours
    elif minutes >= 60:
        rel = "1 hour ago"
    elif minutes > 0:
        rel = "%d min ago" % minutes
    else:
        rel = "just now"
    return rel, value.strftime("%a %Y-%m-%d %H:%M:%S %z")[:-2] + ":" + value.strftime("%z")[-2:]


def host_port(addr: str, port: int) -> str:
    """EN: Helper for host port.
    RU: Вспомогательная функция для host port.
    """

    if ":" in addr and not addr.startswith("["):
        return "[%s]:%d" % (addr, port)
    return "%s:%d" % (addr, port)


def display_state(state: str) -> str:
    """EN: Helper for display state.
    RU: Вспомогательная функция для display state.
    """

    if not state:
        return "?"
    if state == "LISTEN":
        return "LISTENING"
    return state


def format_socket(sock: Socket) -> str:
    """EN: Format socket.
    RU: Форматирует socket.
    """

    proto = sock.Protocol or "?"
    parts = [proto, display_state(sock.State)]
    if sock.IsolatedNetNS and sock.NetNS:
        parts.append(sock.NetNS)
    return "%s (%s)" % (host_port(sock.Address, sock.Port), " | ".join(parts))


def visible_sockets(sockets: Sequence[Socket]) -> List[Socket]:
    """EN: Helper for visible sockets.
    RU: Вспомогательная функция для visible sockets.
    """

    return [s for s in sockets if s.Address and s.Port > 0]


def socket_rank(state: str) -> int:
    """EN: Helper for socket rank.
    RU: Вспомогательная функция для socket rank.
    """

    if state == "LISTEN":
        return 0
    if state == "OPEN":
        return 1
    if state == "ESTABLISHED":
        return 2
    return 3


def render_short(result: Result, color: bool) -> str:
    """EN: Render short.
    RU: Формирует вывод short.
    """

    parts = []
    for i, proc in enumerate(result.Ancestry):
        name = sanitize_terminal(proc.Command)
        text = "%s (pid %d)" % (name, proc.PID)
        if color and i == len(result.Ancestry) - 1:
            text = c(text, COLOR_GREEN, True)
        parts.append(text)
    arrow = " %s→%s " % (COLOR_MAGENTA, COLOR_RESET) if color else " → "
    return arrow.join(parts) + "\n"


def render_tree(result: Result, color: bool) -> str:
    """EN: Render tree.
    RU: Формирует вывод tree.
    """

    lines = []
    chain = result.Ancestry
    for i, proc in enumerate(chain):
        indent = "  " * i
        prefix = ""
        if i > 0:
            prefix = ("%s└─ %s" % (COLOR_MAGENTA, COLOR_RESET)) if color else "└─ "
        name = sanitize_terminal(proc.Command)
        text = "%s (pid %d)" % (name, proc.PID)
        if color and i == len(chain) - 1:
            text = c(text, COLOR_GREEN, True)
        lines.append(indent + prefix + text)
    if result.Children:
        base = "  " * len(chain)
        count = len(result.Children)
        for i, child in enumerate(result.Children):
            if i >= 10:
                lines.append(base + "└─ ... and %d more" % (count - 10))
                break
            connector = "└─ " if i == count - 1 or (i == 9 and count <= 10) else "├─ "
            if color:
                connector = COLOR_MAGENTA + connector + COLOR_RESET
            lines.append("%s%s%s (pid %d)" % (base, connector, sanitize_terminal(child.Command), child.PID))
    return "\n".join(lines) + "\n"


def render_warnings(result: Result, color: bool) -> str:
    """EN: Render warnings.
    RU: Формирует вывод warnings.
    """

    proc = result.Ancestry[-1] if result.Ancestry else result.Process
    lines = []
    lines.append("Process     : %s (pid %d)" % (sanitize_terminal(proc.Command), proc.PID))
    lines.append("Command     : %s" % sanitize_terminal(proc.Cmdline or proc.Command))
    if not result.Warnings:
        lines.append("Warnings    : No warnings.")
    else:
        lines.append("Warnings    :")
        for warning in result.Warnings:
            lines.append("  • " + sanitize_terminal(warning))
    return "\n".join(lines) + "\n"


def append_risk_section(lines: List[str], result: Result) -> None:
    """EN: Append risk section.
    RU: Добавляет risk section.
    """

    risk = result.Risk or assess_risk(result)
    if risk.BaseScore and risk.BaseScore != risk.Score:
        lines.append("Risk        : %s (%d/100, base %d)" % (risk.Level, risk.Score, risk.BaseScore))
    else:
        lines.append("Risk        : %s (%d/100)" % (risk.Level, risk.Score))
    if risk.PolicyName and (risk.PolicyName != "default" or risk.PolicyAllowed or risk.SuppressedReasons):
        policy = risk.PolicyName
        if risk.PolicyAllowed:
            policy += " [allowlist matched]"
        lines.append("Policy      : %s" % sanitize_terminal(policy))
    if risk.Reasons:
        lines.append("Reasons     :")
        for reason in risk.Reasons:
            lines.append("  • " + sanitize_terminal(reason))
    else:
        lines.append("Reasons     : No notable risk signals.")
    if risk.SuppressedReasons:
        lines.append("Suppressed  : %d reason(s) by policy" % len(risk.SuppressedReasons))


def render_risk(result: Result, color: bool) -> str:
    """EN: Render risk.
    RU: Формирует вывод risk.
    """

    proc = result.Ancestry[-1] if result.Ancestry else result.Process
    lines = []
    lines.append("Process     : %s (pid %d)" % (sanitize_terminal(proc.Command), proc.PID))
    lines.append("Command     : %s" % sanitize_terminal(proc.Cmdline or proc.Command))
    append_risk_section(lines, result)
    return "\n".join(lines) + "\n"


def render_explain_risk(result: Result, color: bool) -> str:
    """EN: Render explain risk.
    RU: Формирует вывод explain risk.
    """

    proc = result.Ancestry[-1] if result.Ancestry else result.Process
    risk = result.Risk or assess_risk(result)
    lines = []
    lines.append("Process     : %s (pid %d)" % (sanitize_terminal(proc.Command), proc.PID))
    lines.append("Command     : %s" % sanitize_terminal(proc.Cmdline or proc.Command))
    if result.Source.Type:
        source = result.Source.Type
        if result.Source.Name:
            source += " / " + result.Source.Name
        lines.append("Source      : %s" % sanitize_terminal(source))
    lines.append("")
    append_risk_section(lines, result)
    lines.append("")
    lines.append("Policy Detail:")
    lines.append("  Name      : %s" % sanitize_terminal(risk.PolicyName or "default"))
    lines.append("  Thresholds: medium >= %d, high >= %d" % (
        risk.MediumThreshold,
        risk.HighThreshold,
    ))
    for key in (
        "memory_usage_ratio", "pids_usage_ratio", "memory_pressure_some_avg10",
        "cpu_pressure_some_avg10", "io_pressure_some_avg10", "io_pressure_full_avg10",
        "recent_restart_seconds", "multiple_restarts", "frequent_restarts",
        "high_io_usage", "high_container_io_usage",
    ):
        if key in risk.PolicyThresholds:
            lines.append("    %-27s %s" % (key + ":", sanitize_terminal(risk.PolicyThresholds[key])))
    if risk.PolicyMatches:
        lines.append("  Matches   :")
        for match in risk.PolicyMatches:
            lines.append("    - " + sanitize_terminal(match))
    else:
        lines.append("  Matches   : none")
    if risk.PolicyDenyMatches:
        lines.append("  Denylist  :")
        for match in risk.PolicyDenyMatches:
            lines.append("    - " + sanitize_terminal(match))
    if risk.PolicyRequirementMatches:
        lines.append("  Requires  :")
        for match in risk.PolicyRequirementMatches:
            lines.append("    - " + sanitize_terminal(match))
    lines.append("")
    lines.append("Risk Breakdown:")
    if risk.Breakdown:
        for item in risk.Breakdown:
            prefix = "suppressed" if item.Suppressed else "active"
            detail = "%s %+d [%s] %s" % (prefix, item.Score, item.Category, item.Reason)
            lines.append("  " + sanitize_terminal(detail))
            if item.SuppressedBy:
                lines.append("      by: " + sanitize_terminal(item.SuppressedBy))
    else:
        lines.append("  No risk reasons matched.")
    if result.Warnings:
        lines.append("")
        lines.append("Warnings:")
        for warning in result.Warnings:
            lines.append("  • " + sanitize_terminal(warning))
    return "\n".join(lines) + "\n"


def to_risk_json(result: Result) -> Dict[str, Any]:
    """EN: Convert to risk JSON.
    RU: Преобразует в risk JSON.
    """

    risk = result.Risk or assess_risk(result)
    return {
        "PID": result.Process.PID,
        "Process": result.Process.Command or "unknown",
        "Command": result.Process.Cmdline or result.Process.Command,
        "Risk": risk,
        "SecurityContext": result.SecurityContext,
    }


def append_security_section(lines: List[str], sec: Optional[SecurityContext]) -> None:
    """EN: Append security section.
    RU: Добавляет security section.
    """

    if not sec:
        return
    lines.append("")
    lines.append("Security:")
    if sec.User:
        user = sec.User
        if sec.Uid >= 0:
            user += " (uid %d)" % sec.Uid
        lines.append("  User      : %s" % sanitize_terminal(user))
    if sec.NoNewPrivs:
        lines.append("  NoNewPrivs: %s" % sanitize_terminal(sec.NoNewPrivs))
    if sec.Seccomp:
        text = seccomp_label(sec.Seccomp)
        if sec.SeccompFilters:
            text += " (%s filters)" % sec.SeccompFilters
        lines.append("  Seccomp   : %s" % sanitize_terminal(text))
    cap_rows = (("CapEff", sec.CapEff), ("CapPrm", sec.CapPrm), ("CapBnd", sec.CapBnd))
    for label, caps in cap_rows:
        if caps:
            text = ", ".join(caps[:12])
            if len(caps) > 12:
                text += ", ... +%d" % (len(caps) - 12)
        else:
            text = "none"
        lines.append("  %-9s: %s" % (label, sanitize_terminal(text)))
    if sec.SELinuxLabel and sec.SELinuxLabel != "unconfined":
        label_name = "SELinux" if ":" in sec.SELinuxLabel else "LSM"
        lines.append("  %-9s: %s" % (label_name, sanitize_terminal(sec.SELinuxLabel)))
    if sec.AppArmorLabel:
        lines.append("  AppArmor  : %s" % sanitize_terminal(sec.AppArmorLabel))
    if sec.ExeDeleted:
        lines.append("  Binary    : deleted executable")
    writable = []
    if sec.CwdWritable and sec.CwdPath:
        writable.append("cwd")
    if sec.ExeWritable and sec.ExePath:
        writable.append("exe")
    if writable:
        lines.append("  Writable  : " + ", ".join(writable))


def append_timeline_section(lines: List[str], timeline: Optional[TimelineContext]) -> None:
    """EN: Append timeline section.
    RU: Добавляет timeline section.
    """

    if not timeline:
        return
    lines.append("")
    lines.append("Timeline:")
    if timeline.ProcessStartedAt:
        rel, absolute = format_started_at(timeline.ProcessStartedAt)
        lines.append("  Process   : %s (%s)" % (rel, absolute))
    if timeline.ParentStarts:
        lines.append("  Parents   :")
        for event in timeline.ParentStarts[-8:]:
            if event.Timestamp:
                rel, absolute = format_started_at(event.Timestamp)
                lines.append("    %s (pid %d): %s (%s)" % (
                    sanitize_terminal(event.Command or "unknown"), event.PID, rel, absolute,
                ))
            else:
                lines.append("    %s (pid %d): unknown" % (sanitize_terminal(event.Command or "unknown"), event.PID))
    if timeline.SystemdUnit:
        lines.append("  Systemd   : %s" % sanitize_terminal(timeline.SystemdUnit))
        if timeline.SystemdActivatedAt:
            rel, absolute = format_started_at(timeline.SystemdActivatedAt)
            lines.append("    Active  : %s (%s)" % (rel, absolute))
        if timeline.SystemdExecStartedAt:
            rel, absolute = format_started_at(timeline.SystemdExecStartedAt)
            lines.append("    Exec    : %s (%s)" % (rel, absolute))
        lines.append("    Restarts: %d" % timeline.SystemdRestartCount)
    if timeline.ContainerName:
        lines.append("  Container : %s" % sanitize_terminal(timeline.ContainerName))
        if timeline.ContainerCreatedAt:
            rel, absolute = format_started_at(timeline.ContainerCreatedAt)
            lines.append("    Created : %s (%s)" % (rel, absolute))
        if timeline.ContainerStartedAt:
            rel, absolute = format_started_at(timeline.ContainerStartedAt)
            lines.append("    Started : %s (%s)" % (rel, absolute))
    if timeline.Warnings:
        lines.append("  Timeline Warnings:")
        for warning in timeline.Warnings:
            lines.append("    • " + sanitize_terminal(warning))


def short_detail_value(value: str, max_len: int = 180) -> str:
    """EN: Shorten detail value.
    RU: Сокращает detail value.
    """

    text = re.sub(r"\s+", " ", sanitize_terminal(value or "")).strip()
    if len(text) <= max_len:
        return text
    return text[:max_len - 3] + "..."


def simplify_systemd_exec(value: str) -> str:
    """EN: Helper for simplify systemd exec.
    RU: Вспомогательная функция для simplify systemd exec.
    """

    if not value:
        return ""
    match = re.search(r"argv\[\]=([^;{}]+)", value)
    if match:
        return match.group(1).strip()
    match = re.search(r"path=([^;{}]+)", value)
    if match:
        return match.group(1).strip()
    return value


def append_systemd_section(lines: List[str], source: Source) -> None:
    """EN: Append systemd section.
    RU: Добавляет systemd section.
    """

    if source.Type != SOURCE_SYSTEMD:
        return
    details = source.Details or {}
    if not (source.Name or source.Description or source.UnitFile or details):
        return
    lines.append("")
    lines.append("Systemd:")
    if source.Name:
        lines.append("  Unit      : %s" % sanitize_terminal(source.Name))
    if source.Description:
        lines.append("  Description: %s" % short_detail_value(source.Description))
    if source.UnitFile:
        lines.append("  Unit File : %s" % sanitize_terminal(source.UnitFile))
    state_bits = []
    if details.get("ActiveState"):
        state_bits.append(details["ActiveState"])
    if details.get("SubState") and details.get("SubState") != details.get("ActiveState"):
        state_bits.append(details["SubState"])
    if details.get("LoadState"):
        state_bits.append("load " + details["LoadState"])
    if details.get("UnitFileState"):
        state_bits.append("unit " + details["UnitFileState"])
    if state_bits:
        lines.append("  State     : %s" % sanitize_terminal(", ".join(state_bits)))
    if details.get("Type"):
        lines.append("  Type      : %s" % sanitize_terminal(details["Type"]))
    main_pid = details.get("MainPID") or details.get("ExecMainPID")
    if main_pid and main_pid != "0":
        lines.append("  Main PID  : %s" % sanitize_terminal(main_pid))
    if details.get("ExecStart"):
        lines.append("  ExecStart : %s" % short_detail_value(simplify_systemd_exec(details["ExecStart"])))
    if details.get("ExecStartPre"):
        lines.append("  ExecPre   : %s" % short_detail_value(simplify_systemd_exec(details["ExecStartPre"])))
    if details.get("ExecStartPost"):
        lines.append("  ExecPost  : %s" % short_detail_value(simplify_systemd_exec(details["ExecStartPost"])))
    if details.get("Restart") or details.get("RestartUSec") or details.get("NRestarts"):
        restart = details.get("Restart") or "no"
        if details.get("RestartUSec"):
            restart += " after " + details["RestartUSec"]
        if details.get("NRestarts"):
            restart += " (%s restarts)" % details["NRestarts"]
        lines.append("  Restart   : %s" % sanitize_terminal(restart))
    identity = []
    if details.get("User"):
        identity.append("user " + details["User"])
    if details.get("Group"):
        identity.append("group " + details["Group"])
    if details.get("DynamicUser"):
        identity.append("DynamicUser=" + details["DynamicUser"])
    if identity:
        lines.append("  Identity  : %s" % sanitize_terminal(", ".join(identity)))
    if details.get("WorkingDirectory"):
        lines.append("  WorkDir   : %s" % sanitize_terminal(details["WorkingDirectory"]))
    if details.get("RootDirectory"):
        lines.append("  RootDir   : %s" % sanitize_terminal(details["RootDirectory"]))
    if details.get("ControlGroup"):
        lines.append("  CGroup    : %s" % sanitize_terminal(details["ControlGroup"]))
    if details.get("Slice"):
        lines.append("  Slice     : %s" % sanitize_terminal(details["Slice"]))
    if details.get("TriggeredBy"):
        lines.append("  Triggered : %s" % short_detail_value(details["TriggeredBy"]))
    if details.get("Triggers"):
        lines.append("  Triggers  : %s" % short_detail_value(details["Triggers"]))
    if details.get("schedule"):
        lines.append("  Schedule  : %s" % sanitize_terminal(details["schedule"]))
    if details.get("EnvironmentFiles"):
        lines.append("  Env Files : %s" % short_detail_value(details["EnvironmentFiles"]))
    if details.get("InvocationID"):
        lines.append("  Invoke ID : %s" % sanitize_terminal(details["InvocationID"]))
    if details.get("StatusSummary"):
        lines.append("  Status    : %s" % short_detail_value(details["StatusSummary"], 220))


def render_env_only(result: Result, color: bool) -> str:
    """EN: Render env only.
    RU: Формирует вывод env only.
    """

    proc_name = result.Ancestry[-1].Command if result.Ancestry else result.Process.Command
    lines = [
        "Process     : %s (pid %d)" % (sanitize_terminal(proc_name), result.Process.PID),
        "Command     : %s" % sanitize_terminal(result.Process.Cmdline),
    ]
    if result.Process.Env:
        lines.append("Environment :")
        for env in result.Process.Env:
            lines.append("  " + sanitize_terminal(env))
    else:
        lines.append("Environment : No environment variables found.")
    return "\n".join(lines) + "\n"


def render_standard(result: Result, color: bool, verbose: bool) -> str:
    """EN: Render standard.
    RU: Формирует вывод standard.
    """

    if not result.Ancestry:
        return "No process information available.\n"
    proc = result.Ancestry[-1]
    lines = []
    lines.append("Target      : %s" % sanitize_terminal(proc.Command))
    lines.append("")
    proc_line = "Process     : %s (pid %d)" % (sanitize_terminal(proc.Command), proc.PID)
    if proc.Health and proc.Health != "healthy":
        proc_line += " [%s]" % sanitize_terminal(proc.Health)
    if proc.Forked == "forked":
        proc_line += " {forked}"
    lines.append(proc_line)
    if proc.User and proc.User != "unknown":
        lines.append("User        : %s" % sanitize_terminal(proc.User))
    if proc.Container:
        lines.append("Container   : %s" % sanitize_terminal(proc.Container))
    if proc.Service:
        lines.append("Service     : %s" % sanitize_terminal(proc.Service))
    lines.append("Command     : %s" % sanitize_terminal(proc.Cmdline or proc.Command))
    rel, absolute = format_started_at(proc.StartedAt)
    lines.append("Started     : %s (%s)" % (rel, absolute))
    if "schedule" in result.Source.Details:
        lines.append("Schedule    : %s" % sanitize_terminal(result.Source.Details["schedule"]))
    lines.append("")
    lines.append("Why It Exists :")
    chain = []
    for p in result.Ancestry:
        name = p.Command or p.Cmdline
        chain.append("%s (pid %d)" % (sanitize_terminal(name), p.PID))
    lines.append("  " + " → ".join(chain))
    lines.append("")
    source_label = result.Source.Type
    source_name = sanitize_terminal(result.Source.Name)
    if result.Source.Name and result.Source.Name != source_label:
        lines.append("Source      : %s (%s)" % (source_name, source_label))
    else:
        lines.append("Source      : %s" % source_label)
    if result.Source.Description:
        lines.append("Description : %s" % sanitize_terminal(result.Source.Description))
    if result.Source.UnitFile:
        label = "Unit File"
        if result.Source.Type == SOURCE_LAUNCHD:
            label = "Plist File"
        elif result.Source.Type == SOURCE_WINDOWS_SERVICE:
            label = "Registry Key"
        elif result.Source.Type == SOURCE_BSDRC:
            label = "Rc Script"
        pad = " " * max(1, 12 - len(label))
        lines.append("%s%s: %s" % (label, pad, sanitize_terminal(result.Source.UnitFile)))
    detail_labels = {
        "type": "              Type",
        "plist": "              Plist",
        "triggers": "              Trigger",
        "keepalive": "              KeepAlive",
    }
    for key in ("type", "plist", "triggers", "keepalive"):
        if key in result.Source.Details:
            lines.append("%s : %s" % (detail_labels[key], sanitize_terminal(result.Source.Details[key])))
    if proc.WorkingDir and proc.WorkingDir != "unknown":
        lines.append("")
        lines.append("Working Dir : %s" % sanitize_terminal(proc.WorkingDir))
    if proc.GitRepo:
        if proc.GitBranch:
            lines.append("Git Repo    : %s (%s)" % (sanitize_terminal(proc.GitRepo), sanitize_terminal(proc.GitBranch)))
        else:
            lines.append("Git Repo    : %s" % sanitize_terminal(proc.GitRepo))
    sockets = visible_sockets(proc.Sockets)
    sockets.sort(key=lambda s: (s.Address, s.Port, socket_rank(s.State)))
    for i, sock in enumerate(sockets):
        if i >= MAX_DISPLAY_ITEMS:
            lines.append("              ... and %d more" % (len(sockets) - i))
            break
        line = sanitize_terminal(format_socket(sock))
        if i == 0:
            lines.append("Sockets     : " + line)
        else:
            lines.append("              " + line)
    if result.Warnings:
        lines.append("")
        lines.append("Warnings    :")
        for warning in result.Warnings:
            lines.append("  • " + sanitize_terminal(warning))
    if verbose:
        append_verbose_sections(lines, result)
    return "\n".join(lines) + "\n"


def format_bytes_value(value: int) -> str:
    """EN: Format bytes value.
    RU: Форматирует bytes value.
    """

    if value <= 0:
        return "max"
    if value >= (1 << 60):
        return "max"
    units = ["B", "KB", "MB", "GB", "TB"]
    num = float(value)
    idx = 0
    while num >= 1024 and idx < len(units) - 1:
        num /= 1024.0
        idx += 1
    if idx == 0:
        return "%d %s" % (int(num), units[idx])
    return "%.1f %s" % (num, units[idx])


def format_cgroup_cpu_quota(ctx: CgroupContext) -> str:
    """EN: Format cgroup CPU quota.
    RU: Форматирует cgroup CPU quota.
    """

    if ctx.CPUQuotaUS <= 0 or ctx.CPUPeriodUS <= 0:
        return "max"
    cores = ctx.CPUQuotaUS / float(ctx.CPUPeriodUS)
    if cores >= 1:
        return "%.2f cores" % cores
    return "%.0f%% of one core" % (cores * 100)


def format_kv_ints(values: Dict[str, int], names: Sequence[str]) -> str:
    """EN: Format kv ints.
    RU: Форматирует kv ints.
    """

    parts = []
    for name in names:
        if name in values:
            parts.append("%s=%d" % (name, values[name]))
    return ", ".join(parts)


def format_pressure(values: Dict[str, str]) -> str:
    """EN: Format pressure.
    RU: Форматирует pressure.
    """

    parts = []
    for level in ("some", "full"):
        raw = values.get(level, "")
        if raw:
            parts.append("%s %s" % (level, raw))
    return "; ".join(parts)


def format_current_bytes(value: int) -> str:
    """EN: Format current bytes.
    RU: Форматирует current bytes.
    """

    return "0 B" if value <= 0 else format_bytes_value(value)


def cgroup_has_io_limit(ctx: CgroupContext) -> bool:
    """EN: Helper for cgroup has I/O limit.
    RU: Вспомогательная функция для cgroup has I/O limit.
    """

    return any(value > 0 for values in ctx.IOMax.values() for value in values.values())


def cgroup_io_total(ctx: CgroupContext, names: Sequence[str]) -> int:
    """EN: Helper for cgroup I/O total.
    RU: Вспомогательная функция для cgroup I/O total.
    """

    total = 0
    for values in ctx.IOStat.values():
        for name in names:
            total += values.get(name, 0)
    return total


def cgroup_io_total_bytes(ctx: CgroupContext) -> int:
    """EN: Helper for cgroup I/O total bytes.
    RU: Вспомогательная функция для cgroup I/O total bytes.
    """

    return cgroup_io_total(ctx, ("rbytes", "wbytes", "dbytes"))


def cgroup_io_device_total(values: Dict[str, int]) -> int:
    """EN: Helper for cgroup I/O device total.
    RU: Вспомогательная функция для cgroup I/O device total.
    """

    return values.get("rbytes", 0) + values.get("wbytes", 0) + values.get("dbytes", 0)


def format_io_limit_value(metric: str, value: int) -> str:
    """EN: Format I/O limit value.
    RU: Форматирует I/O limit value.
    """

    if value <= 0:
        return "max"
    if metric in ("rbps", "wbps"):
        return format_bytes_value(value) + "/s"
    return "%d/s" % value


def format_cgroup_io_limit(ctx: CgroupContext, max_devices: int = 3) -> str:
    """EN: Format cgroup I/O limit.
    RU: Форматирует cgroup I/O limit.
    """

    if not ctx.IOMax:
        return ""
    rows = []
    for dev in sorted(ctx.IOMax)[:max_devices]:
        values = ctx.IOMax[dev]
        parts = []
        for metric, label in (("rbps", "read"), ("wbps", "write"), ("riops", "riops"), ("wiops", "wiops")):
            if metric in values:
                parts.append("%s=%s" % (label, format_io_limit_value(metric, values[metric])))
        if parts:
            rows.append("%s %s" % (cgroup_device_label(dev), ", ".join(parts)))
    if len(ctx.IOMax) > max_devices:
        rows.append("+%d devices" % (len(ctx.IOMax) - max_devices))
    return "; ".join(rows)


def format_top_cgroup_io_devices(ctx: CgroupContext, max_devices: int = 2) -> str:
    """EN: Format top cgroup I/O devices.
    RU: Форматирует top cgroup I/O devices.
    """

    devices = []
    for dev, values in ctx.IOStat.items():
        total = cgroup_io_device_total(values)
        if total > 0:
            devices.append((total, dev))
    if not devices:
        return ""
    devices.sort(reverse=True)
    parts = [
        "%s=%s" % (cgroup_device_label(dev), format_current_bytes(total))
        for total, dev in devices[:max_devices]
    ]
    if len(devices) > max_devices:
        parts.append("+%d devices" % (len(devices) - max_devices))
    return ", ".join(parts)


def format_cgroup_io_stat(ctx: CgroupContext) -> str:
    """EN: Format cgroup I/O stat.
    RU: Форматирует cgroup I/O stat.
    """

    if not ctx.IOStat:
        return ""
    read_bytes = cgroup_io_total(ctx, ("rbytes",))
    write_bytes = cgroup_io_total(ctx, ("wbytes",))
    discard_bytes = cgroup_io_total(ctx, ("dbytes",))
    read_ops = cgroup_io_total(ctx, ("rios",))
    write_ops = cgroup_io_total(ctx, ("wios",))
    discard_ops = cgroup_io_total(ctx, ("dios",))
    parts = []
    if read_bytes or write_bytes:
        parts.append("read %s, write %s" % (format_current_bytes(read_bytes), format_current_bytes(write_bytes)))
    if read_ops or write_ops:
        parts.append("%d read ops, %d write ops" % (read_ops, write_ops))
    if discard_bytes or discard_ops:
        parts.append("discard %s, %d ops" % (format_current_bytes(discard_bytes), discard_ops))
    top_devices = format_top_cgroup_io_devices(ctx)
    if top_devices:
        parts.append("top " + top_devices)
    return "; ".join(parts)


def cgroup_io_summary(ctx: CgroupContext) -> str:
    """EN: Helper for cgroup I/O summary.
    RU: Вспомогательная функция для cgroup I/O summary.
    """

    stat = format_cgroup_io_stat(ctx)
    if stat:
        return stat
    limit = format_cgroup_io_limit(ctx)
    if limit:
        return limit
    return ""


def append_namespace_section(lines: List[str], ns_ctx: Optional[NamespaceContext]) -> None:
    """EN: Append namespace section.
    RU: Добавляет namespace section.
    """

    if not ns_ctx or not ns_ctx.Namespaces:
        return
    lines.append("")
    lines.append("Namespaces:")
    if ns_ctx.NSpid:
        lines.append("  PID Map   : " + " -> ".join(str(pid) for pid in ns_ctx.NSpid))
    if ns_ctx.NamespacePID and ns_ctx.NamespacePID != ns_ctx.ObservedPID:
        lines.append("  Inner PID : %d" % ns_ctx.NamespacePID)
    for item in ns_ctx.Namespaces:
        state = "isolated" if item.Isolated else "host"
        inode = item.Inode or "unknown"
        lines.append("  %-12s: %-8s inode %s" % (item.Name, state, inode))


def append_cgroup_section(lines: List[str], cg_ctx: Optional[CgroupContext]) -> None:
    """EN: Append cgroup section.
    RU: Добавляет cgroup section.
    """

    if not cg_ctx or not cg_ctx.Entries:
        return
    lines.append("")
    lines.append("Cgroups:")
    if cg_ctx.Version:
        lines.append("  Version   : %s" % cg_ctx.Version)
    if cg_ctx.Path:
        lines.append("  Path      : %s" % sanitize_terminal(cg_ctx.Path))
    if cg_ctx.Controllers:
        lines.append("  Controllers: %s" % ", ".join(cg_ctx.Controllers))
    if cg_ctx.Runtime:
        runtime = cg_ctx.Runtime
        if cg_ctx.ContainerID:
            runtime += " (id %s)" % short_container_id(cg_ctx.ContainerID)
        lines.append("  Runtime   : %s" % sanitize_terminal(runtime))
    if cg_ctx.PodUID:
        lines.append("  Pod UID   : %s" % sanitize_terminal(cg_ctx.PodUID))
    if cg_ctx.QoSClass:
        lines.append("  QoS Class : %s" % sanitize_terminal(cg_ctx.QoSClass))
    if cg_ctx.KubernetesContainerID and cg_ctx.KubernetesContainerID != cg_ctx.ContainerID:
        lines.append("  K8s CID   : %s" % sanitize_terminal(short_container_id(cg_ctx.KubernetesContainerID)))
    if cg_ctx.SystemdUnit:
        lines.append("  Unit      : %s" % sanitize_terminal(cg_ctx.SystemdUnit))
    if cg_ctx.Slice:
        lines.append("  Slice     : %s" % sanitize_terminal(cg_ctx.Slice))
    if cg_ctx.Scope and cg_ctx.Scope != cg_ctx.SystemdUnit:
        lines.append("  Scope     : %s" % sanitize_terminal(cg_ctx.Scope))
    if cg_ctx.CPUQuotaUS or cg_ctx.CPUWeight or cg_ctx.CPUUsageUS:
        parts = []
        parts.append("quota " + format_cgroup_cpu_quota(cg_ctx))
        if cg_ctx.CPUWeight:
            parts.append("weight %d" % cg_ctx.CPUWeight)
        if cg_ctx.CPUUsageUS:
            parts.append("usage %.1fs" % (cg_ctx.CPUUsageUS / 1000000.0))
        lines.append("  CPU       : " + ", ".join(parts))
    if cg_ctx.MemoryCurrent or cg_ctx.MemoryMax or cg_ctx.MemoryHigh:
        memory = format_bytes_value(cg_ctx.MemoryCurrent)
        if cg_ctx.MemoryMax:
            memory += " / " + format_bytes_value(cg_ctx.MemoryMax)
        else:
            memory += " / max"
        if cg_ctx.MemoryHigh:
            memory += " (high %s)" % format_bytes_value(cg_ctx.MemoryHigh)
        lines.append("  Memory    : " + memory)
    if cg_ctx.PidsCurrent or cg_ctx.PidsMax:
        current = str(cg_ctx.PidsCurrent) if cg_ctx.PidsCurrent else "?"
        maximum = str(cg_ctx.PidsMax) if cg_ctx.PidsMax else "max"
        lines.append("  PIDs      : %s / %s" % (current, maximum))
    io_limit = format_cgroup_io_limit(cg_ctx)
    if io_limit:
        lines.append("  I/O Limit : " + io_limit)
    io_stat = format_cgroup_io_stat(cg_ctx)
    if io_stat:
        lines.append("  I/O Stat  : " + io_stat)
    if cg_ctx.MemoryEvents:
        events = format_kv_ints(cg_ctx.MemoryEvents, ("low", "high", "max", "oom", "oom_kill", "under_oom"))
        if events:
            lines.append("  Mem Events: " + events)
    pressure_items = [
        ("Memory PSI", cg_ctx.MemoryPressure),
        ("CPU PSI", cg_ctx.CPUPressure),
        ("I/O PSI", cg_ctx.IOPressure),
    ]
    for label, pressure in pressure_items:
        formatted = format_pressure(pressure)
        if formatted:
            lines.append("  %-10s: %s" % (label, formatted))


def append_verbose_sections(lines: List[str], result: Result) -> None:
    """EN: Append verbose sections.
    RU: Добавляет verbose sections.
    """

    proc = result.Process
    lines.append("")
    if result.ResourceContext:
        lines.append("CPU         : %.1f%%" % result.ResourceContext.CPUUsage)
        if result.ResourceContext.PreventsSleep:
            lines.append("Energy      : Preventing system sleep")
        if result.ResourceContext.ThermalState:
            lines.append("Thermal     : %s" % sanitize_terminal(result.ResourceContext.ThermalState))
    if proc.Memory.VMS > 0:
        lines.append("")
        lines.append("Memory:")
        lines.append("  Virtual  : %.1f MB" % proc.Memory.VMSMB)
        lines.append("  Resident : %.1f MB" % proc.Memory.RSSMB)
        if result.ResourceContext and result.ResourceContext.MemoryUsage > 0:
            lines.append("  Private  : %.1f MB" % (result.ResourceContext.MemoryUsage / (1024 * 1024)))
        if proc.Memory.Shared > 0:
            lines.append("  Shared   : %.1f MB" % (proc.Memory.Shared / (1024 * 1024)))
    if proc.IO.ReadBytes > 0 or proc.IO.WriteBytes > 0:
        lines.append("")
        lines.append("I/O Statistics:")
        if proc.IO.ReadBytes > 0:
            lines.append("  Read  : %.1f MB (%d ops)" % (proc.IO.ReadBytes / (1024 * 1024), proc.IO.ReadOps))
        if proc.IO.WriteBytes > 0:
            lines.append("  Write : %.1f MB (%d ops)" % (proc.IO.WriteBytes / (1024 * 1024), proc.IO.WriteOps))
    if result.FileContext:
        fc = result.FileContext
        if fc.OpenFiles > 0 and fc.FileLimit == 0:
            lines.append("")
            lines.append("Open Files  : %d of unlimited" % fc.OpenFiles)
        elif fc.OpenFiles > 0 and fc.FileLimit > 0:
            lines.append("")
            lines.append("Open Files  : %d of %d (%.0f%%)" % (fc.OpenFiles, fc.FileLimit, fc.OpenFiles / float(fc.FileLimit) * 100))
        if fc.LockedFiles:
            lines.append("Locks       : " + sanitize_terminal(fc.LockedFiles[0]))
            for i, path in enumerate(fc.LockedFiles[1:]):
                if 1 + i >= MAX_DISPLAY_ITEMS:
                    lines.append("              ... and %d more" % (len(fc.LockedFiles) - (1 + i)))
                    break
                lines.append("              " + sanitize_terminal(path))
    if proc.FDCount > 0:
        proc.FileDescs.sort(key=fd_sort_key)
        lines.append("")
        if proc.FDLimit == 0:
            lines.append("File Descriptors: %d/unlimited" % proc.FDCount)
        else:
            lines.append("File Descriptors: %d/%d" % (proc.FDCount, proc.FDLimit))
        if len(proc.FileDescs) <= MAX_DISPLAY_ITEMS:
            for fd in proc.FileDescs:
                lines.append("  " + sanitize_terminal(fd))
        else:
            lines.append("  Showing first %d of %d descriptors:" % (MAX_DISPLAY_ITEMS, len(proc.FileDescs)))
            for fd in proc.FileDescs[:MAX_DISPLAY_ITEMS]:
                lines.append("  " + sanitize_terminal(fd))
            lines.append("  ... and %d more" % (len(proc.FileDescs) - MAX_DISPLAY_ITEMS))
    if result.SocketInfo:
        lines.append("Socket      : %s" % sanitize_terminal(result.SocketInfo.State))
        if result.SocketInfo.Explanation:
            lines.append("              " + sanitize_terminal(result.SocketInfo.Explanation))
        if result.SocketInfo.Workaround:
            lines.append("              " + sanitize_terminal(result.SocketInfo.Workaround))
    append_systemd_section(lines, result.Source)
    append_timeline_section(lines, result.TimelineContext)
    append_security_section(lines, result.SecurityContext)
    append_namespace_section(lines, result.NamespaceContext)
    append_cgroup_section(lines, result.CgroupContext)
    if proc.ThreadCount > 1:
        lines.append("")
        lines.append("Threads: %d" % proc.ThreadCount)
    if result.Children:
        lines.append("")
        lines.extend(render_children_lines(result.Process, result.Children))


def fd_sort_key(value: str) -> Tuple[int, str]:
    """EN: Helper for FD sort key.
    RU: Вспомогательная функция для FD sort key.
    """

    first = value.split(" ", 1)[0]
    try:
        return int(first), value
    except ValueError:
        return 1000000, value


def render_children_lines(root: Process, children: Sequence[Process]) -> List[str]:
    """EN: Render children lines.
    RU: Формирует вывод children lines.
    """

    root_name = root.Command or root.Cmdline or "unknown"
    lines = ["Children of %s (pid %d):" % (root_name, root.PID)]
    if not children:
        lines.append("No child processes found.")
        return lines
    count = len(children)
    for i, child in enumerate(children):
        if i >= 10:
            lines.append("  └─ ... and %d more" % (count - 10))
            break
        connector = "└─ " if i == count - 1 or (i == 9 and count <= 10) else "├─ "
        child_name = child.Command or child.Cmdline or "unknown"
        lines.append("  %s%s (pid %d)" % (connector, child_name, child.PID))
    return lines


def container_state_tag(match: ContainerMatch) -> str:
    """EN: Helper for container state tag.
    RU: Вспомогательная функция для container state tag.
    """

    state = (match.State or "").lower()
    health = (match.Health or "").lower()
    if health and health != "healthy":
        return health
    if health == "healthy":
        return "healthy"
    if state and state != "running":
        return state
    return ""


def short_container_id(container_id: str) -> str:
    """EN: Shorten container id.
    RU: Сокращает container id.
    """

    return container_id[:12] if len(container_id) > 12 else container_id


def format_container_line(match: ContainerMatch) -> str:
    """EN: Format container line.
    RU: Форматирует container line.
    """

    parts = match.Name
    if match.Runtime:
        parts = match.Runtime + ": " + parts
    sid = short_container_id(match.ID)
    if sid:
        parts += " (id %s)" % sid
    tag = container_state_tag(match)
    if tag:
        parts += " [%s]" % tag
    return parts


def container_source_label(match: ContainerMatch) -> str:
    """EN: Helper for container source label.
    RU: Вспомогательная функция для container source label.
    """

    if match.Runtime == "incus":
        return "incus instance"
    if match.Runtime == "lxd":
        return "lxd/lxc instance"
    if match.Runtime == "lxc":
        return "lxc container"
    if match.Runtime == "cri":
        return "CRI container"
    if match.Runtime == "docker" and match.ComposeProject and match.ComposeService:
        return "docker-compose: %s/%s" % (match.ComposeProject, match.ComposeService)
    return match.Runtime or "container"


def container_chain(match: ContainerMatch) -> List[str]:
    """EN: Helper for container chain.
    RU: Вспомогательная функция для container chain.
    """

    runtime = match.Runtime or "container"
    segs = [runtime]
    if match.ComposeProject:
        segs.append(match.ComposeProject + " (docker-compose)")
    segs.append(match.Name)
    return segs


def render_container_fallback(match: ContainerMatch, target_label: str, verbose: bool) -> str:
    """EN: Render container fallback.
    RU: Формирует вывод container fallback.
    """

    lines = ["Target      : %s" % target_label, ""]
    line = "Container   : %s (id %s)" % (sanitize_terminal(match.Name), sanitize_terminal(short_container_id(match.ID)))
    tag = container_state_tag(match)
    if tag:
        line += " [%s]" % sanitize_terminal(tag)
    lines.append(line)
    if match.Image:
        lines.append("Image       : %s" % sanitize_terminal(match.Image))
    if match.Type:
        lines.append("Type        : %s" % sanitize_terminal(match.Type))
    if match.HostPID > 0:
        lines.append("Host PID    : %d" % match.HostPID)
    if match.Project:
        lines.append("Project     : %s" % sanitize_terminal(match.Project))
    if match.Remote:
        lines.append("Remote      : %s" % sanitize_terminal(match.Remote))
    if match.Profiles:
        lines.append("Profiles    : %s" % sanitize_terminal(match.Profiles))
    if match.Snapshots:
        lines.append("Snapshots   : %s" % sanitize_terminal(match.Snapshots))
    if match.StoragePool:
        lines.append("Storage     : %s" % sanitize_terminal(match.StoragePool))
    if match.ImageFingerprint:
        lines.append("Image FP    : %s" % sanitize_terminal(short_container_id(match.ImageFingerprint)))
    if match.Command:
        lines.append("Command     : %s" % sanitize_terminal(match.Command))
    if match.StartedAt:
        rel, abs_time = format_started_at(match.StartedAt)
        lines.append("Started     : %s (%s)" % (rel, abs_time))
    if match.CreatedAt and match.CreatedAt != match.StartedAt:
        _, abs_time = format_started_at(match.CreatedAt)
        lines.append("Created     : %s" % abs_time)
    if match.Networks:
        lines.append("Network     : %s" % sanitize_terminal(match.Networks))
    lines.append("")
    lines.append("Why It Exists :")
    lines.append("  " + " → ".join(sanitize_terminal(s) for s in container_chain(match)))
    lines.append("")
    lines.append("Source      : %s" % sanitize_terminal(container_source_label(match)))
    if match.Ports:
        for i, entry in enumerate(match.Ports.split(", ")):
            label = "Sockets     : " if i == 0 else "              "
            lines.append(label + sanitize_terminal(entry.strip()))
    if match.InternalPorts:
        for i, entry in enumerate(match.InternalPorts.split(", ")):
            label = "Internal    : " if i == 0 else "              "
            lines.append(label + sanitize_terminal(entry.strip()))
    if verbose:
        if match.ConfigSummary:
            lines.append("")
            lines.append("Config      : %s" % sanitize_terminal(match.ConfigSummary))
        if match.Mounts:
            lines.append("")
            lines.append("Mounts      : %s" % sanitize_terminal(match.Mounts))
        if match.ComposeConfigFile:
            lines.append("Compose File: %s" % sanitize_terminal(match.ComposeConfigFile))
        if match.ComposeWorkingDir:
            lines.append("Compose Dir : %s" % sanitize_terminal(match.ComposeWorkingDir))
    lines.append("")
    lines.append("Note        : The owning process is not visible in this environment.")
    return "\n".join(lines) + "\n"


def render_container_short(match: ContainerMatch) -> str:
    """EN: Render container short.
    RU: Формирует вывод container short.
    """

    return " → ".join(sanitize_terminal(s) for s in container_chain(match)) + "\n"


def render_container_tree(match: ContainerMatch) -> str:
    """EN: Render container tree.
    RU: Формирует вывод container tree.
    """

    lines = []
    segs = container_chain(match)
    for i, seg in enumerate(segs):
        if i == 0:
            lines.append(sanitize_terminal(seg))
        else:
            lines.append("%s└─ %s" % ("  " * i, sanitize_terminal(seg)))
    return "\n".join(lines) + "\n"


def render_container_warnings(match: ContainerMatch) -> str:
    """EN: Render container warnings.
    RU: Формирует вывод container warnings.
    """

    return "Container   : %s\nWarnings    : No warnings (workload process not visible).\n" % sanitize_terminal(match.Name)


def container_fallback_json(target_label: str, match: ContainerMatch) -> Dict[str, Any]:
    """EN: Helper for container fallback JSON.
    RU: Вспомогательная функция для container fallback JSON.
    """

    return {
        "Target": target_label,
        "Runtime": match.Runtime,
        "ContainerID": match.ID,
        "ContainerName": match.Name,
        "Type": match.Type,
        "Image": match.Image,
        "Command": match.Command,
        "State": match.State,
        "Status": match.Status,
        "Health": match.Health,
        "HostPID": match.HostPID,
        "CreatedAt": started_json_time(match.CreatedAt, pretty=True) if match.CreatedAt else "",
        "StartedAt": started_json_time(match.StartedAt, pretty=True) if match.StartedAt else "",
        "Networks": match.Networks,
        "Mounts": match.Mounts,
        "Ports": match.Ports,
        "InternalPorts": match.InternalPorts,
        "Profiles": match.Profiles,
        "Snapshots": match.Snapshots,
        "StoragePool": match.StoragePool,
        "ImageFingerprint": match.ImageFingerprint,
        "Remote": match.Remote,
        "Project": match.Project,
        "ConfigSummary": match.ConfigSummary,
        "ComposeProject": match.ComposeProject,
        "ComposeService": match.ComposeService,
        "ComposeConfigFile": match.ComposeConfigFile,
        "ComposeWorkingDir": match.ComposeWorkingDir,
        "Source": container_source_label(match),
        "Chain": container_chain(match),
        "Note": "The owning process is not visible in this environment. This is common when the runtime runs in a separate namespace (e.g., Docker Desktop, WSL2 distro, macOS VM).",
    }


def to_short_json(result: Result) -> List[Dict[str, Any]]:
    """EN: Convert to short JSON.
    RU: Преобразует в short JSON.
    """

    return [{"PID": p.PID, "Command": p.Command} for p in result.Ancestry]


def to_tree_json(result: Result) -> Dict[str, Any]:
    """EN: Convert to tree JSON.
    RU: Преобразует в tree JSON.
    """

    obj = {"Ancestry": [{"PID": p.PID, "Command": p.Command} for p in result.Ancestry]}
    if result.Children:
        obj["Children"] = [{"PID": p.PID, "Command": p.Command} for p in result.Children]
    return obj


def to_warnings_json(result: Result) -> Dict[str, Any]:
    """EN: Convert to warnings JSON.
    RU: Преобразует в warnings JSON.
    """

    proc_name = result.Ancestry[-1].Command if result.Ancestry else (result.Process.Command or "unknown")
    cmd = result.Process.Cmdline or result.Process.Command
    return {
        "PID": result.Process.PID,
        "Process": proc_name,
        "Command": cmd,
        "Warnings": result.Warnings or [],
    }


def to_env_json(result: Result) -> Dict[str, Any]:
    """EN: Convert to env JSON.
    RU: Преобразует в env JSON.
    """

    proc_name = result.Ancestry[-1].Command if result.Ancestry else (result.Process.Command or "unknown")
    return {
        "PID": result.Process.PID,
        "Process": proc_name,
        "Command": result.Process.Cmdline,
        "Env": result.Process.Env,
    }


def started_json_time(value: Optional[_dt.datetime], pretty: bool = False) -> str:
    """EN: Helper for started JSON time.
    RU: Вспомогательная функция для started JSON time.
    """

    if value is None:
        return ""
    if pretty:
        return value.strftime("%a %Y-%m-%d %H:%M:%S %z")[:-2] + ":" + value.strftime("%z")[-2:]
    iso = value.astimezone().isoformat()
    return iso


def to_json_obj(obj: Any) -> Any:
    """EN: Convert to JSON obj.
    RU: Преобразует в JSON obj.
    """

    if isinstance(obj, _dt.datetime):
        return started_json_time(obj)
    if is_dataclass(obj):
        result = {}
        for f in fields(obj):
            val = getattr(obj, f.name)
            if f.name == "Children" and isinstance(obj, Result) and not val:
                continue
            if f.name == "SocketInfo" and val is None:
                result[f.name] = None
                continue
            if f.name in ("ResourceContext", "FileContext") and val is None:
                result[f.name] = None
                continue
            result[f.name] = to_json_obj(val)
        return result
    if isinstance(obj, list):
        return [to_json_obj(x) for x in obj]
    if isinstance(obj, dict):
        return {str(k): to_json_obj(v) for k, v in obj.items()}
    return obj


def json_dumps(obj: Any) -> str:
    """EN: Helper for JSON dumps.
    RU: Вспомогательная функция для JSON dumps.
    """

    return json.dumps(to_json_obj(obj), indent=2, ensure_ascii=False)


def json_error_entry(target: Target, message: str) -> Dict[str, Any]:
    """EN: Helper for JSON error entry.
    RU: Вспомогательная функция для JSON error entry.
    """

    return {"Target": to_json_obj(target), "Error": message}


def graph_text(value: Any) -> str:
    """EN: Helper for graph text.
    RU: Вспомогательная функция для graph text.
    """

    return sanitize_terminal("" if value is None else str(value)).replace("\n", " ").replace("\r", " ")


def dot_escape(value: Any) -> str:
    """EN: Helper for DOT escape.
    RU: Вспомогательная функция для DOT escape.
    """

    return graph_text(value).replace('"', '\\"')


def puml_escape(value: Any) -> str:
    """EN: Helper for PlantUML escape.
    RU: Вспомогательная функция для PlantUML escape.
    """

    return graph_text(value).replace('"', '\\"')


def mermaid_escape(value: Any) -> str:
    """EN: Helper for Mermaid escape.
    RU: Вспомогательная функция для Mermaid escape.
    """

    return graph_text(value).replace('"', "'").replace("[", "(").replace("]", ")")


def graph_id(prefix: str, value: Any) -> str:
    """EN: Helper for graph id.
    RU: Вспомогательная функция для graph id.
    """

    raw = "%s_%s" % (prefix, value)
    return re.sub(r"[^A-Za-z0-9_]", "_", raw)


def result_graph_name(result: Result) -> str:
    """EN: Helper for result graph name.
    RU: Вспомогательная функция для result graph name.
    """

    pid = result.Process.PID or (result.Ancestry[-1].PID if result.Ancestry else 0)
    target = result.ResolvedTarget or result.Process.Command or result.Target.Value or str(pid)
    return "witr_%s_%s" % (pid, re.sub(r"[^A-Za-z0-9_]+", "_", graph_text(target))[:32])


def graph_proc_label(proc: Process) -> str:
    """EN: Helper for graph proc label.
    RU: Вспомогательная функция для graph proc label.
    """

    name = proc.Command or proc.Cmdline or "unknown"
    return "%s\\npid %d" % (graph_text(name), proc.PID)


def graph_source_label(source: Source) -> str:
    """EN: Helper for graph source label.
    RU: Вспомогательная функция для graph source label.
    """

    label = source.Type or SOURCE_UNKNOWN
    if source.Name and source.Name != label:
        label += "\\n" + source.Name
    return graph_text(label)


def graph_cgroup_label(ctx: CgroupContext) -> str:
    """EN: Helper for graph cgroup label.
    RU: Вспомогательная функция для graph cgroup label.
    """

    lines = ["Cgroup"]
    if ctx.Runtime:
        runtime = ctx.Runtime
        if ctx.ContainerID:
            runtime += " " + short_container_id(ctx.ContainerID)
        lines.append(runtime)
    if ctx.SystemdUnit:
        lines.append(ctx.SystemdUnit)
    elif ctx.Scope:
        lines.append(ctx.Scope)
    if ctx.PodUID:
        lines.append("pod " + ctx.PodUID[:18])
    if ctx.QoSClass:
        lines.append("qos " + ctx.QoSClass)
    io = cgroup_io_summary(ctx)
    if io:
        lines.append("io " + io)
    if ctx.Path:
        lines.append(ctx.Path)
    return "\\n".join(graph_text(x) for x in lines if x)


def graph_namespace_label(ctx: NamespaceContext) -> str:
    """EN: Helper for graph namespace label.
    RU: Вспомогательная функция для graph namespace label.
    """

    isolated = [item.Name for item in ctx.Namespaces if item.Isolated]
    lines = ["Namespaces"]
    lines.append("isolated: " + (", ".join(isolated) if isolated else "none"))
    if ctx.NSpid:
        lines.append("NSpid: " + " -> ".join(str(pid) for pid in ctx.NSpid))
    for name in ("pid", "net", "mnt", "user"):
        for item in ctx.Namespaces:
            if item.Name == name and item.Inode:
                state = "isolated" if item.Isolated else "host"
                lines.append("%s: %s %s" % (name, state, item.Inode))
                break
    return "\\n".join(graph_text(x) for x in lines if x)


def graph_chain(result: Result, flags: Any) -> List[Process]:
    """EN: Helper for graph chain.
    RU: Вспомогательная функция для graph chain.
    """

    chain = list(result.Ancestry or ([result.Process] if result.Process.PID else []))
    depth = getattr(flags, "graph_depth", None)
    if depth is not None and len(chain) > depth + 1:
        return chain[-(depth + 1):]
    return chain


def graph_children(result: Result, flags: Any) -> List[Process]:
    """EN: Helper for graph children.
    RU: Вспомогательная функция для graph children.
    """

    if getattr(flags, "graph_no_children", False):
        return []
    return list(result.Children[:20])


def graph_show_cgroups(flags: Any) -> bool:
    """EN: Helper for graph show cgroups.
    RU: Вспомогательная функция для graph show cgroups.
    """

    return not getattr(flags, "graph_no_cgroups", False)


def graph_show_namespaces(flags: Any) -> bool:
    """EN: Helper for graph show namespaces.
    RU: Вспомогательная функция для graph show namespaces.
    """

    return not getattr(flags, "graph_no_namespaces", False)


def graph_show_security(flags: Any) -> bool:
    """EN: Helper for graph show security.
    RU: Вспомогательная функция для graph show security.
    """

    return bool(getattr(flags, "graph_security", False))


def graph_security_id(result: Result) -> str:
    """EN: Helper for graph security id.
    RU: Вспомогательная функция для graph security id.
    """

    return graph_id("security", result.Process.PID or result.Target.Value or "unknown")


def graph_security_label(result: Result) -> str:
    """EN: Helper for graph security label.
    RU: Вспомогательная функция для graph security label.
    """

    lines = ["Security"]
    risk = result.Risk or assess_risk(result)
    lines.append("risk %s %d/100" % (risk.Level, risk.Score))
    sec = result.SecurityContext
    if sec:
        if sec.User:
            user = sec.User
            if sec.Uid >= 0:
                user += " uid %d" % sec.Uid
            lines.append(user)
        if sec.NoNewPrivs:
            lines.append("NoNewPrivs " + sec.NoNewPrivs)
        if sec.Seccomp:
            lines.append("Seccomp " + seccomp_label(sec.Seccomp))
        if sec.CapEff:
            caps = ", ".join(sec.CapEff[:6])
            if len(sec.CapEff) > 6:
                caps += ", +%d" % (len(sec.CapEff) - 6)
            lines.append("CapEff " + caps)
        if sec.AppArmorLabel:
            lines.append("AppArmor " + sec.AppArmorLabel)
        if sec.SELinuxLabel:
            lines.append("LSM " + sec.SELinuxLabel)
        writable = []
        if sec.CwdWritable:
            writable.append("cwd")
        if sec.ExeWritable:
            writable.append("exe")
        if writable:
            lines.append("writable " + ", ".join(writable))
    if result.Warnings:
        lines.append("warnings %d" % len(result.Warnings))
    if risk.Reasons:
        lines.append(risk.Reasons[0])
    return "\\n".join(graph_text(x) for x in lines if x)


def render_graph_dot(result: Result, flags: Any) -> str:
    """EN: Render graph DOT.
    RU: Формирует вывод graph DOT.
    """

    graph_name = graph_id("graph", result_graph_name(result))
    lines = [
        'digraph "%s" {' % dot_escape(graph_name),
        "  rankdir=LR;",
        '  node [shape=box, style="rounded"];',
        '  edge [color="#555555"];',
    ]
    chain = graph_chain(result, flags)
    seen = set()
    for proc in chain:
        node = graph_id("p", proc.PID)
        seen.add(proc.PID)
        attrs = ', color="#00aa55", penwidth=2' if proc.PID == result.Process.PID else ""
        lines.append('  %s [label="%s"%s];' % (node, dot_escape(graph_proc_label(proc)), attrs))
    for parent, child in zip(chain, chain[1:]):
        lines.append("  %s -> %s [label=\"parent\"];" % (graph_id("p", parent.PID), graph_id("p", child.PID)))
    if result.Source and result.Source.Type != SOURCE_UNKNOWN:
        lines.append('  source [shape=component, label="%s"];' % dot_escape(graph_source_label(result.Source)))
        if result.Process.PID:
            lines.append('  source -> %s [style=dashed, label="starts"];' % graph_id("p", result.Process.PID))
    if result.Process.Container:
        lines.append('  container [shape=box3d, label="%s"];' % dot_escape("Container\\n" + result.Process.Container))
        lines.append('  container -> %s [style=dashed, label="contains"];' % graph_id("p", result.Process.PID))
    if graph_show_cgroups(flags) and result.CgroupContext and result.CgroupContext.Entries:
        lines.append('  cgroup [shape=folder, label="%s"];' % dot_escape(graph_cgroup_label(result.CgroupContext)))
        lines.append('  %s -> cgroup [style=dotted, label="in"];' % graph_id("p", result.Process.PID))
    if graph_show_namespaces(flags) and result.NamespaceContext and result.NamespaceContext.Namespaces:
        lines.append('  namespaces [shape=note, label="%s"];' % dot_escape(graph_namespace_label(result.NamespaceContext)))
        lines.append('  %s -> namespaces [style=dotted, label="uses"];' % graph_id("p", result.Process.PID))
    if graph_show_security(flags):
        lines.append('  security [shape=octagon, label="%s"];' % dot_escape(graph_security_label(result)))
        lines.append('  %s -> security [style=dotted, label="risk"];' % graph_id("p", result.Process.PID))
    for child in graph_children(result, flags):
        if child.PID not in seen:
            lines.append('  %s [label="%s"];' % (graph_id("p", child.PID), dot_escape(graph_proc_label(child))))
        lines.append('  %s -> %s [label="child"];' % (graph_id("p", result.Process.PID), graph_id("p", child.PID)))
    lines.append("}")
    return "\n".join(lines) + "\n"


def render_graph_plantuml(result: Result, flags: Any) -> str:
    """EN: Render graph plantuml.
    RU: Формирует вывод graph plantuml.
    """

    lines = ["@startuml", "title %s" % puml_escape(result_graph_name(result)), "left to right direction"]
    chain = graph_chain(result, flags)
    declared = set()
    for proc in chain:
        node = graph_id("p", proc.PID)
        declared.add(proc.PID)
        lines.append('rectangle "%s" as %s' % (puml_escape(graph_proc_label(proc)), node))
    for parent, child in zip(chain, chain[1:]):
        lines.append("%s --> %s : parent" % (graph_id("p", parent.PID), graph_id("p", child.PID)))
    if result.Source and result.Source.Type != SOURCE_UNKNOWN:
        lines.append('component "%s" as source' % puml_escape(graph_source_label(result.Source)))
        if result.Process.PID:
            lines.append("source ..> %s : starts" % graph_id("p", result.Process.PID))
    if result.Process.Container:
        lines.append('node "%s" as container' % puml_escape("Container\\n" + result.Process.Container))
        lines.append("container ..> %s : contains" % graph_id("p", result.Process.PID))
    if graph_show_cgroups(flags) and result.CgroupContext and result.CgroupContext.Entries:
        lines.append('folder "%s" as cgroup' % puml_escape(graph_cgroup_label(result.CgroupContext)))
        lines.append("%s ..> cgroup : in" % graph_id("p", result.Process.PID))
    if graph_show_namespaces(flags) and result.NamespaceContext and result.NamespaceContext.Namespaces:
        lines.append('artifact "%s" as namespaces' % puml_escape(graph_namespace_label(result.NamespaceContext)))
        lines.append("%s ..> namespaces : uses" % graph_id("p", result.Process.PID))
    if graph_show_security(flags):
        lines.append('artifact "%s" as security' % puml_escape(graph_security_label(result)))
        lines.append("%s ..> security : risk" % graph_id("p", result.Process.PID))
    for child in graph_children(result, flags):
        node = graph_id("p", child.PID)
        if child.PID not in declared:
            lines.append('rectangle "%s" as %s' % (puml_escape(graph_proc_label(child)), node))
        lines.append("%s --> %s : child" % (graph_id("p", result.Process.PID), node))
    lines.append("@enduml")
    return "\n".join(lines) + "\n"


def mermaid_label(value: str) -> str:
    """EN: Helper for Mermaid label.
    RU: Вспомогательная функция для Mermaid label.
    """

    return mermaid_escape(value).replace("\\n", "<br/>")


def render_graph_mermaid(result: Result, flags: Any) -> str:
    """EN: Render graph Mermaid.
    RU: Формирует вывод graph Mermaid.
    """

    lines = ["flowchart LR"]
    chain = graph_chain(result, flags)
    declared = set()
    for proc in chain:
        node = graph_id("p", proc.PID)
        declared.add(proc.PID)
        lines.append('  %s["%s"]' % (node, mermaid_label(graph_proc_label(proc))))
    for parent, child in zip(chain, chain[1:]):
        lines.append("  %s -->|parent| %s" % (graph_id("p", parent.PID), graph_id("p", child.PID)))
    if result.Source and result.Source.Type != SOURCE_UNKNOWN:
        lines.append('  source["%s"]' % mermaid_label(graph_source_label(result.Source)))
        if result.Process.PID:
            lines.append("  source -. starts .-> %s" % graph_id("p", result.Process.PID))
    if result.Process.Container:
        lines.append('  container["%s"]' % mermaid_label("Container\\n" + result.Process.Container))
        lines.append("  container -. contains .-> %s" % graph_id("p", result.Process.PID))
    if graph_show_cgroups(flags) and result.CgroupContext and result.CgroupContext.Entries:
        lines.append('  cgroup["%s"]' % mermaid_label(graph_cgroup_label(result.CgroupContext)))
        lines.append("  %s -. in .-> cgroup" % graph_id("p", result.Process.PID))
    if graph_show_namespaces(flags) and result.NamespaceContext and result.NamespaceContext.Namespaces:
        lines.append('  namespaces["%s"]' % mermaid_label(graph_namespace_label(result.NamespaceContext)))
        lines.append("  %s -. uses .-> namespaces" % graph_id("p", result.Process.PID))
    if graph_show_security(flags):
        lines.append('  security["%s"]' % mermaid_label(graph_security_label(result)))
        lines.append("  %s -. risk .-> security" % graph_id("p", result.Process.PID))
    for child in graph_children(result, flags):
        node = graph_id("p", child.PID)
        if child.PID not in declared:
            lines.append('  %s["%s"]' % (node, mermaid_label(graph_proc_label(child))))
        lines.append("  %s -->|child| %s" % (graph_id("p", result.Process.PID), node))
    return "\n".join(lines) + "\n"


def render_graph(result: Result, graph_format: str, flags: Any) -> str:
    """EN: Render graph.
    RU: Формирует вывод graph.
    """

    if graph_format == "dot":
        return render_graph_dot(result, flags)
    if graph_format == "plantuml":
        return render_graph_plantuml(result, flags)
    if graph_format == "mermaid":
        return render_graph_mermaid(result, flags)
    return ""


def graph_show_container_details(flags: Any) -> bool:
    """EN: Helper for graph show container details.
    RU: Вспомогательная функция для graph show container details.
    """

    return getattr(flags, "graph_preset", "") != "compact"


def render_container_graph_dot(match: ContainerMatch, flags: Any) -> str:
    """EN: Render container graph DOT.
    RU: Формирует вывод container graph DOT.
    """

    name = graph_id("container", match.Name or match.ID or "unknown")
    lines = [
        'digraph "%s" {' % dot_escape(name),
        "  rankdir=LR;",
        '  node [shape=box, style="rounded"];',
        '  runtime [shape=component, label="%s"];' % dot_escape(match.Runtime or "container-runtime"),
        '  container [shape=box3d, label="%s"];' % dot_escape(format_container_line(match)),
    ]
    lines.append('  runtime -> container [label="manages"];')
    if graph_show_container_details(flags) and match.Image:
        lines.append('  image [shape=note, label="%s"];' % dot_escape("Image\\n" + match.Image))
        lines.append('  container -> image [style=dotted, label="uses"];')
    if graph_show_container_details(flags) and match.Ports:
        lines.append('  ports [shape=note, label="%s"];' % dot_escape("Ports\\n" + match.Ports))
        lines.append('  container -> ports [style=dotted, label="publishes"];')
    if graph_show_container_details(flags) and match.HostPID:
        lines.append('  hostpid [label="Host PID\\n%d"];' % match.HostPID)
        lines.append('  container -> hostpid [label="workload"];')
    lines.append("}")
    return "\n".join(lines) + "\n"


def render_container_graph_plantuml(match: ContainerMatch, flags: Any) -> str:
    """EN: Render container graph plantuml.
    RU: Формирует вывод container graph plantuml.
    """

    lines = ["@startuml", "title %s" % puml_escape(match.Name or match.ID or "container"), "left to right direction"]
    lines.append('component "%s" as runtime' % puml_escape(match.Runtime or "container-runtime"))
    lines.append('node "%s" as container' % puml_escape(format_container_line(match)))
    lines.append("runtime --> container : manages")
    if graph_show_container_details(flags) and match.Image:
        lines.append('artifact "%s" as image' % puml_escape("Image\\n" + match.Image))
        lines.append("container ..> image : uses")
    if graph_show_container_details(flags) and match.Ports:
        lines.append('artifact "%s" as ports' % puml_escape("Ports\\n" + match.Ports))
        lines.append("container ..> ports : publishes")
    if graph_show_container_details(flags) and match.HostPID:
        lines.append('rectangle "Host PID\\n%d" as hostpid' % match.HostPID)
        lines.append("container --> hostpid : workload")
    lines.append("@enduml")
    return "\n".join(lines) + "\n"


def render_container_graph_mermaid(match: ContainerMatch, flags: Any) -> str:
    """EN: Render container graph Mermaid.
    RU: Формирует вывод container graph Mermaid.
    """

    lines = ["flowchart LR"]
    lines.append('  runtime["%s"]' % mermaid_label(match.Runtime or "container-runtime"))
    lines.append('  container["%s"]' % mermaid_label(format_container_line(match)))
    lines.append("  runtime -->|manages| container")
    if graph_show_container_details(flags) and match.Image:
        lines.append('  image["%s"]' % mermaid_label("Image\\n" + match.Image))
        lines.append("  container -. uses .-> image")
    if graph_show_container_details(flags) and match.Ports:
        lines.append('  ports["%s"]' % mermaid_label("Ports\\n" + match.Ports))
        lines.append("  container -. publishes .-> ports")
    if graph_show_container_details(flags) and match.HostPID:
        lines.append('  hostpid["Host PID<br/>%d"]' % match.HostPID)
        lines.append("  container -->|workload| hostpid")
    return "\n".join(lines) + "\n"


def render_container_graph(match: ContainerMatch, graph_format: str, flags: Any) -> str:
    """EN: Render container graph.
    RU: Формирует вывод container graph.
    """

    if graph_format == "dot":
        return render_container_graph_dot(match, flags)
    if graph_format == "plantuml":
        return render_container_graph_plantuml(match, flags)
    if graph_format == "mermaid":
        return render_container_graph_mermaid(match, flags)
    return ""


def source_graph_id(source: Source) -> str:
    """EN: Helper for source graph id.
    RU: Вспомогательная функция для source graph id.
    """

    return graph_id("source", "%s_%s" % (source.Type, source.Name or source.Description or "unknown"))


def cgroup_graph_id(ctx: CgroupContext) -> str:
    """EN: Helper for cgroup graph id.
    RU: Вспомогательная функция для cgroup graph id.
    """

    return graph_id("cgroup", ctx.Path or ctx.ContainerID or ctx.Runtime or "unknown")


def namespace_graph_id(ctx: NamespaceContext) -> str:
    """EN: Helper for namespace graph id.
    RU: Вспомогательная функция для namespace graph id.
    """

    parts = []
    for item in ctx.Namespaces:
        if item.Name in ("pid", "net", "mnt", "user", "cgroup") and item.Inode:
            parts.append("%s_%s" % (item.Name, item.Inode))
    return graph_id("namespaces", "_".join(parts) or ctx.ObservedPID or "unknown")


def container_graph_id(value: str) -> str:
    """EN: Helper for container graph id.
    RU: Вспомогательная функция для container graph id.
    """

    return graph_id("container", value or "unknown")


def append_aggregate_result_dot(lines: List[str], result: Result, nodes: set, edges: set, target_pids: set,
                                flags: Any) -> None:
    """EN: Append aggregate result DOT.
    RU: Добавляет aggregate result DOT.
    """

    chain = graph_chain(result, flags)
    for proc in chain:
        node = graph_id("p", proc.PID)
        if node not in nodes:
            nodes.add(node)
            lines.append('  %s [label="%s"];' % (node, dot_escape(graph_proc_label(proc))))
        target_pids.add(result.Process.PID)
    for parent, child in zip(chain, chain[1:]):
        edge = (graph_id("p", parent.PID), graph_id("p", child.PID), "parent")
        if edge not in edges:
            edges.add(edge)
            lines.append('  %s -> %s [label="parent"];' % (edge[0], edge[1]))
    proc_node = graph_id("p", result.Process.PID)
    if result.Source and result.Source.Type != SOURCE_UNKNOWN:
        source_node = source_graph_id(result.Source)
        if source_node not in nodes:
            nodes.add(source_node)
            lines.append('  %s [shape=component, label="%s"];' % (source_node, dot_escape(graph_source_label(result.Source))))
        edge = (source_node, proc_node, "starts")
        if edge not in edges:
            edges.add(edge)
            lines.append('  %s -> %s [style=dashed, label="starts"];' % (source_node, proc_node))
    if result.Process.Container:
        container_node = container_graph_id(result.Process.Container)
        if container_node not in nodes:
            nodes.add(container_node)
            lines.append('  %s [shape=box3d, label="%s"];' % (container_node, dot_escape("Container\\n" + result.Process.Container)))
        edge = (container_node, proc_node, "contains")
        if edge not in edges:
            edges.add(edge)
            lines.append('  %s -> %s [style=dashed, label="contains"];' % (container_node, proc_node))
    if graph_show_cgroups(flags) and result.CgroupContext and result.CgroupContext.Entries:
        cgroup_node = cgroup_graph_id(result.CgroupContext)
        if cgroup_node not in nodes:
            nodes.add(cgroup_node)
            lines.append('  %s [shape=folder, label="%s"];' % (cgroup_node, dot_escape(graph_cgroup_label(result.CgroupContext))))
        edge = (proc_node, cgroup_node, "in")
        if edge not in edges:
            edges.add(edge)
            lines.append('  %s -> %s [style=dotted, label="in"];' % (proc_node, cgroup_node))
    if graph_show_namespaces(flags) and result.NamespaceContext and result.NamespaceContext.Namespaces:
        ns_node = namespace_graph_id(result.NamespaceContext)
        if ns_node not in nodes:
            nodes.add(ns_node)
            lines.append('  %s [shape=note, label="%s"];' % (ns_node, dot_escape(graph_namespace_label(result.NamespaceContext))))
        edge = (proc_node, ns_node, "uses")
        if edge not in edges:
            edges.add(edge)
            lines.append('  %s -> %s [style=dotted, label="uses"];' % (proc_node, ns_node))
    if graph_show_security(flags):
        security_node = graph_security_id(result)
        if security_node not in nodes:
            nodes.add(security_node)
            lines.append('  %s [shape=octagon, label="%s"];' % (security_node, dot_escape(graph_security_label(result))))
        edge = (proc_node, security_node, "risk")
        if edge not in edges:
            edges.add(edge)
            lines.append('  %s -> %s [style=dotted, label="risk"];' % (proc_node, security_node))
    for child in graph_children(result, flags):
        child_node = graph_id("p", child.PID)
        if child_node not in nodes:
            nodes.add(child_node)
            lines.append('  %s [label="%s"];' % (child_node, dot_escape(graph_proc_label(child))))
        edge = (proc_node, child_node, "child")
        if edge not in edges:
            edges.add(edge)
            lines.append('  %s -> %s [label="child"];' % (proc_node, child_node))


def append_aggregate_container_dot(lines: List[str], match: ContainerMatch, nodes: set, edges: set,
                                   flags: Any) -> None:
    """EN: Append aggregate container DOT.
    RU: Добавляет aggregate container DOT.
    """

    runtime_node = graph_id("runtime", match.Runtime or "container-runtime")
    container_node = container_graph_id(match.ID or match.Name)
    if runtime_node not in nodes:
        nodes.add(runtime_node)
        lines.append('  %s [shape=component, label="%s"];' % (runtime_node, dot_escape(match.Runtime or "container-runtime")))
    if container_node not in nodes:
        nodes.add(container_node)
        lines.append('  %s [shape=box3d, label="%s"];' % (container_node, dot_escape(format_container_line(match))))
    edge = (runtime_node, container_node, "manages")
    if edge not in edges:
        edges.add(edge)
        lines.append('  %s -> %s [label="manages"];' % (runtime_node, container_node))
    if graph_show_container_details(flags) and match.Image:
        image_node = graph_id("image", match.Image)
        if image_node not in nodes:
            nodes.add(image_node)
            lines.append('  %s [shape=note, label="%s"];' % (image_node, dot_escape("Image\\n" + match.Image)))
        lines.append('  %s -> %s [style=dotted, label="uses"];' % (container_node, image_node))
    if graph_show_container_details(flags) and match.Ports:
        ports_node = graph_id("ports", match.ID or match.Name)
        if ports_node not in nodes:
            nodes.add(ports_node)
            lines.append('  %s [shape=note, label="%s"];' % (ports_node, dot_escape("Ports\\n" + match.Ports)))
        lines.append('  %s -> %s [style=dotted, label="publishes"];' % (container_node, ports_node))
    if graph_show_container_details(flags) and match.HostPID:
        host_node = graph_id("p", match.HostPID)
        if host_node not in nodes:
            nodes.add(host_node)
            lines.append('  %s [label="Host PID\\n%d"];' % (host_node, match.HostPID))
        edge = (container_node, host_node, "workload")
        if edge not in edges:
            edges.add(edge)
            lines.append('  %s -> %s [label="workload"];' % (container_node, host_node))


def render_aggregate_graph_dot(items: Sequence[Any], flags: Any) -> str:
    """EN: Render aggregate graph DOT.
    RU: Формирует вывод aggregate graph DOT.
    """

    lines = [
        'digraph "witr_aggregate" {',
        "  rankdir=LR;",
        '  node [shape=box, style="rounded"];',
        '  edge [color="#555555"];',
    ]
    nodes = set()
    edges = set()
    target_pids = set()
    for item in items:
        if isinstance(item, Result):
            append_aggregate_result_dot(lines, item, nodes, edges, target_pids, flags)
        elif isinstance(item, ContainerMatch):
            append_aggregate_container_dot(lines, item, nodes, edges, flags)
    for pid in sorted(pid for pid in target_pids if pid):
        lines.append('  %s [color="#00aa55", penwidth=2];' % graph_id("p", pid))
    lines.append("}")
    return "\n".join(lines) + "\n"


def append_aggregate_result_plantuml(lines: List[str], result: Result, nodes: set, edges: set,
                                     target_pids: set, flags: Any) -> None:
    """EN: Append aggregate result plantuml.
    RU: Добавляет aggregate result plantuml.
    """

    chain = graph_chain(result, flags)
    for proc in chain:
        node = graph_id("p", proc.PID)
        if node not in nodes:
            nodes.add(node)
            lines.append('rectangle "%s" as %s' % (puml_escape(graph_proc_label(proc)), node))
        target_pids.add(result.Process.PID)
    for parent, child in zip(chain, chain[1:]):
        edge = (graph_id("p", parent.PID), graph_id("p", child.PID), "parent")
        if edge not in edges:
            edges.add(edge)
            lines.append("%s --> %s : parent" % (edge[0], edge[1]))
    proc_node = graph_id("p", result.Process.PID)
    if result.Source and result.Source.Type != SOURCE_UNKNOWN:
        source_node = source_graph_id(result.Source)
        if source_node not in nodes:
            nodes.add(source_node)
            lines.append('component "%s" as %s' % (puml_escape(graph_source_label(result.Source)), source_node))
        edge = (source_node, proc_node, "starts")
        if edge not in edges:
            edges.add(edge)
            lines.append("%s ..> %s : starts" % (source_node, proc_node))
    if result.Process.Container:
        container_node = container_graph_id(result.Process.Container)
        if container_node not in nodes:
            nodes.add(container_node)
            lines.append('node "%s" as %s' % (puml_escape("Container\\n" + result.Process.Container), container_node))
        edge = (container_node, proc_node, "contains")
        if edge not in edges:
            edges.add(edge)
            lines.append("%s ..> %s : contains" % (container_node, proc_node))
    if graph_show_cgroups(flags) and result.CgroupContext and result.CgroupContext.Entries:
        cgroup_node = cgroup_graph_id(result.CgroupContext)
        if cgroup_node not in nodes:
            nodes.add(cgroup_node)
            lines.append('folder "%s" as %s' % (puml_escape(graph_cgroup_label(result.CgroupContext)), cgroup_node))
        edge = (proc_node, cgroup_node, "in")
        if edge not in edges:
            edges.add(edge)
            lines.append("%s ..> %s : in" % (proc_node, cgroup_node))
    if graph_show_namespaces(flags) and result.NamespaceContext and result.NamespaceContext.Namespaces:
        ns_node = namespace_graph_id(result.NamespaceContext)
        if ns_node not in nodes:
            nodes.add(ns_node)
            lines.append('artifact "%s" as %s' % (puml_escape(graph_namespace_label(result.NamespaceContext)), ns_node))
        edge = (proc_node, ns_node, "uses")
        if edge not in edges:
            edges.add(edge)
            lines.append("%s ..> %s : uses" % (proc_node, ns_node))
    if graph_show_security(flags):
        security_node = graph_security_id(result)
        if security_node not in nodes:
            nodes.add(security_node)
            lines.append('artifact "%s" as %s' % (puml_escape(graph_security_label(result)), security_node))
        edge = (proc_node, security_node, "risk")
        if edge not in edges:
            edges.add(edge)
            lines.append("%s ..> %s : risk" % (proc_node, security_node))
    for child in graph_children(result, flags):
        child_node = graph_id("p", child.PID)
        if child_node not in nodes:
            nodes.add(child_node)
            lines.append('rectangle "%s" as %s' % (puml_escape(graph_proc_label(child)), child_node))
        edge = (proc_node, child_node, "child")
        if edge not in edges:
            edges.add(edge)
            lines.append("%s --> %s : child" % (proc_node, child_node))


def append_aggregate_container_plantuml(lines: List[str], match: ContainerMatch, nodes: set, edges: set,
                                        flags: Any) -> None:
    """EN: Append aggregate container plantuml.
    RU: Добавляет aggregate container plantuml.
    """

    runtime_node = graph_id("runtime", match.Runtime or "container-runtime")
    container_node = container_graph_id(match.ID or match.Name)
    if runtime_node not in nodes:
        nodes.add(runtime_node)
        lines.append('component "%s" as %s' % (puml_escape(match.Runtime or "container-runtime"), runtime_node))
    if container_node not in nodes:
        nodes.add(container_node)
        lines.append('node "%s" as %s' % (puml_escape(format_container_line(match)), container_node))
    edge = (runtime_node, container_node, "manages")
    if edge not in edges:
        edges.add(edge)
        lines.append("%s --> %s : manages" % (runtime_node, container_node))
    if graph_show_container_details(flags) and match.Image:
        image_node = graph_id("image", match.Image)
        if image_node not in nodes:
            nodes.add(image_node)
            lines.append('artifact "%s" as %s' % (puml_escape("Image\\n" + match.Image), image_node))
        lines.append("%s ..> %s : uses" % (container_node, image_node))
    if graph_show_container_details(flags) and match.Ports:
        ports_node = graph_id("ports", match.ID or match.Name)
        if ports_node not in nodes:
            nodes.add(ports_node)
            lines.append('artifact "%s" as %s' % (puml_escape("Ports\\n" + match.Ports), ports_node))
        lines.append("%s ..> %s : publishes" % (container_node, ports_node))
    if graph_show_container_details(flags) and match.HostPID:
        host_node = graph_id("p", match.HostPID)
        if host_node not in nodes:
            nodes.add(host_node)
            lines.append('rectangle "Host PID\\n%d" as %s' % (match.HostPID, host_node))
        edge = (container_node, host_node, "workload")
        if edge not in edges:
            edges.add(edge)
            lines.append("%s --> %s : workload" % (container_node, host_node))


def render_aggregate_graph_plantuml(items: Sequence[Any], flags: Any) -> str:
    """EN: Render aggregate graph plantuml.
    RU: Формирует вывод aggregate graph plantuml.
    """

    lines = ["@startuml", "title witr aggregate graph", "left to right direction"]
    nodes = set()
    edges = set()
    target_pids = set()
    for item in items:
        if isinstance(item, Result):
            append_aggregate_result_plantuml(lines, item, nodes, edges, target_pids, flags)
        elif isinstance(item, ContainerMatch):
            append_aggregate_container_plantuml(lines, item, nodes, edges, flags)
    lines.append("@enduml")
    return "\n".join(lines) + "\n"


def append_aggregate_result_mermaid(lines: List[str], result: Result, nodes: set, edges: set, flags: Any) -> None:
    """EN: Append aggregate result Mermaid.
    RU: Добавляет aggregate result Mermaid.
    """

    chain = graph_chain(result, flags)
    for proc in chain:
        node = graph_id("p", proc.PID)
        if node not in nodes:
            nodes.add(node)
            lines.append('  %s["%s"]' % (node, mermaid_label(graph_proc_label(proc))))
    for parent, child in zip(chain, chain[1:]):
        edge = (graph_id("p", parent.PID), graph_id("p", child.PID), "parent")
        if edge not in edges:
            edges.add(edge)
            lines.append("  %s -->|parent| %s" % (edge[0], edge[1]))
    proc_node = graph_id("p", result.Process.PID)
    if result.Source and result.Source.Type != SOURCE_UNKNOWN:
        source_node = source_graph_id(result.Source)
        if source_node not in nodes:
            nodes.add(source_node)
            lines.append('  %s["%s"]' % (source_node, mermaid_label(graph_source_label(result.Source))))
        edge = (source_node, proc_node, "starts")
        if edge not in edges:
            edges.add(edge)
            lines.append("  %s -. starts .-> %s" % (source_node, proc_node))
    if result.Process.Container:
        container_node = container_graph_id(result.Process.Container)
        if container_node not in nodes:
            nodes.add(container_node)
            lines.append('  %s["%s"]' % (container_node, mermaid_label("Container\\n" + result.Process.Container)))
        edge = (container_node, proc_node, "contains")
        if edge not in edges:
            edges.add(edge)
            lines.append("  %s -. contains .-> %s" % (container_node, proc_node))
    if graph_show_cgroups(flags) and result.CgroupContext and result.CgroupContext.Entries:
        cgroup_node = cgroup_graph_id(result.CgroupContext)
        if cgroup_node not in nodes:
            nodes.add(cgroup_node)
            lines.append('  %s["%s"]' % (cgroup_node, mermaid_label(graph_cgroup_label(result.CgroupContext))))
        edge = (proc_node, cgroup_node, "in")
        if edge not in edges:
            edges.add(edge)
            lines.append("  %s -. in .-> %s" % (proc_node, cgroup_node))
    if graph_show_namespaces(flags) and result.NamespaceContext and result.NamespaceContext.Namespaces:
        ns_node = namespace_graph_id(result.NamespaceContext)
        if ns_node not in nodes:
            nodes.add(ns_node)
            lines.append('  %s["%s"]' % (ns_node, mermaid_label(graph_namespace_label(result.NamespaceContext))))
        edge = (proc_node, ns_node, "uses")
        if edge not in edges:
            edges.add(edge)
            lines.append("  %s -. uses .-> %s" % (proc_node, ns_node))
    if graph_show_security(flags):
        security_node = graph_security_id(result)
        if security_node not in nodes:
            nodes.add(security_node)
            lines.append('  %s["%s"]' % (security_node, mermaid_label(graph_security_label(result))))
        edge = (proc_node, security_node, "risk")
        if edge not in edges:
            edges.add(edge)
            lines.append("  %s -. risk .-> %s" % (proc_node, security_node))
    for child in graph_children(result, flags):
        child_node = graph_id("p", child.PID)
        if child_node not in nodes:
            nodes.add(child_node)
            lines.append('  %s["%s"]' % (child_node, mermaid_label(graph_proc_label(child))))
        edge = (proc_node, child_node, "child")
        if edge not in edges:
            edges.add(edge)
            lines.append("  %s -->|child| %s" % (proc_node, child_node))


def append_aggregate_container_mermaid(lines: List[str], match: ContainerMatch, nodes: set, edges: set,
                                       flags: Any) -> None:
    """EN: Append aggregate container Mermaid.
    RU: Добавляет aggregate container Mermaid.
    """

    runtime_node = graph_id("runtime", match.Runtime or "container-runtime")
    container_node = container_graph_id(match.ID or match.Name)
    if runtime_node not in nodes:
        nodes.add(runtime_node)
        lines.append('  %s["%s"]' % (runtime_node, mermaid_label(match.Runtime or "container-runtime")))
    if container_node not in nodes:
        nodes.add(container_node)
        lines.append('  %s["%s"]' % (container_node, mermaid_label(format_container_line(match))))
    edge = (runtime_node, container_node, "manages")
    if edge not in edges:
        edges.add(edge)
        lines.append("  %s -->|manages| %s" % (runtime_node, container_node))
    if graph_show_container_details(flags) and match.Image:
        image_node = graph_id("image", match.Image)
        if image_node not in nodes:
            nodes.add(image_node)
            lines.append('  %s["%s"]' % (image_node, mermaid_label("Image\\n" + match.Image)))
        lines.append("  %s -. uses .-> %s" % (container_node, image_node))
    if graph_show_container_details(flags) and match.Ports:
        ports_node = graph_id("ports", match.ID or match.Name)
        if ports_node not in nodes:
            nodes.add(ports_node)
            lines.append('  %s["%s"]' % (ports_node, mermaid_label("Ports\\n" + match.Ports)))
        lines.append("  %s -. publishes .-> %s" % (container_node, ports_node))
    if graph_show_container_details(flags) and match.HostPID:
        host_node = graph_id("p", match.HostPID)
        if host_node not in nodes:
            nodes.add(host_node)
            lines.append('  %s["Host PID<br/>%d"]' % (host_node, match.HostPID))
        edge = (container_node, host_node, "workload")
        if edge not in edges:
            edges.add(edge)
            lines.append("  %s -->|workload| %s" % (container_node, host_node))


def render_aggregate_graph_mermaid(items: Sequence[Any], flags: Any) -> str:
    """EN: Render aggregate graph Mermaid.
    RU: Формирует вывод aggregate graph Mermaid.
    """

    lines = ["flowchart LR"]
    nodes = set()
    edges = set()
    target_nodes = []
    for item in items:
        if isinstance(item, Result):
            append_aggregate_result_mermaid(lines, item, nodes, edges, flags)
            if item.Process.PID:
                target_nodes.append(graph_id("p", item.Process.PID))
        elif isinstance(item, ContainerMatch):
            append_aggregate_container_mermaid(lines, item, nodes, edges, flags)
    for node in sorted(set(target_nodes)):
        lines.append("  style %s stroke:#00aa55,stroke-width:3px" % node)
    return "\n".join(lines) + "\n"


def render_aggregate_graph(items: Sequence[Any], graph_format: str, flags: Any) -> str:
    """EN: Render aggregate graph.
    RU: Формирует вывод aggregate graph.
    """

    if graph_format == "dot":
        return render_aggregate_graph_dot(items, flags)
    if graph_format == "plantuml":
        return render_aggregate_graph_plantuml(items, flags)
    if graph_format == "mermaid":
        return render_aggregate_graph_mermaid(items, flags)
    return ""


@dataclass
class Flags:
    """Store normalized CLI options used by processing and rendering.
    EN: Parser output is converted to this compact internal structure.
    RU: Parser output преобразуется в эту компактную внутреннюю структуру.
    """

    short: bool = False
    tree: bool = False
    json: bool = False
    dot: bool = False
    plantuml: bool = False
    mermaid: bool = False
    warn: bool = False
    no_color: bool = False
    verbose: bool = False
    exact: bool = False
    env: bool = False
    risk: bool = False
    explain_risk: bool = False
    policy: RiskPolicy = field(default_factory=RiskPolicy)
    interactive: bool = False
    graph_no_children: bool = False
    graph_no_cgroups: bool = False
    graph_no_namespaces: bool = False
    graph_depth: Optional[int] = None
    graph_preset: str = ""
    graph_security: bool = False
    runtime: str = ""
    incus_remote: str = ""
    incus_project: str = ""


def graph_output_format(flags: Flags) -> str:
    """EN: Helper for graph output format.
    RU: Вспомогательная функция для graph output format.
    """

    if flags.dot:
        return "dot"
    if flags.plantuml:
        return "plantuml"
    if flags.mermaid:
        return "mermaid"
    return ""


def apply_graph_preset(flags: Flags) -> None:
    """EN: Apply graph preset.
    RU: Применяет graph preset.
    """

    if flags.graph_preset == "compact":
        if flags.graph_depth is None:
            flags.graph_depth = 0
        flags.graph_no_children = True
        flags.graph_no_cgroups = True
        flags.graph_no_namespaces = True
    elif flags.graph_preset == "runtime":
        if flags.graph_depth is None:
            flags.graph_depth = 1
        flags.graph_no_children = True
    elif flags.graph_preset == "security":
        if flags.graph_depth is None:
            flags.graph_depth = 1
        flags.graph_no_children = True
        flags.graph_security = True


def render_result(result: Result, flags: Flags, multi_mode: bool, json_results: List[Any]) -> None:
    """Render one Result according to active output flags.
    EN: multi_mode stores JSON/graph payloads in json_results instead of printing them.
    RU: multi_mode сохраняет JSON/graph payloads в json_results вместо печати.
    """

    color = not flags.no_color
    graph_format = graph_output_format(flags)
    if graph_format:
        if multi_mode:
            json_results.append(result)
        else:
            sys.stdout.write(render_graph(result, graph_format, flags))
    elif flags.json:
        if flags.short:
            obj = to_short_json(result)
        elif flags.tree:
            obj = to_tree_json(result)
        elif flags.risk or flags.explain_risk:
            obj = to_risk_json(result)
        elif flags.warn:
            obj = to_warnings_json(result)
        else:
            obj = result
        if multi_mode:
            json_results.append(to_json_obj(obj))
        else:
            print(json_dumps(obj))
    elif flags.explain_risk:
        sys.stdout.write(render_explain_risk(result, color))
    elif flags.risk:
        sys.stdout.write(render_risk(result, color))
    elif flags.warn:
        sys.stdout.write(render_warnings(result, color))
    elif flags.tree:
        sys.stdout.write(render_tree(result, color))
    elif flags.short:
        sys.stdout.write(render_short(result, color))
    else:
        sys.stdout.write(render_standard(result, color, flags.verbose))


def process_env_target(target: Target, flags: Flags, multi_mode: bool, json_results: List[Any]) -> int:
    """Resolve a target and emit only its environment view.
    EN: target is any supported process target; returns a process exit code.
    RU: target - любой поддерживаемый process target; возвращает exit code.
    """

    try:
        pids = resolve_target(target, flags.exact)
    except WitrError as exc:
        if multi_mode and flags.json:
            json_results.append(json_error_entry(target, str(exc)))
        else:
            print("error: %s" % exc, file=sys.stderr if not multi_mode else sys.stdout)
        return classify_error(exc)
    if not pids:
        if multi_mode and flags.json:
            json_results.append(json_error_entry(target, "no matching process found"))
        else:
            print("No matching process found.")
        return EXIT_NOT_FOUND
    if len(pids) > 1:
        print_multi_match(pids, not flags.no_color, "witr.py --pid <pid> --env")
        return EXIT_INVALID_INPUT
    try:
        proc = read_process(pids[0])
    except WitrError as exc:
        print("error: %s" % exc)
        return EXIT_INTERNAL_ERROR
    result = Result(Process=proc, Ancestry=[proc])
    if flags.json:
        obj = to_env_json(result)
        if multi_mode:
            json_results.append(obj)
        else:
            print(json_dumps(obj))
    else:
        sys.stdout.write(render_env_only(result, not flags.no_color))
    return EXIT_OK


def handle_resolve_error(target: Target, exc: Exception, flags: Flags, multi_mode: bool,
                         json_results: List[Any]) -> int:
    """Convert resolver errors into user output and exit codes.
    EN: Container fallback may render port-only container matches.
    RU: Container fallback может вывести port-only container matches.
    """

    msg = str(exc)
    def emit_container_fallback(match: ContainerMatch, label: str) -> int:
        """EN: Render a container fallback when no host PID can be resolved.
        RU: Выводит container fallback, когда host PID не определен.
        """

        graph_format = graph_output_format(flags)
        if graph_format:
            if multi_mode:
                json_results.append(match)
            else:
                sys.stdout.write(render_container_graph(match, graph_format, flags))
        elif flags.json:
            obj = container_fallback_json(label, match)
            if multi_mode:
                json_results.append(obj)
            else:
                print(json_dumps(obj))
        elif flags.short:
            sys.stdout.write(render_container_short(match))
        else:
            sys.stdout.write(render_container_fallback(match, label, flags.verbose))
        return EXIT_OK

    if "socket found but owning process not detected" in msg:
        if target.Type == TARGET_PORT:
            port = int_or_zero(target.Value)
            match = resolve_container_by_port(port, flags.runtime) if port > 0 else None
            if match:
                return emit_container_fallback(match, "port " + target.Value)
        if multi_mode:
            if flags.json:
                json_results.append(json_error_entry(target, "socket found but owning process not detected (try sudo)"))
            else:
                print("Error: socket found but owning process not detected (try sudo)")
            return EXIT_PERMISSION
        print("%s\n\nA socket was found for the port, but the owning process could not be detected.\n"
              "This may be due to insufficient permissions. Try running with sudo:\n  sudo %s"
              % (msg, " ".join(sys.argv)), file=sys.stderr)
        return EXIT_PERMISSION
    if target.Type == TARGET_PORT and (
        "no process listening on port" in msg
        or "no process bound to or connected on port" in msg
    ):
        port = int_or_zero(target.Value)
        match = resolve_container_by_port(port, flags.runtime) if port > 0 else None
        if match:
            return emit_container_fallback(match, "port " + target.Value)
    if multi_mode:
        if flags.json:
            json_results.append(json_error_entry(target, msg))
        else:
            print("Error: %s" % msg)
        return classify_error(exc)
    extra = "\n\nNo matching process or service found. Please check your query or try a different name/port/PID.\nFor usage and options, run: witr.py --help"
    if target.Type == TARGET_FILE and is_linux() and hasattr(os, "geteuid") and os.geteuid() != 0:
        extra += "\n\nIf the file is held by another user's process, retry with sudo:\n  sudo " + " ".join(sys.argv)
    print(msg + extra, file=sys.stderr)
    return classify_error(exc)


def process_container_target(target: Target, flags: Flags, multi_mode: bool, json_results: List[Any]) -> int:
    """Resolve, enrich, analyze, and render a container target.
    EN: target.Value is a container query; returns a process exit code.
    RU: target.Value - container query; возвращает process exit code.
    """

    matches = resolve_container(target.Value, flags.exact, flags.runtime)
    if not matches:
        return handle_resolve_error(target, WitrError('no container found matching "%s"' % target.Value),
                                    flags, multi_mode, json_results)
    if len(matches) > 1:
        if multi_mode and flags.json:
            json_results.append(json_error_entry(target, "multiple containers matched (%d results)" % len(matches)))
        else:
            print_container_multi_match(matches, not flags.no_color)
        return EXIT_INVALID_INPUT
    match = matches[0]
    enrich_container(match)
    pid = match.HostPID or resolve_container_host_pid(match.Runtime, match.ID)
    # EN: Docker-like runtimes must prove the PID cgroup belongs to this container.
    # RU: Docker-like runtimes должны подтвердить, что PID cgroup принадлежит container.
    if pid > 0 and (pid_belongs_to_container(pid, match.ID) or match.Runtime in ("incus", "lxd", "lxc")):
        try:
            result = analyze_pid(pid, flags.verbose, flags.tree, target, flags.policy)
        except WitrError as exc:
            print("Error: %s" % exc)
            return classify_error(exc)
        result.Process.Container = format_container_line(match)
        if result.Ancestry:
            result.Ancestry[-1].Container = result.Process.Container
        result.TimelineContext = build_timeline_context(result, match, flags.policy)
        result.Warnings = dedupe_preserve(result.Warnings + timeline_warnings(result.TimelineContext))
        result.Risk = assess_risk(result, flags.policy)
        render_result(result, flags, multi_mode, json_results)
        return EXIT_WARNINGS if result.Warnings else EXIT_OK
    label = "container " + match.Name
    graph_format = graph_output_format(flags)
    if graph_format:
        if multi_mode:
            json_results.append(match)
        else:
            sys.stdout.write(render_container_graph(match, graph_format, flags))
    elif flags.json:
        obj = container_fallback_json(label, match)
        if multi_mode:
            json_results.append(obj)
        else:
            print(json_dumps(obj))
    elif flags.short:
        sys.stdout.write(render_container_short(match))
    elif flags.tree:
        sys.stdout.write(render_container_tree(match))
    elif flags.warn:
        sys.stdout.write(render_container_warnings(match))
    else:
        sys.stdout.write(render_container_fallback(match, label, flags.verbose))
    return EXIT_OK


def process_target(target: Target, flags: Flags, multi_mode: bool, json_results: List[Any]) -> int:
    """Resolve and render a non-interactive CLI target.
    EN: target may be PID, port, file, name, container, or env mode.
    RU: target может быть PID, port, file, name, container или env mode.
    """

    if flags.env:
        return process_env_target(target, flags, multi_mode, json_results)
    if target.Type == TARGET_CONTAINER:
        return process_container_target(target, flags, multi_mode, json_results)
    try:
        pids = resolve_target(target, flags.exact)
        if not pids:
            raise WitrError("no matching process found")
    except WitrError as exc:
        return handle_resolve_error(target, exc, flags, multi_mode, json_results)
    if len(pids) > 1:
        if multi_mode and flags.json:
            json_results.append(json_error_entry(target, "multiple processes matched (%d results)" % len(pids)))
        else:
            hint = "witr.py --pid <pid> --env" if flags.env else "witr.py --pid <pid>"
            print_multi_match(pids, not flags.no_color, hint)
        return EXIT_INVALID_INPUT
    pid = pids[0]
    systemd_service = ""
    if target.Type == TARGET_PORT and pid == 1 and is_systemd_running():
        port = int_or_zero(target.Value)
        if port > 0:
            systemd_service = resolve_systemd_service_for_port(port)
    try:
        result = analyze_pid(pid, flags.verbose, flags.tree, target, flags.policy)
    except WitrError as exc:
        if multi_mode:
            if flags.json:
                json_results.append(json_error_entry(target, str(exc)))
            else:
                print("Error: %s" % exc)
            return classify_error(exc)
        print("%s\n\nNo matching process or service found. Please check your query or try a different name/port/PID.\n"
              "For usage and options, run: witr.py --help" % exc, file=sys.stderr)
        return classify_error(exc)
    if systemd_service:
        result.ResolvedTarget = systemd_service[:-8] if systemd_service.endswith(".service") else systemd_service
    if target.Type == TARGET_PORT:
        port = int_or_zero(target.Value)
        if port > 0:
            result.SocketInfo = get_socket_state_for_port(port)
            if result.SocketInfo:
                enrich_socket_info(result.SocketInfo)
    render_result(result, flags, multi_mode, json_results)
    return EXIT_WARNINGS if result.Warnings else EXIT_OK


def resolve_systemd_service_for_port(port: int) -> str:
    # Best-effort systemd socket activation resolver. The Go version has a
    # richer implementation; this mirrors the practical behavior without dbus.
    """EN: Resolve systemd service for port.
    RU: Определяет systemd service for port.
    """

    out = run_cmd(["systemctl", "list-sockets", "--all", "--no-legend", "--no-pager"], timeout=2.0)
    if not out:
        return ""
    for line in out.splitlines():
        if (":%d" % port) in line or (" %d " % port) in line:
            parts = line.split()
            for part in reversed(parts):
                if part.endswith(".service"):
                    return part
    return ""


def print_multi_match(pids: Sequence[int], color: bool, hint: str) -> None:
    """EN: Print multi match.
    RU: Печатает multi match.
    """

    print("Multiple matching processes found:\n")
    for i, pid in enumerate(pids):
        try:
            proc = read_process(pid)
            command = proc.Command
            cmdline = proc.Cmdline
        except WitrError:
            command = "unknown"
            cmdline = get_cmdline(pid)
        print("[%d] %s (pid %d)" % (i + 1, sanitize_terminal(command), pid))
        print("    %s" % sanitize_terminal(cmdline))
    print("\nRe-run with:")
    print("  %s" % hint)


def print_container_multi_match(matches: Sequence[ContainerMatch], color: bool) -> None:
    """EN: Print container multi match.
    RU: Печатает container multi match.
    """

    print("Multiple matching containers found:\n")
    for i, match in enumerate(matches):
        print("[%d] %s (%s)" % (i + 1, sanitize_terminal(match.Name), sanitize_terminal(match.Runtime)))
        detail = "image: " + sanitize_terminal(match.Image)
        if match.Status:
            detail += ", status: " + sanitize_terminal(match.Status)
        if match.Ports:
            detail += ", ports: " + sanitize_terminal(match.Ports)
        print("    %s" % detail)
    print("\nRe-run with the exact container name to disambiguate:")
    print("  witr.py -c <container-name> --exact")


def classify_error(exc: Exception) -> int:
    """EN: Classify error.
    RU: Классифицирует error.
    """

    msg = str(exc).lower()
    if "permission denied" in msg or "operation not permitted" in msg or "insufficient permissions" in msg:
        return EXIT_PERMISSION
    if ("no matching" in msg or "no running process" in msg or "not found" in msg
            or "no process" in msg or "no container found" in msg):
        return EXIT_NOT_FOUND
    if "invalid" in msg or "must specify" in msg:
        return EXIT_INVALID_INPUT
    return EXIT_INTERNAL_ERROR


def target_label(target: Target) -> str:
    """EN: Helper for target label.
    RU: Вспомогательная функция для target label.
    """

    if target.Type == TARGET_PID:
        return "pid: " + target.Value
    if target.Type == TARGET_PORT:
        return "port: " + target.Value
    if target.Type == TARGET_FILE:
        return "file: " + target.Value
    if target.Type == TARGET_CONTAINER:
        return "container: " + target.Value
    return "name: " + target.Value


def print_divider(target: Target, color: bool, needs_newline: bool) -> None:
    """EN: Print divider.
    RU: Печатает divider.
    """

    if needs_newline:
        print()
    print("----- [%s] -----" % target_label(target))


def collect_targets_in_order(raw_args: Sequence[str], positional_args: Sequence[str]) -> List[Target]:
    """Reconstruct targets in the same order the user typed them.
    EN: raw_args preserves flags; positional_args are argparse positional values.
    RU: raw_args сохраняет flags; positional_args - позиционные значения argparse.
    """

    targets = []
    positional_idx = 0
    flag_type = {
        "-p": TARGET_PID, "--pid": TARGET_PID,
        "-o": TARGET_PORT, "--port": TARGET_PORT,
        "-f": TARGET_FILE, "--file": TARGET_FILE,
        "-c": TARGET_CONTAINER, "--container": TARGET_CONTAINER,
    }
    bool_flags = {
        "-s", "--short", "-t", "--tree", "--json", "--warnings", "--risk", "--explain-risk", "--no-color",
        "--dot", "--plantuml", "--mermaid", "--graph-no-children", "--graph-no-cgroups",
        "--graph-no-namespaces", "--env", "--verbose", "-x", "--exact", "-i", "--interactive", "-h",
        "--help", "-v", "--version",
    }
    value_flags = {"--output", "--graph-depth", "--graph-preset", "--policy",
                   "--runtime", "--incus-remote", "--incus-project"}
    i = 0
    while i < len(raw_args):
        arg = raw_args[i]
        if arg.startswith("--") and "=" in arg:
            flag, val = arg.split("=", 1)
            if flag in value_flags:
                i += 1
                continue
            if flag in flag_type:
                for item in val.split(","):
                    item = item.strip()
                    if item:
                        targets.append(Target(flag_type[flag], item))
                i += 1
                continue
        if arg in value_flags:
            i += 2
            continue
        if arg.startswith("--") and "=" in arg:
            flag, val = arg.split("=", 1)
            if flag in flag_type:
                for item in val.split(","):
                    item = item.strip()
                    if item:
                        targets.append(Target(flag_type[flag], item))
                i += 1
                continue
        if arg in flag_type:
            if i + 1 < len(raw_args):
                i += 1
                for item in raw_args[i].split(","):
                    item = item.strip()
                    if item:
                        targets.append(Target(flag_type[arg], item))
            i += 1
            continue
        # Support compact short-flag value forms like -p123 or -p=123.
        if len(arg) > 2 and arg[:2] in flag_type:
            val = arg[2:]
            if val.startswith("="):
                val = val[1:]
            for item in val.split(","):
                item = item.strip()
                if item:
                    targets.append(Target(flag_type[arg[:2]], item))
            i += 1
            continue
        if arg.startswith("-"):
            i += 1
            continue
        if positional_idx < len(positional_args):
            targets.append(Target(TARGET_NAME, positional_args[positional_idx]))
            positional_idx += 1
        i += 1
    while positional_idx < len(positional_args):
        targets.append(Target(TARGET_NAME, positional_args[positional_idx]))
        positional_idx += 1
    return targets


HELP_TEXT = """witr.py explains why a process or port is running by tracing its ancestry.

Usage:
  witr.py [process name...] [flags]

Examples:

  # Inspect a running process by name
  witr.py nginx

  # Look up a process by PID
  witr.py --pid 1234

  # Find the process listening on a specific port
  witr.py --port 5432

  # Find the process holding a file open
  witr.py --file /var/lib/dpkg/lock

  # Inspect a container by name
  witr.py --container redis
  witr.py --container web --runtime incus --incus-project prod

  # Inspect a process by name with exact matching (no fuzzy search)
  witr.py bun --exact

  # Show the full process ancestry (who started whom)
  witr.py postgres --tree

  # Show only warnings (suspicious env, arguments, parents)
  witr.py docker --warnings

  # Show a compact risk assessment
  witr.py --pid 1234 --risk

  # Explain risk with policy thresholds and allowlists
  witr.py --pid 1234 --explain-risk --policy witr-policy.example.json

  # Display only environment variables of the process
  witr.py node --env

  # Short, single-line output (useful for scripts)
  witr.py sshd --short

  # Disable colorized output (CI or piping)
  witr.py redis --no-color

  # Output machine-readable JSON
  witr.py chrome --json

  # Output process ancestry/runtime graph
  witr.py --pid 1234 --dot
  witr.py nginx --plantuml
  witr.py --port 8080 --mermaid
  witr.py --pid 1234 --dot --graph-depth 1 --graph-no-namespaces
  witr.py --pid 1234 --dot --graph-preset security

  # Write output to a file
  witr.py --pid 1234 --plantuml --output process.puml

  # Show extended process information (memory, I/O, file descriptors)
  witr.py mysql --verbose

  # Combine flags: inspect port, show environment variables, output JSON
  witr.py --port 8080 --env --json

  # Multiple inputs
  witr.py nginx node
  witr.py --port 8080 --port 3000
  witr.py --pid 1234 --pid 5678

  # Mixed inputs
  witr.py nginx --pid 1234 --port 8080


Flags:
  -c, --container strings   container(s) to look up (repeatable)
      --env                 show environment variables for the process
  -x, --exact               use exact name matching (no substring search)
  -f, --file strings        file(s) held open by a process (repeatable)
  -h, --help                help for witr.py
  -i, --interactive         interactive mode (TUI)
      --json                show result as JSON
      --dot                 show result as Graphviz DOT
      --graph-depth int     limit graph ancestry depth; 0 means target only
      --graph-no-cgroups    hide cgroup nodes from graph output
      --graph-no-children   hide child process nodes from graph output
      --graph-no-namespaces hide namespace nodes from graph output
      --graph-preset string graph preset: compact, runtime, or security
      --plantuml            show result as PlantUML
      --mermaid             show result as Mermaid flowchart
      --no-color            disable colorized output
      --output string        write output to a file instead of stdout
      --policy string        JSON policy for risk thresholds and allowlists
      --runtime string       restrict container lookup: incus, lxd, lxc, docker, podman, or cri
      --incus-remote string  Incus/LXD remote prefix for list/info/config lookups
      --incus-project string Incus/LXD project name for list/info/config lookups
  -p, --pid strings         pid(s) to look up (repeatable)
  -o, --port strings        port(s) to look up (repeatable)
  -s, --short               show only ancestry
  -t, --tree                show only ancestry as a tree
      --risk                show compact risk assessment
      --explain-risk        show detailed risk policy explanation
      --verbose             show extended process information
  -v, --version             version for witr.py
      --warnings            show only warnings
"""


class WitrArgumentParser(argparse.ArgumentParser):
    """ArgumentParser with witr-specific exit code handling.
    EN: Invalid CLI input exits with EXIT_INVALID_INPUT instead of argparse default.
    RU: Invalid CLI input завершается EXIT_INVALID_INPUT вместо argparse default.
    """

    def error(self, message: str) -> None:
        """EN: Handle argparse errors with witr exit codes.
        RU: Обрабатывает ошибки argparse с exit-кодами witr.
        """

        self.print_usage(sys.stderr)
        print("witr.py: error: %s" % message, file=sys.stderr)
        raise SystemExit(EXIT_INVALID_INPUT)


def build_parser() -> argparse.ArgumentParser:
    """Create the command-line parser.
    EN: Returns argparse parser configured for CLI and TUI modes.
    RU: Возвращает argparse parser, настроенный для CLI и TUI modes.
    """

    parser = WitrArgumentParser(prog="witr.py", add_help=False)
    parser.add_argument("names", nargs="*")
    parser.add_argument("-p", "--pid", action="append", default=[])
    parser.add_argument("-o", "--port", action="append", default=[])
    parser.add_argument("-f", "--file", action="append", default=[])
    parser.add_argument("-c", "--container", action="append", default=[])
    parser.add_argument("-s", "--short", action="store_true")
    parser.add_argument("-t", "--tree", action="store_true")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--dot", action="store_true")
    parser.add_argument("--plantuml", action="store_true")
    parser.add_argument("--mermaid", action="store_true")
    parser.add_argument("--graph-no-children", action="store_true")
    parser.add_argument("--graph-no-cgroups", action="store_true")
    parser.add_argument("--graph-no-namespaces", action="store_true")
    parser.add_argument("--graph-depth", type=int, default=None)
    parser.add_argument("--graph-preset", choices=("compact", "runtime", "security"), default="")
    parser.add_argument("--output", default="")
    parser.add_argument("--policy", default="")
    parser.add_argument("--runtime", choices=("incus", "lxd", "lxc", "docker", "podman", "cri"), default="")
    parser.add_argument("--incus-remote", default="")
    parser.add_argument("--incus-project", default="")
    parser.add_argument("--warnings", action="store_true")
    parser.add_argument("--risk", action="store_true")
    parser.add_argument("--explain-risk", action="store_true")
    parser.add_argument("--no-color", action="store_true")
    parser.add_argument("--env", action="store_true")
    parser.add_argument("--verbose", action="store_true")
    parser.add_argument("-x", "--exact", action="store_true")
    parser.add_argument("-i", "--interactive", action="store_true")
    parser.add_argument("-h", "--help", action="store_true")
    parser.add_argument("-v", "--version", action="store_true")
    return parser


def run_interactive(version: str = "") -> int:
    """Start the curses TUI or print a non-TTY snapshot fallback.
    EN: version is accepted for API symmetry; returns a process exit code.
    RU: version принят для API symmetry; возвращает process exit code.
    """

    if not sys.stdin.isatty() or not sys.stdout.isatty():
        print_interactive_snapshot()
        return EXIT_OK
    try:
        import curses
    except ImportError:
        print_interactive_snapshot()
        return EXIT_OK
    try:
        locale.setlocale(locale.LC_ALL, "")
    except locale.Error:
        pass
    return curses.wrapper(_interactive_curses)


def print_interactive_snapshot() -> None:
    """EN: Print interactive snapshot.
    RU: Печатает interactive snapshot.
    """

    procs = list_processes()
    ports = list_open_ports()
    containers = list_all_containers()
    locks = list_locked_files()
    print("witr interactive snapshot")
    print("")
    print("Processes: %d" % len(procs))
    for p in sorted(procs, key=lambda item: item.PID)[:20]:
        print("%7d %-12s %-24s %s" % (p.PID, p.User[:12], p.Command[:24], p.Cmdline[:80]))
    print("")
    print("Ports: %d" % len(ports))
    for port in sorted(ports, key=lambda item: (item.Port, item.PID))[:20]:
        print("%7d %-5s %-22s %-12s %-12s pid %d" % (
            port.Port, port.Protocol, port.Address, port.State, port.NetNS or "host", port.PID,
        ))
    print("")
    print("Containers: %d" % len(containers))
    for ctn in containers[:20]:
        print("%-12s %-12s %-24s %s" % (short_container_id(ctn.ID), ctn.Runtime, ctn.Name[:24], ctn.Status[:60]))
    print("")
    print("Locks: %d" % len(locks))
    for lock in locks[:20]:
        print("%7d %-12s %-8s %s" % (lock.PID, lock.Process[:12], lock.Type[:8], lock.Path[:90]))


@dataclass
class TUIState:
    """Track all mutable state for the interactive TUI.
    EN: Cursor/filter/sort fields are shared by list, detail, and help views.
    RU: Cursor/filter/sort поля общие для list, detail и help views.
    """

    tab: int = 0
    cursor: int = 0
    offset: int = 0
    detail_tab: int = 0
    detail_scroll: int = 0
    env_scroll: int = 0
    help_scroll: int = 0
    filter_text: str = ""
    detail: bool = False
    help_overlay: bool = False
    detail_pid: int = 0
    status: str = ""
    process_side_focus: bool = False
    process_tree_cursor: int = 0
    sort_cols: Dict[int, str] = field(default_factory=lambda: {
        0: "mem", 1: "port", 2: "name", 3: "pid", 4: "pid", 5: "isolated",
    })
    sort_desc: Dict[int, bool] = field(default_factory=lambda: {
        0: True, 1: False, 2: False, 3: False, 4: False, 5: True,
    })
    show_all_ports: bool = False
    show_all_files: bool = False
    data: Dict[str, Any] = field(default_factory=dict)
    detail_cache_pid: int = 0
    detail_cache: Optional[Result] = None
    detail_container: Optional[ContainerMatch] = None


def _interactive_curses(stdscr: Any) -> int:
    """EN: Helper for interactive curses.
    RU: Вспомогательная функция для interactive curses.
    """

    import curses

    try:
        curses.curs_set(0)
    except curses.error:
        pass
    stdscr.keypad(True)
    stdscr.timeout(1000)
    setup_tui_colors(curses)
    state = TUIState()
    refresh_tui_data(state)

    while True:
        stdscr.erase()
        height, width = stdscr.getmaxyx()
        if state.detail:
            render_tui_detail(stdscr, curses, state, height, width)
        else:
            render_tui_list(stdscr, curses, state, height, width)
        if state.help_overlay:
            render_tui_help_overlay(stdscr, curses, state, height, width)
        stdscr.refresh()

        ch = read_tui_key(stdscr, curses)
        if ch is None:
            refresh_tui_data(state, light=True)
            continue
        if state.help_overlay:
            handle_tui_help_key(state, ch)
            continue
        if state.detail:
            if handle_tui_detail_key(stdscr, curses, state, ch):
                return EXIT_OK
        else:
            if handle_tui_list_key(stdscr, curses, state, ch):
                return EXIT_OK


def setup_tui_colors(curses: Any) -> None:
    """EN: Set up TUI colors.
    RU: Настраивает TUI colors.
    """

    if not curses.has_colors():
        return
    curses.start_color()
    try:
        curses.use_default_colors()
    except curses.error:
        pass
    pairs = {
        1: (curses.COLOR_WHITE, curses.COLOR_MAGENTA),  # brand
        2: (curses.COLOR_WHITE, curses.COLOR_GREEN),    # active tab
        3: (curses.COLOR_WHITE, curses.COLOR_BLACK),    # inactive tab
        4: (curses.COLOR_WHITE, -1),                    # headers
        5: (curses.COLOR_BLACK, curses.COLOR_CYAN),     # selected row
        6: (curses.COLOR_CYAN, -1),                     # labels
        7: (curses.COLOR_GREEN, -1),                    # values
        8: (curses.COLOR_MAGENTA, -1),                  # tree/accent
        9: (curses.COLOR_RED, -1),                      # warnings
        10: (curses.COLOR_YELLOW, -1),                  # dim yellow-ish
        11: (curses.COLOR_WHITE, curses.COLOR_MAGENTA),  # selected tree node
    }
    for idx, (fg, bg) in pairs.items():
        try:
            curses.init_pair(idx, fg, bg)
        except curses.error:
            pass


def tui_attr(curses: Any, pair: int = 0, extra: int = 0) -> int:
    """EN: Helper for TUI attr.
    RU: Вспомогательная функция для TUI attr.
    """

    try:
        return curses.color_pair(pair) | extra
    except curses.error:
        return extra


RU_LAYOUT_TO_EN = {
    "й": "q", "ц": "w", "у": "e", "к": "r", "е": "t", "н": "y",
    "г": "u", "ш": "i", "щ": "o", "з": "p", "х": "[", "ъ": "]",
    "ф": "a", "ы": "s", "в": "d", "а": "f", "п": "g", "р": "h",
    "о": "j", "л": "k", "д": "l", "ж": ";", "э": "'",
    "я": "z", "ч": "x", "с": "c", "м": "v", "и": "b", "т": "n",
    "ь": "m", "б": ",", "ю": ".", ".": "/",
}


def read_tui_key(stdscr: Any, curses: Any) -> Optional[Any]:
    """EN: Read TUI key.
    RU: Читает TUI key.
    """

    try:
        if hasattr(stdscr, "get_wch"):
            return stdscr.get_wch()
        ch = stdscr.getch()
        return None if ch == -1 else ch
    except curses.error:
        return None


def tui_key_text(ch: Any) -> str:
    """EN: Helper for TUI key text.
    RU: Вспомогательная функция для TUI key text.
    """

    if isinstance(ch, str):
        return ch
    if isinstance(ch, int) and 0 <= ch <= 0x10ffff:
        try:
            return chr(ch)
        except (TypeError, ValueError):
            return ""
    return ""


def tui_hotkey(ch: Any) -> str:
    """EN: Helper for TUI hotkey.
    RU: Вспомогательная функция для TUI hotkey.
    """

    text = tui_key_text(ch)
    if not text:
        return ""
    if text in ("\x1b", "\t", "\n", "\r"):
        return text
    text = text.lower()
    return RU_LAYOUT_TO_EN.get(text, text)


def tui_key_is(ch: Any, key_code: int) -> bool:
    """EN: Helper for TUI key is.
    RU: Вспомогательная функция для TUI key is.
    """

    return isinstance(ch, int) and ch == key_code


def tui_is_enter(ch: Any) -> bool:
    """EN: Helper for TUI is enter.
    RU: Вспомогательная функция для TUI is enter.
    """

    return ch in (10, 13, "\n", "\r")


def tui_is_escape(ch: Any) -> bool:
    """EN: Helper for TUI is escape.
    RU: Вспомогательная функция для TUI is escape.
    """

    return ch in (27, "\x1b")


def tui_is_tab(ch: Any) -> bool:
    """EN: Helper for TUI is tab.
    RU: Вспомогательная функция для TUI is tab.
    """

    return ch in (9, "\t")


def tui_add(win: Any, y: int, x: int, text: Any, attr: int = 0, width: Optional[int] = None) -> None:
    """EN: Helper for TUI add.
    RU: Вспомогательная функция для TUI add.
    """

    try:
        if y < 0 or x < 0:
            return
        max_y, max_x = win.getmaxyx()
        if y >= max_y or x >= max_x:
            return
        s = sanitize_terminal(text).replace("\n", " ").replace("\t", " ")
        if width is None:
            width = max_x - x
        else:
            width = min(width, max_x - x)
        if width <= 0:
            return
        win.addnstr(y, x, s, width, attr)
    except Exception:
        return


def tui_hline(win: Any, y: int, x: int, width: int, curses: Any, attr: int = 0) -> None:
    """EN: Helper for TUI hline.
    RU: Вспомогательная функция для TUI hline.
    """

    if width <= 0:
        return
    tui_add(win, y, x, "─" * width, attr, width)


def tui_vline(win: Any, y: int, x: int, height: int, curses: Any, attr: int = 0) -> None:
    """EN: Helper for TUI vline.
    RU: Вспомогательная функция для TUI vline.
    """

    if height <= 0:
        return
    for yy in range(y, y + height):
        tui_add(win, yy, x, "│", attr, 1)


def tui_fill_row(win: Any, y: int, x: int, width: int, attr: int) -> None:
    """EN: Helper for TUI fill row.
    RU: Вспомогательная функция для TUI fill row.
    """

    if width <= 0:
        return
    tui_add(win, y, x, " " * width, attr, width)


def clip(text: Any, width: int) -> str:
    """EN: Helper for clip.
    RU: Вспомогательная функция для clip.
    """

    s = sanitize_terminal("" if text is None else text).replace("\n", " ").replace("\t", " ")
    if width <= 0:
        return ""
    if len(s) <= width:
        return s
    if width <= 1:
        return s[:width]
    return s[:width - 1] + "…"


def fmt_mb(num_bytes: int) -> str:
    """EN: Helper for fmt MB.
    RU: Вспомогательная функция для fmt MB.
    """

    mb = float(num_bytes) / (1024 * 1024)
    if mb >= 1024:
        return "%.1f GB" % (mb / 1024)
    return "%.1f MB" % mb


def fmt_mem_with_percent(proc: Process) -> str:
    """EN: Helper for fmt mem with percent.
    RU: Вспомогательная функция для fmt mem with percent.
    """

    base = fmt_mb(proc.MemoryRSS)
    if proc.MemoryPercent > 0:
        return "%s (%.1f%%)" % (base, proc.MemoryPercent)
    return base


def fmt_started_short(value: Optional[_dt.datetime]) -> str:
    """EN: Helper for fmt started short.
    RU: Вспомогательная функция для fmt started short.
    """

    if value is None:
        return "unknown"
    return value.strftime("%b %d %H:%M:%S")


def fmt_bytes_current(value: int) -> str:
    """EN: Helper for fmt bytes current.
    RU: Вспомогательная функция для fmt bytes current.
    """

    if value <= 0:
        return "0 B"
    return format_bytes_value(value)


def cgroup_memory_summary(ctx: CgroupContext) -> str:
    """EN: Helper for cgroup memory summary.
    RU: Вспомогательная функция для cgroup memory summary.
    """

    if not (ctx.MemoryCurrent or ctx.MemoryMax or ctx.MemoryHigh):
        return ""
    current = fmt_bytes_current(ctx.MemoryCurrent)
    maximum = format_bytes_value(ctx.MemoryMax) if ctx.MemoryMax else "max"
    return "%s/%s" % (current, maximum)


def cgroup_pids_summary(ctx: CgroupContext) -> str:
    """EN: Helper for cgroup PIDs summary.
    RU: Вспомогательная функция для cgroup PIDs summary.
    """

    if not (ctx.PidsCurrent or ctx.PidsMax):
        return ""
    current = str(ctx.PidsCurrent) if ctx.PidsCurrent else "?"
    maximum = str(ctx.PidsMax) if ctx.PidsMax else "max"
    return "%s/%s" % (current, maximum)


def cgroup_pressure_summary(ctx: CgroupContext) -> str:
    """EN: Helper for cgroup pressure summary.
    RU: Вспомогательная функция для cgroup pressure summary.
    """

    parts = []
    for label, pressure in (("mem", ctx.MemoryPressure), ("cpu", ctx.CPUPressure), ("io", ctx.IOPressure)):
        avg = pressure_avg(pressure)
        if avg > 0:
            parts.append("%s %.1f" % (label, avg))
    if not parts and ctx.MemoryEvents:
        events = []
        for name in ("oom", "oom_kill", "high"):
            if ctx.MemoryEvents.get(name, 0):
                events.append("%s=%d" % (name, ctx.MemoryEvents[name]))
        parts.extend(events)
    return ", ".join(parts)


def namespace_info_map(ctx: NamespaceContext) -> Dict[str, NamespaceInfo]:
    """EN: Helper for namespace info map.
    RU: Вспомогательная функция для namespace info map.
    """

    return {item.Name: item for item in ctx.Namespaces}


def namespace_state_short(info: Optional[NamespaceInfo]) -> str:
    """EN: Helper for namespace state short.
    RU: Вспомогательная функция для namespace state short.
    """

    if not info:
        return ""
    state = "isolated" if info.Isolated else "host"
    if info.Inode:
        return "%s:%s" % (state, info.Inode)
    return state


def list_cgroup_rows(processes: Optional[Sequence[Process]] = None) -> List[CgroupRow]:
    """Build TUI rows for the Cgroups tab.
    EN: processes can be a cached process list; inaccessible cgroups are skipped.
    RU: processes может быть cached process list; недоступные cgroups пропускаются.
    """

    rows = []
    iterable = processes if processes is not None else list_processes()
    for proc in iterable:
        try:
            ctx = read_cgroup_context(proc.PID)
        except Exception:
            continue
        if not ctx:
            continue
        rows.append(CgroupRow(
            PID=proc.PID,
            User=proc.User,
            Process=proc.Command or proc.Cmdline,
            Version=ctx.Version,
            Runtime=ctx.Runtime,
            Unit=ctx.SystemdUnit,
            Slice=ctx.Slice,
            Scope=ctx.Scope,
            Path=ctx.Path,
            Memory=cgroup_memory_summary(ctx),
            MemoryCurrent=ctx.MemoryCurrent,
            Pids=cgroup_pids_summary(ctx),
            PidsCurrent=ctx.PidsCurrent,
            Pressure=cgroup_pressure_summary(ctx),
            IO=cgroup_io_summary(ctx),
            IOBytes=cgroup_io_total_bytes(ctx),
            PodUID=ctx.PodUID,
            QoSClass=ctx.QoSClass,
        ))
    return rows


def list_namespace_rows(processes: Optional[Sequence[Process]] = None) -> List[NamespaceRow]:
    """Build TUI rows for the Namespaces tab.
    EN: processes can be a cached process list; inaccessible namespaces are skipped.
    RU: processes может быть cached process list; недоступные namespaces пропускаются.
    """

    rows = []
    iterable = processes if processes is not None else list_processes()
    for proc in iterable:
        try:
            ctx = read_namespace_context(proc.PID)
        except Exception:
            continue
        if not ctx:
            continue
        ns_map = namespace_info_map(ctx)
        isolated = [item.Name for item in ctx.Namespaces if item.Isolated]
        rows.append(NamespaceRow(
            PID=proc.PID,
            User=proc.User,
            Process=proc.Command or proc.Cmdline,
            IsolatedCount=ctx.IsolatedCount,
            Isolated=", ".join(isolated) if isolated else "host",
            PIDMap=" -> ".join(str(pid) for pid in ctx.NSpid) if ctx.NSpid else str(proc.PID),
            NetNS=namespace_state_short(ns_map.get("net")),
            MntNS=namespace_state_short(ns_map.get("mnt")),
            UserNS=namespace_state_short(ns_map.get("user")),
        ))
    return rows


def refresh_tui_data(state: TUIState, light: bool = False) -> None:
    """Refresh cached TUI data for active tabs.
    EN: light refresh avoids expensive inactive-tab scans.
    RU: light refresh избегает дорогих scans для inactive tabs.
    """

    try:
        state.data["processes"] = list_processes()
    except Exception as exc:
        state.status = "process refresh failed: %s" % exc
        state.data.setdefault("processes", [])
    processes = state.data.get("processes", [])
    if not light or state.tab == 1:
        try:
            state.data["ports"] = list_open_ports()
        except Exception as exc:
            state.status = "port refresh failed: %s" % exc
            state.data.setdefault("ports", [])
    if not light or state.tab == 2:
        try:
            state.data["containers"] = list_all_containers()
        except Exception as exc:
            state.status = "container refresh failed: %s" % exc
            state.data.setdefault("containers", [])
    if not light or state.tab == 3:
        try:
            locks = list_locked_files()
            if state.show_all_files:
                locks = merge_locks_and_open_files(locks, list_all_open_files())
            state.data["locks"] = locks
        except Exception as exc:
            state.status = "lock refresh failed: %s" % exc
            state.data.setdefault("locks", [])
    if not light or state.tab == 4:
        try:
            state.data["cgroups"] = list_cgroup_rows(processes)
        except Exception as exc:
            state.status = "cgroup refresh failed: %s" % exc
            state.data.setdefault("cgroups", [])
    if not light or state.tab == 5:
        try:
            state.data["namespaces"] = list_namespace_rows(processes)
        except Exception as exc:
            state.status = "namespace refresh failed: %s" % exc
            state.data.setdefault("namespaces", [])


def render_tui_header(stdscr: Any, curses: Any, state: TUIState, width: int,
                      detail_title: Optional[str] = None) -> None:
    """EN: Render TUI header.
    RU: Формирует вывод TUI header.
    """

    x = 1
    tui_add(stdscr, 0, x, " witr ", tui_attr(curses, 1, curses.A_BOLD), 6)
    x += 6
    if detail_title is not None:
        tui_add(stdscr, 0, x, " " + detail_title + " ", tui_attr(curses, 2, curses.A_BOLD), width - x - 1)
        return
    tabs = ["1. Processes", "2. Ports", "3. Containers", "4. Locks", "5. Cgroups", "6. Namespaces"]
    for idx, tab in enumerate(tabs):
        label = " " + tab + " "
        attr = tui_attr(curses, 2 if idx == state.tab else 3, curses.A_BOLD if idx == state.tab else 0)
        tui_add(stdscr, 0, x, label, attr, len(label))
        x += len(label)


def render_tui_list(stdscr: Any, curses: Any, state: TUIState, height: int, width: int) -> None:
    """Render the active TUI list tab and common chrome.
    EN: stdscr/curses are curses handles; state selects tab, filter, and sort.
    RU: stdscr/curses - handles curses; state выбирает tab, filter и sort.
    """

    render_tui_header(stdscr, curses, state, width)
    tui_add(stdscr, 2, 1, "Mode: Navigation  (Press / to search)")
    placeholder = [
        "Search PID, Name, User, Command...",
        "Search Port, Protocol, Address, State...",
        "Search ID, Name, Runtime, Image, Status, Ports,...",
        "Search PID, Process, Type, Mode, Path...",
        "Search PID, Process, Runtime, Unit, Path, Pod, QoS...",
        "Search PID, Process, Namespace, PID map, Inode...",
    ][state.tab]
    prompt = "> " + (state.filter_text if state.filter_text else placeholder)
    tui_add(stdscr, 4, 1, prompt, tui_attr(curses, 8 if state.filter_text else 3))

    if state.tab == 0:
        render_processes_tab(stdscr, curses, state, height, width)
    elif state.tab == 1:
        render_ports_tab(stdscr, curses, state, height, width)
    elif state.tab == 2:
        render_containers_tab(stdscr, curses, state, height, width)
    elif state.tab == 3:
        render_locks_tab(stdscr, curses, state, height, width)
    elif state.tab == 4:
        render_cgroups_tab(stdscr, curses, state, height, width)
    else:
        render_namespaces_tab(stdscr, curses, state, height, width)

    tui_hline(stdscr, height - 3, 1, max(0, width - 2), curses)
    footer = tui_footer(state)
    tui_add(stdscr, height - 2, 1, footer, tui_attr(curses, 3), max(1, width - len(__VERSION__) - 4))
    tui_add(stdscr, height - 2, max(1, width - len(__VERSION__) - 2), __VERSION__, tui_attr(curses, 3), len(__VERSION__))


def tui_footer(state: TUIState) -> str:
    """EN: Helper for TUI footer.
    RU: Вспомогательная функция для TUI footer.
    """

    total = len(current_items(state))
    if state.tab == 0:
        if state.process_side_focus:
            return "Total: %d | Ancestry Tree | Enter: Detail | Left: Process List | Up/Down: Tree | ?: Help | Esc/q: Quit" % total
        return "Total: %d | Enter: Detail | p/n/u/c/m/t: Sort | /: Search | ?: Help | Tab/1-6: Tabs | Esc/q: Quit | Up/Down: Scroll" % total
    if state.tab == 1:
        mode = "ALL" if state.show_all_ports else "LISTEN"
        return "Total: %d [%s] | p/t/h/n/s: Sort | a: Toggle All | /: Search | ?: Help | Tab/1-6: Tabs | Esc/q: Quit | Up/Down: Scroll" % (total, mode)
    if state.tab == 2:
        return "Total: %d | Enter: Detail | i/n/r/g/s: Sort | /: Search | ?: Help | Tab/1-6: Tabs | Esc/q: Quit | Up/Down: Scroll" % total
    if state.tab == 3:
        mode = "ALL FILES" if state.show_all_files else "LOCKS"
        return "Total: %d [%s] | Enter: Detail | p/n/t/m: Sort | a: Toggle All | /: Search | ?: Help | Tab/1-6: Tabs | Esc/q: Quit | Up/Down: Scroll" % (total, mode)
    if state.tab == 4:
        return "Total: %d | Enter: Detail | p/n/r/u/s/m/o/q: Sort | /: Search | ?: Help | Tab/1-6: Tabs | Esc/q: Quit | Up/Down: Scroll" % total
    return "Total: %d | Enter: Detail | p/n/i/c/e: Sort | /: Search | ?: Help | Tab/1-6: Tabs | Esc/q: Quit | Up/Down: Scroll" % total


def current_items(state: TUIState) -> List[Any]:
    """EN: Helper for current items.
    RU: Вспомогательная функция для current items.
    """

    if state.tab == 0:
        return filtered_processes(state)
    if state.tab == 1:
        return filtered_ports(state)
    if state.tab == 2:
        return filtered_containers(state)
    if state.tab == 3:
        return filtered_locks(state)
    if state.tab == 4:
        return filtered_cgroups(state)
    return filtered_namespaces(state)


def parse_filter_pattern(pattern: str) -> Tuple[str, bool]:
    """Parse TUI search text into include or exclude mode.
    EN: !pattern excludes matches; !!pattern searches for a literal leading exclamation.
    RU: !pattern исключает совпадения; !!pattern ищет literal leading exclamation.
    """

    text = (pattern or "").lower()
    if text.startswith("!!"):
        return "!" + text[2:], False
    if text.startswith("!") and len(text) > 1:
        return text[1:], True
    return text, False


def match_filter(text: str, needle: str) -> bool:
    """Apply the TUI include/exclude filter to text.
    EN: text is searched case-insensitively; needle may use !/!! prefixes.
    RU: text ищется case-insensitive; needle может использовать !/!! prefixes.
    """

    pattern, exclude = parse_filter_pattern(needle)
    if not pattern:
        return True
    matched = pattern in text.lower()
    return not matched if exclude else matched


def filtered_processes(state: TUIState) -> List[Process]:
    """EN: Helper for filtered processes.
    RU: Вспомогательная функция для filtered processes.
    """

    items = list(state.data.get("processes", []))
    needle = state.filter_text.lower()
    if needle:
        items = [p for p in items if match_filter("%s %s %s %s" % (p.PID, p.User, p.Command, p.Cmdline), needle)]
    col = state.sort_cols.get(0, "mem")
    reverse = state.sort_desc.get(0, True)
    keys = {
        "pid": lambda p: p.PID,
        "name": lambda p: p.Command.lower(),
        "user": lambda p: p.User.lower(),
        "cpu": lambda p: p.CPUPercent,
        "mem": lambda p: p.MemoryRSS,
        "time": lambda p: p.StartedAt or _dt.datetime.fromtimestamp(0).astimezone(),
    }
    items.sort(key=lambda p: (keys.get(col, keys["mem"])(p), p.PID), reverse=reverse)
    return items


def filtered_ports(state: TUIState) -> List[OpenPort]:
    """EN: Helper for filtered ports.
    RU: Вспомогательная функция для filtered ports.
    """

    items = list(state.data.get("ports", []))
    if not state.show_all_ports:
        items = [p for p in items if p.State == "LISTEN"]
    needle = state.filter_text.lower()
    if needle:
        items = [p for p in items if match_filter("%s %s %s %s %s %s %s" % (
            p.Port, p.Protocol, p.Address, p.State, p.PID, p.NetNS, p.NetNSInode,
        ), needle)]
    col = state.sort_cols.get(1, "port")
    reverse = state.sort_desc.get(1, False)
    keys = {
        "port": lambda p: p.Port,
        "proto": lambda p: p.Protocol.lower(),
        "addr": lambda p: p.Address.lower(),
        "netns": lambda p: p.NetNS.lower(),
        "state": lambda p: p.State.lower(),
    }
    items.sort(key=lambda p: (keys.get(col, keys["port"])(p), p.PID), reverse=reverse)
    return items


def filtered_containers(state: TUIState) -> List[ContainerMatch]:
    """EN: Helper for filtered containers.
    RU: Вспомогательная функция для filtered containers.
    """

    items = list(state.data.get("containers", []))
    needle = state.filter_text.lower()
    if needle:
        items = [
            c for c in items
            if match_filter("%s %s %s %s %s %s %s %s %s %s %s %s" % (
                c.ID, c.Name, c.Runtime, c.Image, c.Status, c.Ports, c.InternalPorts,
                c.Command, c.Project, c.Remote, c.Profiles, c.StoragePool,
            ), needle)
        ]
    col = state.sort_cols.get(2, "name")
    reverse = state.sort_desc.get(2, False)
    keys = {
        "id": lambda c: c.ID.lower(),
        "name": lambda c: c.Name.lower(),
        "runtime": lambda c: c.Runtime.lower(),
        "image": lambda c: c.Image.lower(),
        "status": lambda c: c.Status.lower(),
    }
    items.sort(key=keys.get(col, keys["name"]), reverse=reverse)
    return items


def filtered_locks(state: TUIState) -> List[LockedFile]:
    """EN: Helper for filtered locks.
    RU: Вспомогательная функция для filtered locks.
    """

    items = list(state.data.get("locks", []))
    needle = state.filter_text.lower()
    if needle:
        items = [
            l for l in items
            if match_filter("%s %s %s %s %s" % (l.PID, l.Process, l.Type, l.Mode, l.Path), needle)
        ]
    col = state.sort_cols.get(3, "pid")
    reverse = state.sort_desc.get(3, False)
    keys = {
        "pid": lambda l: l.PID,
        "process": lambda l: l.Process.lower(),
        "type": lambda l: l.Type.lower(),
        "mode": lambda l: l.Mode.lower(),
        "path": lambda l: l.Path.lower(),
    }
    items.sort(key=lambda l: (keys.get(col, keys["pid"])(l), l.Path), reverse=reverse)
    return items


def filtered_cgroups(state: TUIState) -> List[CgroupRow]:
    """EN: Helper for filtered cgroups.
    RU: Вспомогательная функция для filtered cgroups.
    """

    items = list(state.data.get("cgroups", []))
    needle = state.filter_text.lower()
    if needle:
        items = [
            c for c in items
            if match_filter("%s %s %s %s %s %s %s %s %s %s %s" % (
                c.PID, c.User, c.Process, c.Runtime, c.Unit, c.Slice, c.Scope,
                c.Path, c.PodUID, c.QoSClass, c.IO,
            ), needle)
        ]
    col = state.sort_cols.get(4, "pid")
    reverse = state.sort_desc.get(4, False)
    keys = {
        "pid": lambda c: c.PID,
        "name": lambda c: c.Process.lower(),
        "runtime": lambda c: c.Runtime.lower(),
        "unit": lambda c: c.Unit.lower(),
        "slice": lambda c: c.Slice.lower(),
        "mem": lambda c: c.MemoryCurrent,
        "io": lambda c: c.IOBytes,
        "qos": lambda c: c.QoSClass.lower(),
        "path": lambda c: c.Path.lower(),
    }
    items.sort(key=lambda c: (keys.get(col, keys["pid"])(c), c.PID), reverse=reverse)
    return items


def filtered_namespaces(state: TUIState) -> List[NamespaceRow]:
    """EN: Helper for filtered namespaces.
    RU: Вспомогательная функция для filtered namespaces.
    """

    items = list(state.data.get("namespaces", []))
    needle = state.filter_text.lower()
    if needle:
        items = [
            n for n in items
            if match_filter("%s %s %s %s %s %s %s %s %s" % (
                n.PID, n.User, n.Process, n.Isolated, n.PIDMap,
                n.NetNS, n.MntNS, n.UserNS, n.IsolatedCount,
            ), needle)
        ]
    col = state.sort_cols.get(5, "isolated")
    reverse = state.sort_desc.get(5, True)
    keys = {
        "pid": lambda n: n.PID,
        "name": lambda n: n.Process.lower(),
        "isolated": lambda n: n.Isolated.lower(),
        "count": lambda n: n.IsolatedCount,
        "net": lambda n: n.NetNS.lower(),
        "mnt": lambda n: n.MntNS.lower(),
        "user": lambda n: n.UserNS.lower(),
    }
    items.sort(key=lambda n: (keys.get(col, keys["isolated"])(n), n.PID), reverse=reverse)
    return items


def sort_arrow(state: TUIState, tab: int, col: str) -> str:
    """EN: Helper for sort arrow.
    RU: Вспомогательная функция для sort arrow.
    """

    if state.sort_cols.get(tab) != col:
        return ""
    return " ↓" if state.sort_desc.get(tab, False) else " ↑"


def process_side_x(width: int) -> int:
    """EN: Helper for process side x.
    RU: Вспомогательная функция для process side x.
    """

    return max(80, int(width * 0.69))


def process_side_visible(width: int) -> bool:
    """EN: Helper for process side visible.
    RU: Вспомогательная функция для process side visible.
    """

    return width - process_side_x(width) > 25


def clamp_cursor(state: TUIState, count: int, visible_rows: int) -> None:
    """EN: Helper for clamp cursor.
    RU: Вспомогательная функция для clamp cursor.
    """

    if count <= 0:
        state.cursor = 0
        state.offset = 0
        return
    state.cursor = max(0, min(state.cursor, count - 1))
    if state.cursor < state.offset:
        state.offset = state.cursor
    if state.cursor >= state.offset + visible_rows:
        state.offset = state.cursor - visible_rows + 1
    state.offset = max(0, min(state.offset, max(0, count - visible_rows)))


def draw_table_header(stdscr: Any, curses: Any, y: int, cols: Sequence[Tuple[int, str]], width: int) -> None:
    """EN: Helper for draw table header.
    RU: Вспомогательная функция для draw table header.
    """

    for x, label in cols:
        if x < width:
            tui_add(stdscr, y, x, label, tui_attr(curses, 4), width - x - 1)
    tui_hline(stdscr, y + 1, 1, max(0, width - 2), curses, tui_attr(curses, 4))


def draw_table_cells(stdscr: Any, y: int, cells: Sequence[Tuple[int, Any, int]], attr: int,
                     limit_width: int) -> None:
    """EN: Helper for draw table cells.
    RU: Вспомогательная функция для draw table cells.
    """

    for x, text, cell_w in cells:
        if x >= limit_width:
            continue
        safe_w = min(cell_w, max(1, limit_width - x - 1))
        tui_add(stdscr, y, x, clip(text, safe_w), attr, safe_w)


def side_panel_line_attr(curses: Any, line: str) -> int:
    """EN: Helper for side panel line attr.
    RU: Вспомогательная функция для side panel line attr.
    """

    if line.startswith("  •"):
        return tui_attr(curses, 9)
    attr = detail_line_attr(curses, line)
    if attr:
        return attr
    if line.endswith(":") or ":" in line[:14]:
        return tui_attr(curses, 6)
    return 0


def render_side_panel_lines(stdscr: Any, curses: Any, lines: Sequence[str], x: int, y: int,
                            width: int, height: int) -> None:
    """EN: Render side panel lines.
    RU: Формирует вывод side panel lines.
    """

    for i, line in enumerate(lines[:height]):
        tui_add(stdscr, y + i, x, clip(line, width), side_panel_line_attr(curses, line), width)


def append_side_kv(lines: List[str], label: str, value: Any) -> None:
    """EN: Append side kv.
    RU: Добавляет side kv.
    """

    text = sanitize_terminal(value)
    if text:
        lines.append("  %-9s: %s" % (label, text))


def append_side_wrapped(lines: List[str], label: str, value: Any, width: int) -> None:
    """EN: Append side wrapped.
    RU: Добавляет side wrapped.
    """

    text = sanitize_terminal(value)
    if not text:
        return
    lines.append("%s:" % label)
    for part in wrap_text(text, max(1, width - 2)):
        lines.append("  " + part)


def render_processes_tab(stdscr: Any, curses: Any, state: TUIState, height: int, width: int) -> None:
    """EN: Render processes tab.
    RU: Формирует вывод processes tab.
    """

    side_x = process_side_x(width)
    table_w = max(30, side_x - 2)
    row_y = 8
    visible = max(0, height - row_y - 3)
    items = filtered_processes(state)
    clamp_cursor(state, len(items), visible)
    cols = [
        (3, "PID" + sort_arrow(state, 0, "pid")),
        (12, "User" + sort_arrow(state, 0, "user")),
        (25, "Name" + sort_arrow(state, 0, "name")),
        (48, "CPU%" + sort_arrow(state, 0, "cpu")),
        (60, "Mem" + sort_arrow(state, 0, "mem")),
        (80, "Started" + sort_arrow(state, 0, "time")),
        (99, "Command"),
    ]
    draw_table_header(stdscr, curses, 6, cols, min(table_w, width))
    for screen_i, proc in enumerate(items[state.offset:state.offset + visible]):
        y = row_y + screen_i
        selected = (state.offset + screen_i) == state.cursor
        attr = tui_attr(curses, 5) if selected else 0
        if selected:
            tui_fill_row(stdscr, y, 1, max(1, min(side_x, width - 1) - 1), attr)
        cells = [
            (3, "%7d" % proc.PID, 8),
            (12, proc.User, 12),
            (25, proc.Command, 22),
            (48, "%5.1f%%" % proc.CPUPercent, 8),
            (60, fmt_mem_with_percent(proc), 18),
            (80, fmt_started_short(proc.StartedAt), 18),
            (99, proc.Cmdline or proc.Command, max(1, table_w - 100)),
        ]
        for x, text, cell_w in cells:
            tui_add(stdscr, y, x, clip(text, cell_w), attr, cell_w)
    if width - side_x > 25:
        tui_vline(stdscr, 5, side_x, max(1, height - 8), curses)
        selected = items[state.cursor] if items else None
        render_process_side_panel(stdscr, curses, selected, side_x + 2, 6, width - side_x - 4, height - 9, state)
    else:
        state.process_side_focus = False


def render_process_side_panel(stdscr: Any, curses: Any, proc: Optional[Process], x: int, y: int,
                              width: int, height: int, state: Optional[TUIState] = None) -> None:
    """Render process details and the focusable ancestry tree side panel.
    EN: state controls tree focus/cursor; proc is the process selected in the list.
    RU: state управляет tree focus/cursor; proc - процесс, выбранный в списке.
    """

    if not proc:
        tui_add(stdscr, y, x, "No process selected", tui_attr(curses, 3), width)
        return
    focused = bool(state and state.process_side_focus)
    tui_add(stdscr, y, x, "PID %d" % proc.PID, tui_attr(curses, 2) if focused else 0, width)
    tui_hline(stdscr, y + 1, x, width, curses)
    lines: List[Tuple[str, int, int]] = []
    tree_rows: List[Tuple[str, int]] = []
    try:
        result = analyze_pid(proc.PID, verbose=False, tree=True)
        tree_rows = tree_rows_for(result.Ancestry, result.Children)
        if state and focused:
            state.process_tree_cursor = max(0, min(state.process_tree_cursor, max(0, len(tree_rows) - 1)))
        lines.append(("Ancestry Tree:", 0, -1))
        lines.extend((line, pid, idx) for idx, (line, pid) in enumerate(tree_rows))
        lines.append(("", 0, -1))
    except Exception:
        pass
    lines.append(("Command:", 0, -1))
    lines.extend((line, 0, -1) for line in wrap_text(proc.Cmdline or proc.Command, width))
    attr_tree = tui_attr(curses, 8)
    attr_selected_tree = tui_attr(curses, 11, curses.A_BOLD)
    for i, (line, line_pid, tree_idx) in enumerate(lines[:height]):
        # EN: Focused mode follows the tree cursor; passive mode highlights selected list PID.
        # RU: Focused mode следует tree cursor; passive mode подсвечивает PID из списка.
        if focused and state and tree_idx == state.process_tree_cursor:
            attr = attr_selected_tree
            tui_fill_row(stdscr, y + 3 + i, x, width, attr)
        elif not focused and line_pid == proc.PID:
            attr = attr_selected_tree
            tui_fill_row(stdscr, y + 3 + i, x, width, attr)
        elif "└" in line or "├" in line or line.endswith(":"):
            attr = attr_tree
        else:
            attr = 0
        tui_add(stdscr, y + 3 + i, x, clip(line, width), attr, width)


def render_ports_tab(stdscr: Any, curses: Any, state: TUIState, height: int, width: int) -> None:
    """EN: Render ports tab.
    RU: Формирует вывод ports tab.
    """

    split_x = max(68, width // 2)
    if width - split_x <= 25:
        split_x = max(55, width - 1)
    row_y = 8
    visible = max(0, height - row_y - 3)
    items = filtered_ports(state)
    clamp_cursor(state, len(items), visible)
    state_x = max(47, split_x - 18)
    netns_x = max(36, state_x - 14)
    addr_w = max(10, netns_x - 23)
    cols = [
        (2, "Port" + sort_arrow(state, 1, "port")),
        (11, "Protocol" + sort_arrow(state, 1, "proto")),
        (22, "Address" + sort_arrow(state, 1, "addr")),
        (netns_x, "NetNS" + sort_arrow(state, 1, "netns")),
        (state_x, "State" + sort_arrow(state, 1, "state")),
    ]
    draw_table_header(stdscr, curses, 6, cols, split_x)
    for screen_i, port in enumerate(items[state.offset:state.offset + visible]):
        y = row_y + screen_i
        selected = (state.offset + screen_i) == state.cursor
        attr = tui_attr(curses, 5) if selected else 0
        if selected:
            tui_fill_row(stdscr, y, 1, max(1, min(split_x, width - 1) - 1), attr)
        tui_add(stdscr, y, 3, "%6d" % port.Port, attr, 7)
        tui_add(stdscr, y, 11, clip(port.Protocol, 9), attr, 9)
        tui_add(stdscr, y, 22, clip(port.Address, addr_w), attr, addr_w)
        tui_add(stdscr, y, netns_x, clip(port.NetNS or "host", 13), attr, 13)
        tui_add(stdscr, y, state_x, clip(port.State, 16), attr, 16)
    if width - split_x > 25:
        tui_vline(stdscr, 5, split_x, max(1, height - 8), curses)
        selected = items[state.cursor] if items else None
        render_port_side_panel(stdscr, curses, selected, split_x + 2, 6, width - split_x - 4, height - 9)


def render_port_side_panel(stdscr: Any, curses: Any, selected: Optional[OpenPort], x: int, y: int,
                           width: int, height: int) -> None:
    """EN: Render port side panel.
    RU: Формирует вывод port side panel.
    """

    tui_add(stdscr, y, x, "Attached Processes", 0, width)
    tui_hline(stdscr, y + 1, x, width, curses)
    tui_add(stdscr, y + 3, x + 2, "PID", tui_attr(curses, 4), width)
    tui_add(stdscr, y + 3, x + 10, "User", tui_attr(curses, 4), width)
    tui_add(stdscr, y + 3, x + 24, "Name", tui_attr(curses, 4), width)
    tui_add(stdscr, y + 3, x + 40, "Command", tui_attr(curses, 4), width)
    tui_hline(stdscr, y + 4, x, width, curses)
    if not selected:
        return
    if selected.NetNS:
        tui_add(stdscr, y + 2, x, "NetNS: %s" % selected.NetNS, tui_attr(curses, 6), width)
        if selected.NetNSInode:
            tui_add(stdscr, y + 2, x + min(width - 1, 20), "inode %s" % selected.NetNSInode, 0, max(1, width - 20))
    try:
        proc = read_process(selected.PID)
    except Exception:
        proc = Process(PID=selected.PID, Command="unknown", Cmdline="")
    row_y = y + 5
    attr = tui_attr(curses, 5)
    tui_fill_row(stdscr, row_y, x, max(1, width), attr)
    tui_add(stdscr, row_y, x + 2, "%7d" % proc.PID, attr, 8)
    tui_add(stdscr, row_y, x + 10, clip(proc.User, 12), attr, 12)
    tui_add(stdscr, row_y, x + 24, clip(proc.Command, 14), attr, 14)
    tui_add(stdscr, row_y, x + 40, clip(proc.Cmdline or proc.Command, max(1, width - 40)), attr, width - 40)


def render_containers_tab(stdscr: Any, curses: Any, state: TUIState, height: int, width: int) -> None:
    """EN: Render containers tab.
    RU: Формирует вывод containers tab.
    """

    split_x = width
    if width >= 130:
        split_x = max(88, int(width * 0.62))
        if width - split_x <= 32:
            split_x = width
    table_w = min(split_x, width)
    row_y = 8
    visible = max(0, height - row_y - 3)
    items = filtered_containers(state)
    clamp_cursor(state, len(items), visible)
    cols = [
        (1, "ID" + sort_arrow(state, 2, "id")),
        (17, "Name" + sort_arrow(state, 2, "name")),
        (40, "Runtime" + sort_arrow(state, 2, "runtime")),
        (52, "Image" + sort_arrow(state, 2, "image")),
        (82, "Status" + sort_arrow(state, 2, "status")),
        (105, "Ports"),
        (130, "Command"),
    ]
    draw_table_header(stdscr, curses, 6, cols, table_w)
    for screen_i, item in enumerate(items[state.offset:state.offset + visible]):
        y = row_y + screen_i
        selected = (state.offset + screen_i) == state.cursor
        attr = tui_attr(curses, 5) if selected else 0
        if selected:
            tui_fill_row(stdscr, y, 1, max(1, table_w - 2), attr)
        port_text = item.Ports or item.InternalPorts
        cells = [
            (1, short_container_id(item.ID), 14),
            (17, item.Name, 21),
            (40, item.Runtime, 10),
            (52, item.Image, 28),
            (82, item.Status or item.State, 21),
            (105, port_text, 23),
            (130, item.Command, max(1, width - 131)),
        ]
        draw_table_cells(stdscr, y, cells, attr, table_w)
    if width - split_x > 32:
        tui_vline(stdscr, 5, split_x, max(1, height - 8), curses)
        selected = items[state.cursor] if items else None
        render_container_signals_panel(stdscr, curses, selected, split_x + 2, 6, width - split_x - 4, height - 9)


def render_container_signals_panel(stdscr: Any, curses: Any, selected: Optional[ContainerMatch],
                                   x: int, y: int, width: int, height: int) -> None:
    """Render container warnings, risk, and duplicated port summaries.
    EN: selected may be None; width controls wrapped side-panel text.
    RU: selected может быть None; width управляет переносом текста side panel.
    """

    tui_add(stdscr, y, x, "Warnings / Risk", 0, width)
    tui_hline(stdscr, y + 1, x, width, curses)
    if not selected:
        return
    lines = container_signals_lines(selected, width)
    render_side_panel_lines(stdscr, curses, lines, x, y + 3, width, height - 3)


def resolve_container_signal_pid(match: ContainerMatch) -> Tuple[int, str]:
    """Resolve and validate the host PID used by container side-panel analysis.
    EN: Returns (pid, error); pid is 0 when no trustworthy host PID is visible.
    RU: Возвращает (pid, error); pid равен 0, если надежный host PID не виден.
    """

    pid = match.HostPID
    if pid <= 0:
        try:
            pid = resolve_container_host_pid(match.Runtime, match.ID)
        except Exception as exc:
            return 0, "host PID lookup failed: %s" % exc
    if pid <= 0:
        return 0, "host PID not visible"
    if match.Runtime not in ("incus", "lxd", "lxc") and match.ID and not pid_belongs_to_container(pid, match.ID):
        return 0, "host PID did not match container cgroup"
    match.HostPID = pid
    return pid, ""


def container_signals_lines(match: ContainerMatch, width: int) -> List[str]:
    """Build text lines for the container warnings/risk side panel.
    EN: match is enriched on demand through host PID analysis where possible.
    RU: match обогащается on demand через host PID analysis, если возможно.
    """

    lines = []
    append_side_kv(lines, "Container", match.Name or short_container_id(match.ID) or "container")
    append_side_kv(lines, "Runtime", match.Runtime)
    append_side_kv(lines, "Status", match.Status or match.State)
    if match.Ports:
        append_side_wrapped(lines, "Published Ports", match.Ports, width)
    if match.InternalPorts and match.InternalPorts != match.Ports:
        append_side_wrapped(lines, "Internal Ports", match.InternalPorts, width)
    pid, pid_error = resolve_container_signal_pid(match)
    if pid <= 0:
        lines.append("")
        lines.append("Risk        : unavailable")
        lines.append("Warnings    :")
        lines.append("  • %s; workload process is not visible" % pid_error)
        return lines
    append_side_kv(lines, "Host PID", pid)
    try:
        result = analyze_pid(pid, verbose=True, tree=True, target=Target(TARGET_CONTAINER, match.Name or match.ID))
        result.Process.Container = format_container_line(match)
        if result.Ancestry:
            result.Ancestry[-1].Container = result.Process.Container
        result.TimelineContext = build_timeline_context(result, match)
        result.Warnings = dedupe_preserve(result.Warnings + timeline_warnings(result.TimelineContext))
        result.Risk = assess_risk(result)
    except Exception as exc:
        lines.append("")
        lines.append("Risk        : unavailable")
        lines.append("Warnings    :")
        lines.append("  • process analysis failed: %s" % exc)
        return lines
    risk = result.Risk or assess_risk(result)
    lines.append("")
    lines.append("Risk        : %s (%d/100)" % (risk.Level, risk.Score))
    if risk.Reasons:
        lines.append("Reasons     :")
        for reason in risk.Reasons[:4]:
            lines.append("  • " + sanitize_terminal(reason))
        if len(risk.Reasons) > 4:
            lines.append("  • ... and %d more" % (len(risk.Reasons) - 4))
    if result.Warnings:
        lines.append("")
        lines.append("Warnings    :")
        for warning in result.Warnings[:5]:
            lines.append("  • " + sanitize_terminal(warning))
        if len(result.Warnings) > 5:
            lines.append("  • ... and %d more" % (len(result.Warnings) - 5))
    else:
        lines.append("")
        lines.append("Warnings    : none")
    append_side_wrapped(lines, "Command", result.Process.Cmdline or result.Process.Command, width)
    return lines


def render_locks_tab(stdscr: Any, curses: Any, state: TUIState, height: int, width: int) -> None:
    """EN: Render locks tab.
    RU: Формирует вывод locks tab.
    """

    row_y = 8
    visible = max(0, height - row_y - 3)
    items = filtered_locks(state)
    clamp_cursor(state, len(items), visible)
    cols = [
        (3, "PID" + sort_arrow(state, 3, "pid")),
        (16, "Process" + sort_arrow(state, 3, "process")),
        (40, "Type" + sort_arrow(state, 3, "type")),
        (52, "Mode" + sort_arrow(state, 3, "mode")),
        (64, "Path" + sort_arrow(state, 3, "path")),
    ]
    draw_table_header(stdscr, curses, 6, cols, width)
    for screen_i, item in enumerate(items[state.offset:state.offset + visible]):
        y = row_y + screen_i
        selected = (state.offset + screen_i) == state.cursor
        attr = tui_attr(curses, 5) if selected else 0
        if selected:
            tui_fill_row(stdscr, y, 1, max(1, width - 2), attr)
        cells = [
            (3, "%7d" % item.PID, 10),
            (16, item.Process, 22),
            (40, item.Type, 10),
            (52, item.Mode, 10),
            (64, item.Path, max(1, width - 65)),
        ]
        for x, text, cell_w in cells:
            tui_add(stdscr, y, x, clip(text, cell_w), attr, cell_w)


def render_cgroups_tab(stdscr: Any, curses: Any, state: TUIState, height: int, width: int) -> None:
    """EN: Render cgroups tab.
    RU: Формирует вывод cgroups tab.
    """

    split_x = width
    if width >= 132:
        split_x = max(96, int(width * 0.66))
        if width - split_x <= 32:
            split_x = width
    table_w = min(split_x, width)
    row_y = 8
    visible = max(0, height - row_y - 3)
    items = filtered_cgroups(state)
    clamp_cursor(state, len(items), visible)
    cols = [
        (3, "PID" + sort_arrow(state, 4, "pid")),
        (12, "User"),
        (25, "Process" + sort_arrow(state, 4, "name")),
        (45, "Runtime" + sort_arrow(state, 4, "runtime")),
        (58, "Unit" + sort_arrow(state, 4, "unit")),
        (82, "Mem" + sort_arrow(state, 4, "mem")),
        (98, "PIDs"),
        (109, "Pressure"),
        (124, "I/O" + sort_arrow(state, 4, "io")),
        (145, "QoS" + sort_arrow(state, 4, "qos")),
        (155, "Path" + sort_arrow(state, 4, "path")),
    ]
    draw_table_header(stdscr, curses, 6, cols, table_w)
    for screen_i, item in enumerate(items[state.offset:state.offset + visible]):
        y = row_y + screen_i
        selected = (state.offset + screen_i) == state.cursor
        attr = tui_attr(curses, 5) if selected else 0
        if selected:
            tui_fill_row(stdscr, y, 1, max(1, table_w - 2), attr)
        runtime = item.Runtime or item.Version
        unit = item.Unit or item.Scope or item.Slice
        cells = [
            (3, "%7d" % item.PID, 8),
            (12, item.User, 12),
            (25, item.Process, 18),
            (45, runtime, 11),
            (58, unit, 22),
            (82, item.Memory, 14),
            (98, item.Pids, 9),
            (109, item.Pressure, 13),
            (124, item.IO, 19),
            (145, item.QoSClass, 8),
            (155, item.Path, max(1, width - 156)),
        ]
        draw_table_cells(stdscr, y, cells, attr, table_w)
    if width - split_x > 32:
        tui_vline(stdscr, 5, split_x, max(1, height - 8), curses)
        selected = items[state.cursor] if items else None
        render_cgroup_side_panel(stdscr, curses, selected, split_x + 2, 6, width - split_x - 4, height - 9)


def render_cgroup_side_panel(stdscr: Any, curses: Any, selected: Optional[CgroupRow],
                             x: int, y: int, width: int, height: int) -> None:
    """Render the Cgroup tab side panel.
    EN: selected is the current row; detailed data is re-read best-effort.
    RU: selected - текущая строка; детальные данные перечитываются best-effort.
    """

    tui_add(stdscr, y, x, "Cgroup Detail", 0, width)
    tui_hline(stdscr, y + 1, x, width, curses)
    if not selected:
        return
    lines = cgroup_side_panel_lines(selected, width)
    render_side_panel_lines(stdscr, curses, lines, x, y + 3, width, height - 3)


def cgroup_side_panel_lines(row: CgroupRow, width: int) -> List[str]:
    """Build detailed lines for one cgroup row.
    EN: row provides table data; procfs re-read fills limits and pressure details.
    RU: row дает table data; procfs re-read добавляет limits и pressure details.
    """

    lines = []
    append_side_kv(lines, "PID", row.PID)
    append_side_kv(lines, "Process", row.Process)
    append_side_kv(lines, "User", row.User)
    try:
        proc = read_process(row.PID)
    except Exception:
        proc = Process(PID=row.PID, Command=row.Process, User=row.User)
    try:
        ctx = read_cgroup_context(row.PID)
    except Exception:
        ctx = None
    if ctx:
        runtime = ctx.Runtime or row.Runtime or ctx.Version or row.Version
        if ctx.ContainerID:
            runtime = "%s (id %s)" % (runtime or "container", short_container_id(ctx.ContainerID))
        append_side_kv(lines, "Runtime", runtime)
        append_side_kv(lines, "Unit", ctx.SystemdUnit or row.Unit)
        append_side_kv(lines, "Slice", ctx.Slice or row.Slice)
        append_side_kv(lines, "Scope", ctx.Scope or row.Scope)
        append_side_kv(lines, "QoS", ctx.QoSClass or row.QoSClass)
        append_side_wrapped(lines, "Path", ctx.Path or row.Path, width)
        lines.append("")
        lines.append("Limits:")
        if ctx.CPUQuotaUS or ctx.CPUWeight or ctx.CPUUsageUS:
            parts = ["quota " + format_cgroup_cpu_quota(ctx)]
            if ctx.CPUWeight:
                parts.append("weight %d" % ctx.CPUWeight)
            if ctx.CPUUsageUS:
                parts.append("usage %.1fs" % (ctx.CPUUsageUS / 1000000.0))
            lines.append("  CPU      : " + ", ".join(parts))
        if ctx.MemoryCurrent or ctx.MemoryMax or ctx.MemoryHigh:
            memory = "%s / %s" % (
                format_current_bytes(ctx.MemoryCurrent),
                format_bytes_value(ctx.MemoryMax) if ctx.MemoryMax else "max",
            )
            if ctx.MemoryHigh:
                memory += " (high %s)" % format_bytes_value(ctx.MemoryHigh)
            lines.append("  Memory   : " + memory)
        elif row.Memory:
            lines.append("  Memory   : " + sanitize_terminal(row.Memory))
        if ctx.PidsCurrent or ctx.PidsMax:
            current = str(ctx.PidsCurrent) if ctx.PidsCurrent else "?"
            maximum = str(ctx.PidsMax) if ctx.PidsMax else "max"
            lines.append("  PIDs     : %s / %s" % (current, maximum))
        elif row.Pids:
            lines.append("  PIDs     : " + sanitize_terminal(row.Pids))
        io_limit = format_cgroup_io_limit(ctx)
        if io_limit:
            lines.append("  I/O Limit: " + io_limit)
        io_stat = format_cgroup_io_stat(ctx)
        if io_stat:
            append_side_wrapped(lines, "I/O Stat", io_stat, width)
        if ctx.MemoryEvents:
            events = format_kv_ints(ctx.MemoryEvents, ("low", "high", "max", "oom", "oom_kill", "under_oom"))
            if events:
                lines.append("  Mem Events: " + events)
        pressure = cgroup_pressure_summary(ctx)
        if pressure:
            lines.append("  Pressure : " + pressure)
    else:
        append_side_kv(lines, "Runtime", row.Runtime or row.Version)
        append_side_kv(lines, "Unit", row.Unit or row.Scope or row.Slice)
        append_side_kv(lines, "QoS", row.QoSClass)
        append_side_wrapped(lines, "Path", row.Path, width)
        if row.Memory or row.Pids or row.Pressure or row.IO:
            lines.append("")
            lines.append("Limits:")
            if row.Memory:
                lines.append("  Memory   : " + sanitize_terminal(row.Memory))
            if row.Pids:
                lines.append("  PIDs     : " + sanitize_terminal(row.Pids))
            if row.Pressure:
                lines.append("  Pressure : " + sanitize_terminal(row.Pressure))
            if row.IO:
                append_side_wrapped(lines, "I/O", row.IO, width)
    append_side_wrapped(lines, "Command", proc.Cmdline or proc.Command, width)
    return lines


def render_namespaces_tab(stdscr: Any, curses: Any, state: TUIState, height: int, width: int) -> None:
    """EN: Render namespaces tab.
    RU: Формирует вывод namespaces tab.
    """

    split_x = width
    if width >= 132:
        split_x = max(96, int(width * 0.66))
        if width - split_x <= 32:
            split_x = width
    table_w = min(split_x, width)
    row_y = 8
    visible = max(0, height - row_y - 3)
    items = filtered_namespaces(state)
    clamp_cursor(state, len(items), visible)
    cols = [
        (3, "PID" + sort_arrow(state, 5, "pid")),
        (12, "User"),
        (25, "Process" + sort_arrow(state, 5, "name")),
        (47, "Isolated" + sort_arrow(state, 5, "count")),
        (70, "PID Map"),
        (95, "NetNS" + sort_arrow(state, 5, "net")),
        (118, "MntNS" + sort_arrow(state, 5, "mnt")),
        (141, "UserNS" + sort_arrow(state, 5, "user")),
    ]
    draw_table_header(stdscr, curses, 6, cols, table_w)
    for screen_i, item in enumerate(items[state.offset:state.offset + visible]):
        y = row_y + screen_i
        selected = (state.offset + screen_i) == state.cursor
        attr = tui_attr(curses, 5) if selected else 0
        if selected:
            tui_fill_row(stdscr, y, 1, max(1, table_w - 2), attr)
        isolated = "%d %s" % (item.IsolatedCount, item.Isolated)
        cells = [
            (3, "%7d" % item.PID, 8),
            (12, item.User, 12),
            (25, item.Process, 20),
            (47, isolated, 21),
            (70, item.PIDMap, 23),
            (95, item.NetNS, 21),
            (118, item.MntNS, 21),
            (141, item.UserNS, max(1, width - 142)),
        ]
        draw_table_cells(stdscr, y, cells, attr, table_w)
    if width - split_x > 32:
        tui_vline(stdscr, 5, split_x, max(1, height - 8), curses)
        selected = items[state.cursor] if items else None
        render_namespace_side_panel(stdscr, curses, selected, split_x + 2, 6, width - split_x - 4, height - 9)


def render_namespace_side_panel(stdscr: Any, curses: Any, selected: Optional[NamespaceRow],
                                x: int, y: int, width: int, height: int) -> None:
    """Render the Namespaces tab side panel.
    EN: selected is the current row; missing process data leaves table summaries.
    RU: selected - текущая строка; при missing process data остаются table summaries.
    """

    tui_add(stdscr, y, x, "Namespace Detail", 0, width)
    tui_hline(stdscr, y + 1, x, width, curses)
    if not selected:
        return
    lines = namespace_side_panel_lines(selected, width)
    render_side_panel_lines(stdscr, curses, lines, x, y + 3, width, height - 3)


def namespace_side_panel_lines(row: NamespaceRow, width: int) -> List[str]:
    """Build detailed lines for one namespace row.
    EN: row is the table snapshot; procfs re-read adds inode and host comparisons.
    RU: row - table snapshot; procfs re-read добавляет inode и host comparisons.
    """

    lines = []
    append_side_kv(lines, "PID", row.PID)
    append_side_kv(lines, "Process", row.Process)
    append_side_kv(lines, "User", row.User)
    try:
        proc = read_process(row.PID)
    except Exception:
        proc = Process(PID=row.PID, Command=row.Process, User=row.User)
    try:
        ctx = read_namespace_context(row.PID)
    except Exception:
        ctx = None
    lines.append("")
    lines.append("Namespaces:")
    if ctx and ctx.Namespaces:
        isolated = [item.Name for item in ctx.Namespaces if item.Isolated]
        lines.append("  Isolated : %d%s" % (
            ctx.IsolatedCount,
            " (" + ", ".join(isolated) + ")" if isolated else "",
        ))
        if ctx.NSpid:
            lines.append("  PID Map  : " + " -> ".join(str(pid) for pid in ctx.NSpid))
        if ctx.NamespacePID and ctx.NamespacePID != ctx.ObservedPID:
            lines.append("  Inner PID: %d" % ctx.NamespacePID)
        for item in ctx.Namespaces:
            state = "isolated" if item.Isolated else "host"
            text = "%s inode %s" % (state, item.Inode or "unknown")
            if item.HostInode and item.HostInode != item.Inode:
                text += " (host %s)" % item.HostInode
            lines.append("  %-8s: %s" % (item.Name, text))
    else:
        lines.append("  Isolated : %d (%s)" % (row.IsolatedCount, row.Isolated or "host"))
        if row.PIDMap:
            lines.append("  PID Map  : " + sanitize_terminal(row.PIDMap))
        if row.NetNS:
            lines.append("  NetNS    : " + sanitize_terminal(row.NetNS))
        if row.MntNS:
            lines.append("  MntNS    : " + sanitize_terminal(row.MntNS))
        if row.UserNS:
            lines.append("  UserNS   : " + sanitize_terminal(row.UserNS))
    append_side_wrapped(lines, "Command", proc.Cmdline or proc.Command, width)
    return lines


def tree_lines_for(chain: Sequence[Process], children: Sequence[Process], highlight_pid: int = 0) -> List[str]:
    """EN: Helper for tree lines for.
    RU: Вспомогательная функция для tree lines for.
    """

    return [line for line, _pid in tree_rows_for(chain, children)]


def tree_rows_for(chain: Sequence[Process], children: Sequence[Process]) -> List[Tuple[str, int]]:
    """Build display rows and PID mapping for an ancestry tree.
    EN: chain is root-to-target; children are direct target children.
    RU: chain идет root-to-target; children - прямые потомки target.
    """

    lines = []
    for i, proc in enumerate(chain):
        prefix = "  " * i
        if i > 0:
            prefix += "└─ "
        name = proc.Command or proc.Cmdline or "unknown"
        lines.append(("%s%s (pid %d)" % (prefix, name, proc.PID), proc.PID))
    base = "  " * len(chain)
    for i, child in enumerate(children[:8]):
        connector = "└─ " if i == min(len(children), 8) - 1 else "├─ "
        lines.append(("%s%s%s (pid %d)" % (base, connector, child.Command or "unknown", child.PID), child.PID))
    if len(children) > 8:
        lines.append(("%s└─ ... and %d more" % (base, len(children) - 8), 0))
    return lines


def process_tree_rows_for_process(proc: Optional[Process]) -> List[Tuple[str, int]]:
    """EN: Helper for process tree rows for process.
    RU: Вспомогательная функция для process tree rows for process.
    """

    if not proc:
        return []
    try:
        result = analyze_pid(proc.PID, verbose=False, tree=True)
    except Exception:
        return [(("%s (pid %d)" % (proc.Command or proc.Cmdline or "unknown", proc.PID)), proc.PID)]
    return tree_rows_for(result.Ancestry, result.Children)


def selected_process_item(state: TUIState) -> Optional[Process]:
    """EN: Helper for selected process item.
    RU: Вспомогательная функция для selected process item.
    """

    if state.tab != 0:
        return None
    items = filtered_processes(state)
    if not items:
        return None
    state.cursor = max(0, min(state.cursor, len(items) - 1))
    return items[state.cursor]


def process_tree_index_for_pid(rows: Sequence[Tuple[str, int]], pid: int) -> int:
    """EN: Helper for process tree index for PID.
    RU: Вспомогательная функция для process tree index for PID.
    """

    for idx, (_line, row_pid) in enumerate(rows):
        if row_pid == pid:
            return idx
    return 0


def focus_process_tree(state: TUIState) -> None:
    """Move keyboard focus from the process list to its ancestry tree.
    EN: state cursor selects the process; tree cursor starts on that PID.
    RU: state cursor выбирает процесс; tree cursor начинается на этом PID.
    """

    proc = selected_process_item(state)
    rows = process_tree_rows_for_process(proc)
    if not proc or not rows:
        state.status = "No ancestry tree for this process."
        return
    state.process_side_focus = True
    state.process_tree_cursor = process_tree_index_for_pid(rows, proc.PID)


def open_tui_process_tree_detail(state: TUIState) -> None:
    """Open the detail screen for the currently selected ancestry-tree PID.
    EN: state.process_tree_cursor selects the tree row.
    RU: state.process_tree_cursor выбирает строку tree.
    """

    proc = selected_process_item(state)
    rows = process_tree_rows_for_process(proc)
    if not rows:
        state.status = "No ancestry tree process selected."
        return
    state.process_tree_cursor = max(0, min(state.process_tree_cursor, len(rows) - 1))
    pid = rows[state.process_tree_cursor][1]
    if pid <= 0:
        state.status = "No host-visible process for this tree node."
        return
    open_tui_pid_detail(state, pid)


def wrap_text(text: Any, width: int) -> List[str]:
    """EN: Helper for wrap text.
    RU: Вспомогательная функция для wrap text.
    """

    s = sanitize_terminal(text)
    if width <= 1:
        return [s]
    words = s.split()
    if not words:
        return [""]
    lines = []
    line = ""
    for word in words:
        if not line:
            line = word
        elif len(line) + 1 + len(word) <= width:
            line += " " + word
        else:
            lines.append(line)
            line = word
    if line:
        lines.append(line)
    return lines


def container_detail_lines(match: ContainerMatch) -> List[str]:
    """EN: Helper for container detail lines.
    RU: Вспомогательная функция для container detail lines.
    """

    lines = [
        "Target      : %s" % (match.Name or match.ID or "container"),
        "",
        "Container   : %s" % sanitize_terminal(format_container_line(match)),
    ]
    if match.Type:
        lines.append("Type        : %s" % sanitize_terminal(match.Type))
    if match.Runtime:
        lines.append("Runtime     : %s" % sanitize_terminal(match.Runtime))
    if match.Status:
        lines.append("Status      : %s" % sanitize_terminal(match.Status))
    if match.Image:
        lines.append("Image       : %s" % sanitize_terminal(match.Image))
    if match.ImageFingerprint:
        lines.append("Image FP    : %s" % sanitize_terminal(match.ImageFingerprint))
    if match.HostPID > 0:
        lines.append("Host PID    : %d" % match.HostPID)
    else:
        lines.append("Host PID    : not visible")
    if match.Project:
        lines.append("Project     : %s" % sanitize_terminal(match.Project))
    if match.Remote:
        lines.append("Remote      : %s" % sanitize_terminal(match.Remote))
    if match.StartedAt:
        rel, absolute = format_started_at(match.StartedAt)
        lines.append("Started     : %s (%s)" % (rel, absolute))
    if match.CreatedAt:
        _, absolute = format_started_at(match.CreatedAt)
        lines.append("Created     : %s" % absolute)
    lines.append("")
    lines.append("Why It Exists :")
    lines.append("  " + " → ".join(sanitize_terminal(s) for s in container_chain(match)))
    lines.append("")
    lines.append("Source      : %s" % sanitize_terminal(container_source_label(match)))
    return lines


def container_runtime_detail_lines(match: ContainerMatch) -> List[str]:
    """EN: Helper for container runtime detail lines.
    RU: Вспомогательная функция для container runtime detail lines.
    """

    lines = ["Runtime:"]
    for label, value in (
        ("Runtime", match.Runtime),
        ("Type", match.Type),
        ("State", match.State),
        ("Status", match.Status),
        ("Health", match.Health),
        ("Project", match.Project),
        ("Remote", match.Remote),
        ("Profiles", match.Profiles),
        ("Snapshots", match.Snapshots),
        ("Storage", match.StoragePool),
        ("Image FP", match.ImageFingerprint),
    ):
        if value:
            lines.append("  %-9s: %s" % (label, sanitize_terminal(value)))
    if match.ConfigSummary:
        lines.append("")
        lines.append("Config:")
        for part in match.ConfigSummary.split(", "):
            lines.append("  " + sanitize_terminal(part))
    if not lines[1:]:
        lines.append("  No runtime metadata visible")
    return lines


def container_ports_detail_lines(match: ContainerMatch) -> List[str]:
    """EN: Helper for container ports detail lines.
    RU: Вспомогательная функция для container ports detail lines.
    """

    lines = ["Ports and Networks:"]
    if match.Networks:
        lines.append("  Network   : " + sanitize_terminal(match.Networks))
    if match.Ports:
        lines.append("  Published :")
        for item in match.Ports.split(", "):
            if item.strip():
                lines.append("    " + sanitize_terminal(item.strip()))
    if match.InternalPorts:
        lines.append("  Internal  :")
        for item in match.InternalPorts.split(", "):
            if item.strip():
                lines.append("    " + sanitize_terminal(item.strip()))
    if not lines[1:]:
        lines.append("  No port metadata visible")
    return lines


def container_config_detail_lines(match: ContainerMatch) -> List[str]:
    """EN: Helper for container config detail lines.
    RU: Вспомогательная функция для container config detail lines.
    """

    lines = ["Mounts and Config:"]
    if match.Mounts:
        lines.append("  Mounts:")
        for item in match.Mounts.split(", "):
            if item.strip():
                lines.append("    " + sanitize_terminal(item.strip()))
    if match.Command:
        lines.append("  Command   : " + sanitize_terminal(match.Command))
    if match.ComposeProject:
        lines.append("  Compose   : %s/%s" % (
            sanitize_terminal(match.ComposeProject),
            sanitize_terminal(match.ComposeService),
        ))
    if match.ComposeConfigFile:
        lines.append("  Compose File: " + sanitize_terminal(match.ComposeConfigFile))
    if match.ComposeWorkingDir:
        lines.append("  Compose Dir : " + sanitize_terminal(match.ComposeWorkingDir))
    if not lines[1:]:
        lines.append("  No mount/config metadata visible")
    return lines


def container_detail_tab_lines(match: ContainerMatch, tab: int) -> List[str]:
    """EN: Helper for container detail tab lines.
    RU: Вспомогательная функция для container detail tab lines.
    """

    if tab == 1:
        return container_runtime_detail_lines(match)
    if tab == 2:
        return container_ports_detail_lines(match)
    if tab == 3:
        return container_config_detail_lines(match)
    return container_detail_lines(match)


def render_tui_container_detail(stdscr: Any, curses: Any, state: TUIState,
                                height: int, width: int) -> None:
    """EN: Render TUI container detail.
    RU: Формирует вывод TUI container detail.
    """

    match = state.detail_container
    if not match:
        return
    title = "Container %s" % (match.Name or short_container_id(match.ID) or "detail")
    render_tui_header(stdscr, curses, state, width, title)
    tab_names = ["Container", "Runtime", "Ports", "Config"]
    active_tab = max(0, min(state.detail_tab, len(tab_names) - 1))
    tab_line = "  ".join(
        ("%d. %s" % (idx + 1, name.upper() if idx == active_tab else name))
        for idx, name in enumerate(tab_names)
    )
    tui_add(stdscr, 2, 1, tab_line, tui_attr(curses, 4), width - 2)
    tui_add(stdscr, 3, 1, tab_names[active_tab], tui_attr(curses, 4), width - 2)
    tui_hline(stdscr, 4, 1, max(1, width - 3), curses, tui_attr(curses, 4))
    lines = container_detail_tab_lines(match, active_tab)
    detail_visible = max(0, height - 8)
    state.detail_scroll = max(0, min(state.detail_scroll, max(0, len(lines) - detail_visible)))
    for i, line in enumerate(lines[state.detail_scroll:state.detail_scroll + detail_visible]):
        attr = detail_line_attr(curses, line)
        tui_add(stdscr, 5 + i, 2, clip(line, width - 4), attr, width - 4)
    tui_hline(stdscr, height - 3, 1, max(0, width - 2), curses)
    tui_add(stdscr, height - 2, 1, "1-4 or Tab: Detail Tabs | r: Refresh | ?: Help | Esc/q: Back | Up/Down: Scroll", tui_attr(curses, 3), max(1, width - len(__VERSION__) - 4))
    tui_add(stdscr, height - 2, max(1, width - len(__VERSION__) - 2), __VERSION__, tui_attr(curses, 3), len(__VERSION__))


def render_tui_detail(stdscr: Any, curses: Any, state: TUIState, height: int, width: int) -> None:
    """EN: Render TUI detail.
    RU: Формирует вывод TUI detail.
    """

    if state.detail_container and state.detail_pid <= 0:
        render_tui_container_detail(stdscr, curses, state, height, width)
        return
    result = get_detail_result(state)
    title = "PID %d" % state.detail_pid if state.detail_pid else "Detail"
    render_tui_header(stdscr, curses, state, width, title)
    split_x = width - 1 if state.detail_tab in (2, 3) else max(70, int(width * 0.70))
    tab_names = ["Process", "Runtime", "Env", "FDs"]
    active_tab = max(0, min(state.detail_tab, len(tab_names) - 1))
    left_title = tab_names[active_tab]
    tab_line = "  ".join(
        ("%d. %s" % (idx + 1, name.upper() if idx == active_tab else name))
        for idx, name in enumerate(tab_names)
    )
    tui_add(stdscr, 2, 1, tab_line, tui_attr(curses, 4), split_x - 2)
    tui_add(stdscr, 3, 1, left_title, tui_attr(curses, 4), split_x - 2)
    tui_hline(stdscr, 4, 1, max(1, split_x - 3), curses, tui_attr(curses, 4))
    lines = detail_tab_lines(result, active_tab)
    detail_visible = max(0, height - 8)
    state.detail_scroll = max(0, min(state.detail_scroll, max(0, len(lines) - detail_visible)))
    for i, line in enumerate(lines[state.detail_scroll:state.detail_scroll + detail_visible]):
        attr = detail_line_attr(curses, line)
        tui_add(stdscr, 5 + i, 2, clip(line, split_x - 4), attr, split_x - 4)

    if active_tab in (0, 1) and width - split_x > 25:
        tui_vline(stdscr, 2, split_x, max(1, height - 5), curses)
        tui_add(stdscr, 3, split_x + 2, "Environment Variables", 0, width - split_x - 4)
        tui_hline(stdscr, 4, split_x + 2, max(1, width - split_x - 4), curses)
        env_lines = env_detail_lines(result)
        env_visible = max(0, height - 8)
        state.env_scroll = max(0, min(state.env_scroll, max(0, len(env_lines) - env_visible)))
        for i, line in enumerate(env_lines[state.env_scroll:state.env_scroll + env_visible]):
            tui_add(stdscr, 5 + i, split_x + 2, clip(line, width - split_x - 4), 0, width - split_x - 4)

    tui_hline(stdscr, height - 3, 1, max(0, width - 2), curses)
    tui_add(stdscr, height - 2, 1, "1-4 or Tab: Detail Tabs | r: Refresh | ?: Help | Esc/q: Back | Up/Down: Scroll", tui_attr(curses, 3), max(1, width - len(__VERSION__) - 4))
    tui_add(stdscr, height - 2, max(1, width - len(__VERSION__) - 2), __VERSION__, tui_attr(curses, 3), len(__VERSION__))


def tui_help_lines(state: TUIState) -> List[str]:
    """EN: Helper for TUI help lines.
    RU: Вспомогательная функция для TUI help lines.
    """

    if state.detail:
        tabs = "Container / Runtime / Ports / Config" if state.detail_container else "Process / Runtime / Env / FDs"
        return [
            "witr.py TUI Help",
            "",
            "Detail screen",
            "  1-4 / Tab        switch " + tabs,
            "  Up/Down or j/k   scroll",
            "  PageUp/PageDown  scroll by page",
            "  r                refresh selected process",
            "  Esc or q         return to list",
            "  ?                close this help",
            "",
            "Russian layout and Caps are normalized for letter hotkeys.",
        ]
    return [
        "witr.py TUI Help",
        "",
        "Main tabs",
        "  1 Processes   2 Ports       3 Containers",
        "  4 Locks       5 Cgroups     6 Namespaces",
        "",
        "Navigation",
        "  Tab              next main tab",
        "  Up/Down or j/k   move cursor",
        "  Right            focus process ancestry tree",
        "  Left             return from ancestry tree",
        "  PageUp/PageDown  move by page",
        "  Enter            open detail for selected process",
        "  /                search current tab",
        "  r                refresh data",
        "  a                toggle all/listen ports or locks/open files",
        "  Esc or q         quit",
        "",
        "Sort keys",
        "  Processes:   p pid, n name, u user, c cpu, m memory, t time",
        "  Ports:       p port, t proto, h host, n netns, s state",
        "  Containers:  i id, n name, r runtime, g image, s status",
        "  Locks:       p pid, n process, t type, m mode",
        "  Cgroups:     p pid, n process, r runtime, u unit, s slice, m memory, o I/O, q qos",
        "  Namespaces:  p pid, n process, i isolated, c count, e netns",
        "",
        "Russian layout and Caps are normalized for letter hotkeys.",
    ]


def render_tui_help_overlay(stdscr: Any, curses: Any, state: TUIState, height: int, width: int) -> None:
    """EN: Render TUI help overlay.
    RU: Формирует вывод TUI help overlay.
    """

    lines = tui_help_lines(state)
    box_w = min(max(58, max(len(line) for line in lines) + 4), max(20, width - 4))
    box_h = min(len(lines) + 4, max(8, height - 4))
    top = max(1, (height - box_h) // 2)
    left = max(1, (width - box_w) // 2)
    attr = tui_attr(curses, 3)
    title_attr = tui_attr(curses, 2, curses.A_BOLD)
    border_attr = tui_attr(curses, 4)
    tui_add(stdscr, top, left, "┌" + "─" * (box_w - 2) + "┐", border_attr, box_w)
    for row in range(1, box_h - 1):
        y = top + row
        tui_add(stdscr, y, left, "│", border_attr, 1)
        tui_fill_row(stdscr, y, left + 1, box_w - 2, attr)
        tui_add(stdscr, y, left + box_w - 1, "│", border_attr, 1)
    tui_add(stdscr, top + box_h - 1, left, "└" + "─" * (box_w - 2) + "┘", border_attr, box_w)
    visible = max(1, box_h - 4)
    state.help_scroll = max(0, min(state.help_scroll, max(0, len(lines) - visible)))
    for idx, line in enumerate(lines[state.help_scroll:state.help_scroll + visible]):
        line_attr = title_attr if state.help_scroll + idx == 0 else attr
        tui_add(stdscr, top + 2 + idx, left + 2, clip(line, box_w - 4), line_attr, box_w - 4)
    hint = "Press ? / Esc / q to close"
    if len(lines) > visible:
        hint += " | Up/Down to scroll %d/%d" % (state.help_scroll + 1, max(1, len(lines) - visible + 1))
    tui_add(stdscr, top + box_h - 2, left + 2, clip(hint, box_w - 4), tui_attr(curses, 8), box_w - 4)


def detail_line_attr(curses: Any, line: str) -> int:
    """EN: Helper for detail line attr.
    RU: Вспомогательная функция для detail line attr.
    """

    if line.startswith("Warnings") or line.startswith("  •"):
        return tui_attr(curses, 9)
    if line.startswith(("Target", "Process", "User", "Container", "Command", "Started", "Source",
                        "Working Dir", "CPU", "Memory", "I/O Statistics", "Open Files",
                        "File Descriptors", "Children", "Namespaces", "Cgroups", "Security",
                        "Limits", "Cgroup Pressure/OOM", "Risk", "Reasons", "Environment",
                        "Sockets", "Open Files", "Timeline", "Systemd", "Runtime",
                        "Ports and Networks", "Mounts and Config")):
        return tui_attr(curses, 6)
    if "→" in line or line.startswith("Why It Exists"):
        return tui_attr(curses, 8)
    return 0


def get_detail_result(state: TUIState) -> Result:
    """Return cached or freshly analyzed process detail for the TUI.
    EN: state.detail_pid selects the process; failures produce an unknown Result.
    RU: state.detail_pid выбирает процесс; failures создают unknown Result.
    """

    if state.detail_cache and state.detail_cache_pid == state.detail_pid:
        return state.detail_cache
    try:
        result = analyze_pid(state.detail_pid, verbose=True, tree=True, target=Target(TARGET_PID, str(state.detail_pid)))
    except Exception:
        proc = Process(PID=state.detail_pid, Command="unknown")
        result = Result(Process=proc, Ancestry=[proc], Source=Source(Type=SOURCE_UNKNOWN))
    state.detail_cache = result
    state.detail_cache_pid = state.detail_pid
    return result


def detail_lines(result: Result) -> List[str]:
    """EN: Helper for detail lines.
    RU: Вспомогательная функция для detail lines.
    """

    proc = result.Process
    lines = []
    lines.append("Target      : %s" % (proc.Command or "unknown"))
    lines.append("")
    proc_line = "Process     : %s (pid %d)" % (proc.Command or "unknown", proc.PID)
    if proc.Forked == "forked":
        proc_line += " {forked}"
    lines.append(proc_line)
    if proc.User:
        lines.append("User        : %s" % proc.User)
    if proc.Container:
        lines.append("Container   : %s" % proc.Container)
    lines.append("Command     : %s" % (proc.Cmdline or proc.Command))
    rel, absolute = format_started_at(proc.StartedAt)
    lines.append("Started     : %s (%s)" % (rel, absolute))
    lines.append("")
    lines.append("Why It Exists :")
    lines.append("  " + " → ".join("%s (pid %d)" % (p.Command or "unknown", p.PID) for p in result.Ancestry))
    lines.append("")
    source_name = result.Source.Name
    if source_name and source_name != result.Source.Type:
        lines.append("Source      : %s (%s)" % (source_name, result.Source.Type))
    else:
        lines.append("Source      : %s" % result.Source.Type)
    if proc.WorkingDir:
        lines.append("Working Dir : %s" % proc.WorkingDir)
    if result.Warnings:
        lines.append("")
        lines.append("Warnings    :")
        for warning in result.Warnings:
            lines.append("  • " + warning)
    if result.ResourceContext:
        lines.append("")
        lines.append("CPU         : %.1f%%" % result.ResourceContext.CPUUsage)
    append_namespace_section(lines, result.NamespaceContext)
    append_cgroup_section(lines, result.CgroupContext)
    if proc.Memory.VMS > 0:
        lines.append("")
        lines.append("Memory:")
        lines.append("  Virtual  : %.1f MB" % proc.Memory.VMSMB)
        lines.append("  Resident : %.1f MB" % proc.Memory.RSSMB)
        if proc.Memory.Shared:
            lines.append("  Shared   : %.1f MB" % (proc.Memory.Shared / (1024 * 1024)))
    if proc.IO.ReadBytes > 0 or proc.IO.WriteBytes > 0:
        lines.append("")
        lines.append("I/O Statistics:")
        if proc.IO.ReadBytes > 0:
            lines.append("  Read  : %.1f MB (%d ops)" % (proc.IO.ReadBytes / (1024 * 1024), proc.IO.ReadOps))
        if proc.IO.WriteBytes > 0:
            lines.append("  Write : %.1f MB (%d ops)" % (proc.IO.WriteBytes / (1024 * 1024), proc.IO.WriteOps))
    if result.FileContext:
        fc = result.FileContext
        if fc.OpenFiles > 0:
            limit = "unlimited" if fc.FileLimit == 0 else str(fc.FileLimit)
            pct = "" if fc.FileLimit == 0 else " (%.0f%%)" % (fc.OpenFiles / float(fc.FileLimit) * 100)
            lines.append("")
            lines.append("Open Files  : %d of %s%s" % (fc.OpenFiles, limit, pct))
    if proc.FDCount > 0:
        lines.append("")
        limit = "unlimited" if proc.FDLimit == 0 else str(proc.FDLimit)
        lines.append("File Descriptors: %d/%s" % (proc.FDCount, limit))
        for fd in sorted(proc.FileDescs, key=fd_sort_key)[:MAX_DISPLAY_ITEMS]:
            lines.append("  " + fd)
        if len(proc.FileDescs) > MAX_DISPLAY_ITEMS:
            lines.append("  ... and %d more" % (len(proc.FileDescs) - MAX_DISPLAY_ITEMS))
    if result.Children:
        lines.append("")
        lines.append("Children of %s (pid %d):" % (proc.Command or "unknown", proc.PID))
        for child in result.Children[:10]:
            lines.append("  └─ %s (pid %d)" % (child.Command or "unknown", child.PID))
        if len(result.Children) > 10:
            lines.append("  └─ ... and %d more" % (len(result.Children) - 10))
    return lines


def detail_tab_lines(result: Result, tab: int) -> List[str]:
    """EN: Helper for detail tab lines.
    RU: Вспомогательная функция для detail tab lines.
    """

    if tab == 1:
        return runtime_detail_lines(result)
    if tab == 2:
        return env_detail_lines(result)
    if tab == 3:
        return fd_detail_lines(result)
    return detail_lines(result)


def proc_status_map(pid: int) -> Dict[str, str]:
    """EN: Helper for proc status map.
    RU: Вспомогательная функция для proc status map.
    """

    status = {}
    for line in read_text("/proc/%d/status" % pid).splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            status[key.strip()] = value.strip()
    return status


def runtime_detail_lines(result: Result) -> List[str]:
    """EN: Helper for runtime detail lines.
    RU: Вспомогательная функция для runtime detail lines.
    """

    proc = result.Process
    lines = []
    lines.append("Target      : %s (pid %d)" % (proc.Command or "unknown", proc.PID))
    if proc.Container:
        lines.append("Container   : %s" % proc.Container)
    lines.append("")
    append_risk_section(lines, result)
    append_systemd_section(lines, result.Source)
    append_timeline_section(lines, result.TimelineContext)
    append_security_section(lines, result.SecurityContext)
    append_namespace_section(lines, result.NamespaceContext)
    append_cgroup_section(lines, result.CgroupContext)
    lines.append("")
    lines.append("Limits:")
    if proc.FDCount or proc.FDLimit:
        current = str(proc.FDCount) if proc.FDCount else "?"
        maximum = "unlimited" if proc.FDLimit == 0 else str(proc.FDLimit)
        lines.append("  Open files: %s / %s" % (current, maximum))
    if proc.ThreadCount:
        lines.append("  Threads   : %d" % proc.ThreadCount)
    if result.CgroupContext:
        cg = result.CgroupContext
        if cg.MemoryCurrent or cg.MemoryMax:
            lines.append("  Memory    : %s / %s" % (
                format_bytes_value(cg.MemoryCurrent),
                format_bytes_value(cg.MemoryMax) if cg.MemoryMax else "max",
            ))
        if cg.CPUQuotaUS or cg.CPUPeriodUS:
            lines.append("  CPU       : %s" % format_cgroup_cpu_quota(cg))
        if cg.PidsCurrent or cg.PidsMax:
            lines.append("  PIDs      : %s / %s" % (
                str(cg.PidsCurrent) if cg.PidsCurrent else "?",
                str(cg.PidsMax) if cg.PidsMax else "max",
            ))
        io_limit = format_cgroup_io_limit(cg)
        if io_limit:
            lines.append("  I/O Limit : %s" % io_limit)
    if result.CgroupContext:
        cg = result.CgroupContext
        lines.append("")
        lines.append("Cgroup Pressure/OOM/I/O:")
        if cg.MemoryEvents:
            events = format_kv_ints(cg.MemoryEvents, ("low", "high", "max", "oom", "oom_kill", "under_oom"))
            lines.append("  Memory events: %s" % (events or "none"))
        io_stat = format_cgroup_io_stat(cg)
        if io_stat:
            lines.append("  I/O stat     : %s" % io_stat)
        for label, pressure in (("Memory", cg.MemoryPressure), ("CPU", cg.CPUPressure), ("I/O", cg.IOPressure)):
            formatted = format_pressure(pressure)
            if formatted:
                lines.append("  %-6s PSI : %s" % (label, formatted))
        if not (cg.MemoryEvents or cg.MemoryPressure or cg.CPUPressure or cg.IOPressure or cg.IOStat):
            lines.append("  No cgroup PSI/OOM/I/O files visible")
    return lines


def env_detail_lines(result: Result) -> List[str]:
    """EN: Helper for env detail lines.
    RU: Вспомогательная функция для env detail lines.
    """

    proc = result.Process
    if proc.Env:
        return ["Environment:"] + ["  " + item for item in proc.Env]
    return [proc.Cmdline or proc.Command or "No environment variables found."]


def fd_detail_lines(result: Result) -> List[str]:
    """EN: Helper for FD detail lines.
    RU: Вспомогательная функция для FD detail lines.
    """

    proc = result.Process
    lines = []
    if proc.FDCount > 0:
        limit = "unlimited" if proc.FDLimit == 0 else str(proc.FDLimit)
        lines.append("File Descriptors: %d/%s" % (proc.FDCount, limit))
        for fd in sorted(proc.FileDescs, key=fd_sort_key):
            lines.append("  " + fd)
    else:
        lines.append("File Descriptors: no descriptors visible")
    sockets = visible_sockets(proc.Sockets)
    if sockets:
        lines.append("")
        lines.append("Sockets:")
        for sock in sorted(sockets, key=lambda s: (s.Address, s.Port, socket_rank(s.State))):
            lines.append("  " + format_socket(sock))
    if result.FileContext:
        fc = result.FileContext
        lines.append("")
        if fc.OpenFiles > 0:
            limit = "unlimited" if fc.FileLimit == 0 else str(fc.FileLimit)
            lines.append("Open Files  : %d of %s" % (fc.OpenFiles, limit))
        if fc.LockedFiles:
            lines.append("Locks:")
            for path in fc.LockedFiles:
                lines.append("  " + sanitize_terminal(path))
        if fc.WatchedDirs:
            lines.append("Watched Dirs:")
            for path in fc.WatchedDirs:
                lines.append("  " + sanitize_terminal(path))
    return lines


def handle_tui_list_key(stdscr: Any, curses: Any, state: TUIState, ch: Any) -> bool:
    """Handle keyboard input while the TUI list view is active.
    EN: returns True when the TUI should exit; otherwise mutates state.
    RU: возвращает True для выхода из TUI; иначе изменяет state.
    """

    items = current_items(state)
    visible = max(1, stdscr.getmaxyx()[0] - 10)
    _height, width = stdscr.getmaxyx()
    key = tui_hotkey(ch)
    key_left = getattr(curses, "KEY_LEFT", None)
    key_right = getattr(curses, "KEY_RIGHT", None)
    if key == "q" or tui_is_escape(ch):
        return True
    if key == "?":
        state.help_overlay = True
        state.help_scroll = 0
    if tui_is_tab(ch):
        state.tab = (state.tab + 1) % 6
        reset_list_position(state)
    elif key in ("1", "2", "3", "4", "5", "6"):
        state.tab = int(key) - 1
        reset_list_position(state)
    elif state.tab == 0 and state.process_side_focus and tui_key_is(ch, key_left):
        state.process_side_focus = False
    elif state.tab == 0 and state.process_side_focus and (tui_key_is(ch, curses.KEY_DOWN) or key == "j"):
        rows = process_tree_rows_for_process(selected_process_item(state))
        state.process_tree_cursor = min(state.process_tree_cursor + 1, max(0, len(rows) - 1))
    elif state.tab == 0 and state.process_side_focus and (tui_key_is(ch, curses.KEY_UP) or key == "k"):
        state.process_tree_cursor = max(0, state.process_tree_cursor - 1)
    elif state.tab == 0 and state.process_side_focus and tui_key_is(ch, curses.KEY_NPAGE):
        rows = process_tree_rows_for_process(selected_process_item(state))
        state.process_tree_cursor = min(state.process_tree_cursor + visible, max(0, len(rows) - 1))
    elif state.tab == 0 and state.process_side_focus and tui_key_is(ch, curses.KEY_PPAGE):
        state.process_tree_cursor = max(0, state.process_tree_cursor - visible)
    elif state.tab == 0 and state.process_side_focus and tui_is_enter(ch):
        open_tui_process_tree_detail(state)
    elif state.tab == 0 and not state.process_side_focus and tui_key_is(ch, key_right):
        if process_side_visible(width):
            focus_process_tree(state)
        else:
            state.status = "Ancestry tree panel is hidden at this width."
    elif tui_key_is(ch, curses.KEY_DOWN) or key == "j":
        state.cursor = min(state.cursor + 1, max(0, len(items) - 1))
    elif tui_key_is(ch, curses.KEY_UP) or key == "k":
        state.cursor = max(0, state.cursor - 1)
    elif tui_key_is(ch, curses.KEY_NPAGE):
        state.cursor = min(state.cursor + visible, max(0, len(items) - 1))
    elif tui_key_is(ch, curses.KEY_PPAGE):
        state.cursor = max(0, state.cursor - visible)
    elif key == "r":
        refresh_tui_data(state)
    elif key == "/":
        state.filter_text = prompt_tui_search(stdscr, curses, state)
        reset_list_position(state)
    elif key == "a" and state.tab == 1:
        state.show_all_ports = not state.show_all_ports
        reset_list_position(state)
    elif key == "a" and state.tab == 3:
        state.show_all_files = not state.show_all_files
        refresh_tui_data(state)
        reset_list_position(state)
    elif tui_is_enter(ch):
        open_tui_detail(state)
    else:
        handle_tui_sort_key(state, key)
    return False


def handle_tui_detail_key(stdscr: Any, curses: Any, state: TUIState, ch: Any) -> bool:
    """EN: Handle TUI detail key.
    RU: Обрабатывает TUI detail key.
    """

    key = tui_hotkey(ch)
    if key == "q" or tui_is_escape(ch):
        state.detail = False
        state.detail_container = None
        state.detail_pid = 0
        state.detail_scroll = 0
        state.env_scroll = 0
    elif key == "?":
        state.help_overlay = True
        state.help_scroll = 0
    elif tui_is_tab(ch):
        state.detail_tab = (state.detail_tab + 1) % 4
        state.detail_scroll = 0
    elif key in ("1", "2", "3", "4"):
        state.detail_tab = int(key) - 1
        state.detail_scroll = 0
    elif tui_key_is(ch, curses.KEY_DOWN) or key == "j":
        state.detail_scroll += 1
    elif tui_key_is(ch, curses.KEY_UP) or key == "k":
        state.detail_scroll = max(0, state.detail_scroll - 1)
    elif tui_key_is(ch, curses.KEY_NPAGE):
        state.detail_scroll += max(1, stdscr.getmaxyx()[0] - 8)
    elif tui_key_is(ch, curses.KEY_PPAGE):
        state.detail_scroll = max(0, state.detail_scroll - max(1, stdscr.getmaxyx()[0] - 8))
    elif key == "r":
        if state.detail_container:
            try:
                enrich_container(state.detail_container)
            except Exception as exc:
                state.status = "Container detail refresh failed: %s" % exc
        state.detail_cache = None
    return False


def handle_tui_help_key(state: TUIState, ch: Any) -> None:
    """EN: Handle TUI help key.
    RU: Обрабатывает TUI help key.
    """

    key = tui_hotkey(ch)
    if key in ("?", "q") or tui_is_escape(ch) or tui_is_enter(ch):
        state.help_overlay = False
        state.help_scroll = 0
    elif key == "j":
        state.help_scroll += 1
    elif key == "k":
        state.help_scroll = max(0, state.help_scroll - 1)
    elif isinstance(ch, int):
        try:
            import curses
            if ch == curses.KEY_DOWN:
                state.help_scroll += 1
            elif ch == curses.KEY_UP:
                state.help_scroll = max(0, state.help_scroll - 1)
            elif ch == curses.KEY_NPAGE:
                state.help_scroll += 8
            elif ch == curses.KEY_PPAGE:
                state.help_scroll = max(0, state.help_scroll - 8)
        except Exception:
            pass


def reset_list_position(state: TUIState) -> None:
    """EN: Helper for reset list position.
    RU: Вспомогательная функция для reset list position.
    """

    state.cursor = 0
    state.offset = 0
    state.process_side_focus = False
    state.process_tree_cursor = 0
    state.detail_cache = None
    state.detail_container = None


def prompt_tui_search(stdscr: Any, curses: Any, state: TUIState) -> str:
    """EN: Helper for prompt TUI search.
    RU: Вспомогательная функция для prompt TUI search.
    """

    height, width = stdscr.getmaxyx()
    prompt = "Search: "
    value = state.filter_text
    max_len = max(1, width - len(prompt) - 3)

    try:
        curses.curs_set(1)
    except curses.error:
        pass
    try:
        curses.noecho()
    except curses.error:
        pass
    try:
        stdscr.timeout(-1)
        while True:
            tui_add(stdscr, height - 2, 1, " " * (width - 2), 0, width - 2)
            tui_add(stdscr, height - 2, 1, prompt, tui_attr(curses, 8), len(prompt))
            tui_add(stdscr, height - 2, 1 + len(prompt), clip(value, max_len), 0, max_len)
            try:
                stdscr.move(height - 2, min(width - 2, 1 + len(prompt) + min(len(value), max_len)))
            except curses.error:
                pass
            stdscr.refresh()
            ch = read_tui_key(stdscr, curses)
            if ch is None:
                continue
            if tui_is_enter(ch):
                return value
            if tui_is_escape(ch):
                return state.filter_text
            if ch in (curses.KEY_BACKSPACE, 127, 8, "\b", "\x7f"):
                value = value[:-1]
                continue
            if ch in (21, "\x15"):
                value = ""
                continue
            text = tui_key_text(ch)
            if text and text.isprintable():
                value += text
    except Exception:
        return state.filter_text
    finally:
        stdscr.timeout(1000)
        try:
            curses.curs_set(0)
        except curses.error:
            pass


def handle_tui_sort_key(state: TUIState, ch: Any) -> None:
    """EN: Handle TUI sort key.
    RU: Обрабатывает TUI sort key.
    """

    key = tui_hotkey(ch) if ch else ""
    mappings = {
        0: {"p": "pid", "n": "name", "u": "user", "c": "cpu", "m": "mem", "t": "time"},
        1: {"p": "port", "t": "proto", "h": "addr", "n": "netns", "s": "state"},
        2: {"i": "id", "n": "name", "r": "runtime", "g": "image", "s": "status"},
        3: {"p": "pid", "n": "process", "t": "type", "m": "mode"},
        4: {"p": "pid", "n": "name", "r": "runtime", "u": "unit", "s": "slice", "m": "mem", "o": "io", "q": "qos"},
        5: {"p": "pid", "n": "name", "i": "isolated", "c": "count", "e": "net"},
    }
    col = mappings.get(state.tab, {}).get(key)
    if not col:
        return
    if state.sort_cols.get(state.tab) == col:
        state.sort_desc[state.tab] = not state.sort_desc.get(state.tab, False)
    else:
        state.sort_cols[state.tab] = col
        state.sort_desc[state.tab] = col in ("cpu", "mem", "time", "count", "io")
    reset_list_position(state)


def open_tui_pid_detail(state: TUIState, pid: int) -> None:
    """EN: Open TUI PID detail.
    RU: Открывает TUI PID detail.
    """

    if pid <= 0:
        state.status = "No host-visible process for this item."
        return
    state.detail = True
    state.detail_pid = pid
    state.detail_container = None
    state.detail_scroll = 0
    state.env_scroll = 0
    state.detail_tab = 0
    state.detail_cache = None
    state.detail_cache_pid = 0


def open_tui_detail(state: TUIState) -> None:
    """Open the detail view for the selected row in the active TUI tab.
    EN: Container rows fall back to container-only details without host PID.
    RU: Container rows переходят к container-only details без host PID.
    """

    items = current_items(state)
    if not items:
        return
    item = items[state.cursor]
    pid = 0
    if isinstance(item, Process):
        pid = item.PID
    elif isinstance(item, OpenPort):
        pid = item.PID
    elif isinstance(item, LockedFile):
        pid = item.PID
    elif isinstance(item, CgroupRow):
        pid = item.PID
    elif isinstance(item, NamespaceRow):
        pid = item.PID
    elif isinstance(item, ContainerMatch):
        try:
            enrich_container(item)
            pid = item.HostPID or resolve_container_host_pid(item.Runtime, item.ID)
            if pid and item.Runtime not in ("incus", "lxd", "lxc") and not pid_belongs_to_container(pid, item.ID):
                pid = 0
        except Exception as exc:
            state.status = "Container detail failed: %s" % exc
            pid = 0
        if pid <= 0:
            state.detail = True
            state.detail_pid = 0
            state.detail_container = item
            state.detail_scroll = 0
            state.env_scroll = 0
            state.detail_tab = 0
            state.detail_cache = None
            state.detail_cache_pid = 0
            return
    if pid <= 0:
        state.status = "No host-visible process for this item."
        return
    open_tui_pid_detail(state, pid)


def write_output_file(path: str, data: str) -> None:
    """Write generated output as UTF-8 with Unix newlines.
    EN: path is created or overwritten; OSError is propagated to caller.
    RU: path создается или перезаписывается; OSError передается вызывающему коду.
    """

    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(data)


def run_cli_targets(targets: Sequence[Target], flags: Flags) -> int:
    """Process all CLI targets and combine their exit status.
    EN: targets preserve user order; flags select rendering and graph/json aggregation.
    RU: targets сохраняют порядок пользователя; flags выбирают rendering и aggregation.
    """

    multi_mode = len(targets) > 1
    highest = EXIT_OK
    json_results = []
    graph_format = graph_output_format(flags)
    for idx, target in enumerate(targets):
        if multi_mode and not flags.json and not graph_format:
            print_divider(target, not flags.no_color, idx > 0)
        code = process_target(target, flags, multi_mode, json_results)
        if code > highest:
            highest = code
    if flags.json and multi_mode:
        print(json_dumps(json_results))
    elif graph_format and multi_mode:
        print(render_aggregate_graph(json_results, graph_format, flags), end="")
    return highest


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Program entry point.
    EN: argv defaults to sys.argv[1:]; returns a process exit code.
    RU: argv по умолчанию sys.argv[1:]; возвращает process exit code.
    """

    argv = list(sys.argv[1:] if argv is None else argv)
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.help:
        if args.output:
            try:
                write_output_file(args.output, HELP_TEXT + ("" if HELP_TEXT.endswith("\n") else "\n"))
            except OSError as exc:
                print("witr.py: error: cannot write output file: %s" % exc, file=sys.stderr)
                return EXIT_INVALID_INPUT
        else:
            print(HELP_TEXT)
        return EXIT_OK
    if args.version:
        version_text = "witr.py %s\n" % __VERSION__
        if args.output:
            try:
                write_output_file(args.output, version_text)
            except OSError as exc:
                print("witr.py: error: cannot write output file: %s" % exc, file=sys.stderr)
                return EXIT_INVALID_INPUT
        else:
            sys.stdout.write(version_text)
        return EXIT_OK
    graph_flags = [args.dot, args.plantuml, args.mermaid]
    if sum(1 for item in graph_flags if item) > 1:
        print("witr.py: error: choose only one of --dot, --plantuml, or --mermaid", file=sys.stderr)
        return EXIT_INVALID_INPUT
    if args.graph_depth is not None and args.graph_depth < 0:
        print("witr.py: error: --graph-depth must be 0 or greater", file=sys.stderr)
        return EXIT_INVALID_INPUT
    try:
        risk_policy = load_risk_policy(args.policy)
    except WitrError as exc:
        print("witr.py: error: %s" % exc, file=sys.stderr)
        return EXIT_INVALID_INPUT
    configure_container_query(args.runtime, args.incus_remote, args.incus_project)

    flags = Flags(
        env=args.env,
        exact=args.exact,
        short=args.short,
        tree=args.tree,
        json=args.json,
        dot=args.dot,
        plantuml=args.plantuml,
        mermaid=args.mermaid,
        warn=args.warnings,
        no_color=args.no_color,
        verbose=args.verbose,
        interactive=args.interactive,
        risk=args.risk,
        explain_risk=args.explain_risk,
        policy=risk_policy,
        graph_no_children=args.graph_no_children,
        graph_no_cgroups=args.graph_no_cgroups,
        graph_no_namespaces=args.graph_no_namespaces,
        graph_depth=args.graph_depth,
        graph_preset=args.graph_preset,
        runtime=normalize_runtime_filter(args.runtime),
        incus_remote=args.incus_remote,
        incus_project=args.incus_project,
    )
    apply_graph_preset(flags)

    if flags.interactive:
        if args.output:
            print("witr.py: error: --output is not supported with --interactive", file=sys.stderr)
            return EXIT_INVALID_INPUT
        return run_interactive(__VERSION__)

    no_targets_requested = (
        not flags.env and not args.pid and not args.port and not args.file
        and not args.container and not args.names
    )
    if no_targets_requested:
        if args.output:
            print("witr.py: error: --output requires a non-interactive target", file=sys.stderr)
            return EXIT_INVALID_INPUT
        return run_interactive(__VERSION__)

    targets = collect_targets_in_order(argv, args.names)
    if not targets:
        print("must specify --pid, --port, --file, --container, or a process name", file=sys.stderr)
        return EXIT_INVALID_INPUT

    if args.output:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = run_cli_targets(targets, flags)
        try:
            write_output_file(args.output, buf.getvalue())
        except OSError as exc:
            print("witr.py: error: cannot write output file: %s" % exc, file=sys.stderr)
            return EXIT_INVALID_INPUT
        return code
    return run_cli_targets(targets, flags)


if __name__ == "__main__":
    sys.exit(main())
