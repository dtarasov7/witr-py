# witr.py User Guide

## Purpose

`witr.py` answers a practical operations question: why is this process, port, file lock, or container running? It finds a target, resolves the owning process when possible, builds the process ancestry, enriches the result with runtime metadata, and prints the answer in a human or machine-readable form.

The tool is intended for incident response, system administration, container troubleshooting, and quick local audits.

## Installation

No Python packages are required.

```bash
chmod +x witr.py
./witr.py --version
./witr.py --help
```

For full access to other users' processes, run with elevated privileges:

```bash
sudo ./witr.py --port 5432
```

## Basic Workflow

1. Start with the thing you can observe: a process name, PID, port, file path, or container name.
2. Run `witr.py` with the matching target option.
3. Read the ancestry chain under `Why It Exists`.
4. Check `Source` and `Warnings` to understand whether the process is expected or suspicious.
5. Use `--verbose`, `--env`, `--json`, or the TUI detail screen when more evidence is needed.

## Targets

### Process Name

```bash
./witr.py nginx
./witr.py node
```

By default, name matching is substring-based. Use `--exact` when several processes have similar names.

```bash
./witr.py nginx --exact
```

### PID

```bash
./witr.py --pid 1234
```

PID lookup is the most direct mode and avoids ambiguity.

### Port

```bash
./witr.py --port 5432
./witr.py --port 8080 --verbose
```

The tool reads kernel socket tables and maps socket inodes back to process file descriptors. If a socket is visible but the process owner is not readable, retry with `sudo`.

### File

```bash
./witr.py --file /var/lib/dpkg/lock
```

File lookup scans open file descriptors and falls back to `lsof` when available. Permissions strongly affect this mode.

### Container

```bash
./witr.py --container redis
./witr.py --container nginx --exact
./witr.py --container web1 --verbose
./witr.py --container web --runtime incus --incus-remote prod --incus-project default
```

Container lookup uses available runtime CLIs. Use `--runtime incus|lxd|lxc|docker|podman|cri` to restrict the lookup to one runtime family. If the host-visible process is found, `witr.py` opens the normal process detail. If not, it prints container metadata and a runtime chain.

For LXC/Incus, `witr.py` can read instance lists and metadata from `incus list <remote>: --project <name>`, `incus info`, `incus config show`, `incus snapshot list`, `lxc list`, `lxc info`, `lxc config show`, and `lxc snapshot list`. Legacy LXC host PID lookup is supported through `lxc-info`. When CLIs do not expose a PID, `witr.py` falls back to scanning `/proc/<pid>/cgroup` for LXC/Incus payload paths. LXC/Incus output includes profiles, snapshots, storage pool, image fingerprint, published proxy devices, and namespace-local listeners when a host PID/netns is visible.

## Output Modes

### Standard Output

```bash
./witr.py postgres
```

Standard output includes target information, process identity, command line, start time, ancestry, source, warnings, and selected runtime context.

### Short Output

```bash
./witr.py sshd --short
```

Short output is a compact ancestry line and is useful in shell scripts.

### Tree Output

```bash
./witr.py postgres --tree
```

Tree output focuses on ancestry and child processes.

### Warnings Only

```bash
./witr.py docker --warnings
```

Warnings-only mode shows suspicious conditions such as root execution, risky working directories, suspicious parents, dangerous capabilities, or missing container health checks.

### Environment Only

```bash
./witr.py --pid 1234 --env
```

Environment output displays the target process environment. Access is limited by Linux process permissions.

### JSON

```bash
./witr.py chrome --json
./witr.py --port 8080 --env --json
./witr.py --pid 1234 --risk --json
```

JSON output is intended for automation and post-processing. Multiple targets produce a JSON array.

### Graph Output

```bash
./witr.py --pid 1234 --dot
./witr.py nginx --plantuml
./witr.py --port 8080 --mermaid
./witr.py --pid 1234 --pid 5678 --dot
./witr.py --pid 1234 --dot --graph-depth 1 --graph-no-cgroups --graph-no-namespaces
./witr.py --pid 1234 --dot --graph-preset security
```

Graph output describes the process ancestry plus runtime evidence that is visible for the selected target: source unit/runtime, container label, cgroup placement, namespace isolation, and direct children. DOT is suitable for Graphviz, PlantUML for architecture diagrams, and Mermaid for Markdown viewers that support flowcharts. Multiple targets are merged into one aggregate graph.

Graph tuning flags:

- `--graph-preset compact` shows the target and source with minimal ancestry/runtime noise.
- `--graph-preset runtime` shows a short runtime-oriented graph with parent, cgroup, and namespace context.
- `--graph-preset security` shows runtime context plus a risk/security node.
- `--graph-depth N` limits ancestry depth; `0` means only the target process, `1` includes the parent, and so on.
- `--graph-no-children` hides direct child process nodes.
- `--graph-no-cgroups` hides cgroup nodes.
- `--graph-no-namespaces` hides namespace nodes.

### Output File

```bash
./witr.py --pid 1234 --json --output process.json
./witr.py --pid 1234 --plantuml --output process.puml
./witr.py --pid 1234 --pid 5678 --dot --output ancestry.dot
```

`--output <file>` writes non-interactive stdout output to a UTF-8 file. It is intentionally rejected for interactive TUI mode.

### Risk

```bash
./witr.py --pid 1234 --risk
```

Risk mode prints a compact `low`, `medium`, or `high` assessment with a 0-100 score and reasons. The score uses security context, capabilities, `NoNewPrivs`, seccomp, executable/cwd writability, namespace isolation, cgroup OOM/pressure signals, and existing warnings.

Use `--explain-risk` for a policy-aware breakdown:

```bash
./witr.py --pid 1234 --explain-risk
./witr.py --pid 1234 --explain-risk --policy witr-policy.example.json
```

The policy file is JSON. `thresholds` can tune risk levels and runtime warning cutoffs, including memory/PID usage ratios, PSI avg10 values, restart windows, and high I/O usage sizes such as `10GB`. `allowlist` can match known services, processes, containers, or warning text with shell-style wildcards. When an allowlist target matches, configured categories such as `identity`, `baseline`, `filesystem`, or `cgroup-limit` are shown as suppressed in the detailed risk breakdown instead of silently disappearing.

`denylist` adds hard policy findings for forbidden services, processes, containers, or warnings. `requirements` can apply mandatory controls to matched targets, for example `seccomp`, `no_new_privs`, `non_root`, `memory_limit`, `io_limit`, `pid_limit`, `apparmor`, or `lsm`. Policy denylist and requirement findings are never suppressed by allowlist.

### Verbose

```bash
./witr.py mysql --verbose
```

Verbose output adds resource context, timeline, deeper systemd unit metadata, security context, namespace isolation, cgroup path, limits, PSI/OOM counters, cgroup I/O limits/usage, process I/O counters, file descriptor summaries, socket details, and additional container metadata when available.

The `Timeline` section shows process and parent start times, systemd activation and exec timestamps when available, container created/started times for container targets, and warnings for recent or frequent restarts.

The `Systemd` section shows unit state, type, unit file, `ExecStart`, restart policy/count, unit identity, working directory, control group, trigger hints, and a short `systemctl status` summary when available. The `Namespaces` section compares namespace inode values with the PID 1 visible to `witr.py`. The `Cgroups` section shows cgroup version, path, controllers, runtime hints, Kubernetes pod UID/QoS/container ID, systemd unit/slice/scope, CPU quota, memory usage/limit, PID usage/limit, I/O limits from `io.max`, I/O usage from `io.stat`/`blkio.*`, decoded block-device names from `/sys/dev/block`, `memory.events`, and `memory.pressure`, `cpu.pressure`, and `io.pressure` when available.

I/O warnings are emitted for explicit cgroup throttling, elevated I/O pressure, container cgroups without explicit I/O throttles, and high cumulative I/O usage without a throttle limit.

## Multiple Targets

Repeat flags or mix target types:

```bash
./witr.py nginx node
./witr.py --pid 1234 --pid 5678
./witr.py --port 8080 --port 3000
./witr.py nginx --pid 1234 --port 8080
```

Non-JSON multi-target output is separated by dividers. JSON multi-target output is emitted as an array.

## TUI Guide

Launch the TUI:

```bash
./witr.py
./witr.py --interactive
```

### Processes Tab

The process list shows PID, user, name, CPU usage, memory, start time, and command line. The side panel displays the ancestry tree and command for the selected process.

Useful keys:

- `p`, `n`, `u`, `c`, `m`, `t` sort by PID, name, user, CPU, memory, or start time.
- `Enter` opens process detail.
- `/` filters by PID, user, name, or command.

### Ports Tab

The port list shows port, protocol, address, network namespace, and state. The side panel shows the process attached to the selected socket. Port discovery is namespace-aware: `witr.py` scans host sockets and per-process `/proc/<pid>/net` socket tables, so container-local listeners can be visible when permissions allow.

Useful keys:

- `p`, `t`, `h`, `n`, `s` sort by port, protocol, host/address, network namespace, or state.
- `a` toggles `LISTEN` and `ALL` socket modes.
- `Enter` opens the owning process detail when available.

### Runtime Detail Tab

In any process detail view, press `2` or `Tab` to open the Runtime tab. It groups systemd metadata, namespace isolation, cgroup placement, security flags, file/thread limits, and cgroup pressure/OOM/I/O data in one place. Press `1` or `Tab` again to return to the normal process detail.

### Containers Tab

The container list shows ID, name, runtime, image, status, ports, and command.

Useful keys:

- `i`, `n`, `r`, `g`, `s` sort by ID, name, runtime, image, or status.
- `Enter` opens the host-visible workload process when one can be resolved; otherwise it opens a container-only detail view with runtime, ports, and config tabs.
- `/` filters container metadata.

### Locks Tab

The locks list shows PID, process, lock type, mode, and path.

Useful keys:

- `p`, `n`, `t`, `m` sort by PID, process, type, or mode.
- `a` toggles locked files and all open files.
- `Enter` opens process detail for the lock owner.

### Cgroups Tab

The cgroups list shows PID, user, process, detected runtime, systemd unit/slice/scope, memory and PID limits/usage, pressure summary, I/O summary, Kubernetes QoS class, and the primary cgroup path.

Useful keys:

- `p`, `n`, `r`, `u`, `s`, `m`, `o`, `q` sort by PID, process, runtime, unit, slice, memory, I/O, or QoS class.
- `/` filters by PID, process, runtime, unit, slice, scope, path, pod UID, or QoS class.
- `Enter` opens process detail for the selected PID.

### Namespaces Tab

The namespaces list shows PID, user, process, isolated namespace count/list, PID namespace mapping, and net/mount/user namespace states with inode values.

Useful keys:

- `p`, `n`, `i`, `c`, `e` sort by PID, process, isolated list, isolated count, or network namespace.
- `/` filters by PID, process, isolated namespace, PID map, or namespace inode.
- `Enter` opens process detail for the selected PID.

### Detail Screen

The detail screen has separate tabs for `Process`, `Runtime`, `Env`, and `FDs`. Runtime groups risk, systemd metadata, security context, namespaces, cgroups, limits, and pressure/OOM/I/O data. FDs groups file descriptors, sockets, open files, locks, and watched directories.

Useful keys:

- `1`-`6` or `Tab` switch main tabs in the list view.
- `1`-`4` or `Tab` switch detail tabs.
- `Up/Down` or `j/k` scroll.
- `PageUp/PageDown` scroll by page.
- `r` refreshes detail data.
- `?` opens or closes the help overlay.
- `Esc` or `q` returns to the list view.

## Understanding the Result

### Target

The original target requested by the user.

### Process

The resolved process that owns the target.

### Why It Exists

The ancestry chain from an init or parent process to the target. This is the main explanation.

### Source

Best-effort classification of the launch source, such as systemd, container runtime, cron, SSH, shell, supervisor, or unknown. For systemd units, verbose and Runtime views include deeper unit metadata from `systemctl show` and a compact status summary.

### Warnings

Warnings are heuristic signals. They do not always mean compromise, but they deserve review.

## Troubleshooting

### No Process Found

Check spelling, use `--exact`, or query by PID or port. For files and ports, retry with `sudo`.

### Multiple Processes Found

Use `--pid` with the exact PID from the multi-match list.

### Empty Environment

Linux restricts `/proc/<pid>/environ`. Run as root or as the process owner.

### Container Has No Detail

The runtime may not expose a host PID, or the container may run in another namespace or VM. Use `--container <name> --verbose` to inspect metadata. For LXC/Incus, make sure the user can run `incus info <remote>:<name> --project <project>` or `lxc-info -n <name>`.

### TUI Shows Broken Borders

Use a UTF-8 locale and a terminal with box-drawing character support.

### Namespace or Cgroup Data Looks Unexpected

Remember that `witr.py` reports the view visible from its own execution context. If it is launched inside a container, SSH sandbox, or restricted namespace, host namespace comparison and cgroup paths are relative to that environment.

## Security Notes

`witr.py` is a read-oriented diagnostic tool. It reads process metadata, socket tables, file descriptors, environment variables, and optional runtime CLI output. It does not kill, pause, or modify processes.

## Diagrams

Architecture diagrams are available in `diagramms/` as PlantUML files. English diagrams use plain names, and Russian copies use the `-ru` suffix.
