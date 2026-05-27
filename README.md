# witr.py

`witr.py` explains why a process, port, file lock, or container is running by tracing the owning process and its ancestry. It is a Python 3.8 port of the Go implementation in `witr-go`, with a matching CLI surface and a terminal UI.

The implementation uses only the Python standard library. On Linux it reads `/proc` directly and uses existing runtime CLIs only when they are available, such as `docker`, `podman`, `nerdctl`, `crictl`, `systemctl`, or `lsof`.

## Features

- Inspect processes by name, PID, listening port, open file, or container name.
- Show process ancestry and explain the likely source that started the process.
- Detect common sources such as systemd, containers, cron, shells, SSH sessions, and supervisors, including deeper systemd unit metadata when `systemctl` is available.
- Show warnings for risky or suspicious runtime context.
- Produce compact `--risk` and detailed `--explain-risk` assessments from security, namespace, and cgroup signals, with optional JSON policy thresholds, allowlists, denylists, and required controls.
- Display environment variables, process resources, namespaces, cgroups, cgroup PSI/OOM counters, cgroup I/O limits/usage with block-device names, file descriptors, socket state, and open files.
- Search ports across host and process-local network namespaces by reading `/proc/<pid>/net`.
- Extract Kubernetes pod UID, QoS class, and container ID from kubepods cgroup paths.
- Show a timeline with process/parent start times, systemd activation time, container created/started time, and restart warnings.
- Output human-readable text, single-line ancestry, tree view, warnings-only view, or JSON.
- Provide an interactive curses TUI with process, port, container, lock, cgroup, and namespace views.

## Requirements

- Python 3.8 or newer.
- Linux for full functionality.
- Read access to `/proc`.
- Optional tools for richer data: `docker`, `podman`, `nerdctl`, `crictl`, `incus`, `lxc`, `lxc-info`, `systemctl`, `lsof`.
- Incus/LXD projects and remotes are supported with `--incus-project` and `--incus-remote`; container lookup can be limited with `--runtime`.
- `sudo` may be required to see processes, file descriptors, environment variables, or sockets owned by other users.

## Quick Start

```bash
chmod +x witr.py
./witr.py -h
./witr.py nginx
./witr.py --pid 1234
./witr.py --port 5432
./witr.py --container redis
```

Running without arguments starts the interactive TUI when stdin/stdout are terminals:

```bash
./witr.py
```

## CLI Examples

```bash
# Inspect a running process by name
./witr.py nginx

# Look up a process by PID
./witr.py --pid 1234

# Find the process listening on a specific port
./witr.py --port 5432

# Find the process holding a file open
./witr.py --file /var/lib/dpkg/lock

# Inspect a container by name
./witr.py --container redis

# Use exact name matching
./witr.py bun --exact

# Show the full ancestry tree
./witr.py postgres --tree

# Show only warnings
./witr.py docker --warnings

# Show a compact risk assessment
./witr.py --pid 1234 --risk

# Explain risk using a policy file
./witr.py --pid 1234 --explain-risk --policy witr-policy.example.json

# Show only environment variables
./witr.py node --env

# Produce JSON
./witr.py chrome --json

# Produce graph output
./witr.py --pid 1234 --dot
./witr.py nginx --plantuml
./witr.py --port 8080 --mermaid
./witr.py --pid 1234 --dot --graph-depth 1 --graph-no-namespaces
./witr.py --pid 1234 --dot --graph-preset security

# Write any non-interactive output to a file
./witr.py --pid 1234 --plantuml --output process.puml

# Combine repeatable and mixed targets
./witr.py nginx --pid 1234 --port 8080
./witr.py --port 8080 --port 3000
```

## TUI

The TUI is launched with `./witr.py` or `./witr.py --interactive`.

Main tabs:

- `1. Processes` - running processes with ancestry details.
- `2. Ports` - open network sockets and attached processes.
- `3. Containers` - containers detected through available runtime CLIs.
- `4. Locks` - file locks and, optionally, open files.
- `5. Cgroups` - per-process cgroup placement, runtime hints, limits, I/O, and pressure/OOM summaries.
- `6. Namespaces` - namespace isolation, namespace inode values, and PID namespace mapping.

Common keys:

- `1`-`6` switch main tabs.
- `Up/Down` or `j/k` move the cursor.
- `Enter` opens process detail when a host-visible process is available.
- In process detail, `1`-`4` or `Tab` switch between Process, Runtime, Env, and FDs detail tabs.
- `/` searches the current view.
- `?` opens the help overlay.
- `a` toggles all/listen ports or locks/open files on supported tabs.
- `r` refreshes data.
- `Esc` or `q` exits the list view or returns from detail view.

## Exit Codes

- `0` - success.
- `1` - warnings found or internal error.
- `2` - target not found.
- `3` - permission problem.
- `4` - invalid input.

## Project Files

- `witr.py` - the complete Python implementation.
- `README.md` - English overview.
- `README-ru.md` - Russian overview.
- `UserGuide.md` - English user guide.
- `UserGuide-ru.md` - Russian user guide.
- `diagramms/` - PlantUML architecture diagrams.
- `witr-policy.example.json` - example risk policy with thresholds and allowlists.
- `witr-go/` - original Go implementation used as the functional reference.

## Limitations

- Full data collection depends on Linux `/proc` visibility and process permissions.
- Container process details may be unavailable when the runtime runs in a different namespace or VM.
- LXC/Incus support uses `incus list <remote>: --project <name>`, `incus info`, `incus config show`, `incus snapshot list`, `lxc list`, `lxc info`, `lxc config show`, `lxc snapshot list`, `lxc-info`, and a best-effort `/proc` cgroup scan for host PID mapping. It shows profiles, snapshots, storage pools, image fingerprints, and namespace-local listeners when visible.
- Namespace isolation is compared with the tool's visible PID 1, which may itself be inside a container or sandbox.
- Cgroup limits, `io.max`, `io.stat`, `memory.events`, and PSI files are read directly from `/sys/fs/cgroup`; unavailable controllers are omitted. Block devices are resolved through `/sys/dev/block` when visible.
- Some environment variables and file descriptors are readable only as root or the target process owner.
- The TUI requires a terminal with curses support and a UTF-8 locale for box-drawing characters.

## Author

**Tarasov Dmitry**
- Email: dtarasov7@gmail.com

## Attribution
Parts of this code were generated with assistance
