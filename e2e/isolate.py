"""An agent in a Docker container of its own: every run with `--isolate`, or a case's `isolate`.

The container sees the run's own folders (the workspace, a HOME of the agent's own, its config and
output folders), each at its path on the Mac (the workspace a copy, in the container's memory), and
nothing else: no HOME of the user's, no keepmum
salt or config, no results. So a case may run the agent with every prompt skipped (git-01: Claude
Code's bypassPermissions). keepmum, its models and the harness's servers stay on the Mac;
e2e/docker/entry.sh forwards the container's 127.0.0.1:<port> to the Mac's, so the agent uses the URLs
it would use there, and keepmum sees a local Host.

A Linux build of the agent, its commands Linux's (GNU od, base64, sed): what a run shows here is
keepmum's part, not what the same command prints on a Mac (the runs on the Mac show that). The
agents' own sandboxes are Linux's too (bubblewrap): Docker's default seccomp profile and masked /proc
paths refuse them the namespaces and the /proc they need, so containers run without both, isolated by
Docker's namespaces still.

API keys only: an agent's login stays on the Mac (the Keychain, its login files).
"""

from __future__ import annotations

import fcntl
import hashlib
import os
import re
import secrets
import subprocess
import tempfile
import time
from pathlib import Path

DOCKERFILE = Path(__file__).parent / "docker"
# Agents with an image: the package that installs each (docker/install.sh), at the version on this Mac.
# The Antigravity CLI's is Google's Linux build (install.sh), live on a Gemini API key only.
PACKAGES = {"claude": "@anthropic-ai/claude-code", "codex": "@openai/codex", "opencode": "opencode",
            "pi": "@earendil-works/pi-coding-agent", "agy": "agy"}
_VERSION = re.compile(r"\d+\.\d+\.\d+")
_PORT = re.compile(r"(?:127\.0\.0\.1|localhost):(\d+)")


def missing(agent) -> str | None:
    """Why this agent cannot run in a container here, or None."""
    if agent.name not in PACKAGES:
        return f"{agent.name} has no container image (e2e/isolate.py)"
    try:
        subprocess.run(["docker", "info"], check=True, capture_output=True, timeout=20)
    except (OSError, subprocess.SubprocessError):
        return "needs Docker running (isolate)"
    return None


def _node() -> str:
    """The Mac's Node major version, the image's too (docker/Dockerfile's NODE)."""
    try:
        out = subprocess.run(["node", "--version"], capture_output=True, text=True, timeout=20).stdout
    except (OSError, subprocess.SubprocessError):
        out = ""
    found = re.match(r"v(\d+)\.", out.strip())
    return found.group(1) if found else "22"


def _recipe() -> str:
    """The image's recipe, in its tag: a changed Dockerfile or entry script, or the Mac's Node
    major, builds a new image."""
    h = hashlib.sha256(f"node {_node()}\0".encode())
    for f in sorted(DOCKERFILE.iterdir()):
        h.update(f.name.encode() + b"\0" + f.read_bytes())
    return h.hexdigest()[:8]


def image(agent) -> str:
    """The agent's image, built on first use, at the version installed on this Mac."""
    found = _VERSION.search(agent.version() or "")
    if not found:
        raise RuntimeError(f"isolate: no version for {agent.name}")
    tag = f"keepmum-e2e-{agent.name}:{found.group(0)}-{_recipe()}"
    # One build at a time, when runs go in parallel (-j).
    with open(Path(tempfile.gettempdir()) / "keepmum-e2e-docker.lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if subprocess.run(["docker", "image", "inspect", tag], capture_output=True).returncode:
            done = subprocess.run(["docker", "build", "-q", "--build-arg", f"PACKAGE={PACKAGES[agent.name]}@{found.group(0)}",
                                   "--build-arg", f"NODE={_node()}", "-t", tag, str(DOCKERFILE)], capture_output=True, text=True)
            if done.returncode:
                raise RuntimeError(f"isolate: building {tag} failed:\n{done.stderr[-2000:]}")
            # The agent's older images (another version or recipe) go: each is half a gigabyte.
            repo = tag.split(":")[0]
            old = subprocess.run(["docker", "images", repo, "--format", "{{.Repository}}:{{.Tag}}"],
                                 capture_output=True, text=True).stdout.split()
            if stale := [t for t in old if t != tag]:
                subprocess.run(["docker", "rmi", *stale], capture_output=True)
    return tag


def wrap(agent, argv: list[str], env: dict[str, str], baseline: dict[str, str], ws: Path, home: str,
         scratch: Path, real_home: str, ports: list[int] = (), read_only: list[str] = (), trace: str | None = None,
         trace_calls: str = "%file,%process") -> tuple[list[str], dict[str, str], str]:
    """`docker run` for the agent's command: its argv and env (`baseline`, the environment it had
    without its own variables, says which are its own), and the container's name (stop() it).
    `ports`: the Mac's ports the agent reaches (keepmum's), besides any its argv and variables name;
    `read_only`: folders of the harness's it reads (the stub MCP server's); `trace`: a file in a mounted
    folder for the system calls that failed (entry.sh, `--trace`), and the agents' debug logs on;
    `trace_calls`: which calls (strace's -e trace=): fewer stop the agent less often."""
    name = "keepmum-e2e-" + secrets.token_hex(4)
    own = {k: v for k, v in env.items() if baseline.get(k) != v and k not in ("HOME", "PWD")}
    text = " ".join([*argv, *own.values()])
    ports = sorted({str(p) for p in ports} | set(_PORT.findall(text)), key=int)
    # The run's folders (workspaces, the agent's HOME, config and output), never keepmum's HOME
    # (scratch/home: the salt that makes placeholders, the audit log).
    mounts = {str(p) for p in scratch.iterdir() if p.is_dir() and p.name != "home"} | {home}
    if ":" in str(ws):
        raise RuntimeError(f"isolate: a workspace path with a colon cannot be mounted: {ws}")
    run = ["docker", "run", "--rm", "--init", "--name", name, "--user", f"{os.getuid()}:{os.getgid()}",
           # The agent's own sandbox (bubblewrap) needs namespaces, which Docker's seccomp profile refuses, and
           # Claude Code's mounts a /proc of its own, which Docker's masked /proc paths refuse.
           "--security-opt", "seccomp=unconfined", "--security-opt", "systempaths=unconfined",
           "-w", str(ws), "-e", f"HOME={home}", "-e", f"PWD={ws}", "-e", f"KEEPMUM_E2E_PORTS={' '.join(ports)}",
           *[a for m in sorted(mounts) for a in ("-v", f"{m}:{m}")],
           # The workspace on the VM's own memory, not the Mac's folder Docker shares (virtiofs): entry.sh
           # copies it in from /keepmum-ws and back when the agent ends (stop() too, after a timeout).
           # On the shared folder, Codex's sandbox sometimes fails to mount over a folder it had just
           # removed and made again (Nov 30, --watch), and so does the file write it was for.
           "-v", f"{ws}:/keepmum-ws", "--tmpfs", f"{ws}:rw,exec,uid={os.getuid()},gid={os.getgid()},mode=0755,size=4g",
           "-e", f"KEEPMUM_E2E_WS={ws}",
           *[a for m in sorted(set(read_only)) for a in ("-v", f"{m}:{m}:ro")],
           # strace follows the agent into its own sandbox; RUST_LOG is Codex's debug log, on its stderr.
           *(["--cap-add", "SYS_PTRACE", "-e", f"KEEPMUM_E2E_TRACE={trace}", "-e", f"KEEPMUM_E2E_TRACE_CALLS={trace_calls}",
              "-e", "RUST_LOG=debug"] if trace else []),
           # By name only: the value comes from docker's own environment, so a key is never in its argv.
           *[a for k in sorted(own) for a in ("-e", k)],
           image(agent), Path(argv[0]).name, *argv[1:]]
    # docker itself runs as the user does: its config and context are in the real HOME.
    return run, {**os.environ, "HOME": real_home, **own}, name


WATCH = Path(__file__).parent / "docker-trace"
_NOISE = re.compile(r"^\S+ \d+ (?:dockerd|containerd\S*|runc\S*) ")


def watch_start() -> str:
    """`--watch`: a privileged container that logs, with bpftrace, the file system calls of every
    container on Docker's VM (docker-trace/failed.bt): every mkdir and rmdir, and the creating,
    renaming, removing and mount calls that failed, each with its process and mount namespace. It
    never stops a process, unlike strace (`--trace`), so a race strace hides still happens: Codex's
    sandbox mounting over a folder Codex had just removed and made again, on the Mac's files that
    Docker shares (base-01, Nov 30). Returns the container's name, for watch_stop()."""
    h = hashlib.sha256()
    for f in sorted(WATCH.iterdir()):
        h.update(f.name.encode() + b"\0" + f.read_bytes())
    tag = f"keepmum-e2e-bpftrace:{h.hexdigest()[:8]}"
    if subprocess.run(["docker", "image", "inspect", tag], capture_output=True).returncode:
        done = subprocess.run(["docker", "build", "-q", "-t", tag, str(WATCH)], capture_output=True, text=True)
        if done.returncode:
            raise RuntimeError(f"watch: building {tag} failed:\n{done.stderr[-2000:]}")
    name = "keepmum-e2e-watch-" + secrets.token_hex(4)
    subprocess.run(["docker", "run", "-d", "--name", name, "--privileged", "--pid=host", "-v", f"{WATCH}:/t:ro", tag,
                    "sh", "-c", "mount -t tracefs nodev /sys/kernel/tracing 2>/dev/null; exec bpftrace /t/failed.bt"],
                   check=True, capture_output=True)
    for _ in range(60):  # bpftrace says so once its probes are on
        logs = subprocess.run(["docker", "logs", name], capture_output=True, text=True)
        if "Attaching" in logs.stdout + logs.stderr:
            return name
        if "ERROR" in logs.stderr:
            stop(name)
            raise RuntimeError(f"watch: bpftrace did not start:\n{logs.stderr[-2000:]}")
        time.sleep(0.5)
    stop(name)
    raise RuntimeError("watch: bpftrace did not start in 30 s")


def watch_stop(name: str, dest: Path, scrub=lambda text: text) -> None:
    """Stop the watcher and write what it logged to dest, without Docker's own calls; `scrub`: the
    run's values out of the paths (Case.shown)."""
    logs = subprocess.run(["docker", "logs", name], capture_output=True, text=True).stdout
    stop(name)
    dest.write_text(scrub("".join(line for line in logs.splitlines(keepends=True)
                                  if line[:1].isdigit() and not _NOISE.match(line))))


def stop(name: str) -> None:
    """Remove the container: a run that timed out leaves it running otherwise. Its workspace is
    copied back to the Mac first (entry.sh --back), so what the agent did by then is checked; a
    container that ended has done so already, and is gone (--rm)."""
    subprocess.run(["docker", "exec", name, "/usr/local/bin/keepmum-e2e-entry", "--back"], capture_output=True, timeout=120)
    subprocess.run(["docker", "rm", "-f", name], capture_output=True)
