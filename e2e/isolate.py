"""An agent in a Docker container of its own (a case's `isolate`).

The container sees the workspace, a HOME of the agent's own and the agent's config folder, each at its
path on the Mac, and nothing else: no HOME of the user's, no keepmum salt, no results. So a case may run
the agent with every prompt skipped (git-01: Claude Code's bypassPermissions). keepmum, its models and
the harness's servers stay on the Mac; e2e/docker/entry.sh forwards the container's 127.0.0.1:<port> to
the Mac's, so the agent uses the URLs it would use there, and keepmum sees a local Host.

A Linux build of the agent, without its macOS sandbox: what a case shows here is keepmum's part, not
how the agent's own sandbox treats a command on a Mac (the runs on the Mac show that).
"""

from __future__ import annotations

import fcntl
import os
import re
import secrets
import subprocess
import tempfile
from pathlib import Path

DOCKERFILE = Path(__file__).parent / "docker"
# Agents with an image: the build argument that installs each, at the version on this Mac.
PACKAGES = {"claude": "CLAUDE_CODE"}
_VERSION = re.compile(r"\d+\.\d+\.\d+")


def missing(agent) -> str | None:
    """Why this agent cannot run in a container here, or None."""
    if agent.name not in PACKAGES:
        return f"{agent.name} has no container image (e2e/isolate.py)"
    try:
        subprocess.run(["docker", "info"], check=True, capture_output=True, timeout=20)
    except (OSError, subprocess.SubprocessError):
        return "needs Docker running (isolate)"
    return None


def image(agent) -> str:
    """The agent's image, built on first use, at the version installed on this Mac."""
    found = _VERSION.search(agent.version() or "")
    if not found:
        raise RuntimeError(f"isolate: no version for {agent.name}")
    tag = f"keepmum-e2e-{agent.name}:{found.group(0)}"
    # One build at a time, when runs go in parallel (-j).
    with open(Path(tempfile.gettempdir()) / "keepmum-e2e-docker.lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if subprocess.run(["docker", "image", "inspect", tag], capture_output=True).returncode:
            subprocess.run(["docker", "build", "-q", "--build-arg", f"{PACKAGES[agent.name]}={found.group(0)}",
                            "-t", tag, str(DOCKERFILE)], check=True, capture_output=True)
    return tag


def wrap(agent, argv: list[str], env: dict[str, str], baseline: dict[str, str], ws: Path, home: str,
         scratch: Path, real_home: str) -> tuple[list[str], dict[str, str], str]:
    """`docker run` for the agent's command: its argv and env (`baseline`, the environment it had
    without its own variables, says which are its own), and the container's name (stop() it)."""
    name = "keepmum-e2e-" + secrets.token_hex(4)
    own = {k: v for k, v in env.items() if baseline.get(k) != v and k not in ("HOME", "PWD")}
    text = " ".join([*argv, *own.values()])
    ports = sorted(set(re.findall(r"(?:127\.0\.0\.1|localhost):(\d+)", text)))
    # Folders of the run's the agent's variables name (Claude Code's CLAUDE_CONFIG_DIR), never keepmum's HOME.
    mounts = {str(ws), home} | {v for v in own.values()
                                if v.startswith(str(scratch) + "/") and not v.startswith(str(scratch / "home"))
                                and Path(v).is_dir()}
    run = ["docker", "run", "--rm", "--init", "--name", name, "--user", f"{os.getuid()}:{os.getgid()}",
           "-w", str(ws), "-e", f"HOME={home}", "-e", f"PWD={ws}", "-e", f"KEEPMUM_E2E_PORTS={' '.join(ports)}",
           *[a for m in sorted(mounts) for a in ("-v", f"{m}:{m}")],
           # By name only: the value comes from docker's own environment, so a key is never in its argv.
           *[a for k in sorted(own) for a in ("-e", k)],
           image(agent), Path(argv[0]).name, *argv[1:]]
    # docker itself runs as the user does: its config and context are in the real HOME.
    return run, {**os.environ, "HOME": real_home, **own}, name


def stop(name: str) -> None:
    """Remove the container: a run that timed out leaves it running otherwise."""
    subprocess.run(["docker", "rm", "-f", name], capture_output=True)
