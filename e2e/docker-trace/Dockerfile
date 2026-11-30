# `--watch` (e2e/isolate.py): a privileged container that watches every container on Docker's VM
# with bpftrace, for the system calls that failed. Unlike strace it never stops the agent, so a race
# that strace's stops hide still happens under it (Codex's apply_patch, Nov 30).
FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends bpftrace && rm -rf /var/lib/apt/lists/*
