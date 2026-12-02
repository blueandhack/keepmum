#!/bin/bash
# The workspace: a copy in the container's memory (KEEPMUM_E2E_WS, a tmpfs; e2e/isolate.py) of the
# Mac's folder at /keepmum-ws, copied back when the agent ends. Every file goes back (-I): a file the
# agent changed within the second keeps its size and second, which rsync's own check misses.
back() { rsync -rlptI --delete "$KEEPMUM_E2E_WS"/ /keepmum-ws/; }
# `docker exec <name> keepmum-e2e-entry --back`: a run that timed out, before its container goes.
if [ "$1" = --back ]; then
  back
  exit $?
fi
# The Mac's uid, a user (Dockerfile): ssh and ssh-keygen look themselves up. A name of no one's.
if ! getent passwd "$(id -u)" >/dev/null; then
  echo "agent:x:$(id -u):$(id -g):agent:${HOME:-/tmp}:/bin/bash" >> /etc/passwd
fi
# The agent reaches keepmum at 127.0.0.1:<port>, as on the Mac: each port is forwarded to the Mac's,
# so keepmum sees a local Host (it refuses any other: DNS rebinding).
for p in $KEEPMUM_E2E_PORTS; do
  socat "TCP-LISTEN:$p,bind=127.0.0.1,fork,reuseaddr" "TCP:host.docker.internal:$p" &
done
for p in $KEEPMUM_E2E_PORTS; do
  for _ in $(seq 50); do (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null && break; sleep 0.1; done
done
if [ -n "$KEEPMUM_E2E_WS" ]; then
  rsync -rlpt /keepmum-ws/ "$KEEPMUM_E2E_WS"/ || exit 125
fi
# Not exec'd: the workspace goes back after. (strace, exec'd, would also inherit the socat forwarders
# above as children and wait for them forever.)
if [ -n "$KEEPMUM_E2E_TRACE" ]; then
  # --trace: every system call that failed, in the agent and every process it starts (its sandbox, its
  # commands), with the error: what an agent's own message leaves out ("Failed to create parent
  # directories", Codex's apply_patch).
  strace -f --seccomp-bpf -qq -Z -tt -s 256 -e "trace=${KEEPMUM_E2E_TRACE_CALLS:-%file,%process}" -o "$KEEPMUM_E2E_TRACE" "$@"
else
  "$@"
fi
code=$?
if [ -n "$KEEPMUM_E2E_WS" ]; then
  back || echo "keepmum-e2e: the workspace did not copy back" >&2
fi
exit $code
