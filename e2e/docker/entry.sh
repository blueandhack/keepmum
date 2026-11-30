#!/bin/bash
# The agent reaches keepmum at 127.0.0.1:<port>, as on the Mac: each port is forwarded to the Mac's,
# so keepmum sees a local Host (it refuses any other: DNS rebinding).
for p in $KEEPMUM_E2E_PORTS; do
  socat "TCP-LISTEN:$p,bind=127.0.0.1,fork,reuseaddr" "TCP:host.docker.internal:$p" &
done
for p in $KEEPMUM_E2E_PORTS; do
  for _ in $(seq 50); do (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null && break; sleep 0.1; done
done
# --trace: every system call that failed, in the agent and every process it starts (its sandbox, its
# commands), with the error: what an agent's own message leaves out ("Failed to create parent
# directories", Codex's apply_patch).
# Not exec'd: strace would inherit the socat forwarders above as children and wait for them forever.
if [ -n "$KEEPMUM_E2E_TRACE" ]; then
  strace -f --seccomp-bpf -qq -Z -tt -s 256 -e "trace=${KEEPMUM_E2E_TRACE_CALLS:-%file,%process}" -o "$KEEPMUM_E2E_TRACE" "$@"
  exit $?
fi
exec "$@"
