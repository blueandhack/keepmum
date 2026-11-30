#!/bin/bash
# The agent reaches keepmum at 127.0.0.1:<port>, as on the Mac: each port is forwarded to the Mac's,
# so keepmum sees a local Host (it refuses any other: DNS rebinding).
for p in $KEEPMUM_E2E_PORTS; do
  socat "TCP-LISTEN:$p,bind=127.0.0.1,fork,reuseaddr" "TCP:host.docker.internal:$p" &
done
for p in $KEEPMUM_E2E_PORTS; do
  for _ in $(seq 50); do (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null && break; sleep 0.1; done
done
exec "$@"
