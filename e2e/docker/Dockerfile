# An agent in a container of its own (`--isolate`, a case's `isolate`): it sees only the folders the run
# mounts, so it may run with every prompt skipped. keepmum and its models stay on the Mac.
# PACKAGE: the agent at the version on the Mac (e2e/isolate.py; install.sh). NODE: the Mac's Node major:
# a model runs what the case asks (`node --test web/`), and Node 22 takes no folder there (fe-01, Nov 30).
ARG NODE=22
FROM node:${NODE}-bookworm-slim
# What models reach for in a command: Python (and the e2e stub MCP server), jq, hex dumps (xxd,
# hexdump), pdftotext, unzip, ssh-keygen; bubblewrap for the agents' own Linux sandboxes; rsync for the
# workspace's copy (entry.sh); strace for --trace.
RUN apt-get update \
 && apt-get install -y --no-install-recommends bash ca-certificates curl git ripgrep socat python3 jq xxd \
      bsdextrautils poppler-utils unzip file procps less bubblewrap openssh-client strace rsync \
 && rm -rf /var/lib/apt/lists/*
# The agent runs as the Mac's uid (isolate.py's --user), which the image has no user for: OpenSSH then
# refuses to start ("No user exists for uid 501"), and every agent computed a key's fingerprint by hand
# (srv-01, Dec 1). entry.sh adds the uid; the container is the run's alone.
RUN chmod a+w /etc/passwd
COPY install.sh /usr/local/bin/keepmum-e2e-install
ARG PACKAGE
RUN keepmum-e2e-install
COPY entry.sh /usr/local/bin/keepmum-e2e-entry
ENTRYPOINT ["/usr/local/bin/keepmum-e2e-entry"]
