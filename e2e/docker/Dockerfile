# An agent in a container of its own (a case's `isolate`): it sees only the folders the run mounts,
# so it may run with every prompt skipped. keepmum and its models stay on the Mac.
FROM node:22-bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends bash ca-certificates git ripgrep socat \
 && rm -rf /var/lib/apt/lists/*
ARG CLAUDE_CODE
RUN npm install -g --no-fund --no-audit @anthropic-ai/claude-code@${CLAUDE_CODE}
COPY entry.sh /usr/local/bin/keepmum-e2e-entry
ENTRYPOINT ["/usr/local/bin/keepmum-e2e-entry"]
