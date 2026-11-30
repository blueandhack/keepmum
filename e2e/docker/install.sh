#!/bin/sh
# Installs the agent the image is for: PACKAGE is its npm package at a version, or for opencode,
# whose 2.x releases are not on npm, opencode@<version> from its GitHub release (checksum checked).
set -eu
case "$PACKAGE" in
  opencode@*)
    v="${PACKAGE#opencode@}"
    arch="$(dpkg --print-architecture | sed 's/amd64/x64/')"
    f="opencode-linux-$arch.tar.gz"
    base="https://github.com/anomalyco/opencode/releases/download/v$v"
    cd /tmp
    curl -fsSL -o "$f" "$base/$f"
    curl -fsSL "$base/SHA256SUMS" | grep " $f\$" | sha256sum -c -
    tar -xzf "$f" -C /usr/local/bin opencode
    rm "$f"
    ;;
  *) npm install -g --no-fund --no-audit "$PACKAGE" ;;
esac
