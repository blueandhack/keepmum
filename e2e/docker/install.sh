#!/bin/sh
# Installs the agent the image is for: PACKAGE is its npm package at a version, or for opencode,
# whose 2.x releases are not on npm, opencode@<version> from its GitHub release (checksum checked), and
# for the Antigravity CLI, on no package registry, agy@<version> from Google's update manifest (the one
# agy updates itself from; SHA-512 checked). The manifest names only the newest build: an older version
# asked for fails, and the Mac's agy, updated, asks for the newer.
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
  agy@*)
    v="${PACKAGE#agy@}"
    arch="$(dpkg --print-architecture)"
    manifest="$(curl -fsSL "https://antigravity-cli-auto-updater-974169037036.us-central1.run.app/manifests/linux_$arch.json")"
    field() { printf '%s' "$manifest" | python3 -c "import json, sys; print(json.load(sys.stdin)['$1'])"; }
    if [ "$(field version)" != "$v" ]; then
      echo "agy $v asked for; Google's manifest has $(field version) only: update the Mac's agy" >&2
      exit 1
    fi
    cd /tmp
    curl -fsSL -o agy.tar.gz "$(field url)"
    echo "$(field sha512)  agy.tar.gz" | sha512sum -c -
    mkdir agy && tar -xzf agy.tar.gz -C agy
    install -m 0755 agy/antigravity /usr/local/bin/agy
    rm -rf agy agy.tar.gz
    agy --version | grep -qx "$v"
    ;;
  *) npm install -g --no-fund --no-audit "$PACKAGE" ;;
esac
