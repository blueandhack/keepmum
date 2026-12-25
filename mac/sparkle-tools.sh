#!/usr/bin/env bash
# sparkle-tools.sh: Sparkle's command-line tools (generate_keys, sign_update), pinned like the
# framework in Package.swift, downloaded once into mac/.sparkle and checked against their SHA-256.
# Prints the folder holding them.
set -euo pipefail
cd "$(dirname "$0")"
VERSION=2.11.1
SHA256=d1ab0b72bb04127d1bc3c530a65521a69399149c772d18937e4b5a18a73ade98  # GitHub's digest of the release asset
DIR=.sparkle/$VERSION
if [ ! -x "$DIR/bin/sign_update" ]; then
  mkdir -p "$DIR"
  curl -fsSL -o "$DIR.tar.xz" "https://github.com/sparkle-project/Sparkle/releases/download/$VERSION/Sparkle-$VERSION.tar.xz"
  echo "$SHA256  $DIR.tar.xz" | shasum -a 256 -c --quiet - || { rm -f "$DIR.tar.xz"; echo "Sparkle $VERSION does not match its SHA-256" >&2; exit 1; }
  tar -xf "$DIR.tar.xz" -C "$DIR" bin LICENSE
  rm "$DIR.tar.xz"
fi
echo "$PWD/$DIR/bin"
