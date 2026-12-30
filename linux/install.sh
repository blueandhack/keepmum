#!/bin/sh
# install.sh: keepmum on Linux, for you alone (no root): the program, its model, a service that keeps it
# running, and protection for the coding agents you have. Run it again to upgrade:
# that replaces the program and restarts it, and leaves the model, the service and protection as you set them.
#
#   curl -fsSL https://raw.githubusercontent.com/blueandhack/keepmum/main/linux/install.sh | sh
#   ... | sh -s -- --rules-only     without the 1.6 GB model: the rules alone
#
#   --rules-only    no model        --no-service   do not set up the systemd service
#   --no-protect    leave the agents' settings alone
#   --version V     that release    --archive F    a downloaded keepmum-*-linux-*.tar.gz (F.sha256 beside it)
#   --uninstall     undo it; the models, settings and logs stay, and it says where
#
# It writes ~/.local/share/keepmum/app, ~/.local/bin/keepmum, ~/.local/bin/keepmum-claude-wrapper and
# ~/.config/systemd/user/keepmum.service, and `keepmum protect on` edits the agents' settings, with a backup.
set -eu

REPO=blueandhack/keepmum
DATA=${XDG_DATA_HOME:-$HOME/.local/share}/keepmum
APP=$DATA/app
BIN=$HOME/.local/bin
UNIT_DIR=${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user
UNIT=$UNIT_DIR/keepmum.service
MARK="# Written by keepmum's install.sh"
tmp=

say() { printf '%s\n' "$*"; }
die() { printf 'keepmum install: %s\n' "$*" >&2; exit 1; }
fetch() {  # fetch <url> <file>
  if command -v curl >/dev/null 2>&1; then curl -fsSL --retry 3 -o "$2" "$1"
  elif command -v wget >/dev/null 2>&1; then wget -qO "$2" "$1"
  else die "needs curl or wget"; fi
}
systemd() { command -v systemctl >/dev/null 2>&1 && systemctl --user show-environment >/dev/null 2>&1; }
ours() {  # is this link one of ours, or free to take?
  [ ! -e "$1" ] && [ ! -L "$1" ] && return 0
  case $(readlink "$1" 2>/dev/null) in "$APP"/*) return 0 ;; *) return 1 ;; esac
}

machine() {
  [ "$(uname -s)" = Linux ] || die "this is for Linux; for a Mac: https://keepmum.app/download"
  case $(uname -m) in
    x86_64|amd64) arch=x86_64
      grep -qw avx2 /proc/cpuinfo || die "this processor has no AVX2, which keepmum's build needs" ;;
    aarch64|arm64) arch=arm64 ;;
    *) die "no build for $(uname -m): x86_64 and arm64 only" ;;
  esac
  libc=$(getconf GNU_LIBC_VERSION 2>/dev/null | awk '{print $2}')
  [ -n "$libc" ] || die "needs glibc, which this system (Alpine?) does not use"
  [ "$(printf '%s\n2.28\n' "$libc" | sort -V | head -n 1)" = 2.28 ] || die "needs glibc 2.28 or later; this system has $libc"
  for c in tar gzip sha256sum; do command -v $c >/dev/null 2>&1 || die "needs $c"; done
}

get() {  # the archive and its checksum, checked, in $tmp
  if [ -n "$archive" ]; then
    [ -f "$archive" ] && [ -f "$archive.sha256" ] || die "$archive and $archive.sha256 must both be there"
    name=$(basename "$archive"); cp "$archive" "$archive.sha256" "$tmp/"
  else
    fetch "https://api.github.com/repos/$REPO/releases?per_page=30" "$tmp/releases.json" || die "could not read the releases on GitHub"
    url=$(grep -o "https://github.com/$REPO/releases/download/[^\"]*-linux-$arch\.tar\.gz\"" "$tmp/releases.json" | tr -d '"' \
          | { if [ -n "$version" ]; then grep -F "/keepmum-$version-linux-" || true; else cat; fi; } | head -n 1)
    [ -n "$url" ] || die "no Linux download${version:+ of $version} on https://github.com/$REPO/releases"
    name=$(basename "$url"); say "Downloading $name"
    fetch "$url" "$tmp/$name" && fetch "$url.sha256" "$tmp/$name.sha256" || die "the download failed"
  fi
  want=$(awk '{print $1; exit}' "$tmp/$name.sha256"); got=$(sha256sum "$tmp/$name" | awk '{print $1}')
  [ -n "$want" ] && [ "$want" = "$got" ] || die "$name does not match its checksum: nothing was installed"
  case $name in *-linux-$arch.tar.gz) ;; *) die "$name is not for this machine ($arch)" ;; esac
}

service() {
  mkdir -p "$UNIT_DIR"
  if [ -e "$UNIT" ] && ! grep -qF "$MARK" "$UNIT"; then
    say "Service: kept your own $UNIT"
  else
    cat > "$UNIT" <<U
$MARK
[Unit]
Description=keepmum

[Service]
ExecStart="$BIN/keepmum" serve
Restart=on-failure

[Install]
WantedBy=default.target
U
  fi
  systemctl --user daemon-reload && systemctl --user enable -q keepmum && systemctl --user restart keepmum || return 1
  i=0
  while [ $i -lt 30 ]; do
    "$BIN/keepmum" status --json 2>/dev/null | grep -q '"serve_running": true' && return 0
    i=$((i + 1)); sleep 1
  done
  return 1
}

install() {
  machine
  for c in keepmum keepmum-claude-wrapper; do
    ours "$BIN/$c" || die "$BIN/$c is another install of keepmum: remove it first (uv tool uninstall keepmum), then run this again"
  done
  tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT; trap 'exit 130' INT TERM
  get
  mkdir -p "$APP" "$BIN"
  dir=${name%.tar.gz}; old=$(readlink "$APP/current" 2>/dev/null || true)
  # Unpacked beside the others, then switched to in one step: a failure leaves the old one working.
  new=$APP/$dir.$(date +%s); mkdir "$new"
  tar -xzf "$tmp/$name" -C "$new" --strip-components=1 || { rm -rf "$new"; die "could not unpack $name"; }
  "$new/keepmum" --help >/dev/null 2>&1 || { rm -rf "$new"; die "keepmum does not start on this system; nothing was changed"; }
  ln -s "$(basename "$new")" "$APP/current.new" && mv -T "$APP/current.new" "$APP/current"
  for c in keepmum keepmum-claude-wrapper; do ln -sfn "$APP/current/$c" "$BIN/$c"; done
  say "Installed keepmum $(cat "$new/VERSION")"

  # An upgrade changes the program and nothing the user has set since: .installed is written last, so
  # an install that stopped halfway is finished, not upgraded.
  upgrade=0; [ ! -f "$APP/.installed" ] || upgrade=1
  if [ "$rules_only" = 1 ]; then "$BIN/keepmum" model off
  elif [ "$upgrade" = 1 ] && "$BIN/keepmum" status | grep -q '"model_on": false'; then say "Model: off, as you set it"
  else "$BIN/keepmum" setup || die "the model did not download: run this again, or with --rules-only to do without it"; fi

  up=0
  if [ "$upgrade" = 1 ] && [ ! -e "$UNIT" ]; then say "Service: none, as before; restart keepmum serve yourself"
  elif [ "$want_service" = 0 ]; then say "Service: not set up (--no-service)"
  elif ! systemd; then say "Service: this system has no systemd session for you"
  elif service; then up=1; say "Service: running, and it starts when you log in"
  else say "Service: it did not start; see: journalctl --user -u keepmum"; fi
  for d in "$APP"/keepmum-*; do  # older versions, once nothing starts from them
    [ "$d" = "$new" ] || [ ! -d "$d" ] || { [ "$up" = 0 ] && [ "$(basename "$d")" = "$old" ]; } || rm -rf "$d"
  done

  if [ "$upgrade" = 1 ]; then say "Agents: as you set them; keepmum protect shows which go through keepmum"
  elif [ "$want_protect" = 0 ]; then say "Agents: left as they were; keepmum protect on sends them through keepmum"
  elif [ "$up" = 1 ]; then "$BIN/keepmum" protect on || say "Agents: see the errors above"
  else say "Agents: left as they were, as keepmum is not running. Start it with: keepmum serve
        and then, in another terminal: keepmum protect on"; fi

  : > "$APP/.installed"
  case :$PATH: in *:"$BIN":*) ;; *) say "
$BIN is not on your PATH. Add this to your shell's profile, then open a new terminal:
  export PATH=\"$BIN:\$PATH\"" ;; esac
  say "
Check it with: keepmum doctor        Undo it all with: install.sh --uninstall
On a server, to keep it running while you are logged out: loginctl enable-linger"
}

uninstall() {
  if [ -x "$APP/current/keepmum" ]; then
    "$APP/current/keepmum" protect off || die "the agents still go through keepmum (above): nothing was removed"
    say "Waiting for running Claude Code sessions to switch (15 seconds)"
    # Takes out the line `off` leaves in Claude Code's settings meanwhile: no later keepmum would.
    "$APP/current/python/bin/python3" -I -B -c 'from keepmum.protect import settle; settle()'
  fi
  if [ -f "$UNIT" ] && grep -qF "$MARK" "$UNIT"; then
    systemd && systemctl --user disable -q --now keepmum || true
    rm -f "$UNIT"; systemd && systemctl --user daemon-reload || true
  fi
  for c in keepmum keepmum-claude-wrapper; do if [ -L "$BIN/$c" ] && ours "$BIN/$c"; then rm "$BIN/$c"; fi; done
  rm -rf "$APP"
  say "keepmum is removed. Left for you to delete if you like: $DATA (models), ${XDG_CONFIG_HOME:-$HOME/.config}/keepmum (settings, logs)"
}

main() {
  rules_only=0 want_service=1 want_protect=1 version='' archive='' action=install
  while [ $# -gt 0 ]; do
    case $1 in
      --rules-only) rules_only=1 ;;
      --no-service) want_service=0 ;;
      --no-protect) want_protect=0 ;;
      --version) [ $# -gt 1 ] || die "--version needs a version"; version=${2#v}; shift ;;
      --archive) [ $# -gt 1 ] || die "--archive needs a file"; archive=$2; shift ;;
      --uninstall) action=uninstall ;;
      -h|--help) say "options: --rules-only --no-service --no-protect --version V --archive FILE --uninstall"; exit 0 ;;
      *) die "unknown option: $1" ;;
    esac
    shift
  done
  $action
}

main "$@"  # last: a download cut short runs nothing
