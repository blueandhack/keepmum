#!/usr/bin/env bash
# test-install.sh <keepmum-*-linux-*.tar.gz>: linux/install.sh, start to finish, for this user, with a real
# systemd: install as from GitHub, upgrade, a bad download, uninstall. It changes this HOME: for CI and
# throwaway containers, so it refuses where keepmum already is. The model is downloaded unless it is there.
set -uo pipefail
A=$(readlink -f "$1"); HERE=$(cd "$(dirname "$0")" && pwd)
D=$HOME/.local/share/keepmum; C=$HOME/.claude/settings.json; W=$(mktemp -d); failed=0
[ ! -e "$D/app" ] && [ ! -e "$HOME/.config/keepmum" ] || { echo "keepmum is already here: this test is for a throwaway HOME" >&2; exit 2; }
systemctl --user show-environment >/dev/null || { echo "needs a systemd session for $USER" >&2; exit 2; }
ck() { if (eval "$2") >"$W/ck" 2>&1; then echo "ok    $1"; else echo "FAIL  $1"; tail -5 "$W/ck"; failed=1; fi; }
run() { echo "--- $1"; shift; "$@" 2>&1 | tr '\r' '\n' | grep -vE '^ +[0-9]+% '; return "${PIPESTATUS[0]}"; }
pid() { systemctl --user show -p MainPID --value keepmum; }

# GitHub, as the script asks it: the releases with a Mac-only one first, then this archive.
mkdir "$W/bin" "$W/hub"; cp "$A" "$A.sha256" "$W/hub/"; n=$(basename "$A")
R=https://github.com/blueandhack/keepmum/releases/download
printf '[{"assets":[{"browser_download_url": "%s/v9/Keepmum-9.dmg"}]},{"assets":[{"browser_download_url": "%s/v1/%s"},{"browser_download_url": "%s/v1/%s.sha256"}]}]' \
  $R $R "$n" $R "$n" > "$W/hub/releases"
cat > "$W/bin/curl" <<S
#!/bin/sh
for a in "\$@"; do last=\$a; [ "\$p" = -o ] && out=\$a; p=\$a; done
f=\$(basename "\${last%%\\?*}"); cp "$W/hub/\$f" "\$out"
S
printf '#!/bin/sh\necho 2.1.358\n' > "$W/bin/claude"; chmod +x "$W/bin/"*
export PATH=$W/bin:$HOME/.local/bin:$PATH
mkdir -p "$(dirname "$C")"; echo '{"model": "opus"}' > "$C"; cp "$C" "$W/before"
piped() { sh -s -- "$@" < "$HERE/install.sh"; }

run "install" piped; ck "installed" "[ $? = 0 ]"
ck "the service runs, and starts at login" 'systemctl --user is-active keepmum && systemctl --user is-enabled keepmum'
ck "Claude Code goes through keepmum" 'grep -q 127.0.0.1:7788 "$C"'
ck "the model catches a canary" 'out=$(keepmum doctor || true); echo "$out"; grep -q "model runs on .* and catches a canary" <<<"$out"'
ck "selftest" 'keepmum selftest'
ck "llama-server runs" '"$D/app/current/bin/llama-server" --version'
# shellcheck disable=SC2034  # read in ck
before=$(pid)
run "upgrade" piped; ck "upgraded, one version kept" "[ $? = 0 ] && [ \$(ls -d '$D'/app/keepmum-* | wc -l) = 1 ]"
ck "the upgrade restarted it, still protecting" '[ "$(pid)" != "$before" ] && grep -q 127.0.0.1:7788 "$C"'
keepmum protect off 2>/dev/null; keepmum model off 2>/dev/null
run "upgrade with protection and the model off" piped
ck "both still off" '! grep -q 127.0.0.1:7788 "$C" && grep -q "\"model_on\": false" <<<"$(keepmum status)"'
keepmum model on 2>/dev/null; keepmum protect on 2>/dev/null
echo "0000  $n" > "$W/hub/$n.sha256"; run "a download that does not match" piped
ck "refused, and the old one runs on" "[ $? != 0 ] && systemctl --user is-active keepmum && keepmum --help"
ck "a version that is not there is refused" '! piped --version 0.0.1'
run "uninstall" piped --uninstall; ck "uninstalled" "[ $? = 0 ]"
ck "Claude Code's settings as they were" 'python3 -c "import json,sys; a,b=(json.load(open(f)) for f in sys.argv[1:]); assert a==b, b" "$W/before" "$C"'
ck "the program and the service are gone, the model is not" \
  '[ ! -e "$D/app" ] && [ ! -L "$HOME/.local/bin/keepmum" ] && [ ! -e "$HOME/.config/systemd/user/keepmum.service" ] && ! systemctl --user is-active keepmum && ls "$D"/models/*.gguf'
rm -rf "$W"; exit $failed
