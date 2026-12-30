#!/usr/bin/env bash
# bundle.sh: run by build.sh in its container. Puts together /out/keepmum-<version>-linux-$ARCH.tar.gz:
#   keepmum                   the command: the bundled Python on the bundled engine
#   keepmum-claude-wrapper    for editors that start Claude Code through a wrapper (VS Code)
#   python/                   a relocatable CPython (python-build-standalone, via uv), keepmum and its dependencies
#   bin/pf-serve, bin/llama-server   the models' runtimes, on the CPU (native/*/build.sh)
#   VERSION, LICENSE, licenses
# As the Mac app's engine (mac/bundle-runtime.sh): -I (no PYTHONPATH, no user site-packages), -B, and no model.
set -euo pipefail
PYTHON_VERSION=${PYTHON_VERSION:-3.15.3}
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' /src/pyproject.toml | head -1)
NAME=keepmum-$VERSION-linux-$ARCH
export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0='*'  # /work is the caller's
export UV_LINK_MODE=copy UV_CACHE_DIR=/work/uv UV_PYTHON_INSTALL_DIR=/work/pythons
command -v uv >/dev/null || { /opt/python/cp312-cp312/bin/pip install -q uv && PATH=$PATH:/opt/python/cp312-cp312/bin; }

# The runtimes: compiled once, reused until native/ changes (it takes minutes). libstdc++ goes in: a
# minimal system may have none, or an older one.
key=$(cd /src && find native -name .work -prune -o -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | cut -c1-16)
native=/work/native-$key
if [ ! -f "$native/.done" ]; then
  rm -rf "$native" && mkdir -p "$native"
  export LDFLAGS="-static-libstdc++ -static-libgcc"
  PF_NATIVE=OFF PF_WORK=/work/pf-serve /src/native/pf-serve/build.sh "$native" >/work/pf-serve.log 2>&1 || { tail -30 /work/pf-serve.log; exit 1; }
  LLAMA_NATIVE=OFF LLAMA_WORK=/work/llama-server /src/native/llama-server/build.sh "$native" >/work/llama-server.log 2>&1 || { tail -30 /work/llama-server.log; exit 1; }
  strip "$native/pf-serve" "$native/llama-server"
  touch "$native/.done"
fi

top=$(mktemp -d); app=$top/$NAME; tmp=$(mktemp -d); mkdir -p "$app/bin"
cp "$native"/{pf-serve,llama-server,LICENSE-*} "$app/bin/"
uv python install --no-bin "$PYTHON_VERSION" >/dev/null 2>&1
src_py=$(uv python find --managed-python --no-project "$PYTHON_VERSION")
prefix=$("$src_py" -I -c 'import sys; print(sys.base_prefix)')
cp -a "$prefix" "$app/python"
py=$app/python/bin/python3
stdlib=$("$py" -I -c 'import sysconfig; print(sysconfig.get_paths()["stdlib"])')
site=$("$py" -I -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])')
rm -rf "$stdlib"/{test,idlelib,tkinter,turtledemo,ensurepip,lib2to3,pydoc_data} "$stdlib"/lib-dynload/_tkinter* "$stdlib"/config-* \
       "$app/python"/lib/{libtcl,libtk,tcl,tk,itcl,thread}* "$app/python"/{include,share} "$app/python/lib/pkgconfig" "$stdlib/EXTERNALLY-MANAGED"
find "$app/python" -name __pycache__ -type d -prune -exec rm -rf {} +
find "$app/python/bin" -mindepth 1 ! -name 'python3*' -delete; rm -f "$app/python/bin"/python3*-config
grep -q libpython <<<"$(ldd "$app/python/bin/python3")" || rm -f "$app/python/lib"/libpython3*

# The source as committed or not, without what the build writes (/src is read-only).
mkdir "$tmp/src" && cp -R /src/{pyproject.toml,uv.lock,README.md,LICENSE,src} "$tmp/src/"
cd "$tmp/src"
uv export --frozen --no-dev --no-emit-project --no-hashes --format requirements-txt -o "$tmp/all.txt" >/dev/null 2>&1
grep -vE '^(rich|pygments|markdown-it-py|mdurl)==' "$tmp/all.txt" > "$tmp/requirements.txt"
uv build --wheel -q -o "$tmp" --python "$src_py"
uv pip install -q --python "$py" --target "$site" --no-deps -r "$tmp/requirements.txt"
uv pip install -q --python "$py" --target "$site" --no-deps "$tmp"/keepmum-*.whl
rm -rf "${site:?}"/{bin,pip} "$site"/pip-*.dist-info
find "$site" -type d -name tests -prune -exec rm -rf {} +
"$py" -I -m compileall -q -j 0 --invalidation-mode unchecked-hash "$app/python/lib" >/dev/null

for command in "keepmum:-m keepmum" "keepmum-claude-wrapper:-c 'from keepmum.launch import wrap_main; wrap_main()'"; do
  cat > "$app/${command%%:*}" <<SH
#!/bin/sh
# keepmum for Linux: its own Python and runtimes, wherever this folder is.
here=\$(dirname "\$(readlink -f "\$0")")
export TYPER_USE_RICH=0 KEEPMUM_PF_SERVE="\${KEEPMUM_PF_SERVE:-\$here/bin/pf-serve}" KEEPMUM_LLAMA_SERVER="\${KEEPMUM_LLAMA_SERVER:-\$here/bin/llama-server}"
exec "\$here/python/bin/python3" -I -B ${command#*:} "\$@"
SH
done
chmod 755 "$app/keepmum" "$app/keepmum-claude-wrapper"
echo "$VERSION" > "$app/VERSION"; cp /src/LICENSE "$app/LICENSE"

# It runs here, on the oldest system it is for.
HOME=$tmp "$app/keepmum" --help >/dev/null
HOME=$tmp "$app/keepmum" selftest >/dev/null 2>&1 || { HOME=$tmp "$app/keepmum" model off; HOME=$tmp "$app/keepmum" selftest | tail -1; }
"$app/bin/llama-server" --version 2>&1 | head -1
newest=$(for f in "$app"/bin/{pf-serve,llama-server}; do objdump -T "$f"; done | grep -o 'GLIBC_2\.[0-9]*' | sort -t. -k2 -nu | tail -1)
echo "$NAME: needs ${newest/_/ }; $(du -sh "$app" | cut -f1) installed"
tar -C "$top" --owner=0 --group=0 --sort=name -czf "/out/$NAME.tar.gz" "$NAME"
(cd /out && sha256sum "$NAME.tar.gz" > "$NAME.tar.gz.sha256" && chown "$OWNER" "$NAME.tar.gz"* && ls -l "$NAME.tar.gz")
chown -R "$OWNER" /work
