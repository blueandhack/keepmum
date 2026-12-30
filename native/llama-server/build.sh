#!/usr/bin/env bash
# build.sh [out-dir]: llama-server for macOS on Apple silicon (Metal) or Linux (the CPU), from pinned sources.
# The default out-dir, ~/.local/share/keepmum/bin, is where keepmum looks for it (harm.py).
#
# llama-server (llama.cpp, MIT) runs the injection and harm checks' models, GGUFs, in a process of its
# own. llama.cpp is fetched at LLAMA_COMMIT (tag v1.2.0) and built static, with the Metal library
# embedded and no network features, so the binary needs nothing else. patches/classifier-scores.patch,
# keepmum's own, lets /embeddings return a classifier's scores again: newer releases refuse it and offer
# /rerank, which returns only the first score, so Homebrew's llama.cpp cannot run the small models. cmake
# and ninja run through uvx, so nothing is installed system-wide. On Linux it needs git and a C++
# compiler, and builds for this machine's own processor; LLAMA_NATIVE=OFF builds one that runs on others
# too (x86-64 with AVX2, any arm64).
set -euo pipefail

LLAMA_REPO=https://github.com/ggml-org/llama.cpp
LLAMA_COMMIT=7b923e60af99239b876f33c192b736623ab573cf

here=$(cd "$(dirname "$0")" && pwd)
dest=${1:-${XDG_DATA_HOME:-$HOME/.local/share}/keepmum/bin}
out=$(mkdir -p "$dest" && cd "$dest" && pwd)
work=${LLAMA_WORK:-$here/.work}
src=$work/llama.cpp
mkdir -p "$work"

if [ ! -d "$src/.git" ]; then
  git init -q "$src"
  git -C "$src" remote add origin "$LLAMA_REPO"
fi
if [ "$(git -C "$src" rev-parse -q --verify HEAD || true)" != "$LLAMA_COMMIT" ]; then
  git -C "$src" fetch -q --depth 1 origin "$LLAMA_COMMIT"
  git -C "$src" checkout -q --force FETCH_HEAD
fi
git -C "$src" checkout -q -- .
for p in "$here"/patches/*.patch; do
  git -C "$src" apply "$p"
done

ninja=$(uvx --from ninja python -c "import ninja, os; print(os.path.join(ninja.BIN_DIR, 'ninja'))")
case "$(uname -s)-$(uname -m)" in
  Darwin-arm64)
    target=(-DGGML_NATIVE=OFF -DCMAKE_OSX_ARCHITECTURES=arm64 -DCMAKE_OSX_DEPLOYMENT_TARGET=14.0
      -DGGML_METAL=ON -DGGML_METAL_EMBED_LIBRARY=ON) ;;
  Linux-x86_64 | Linux-aarch64)
    target=(-DGGML_NATIVE="${LLAMA_NATIVE:-ON}" -DGGML_METAL=OFF) ;;
  *)
    echo "build.sh: no llama-server build for $(uname -sm); the injection and harm checks need it" >&2
    exit 1 ;;
esac
b=$work/build-$(uname -s | tr '[:upper:]' '[:lower:]')-$(uname -m)
uvx --from cmake cmake -S "$src" -B "$b" -G Ninja -DCMAKE_MAKE_PROGRAM="$ninja" \
  -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF -DGGML_OPENMP=OFF -DGGML_BLAS=OFF "${target[@]}" \
  -DLLAMA_BUILD_SERVER=ON -DLLAMA_BUILD_TESTS=OFF -DLLAMA_BUILD_EXAMPLES=OFF -DLLAMA_BUILD_TOOLS=ON \
  -DLLAMA_CURL=OFF -DLLAMA_OPENSSL=OFF
uvx --from cmake cmake --build "$b" -j "$(getconf _NPROCESSORS_ONLN)" --target llama-server

rm -f "$out/llama-server"
cp "$b/bin/llama-server" "$out/llama-server"
cp "$src/LICENSE" "$out/LICENSE-llama.cpp"
echo "built $out/llama-server"
