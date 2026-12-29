#!/usr/bin/env bash
# build.sh [out-dir]: pf-serve for macOS on Apple silicon (Metal) or Linux (the CPU), from pinned sources.
# The default out-dir, ~/.local/share/keepmum/bin, is where keepmum looks for it.
#
# pf-serve runs OpenAI Privacy Filter on privacy-filter.cpp (ggml) for keepmum's L2 detector
# (src/keepmum/detect/pfserve.py). pf-serve.cpp, CMakeLists.txt and patches/ come from magpie
# (MIT, LICENSE-magpie) at commit MAGPIE_COMMIT, except patches/classify-reset-error.patch,
# keepmum's own (one failed request no longer fails every later one), patches/weights-paged.patch,
# from magpie's b85475e (pf-v4: on the CPU the model file is mapped, not read into memory), and
# patches/weights-shared-gpu.patch, keepmum's own (the same on Metal: the GPU takes the mapped file
# as its buffer; pf-serve's own memory 1.75 GB -> 0.21 GB, start 550 -> 240 ms, the same spans;
# PF_NOMAP=1 copies the weights as before), and patches/window-16k.patch, keepmum's own (a text is
# run in 16384-token windows, not 4096, so a long one repeats less context: 18K tokens 830 -> 520
# ms on an M5 Pro, peak memory 0.21 -> 0.32 GB; PF_WINDOW sets another); privacy-filter.cpp (MIT) is fetched at
# PF_COMMIT with its pinned ggml submodule. cmake and ninja run through uvx, so nothing is
# installed system-wide. On Linux it needs git and a C++ compiler, and builds for this machine's own
# processor; PF_NATIVE=OFF builds one that runs on others too (x86-64 with AVX2, any arm64).
# A Windows target and Vulkan come later; magpie's build.sh shows how.
set -euo pipefail

MAGPIE_COMMIT=642d430ecb076319b51930f4c13576ce25a8a534
PF_REPO=https://github.com/localai-org/privacy-filter.cpp
PF_COMMIT=8e0213a8d59d6659251b9ee68795878f1042b18c

here=$(cd "$(dirname "$0")" && pwd)
dest=${1:-${XDG_DATA_HOME:-$HOME/.local/share}/keepmum/bin}
out=$(mkdir -p "$dest" && cd "$dest" && pwd)
work=${PF_WORK:-$here/.work}
src=$work/privacy-filter.cpp
mkdir -p "$work"

if [ ! -d "$src/.git" ]; then
  git init -q "$src"
  git -C "$src" remote add origin "$PF_REPO"
fi
if [ "$(git -C "$src" rev-parse -q --verify HEAD || true)" != "$PF_COMMIT" ]; then
  git -C "$src" fetch -q --depth 1 origin "$PF_COMMIT"
  git -C "$src" checkout -q --force FETCH_HEAD
fi
git -C "$src" submodule update -q --init --depth 1 ggml
git -C "$src" checkout -q -- .
git -C "$src/ggml" checkout -q -- .
for p in "$here"/patches/*.patch; do
  git -C "$src" apply "$p"
done

ninja=$(uvx --from ninja python -c "import ninja, os; print(os.path.join(ninja.BIN_DIR, 'ninja'))")
case "$(uname -s)-$(uname -m)" in
  Darwin-arm64)
    target=(-DGGML_NATIVE=OFF -DCMAKE_OSX_ARCHITECTURES=arm64 -DCMAKE_OSX_DEPLOYMENT_TARGET=14.0
      -DGGML_METAL=ON -DGGML_METAL_EMBED_LIBRARY=ON) ;;
  Linux-x86_64 | Linux-aarch64)
    target=(-DGGML_NATIVE="${PF_NATIVE:-ON}" -DGGML_METAL=OFF) ;;
  *)
    echo "build.sh: no pf-serve build for $(uname -sm); \`keepmum model off\` runs the rules alone" >&2
    exit 1 ;;
esac
b=$work/build-$(uname -s | tr '[:upper:]' '[:lower:]')-$(uname -m)
uvx --from cmake cmake -S "$here" -B "$b" -G Ninja -DCMAKE_MAKE_PROGRAM="$ninja" \
  -DCMAKE_BUILD_TYPE=Release -DPF_SRC="$src" -DBUILD_SHARED_LIBS=OFF -DGGML_OPENMP=OFF -DGGML_BLAS=OFF "${target[@]}"
uvx --from cmake cmake --build "$b" -j "$(getconf _NPROCESSORS_ONLN)" --target pf-serve

rm -f "$out/pf-serve"
cp "$b/pf-serve" "$out/pf-serve"
cp "$src/LICENSE" "$out/LICENSE-privacy-filter.cpp"
cp "$src/ggml/LICENSE" "$out/LICENSE-ggml"
cp "$here/LICENSE-magpie" "$out/LICENSE-magpie"
echo "built $out/pf-serve"
