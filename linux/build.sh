#!/usr/bin/env bash
# build.sh [arm64|x86_64 ...]: keepmum for Linux as a download that needs nothing else, in dist/:
#   keepmum-<version>-linux-<arch>.tar.gz and its .sha256   (default: this machine's processor)
#
# It is built in a container (Docker) of manylinux_2_28, so it runs on any Linux with glibc 2.28 or
# later: Debian 10, Ubuntu 20.04, Fedora 29, RHEL 8 and what came after. bundle.sh, run in there, does
# the work and says what is in it. linux/install.sh installs it.
#   LINUX_WORK=dir   where sources and compiled runtimes are kept between builds (default: linux/.work)
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=${LINUX_WORK:-$ROOT/linux/.work}
IMAGE_TAG=${IMAGE_TAG:-latest}
[ $# -gt 0 ] || set -- "$(uname -m | sed 's/aarch64/arm64/')"
mkdir -p "$ROOT/dist"
for arch in "$@"; do
  case $arch in
    arm64) platform=linux/arm64 image=quay.io/pypa/manylinux_2_28_aarch64 ;;
    x86_64) platform=linux/amd64 image=quay.io/pypa/manylinux_2_28_x86_64 ;;
    *) echo "build.sh: $arch: use arm64 or x86_64" >&2; exit 2 ;;
  esac
  mkdir -p "$WORK/$arch"
  docker run --rm --platform "$platform" ${DOCKER_ARGS:-} -v "$ROOT:/src:ro" -v "$WORK/$arch:/work" -v "$ROOT/dist:/out" \
    -e ARCH="$arch" -e OWNER="$(id -u):$(id -g)" "$image:$IMAGE_TAG" bash /src/linux/bundle.sh
done
