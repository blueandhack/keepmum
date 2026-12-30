#!/bin/bash
# lint.sh: SwiftLint on the Mac app, with mac/.swiftlint.yml. --strict: a warning is a failure.
#
#   ./lint.sh         lint
#   ./lint.sh --fix   first apply the fixes SwiftLint can make itself, then lint
#
# The pinned release, downloaded once into build/tools (git ignores build/) and checked against the
# SHA-256 GitHub records for it before it is unpacked. CI lints on Linux (arm64), with the build that
# needs no Swift installed: it finds the same, but skips statement_position, which needs SourceKit.
# To move to a new version: its tag and the digests of both zips below, from
#   gh api repos/realm/SwiftLint/releases/tags/<tag> --jq '.assets[] | [.name, .digest] | @tsv'
set -euo pipefail
cd "$(dirname "$0")"

VERSION=0.65.1
case "$(uname -sm)" in
  Darwin*)
    asset=portable_swiftlint exe=swiftlint dir=build/tools/swiftlint-$VERSION
    SHA256=c1e429b0599cf1b516f369a2d9ec04eaf0e436f3c12b637df8851fa52ff694d0 ;;
  "Linux aarch64")
    asset=swiftlint_linux_arm64 exe=swiftlint-static dir=build/tools/swiftlint-$VERSION-linux-arm64
    SHA256=9ffa52f478e6d8eb485d37d14715ffac90abc81c58f3370d598bf75be05605f8 ;;
  *)
    echo "lint.sh: no pinned SwiftLint for $(uname -sm)" >&2
    exit 1 ;;
esac

bin=$dir/$exe
if [ ! -x "$bin" ]; then
  mkdir -p build/tools
  zip=build/tools/$asset-$VERSION.zip
  curl -fsSL --retry 3 -o "$zip.part" "https://github.com/realm/SwiftLint/releases/download/$VERSION/$asset.zip"
  if ! echo "$SHA256  $zip.part" | shasum -a 256 -c --quiet; then
    rm -f "$zip.part"
    echo "SwiftLint $VERSION: the download does not match its pinned SHA-256; not run" >&2
    exit 1
  fi
  mv "$zip.part" "$zip"
  rm -rf "$dir"
  unzip -q "$zip" -d "$dir"
fi

if [ "${1:-}" = "--fix" ]; then
  "$bin" lint --fix --quiet
fi
"$bin" lint --strict --quiet
echo "SwiftLint $VERSION: no findings"
