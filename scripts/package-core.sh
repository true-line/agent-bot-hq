#!/bin/bash
# Package the pilot HQ for Homebrew: the parts core/service.mjs installs, plus
# the built web UI when one is given. Prints the archive's SHA-256.
set -euo pipefail
[[ $# == 2 || $# == 3 ]] || { echo 'usage: scripts/package-core.sh VERSION OUTPUT.tar.gz [BUILT_UI_DIR]' >&2; exit 2; }
version=$1 out=$2 ui=${3:-}
[[ "$version" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || { echo "not a version: $version" >&2; exit 2; }
root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
stage="$work/agent-bot-hq-$version"
mkdir "$stage"
for part in core hq sdk governance LICENSE; do cp -R "$root/$part" "$stage/"; done
node -e 'const p = JSON.parse(require("fs").readFileSync(process.argv[1])); p.version = process.argv[2]; console.log(JSON.stringify(p, null, 2))' \
  "$root/package.json" "$version" > "$stage/package.json"
if [[ -n "$ui" ]]; then
  # The build output only: a page, its assets, and no source maps.
  [[ -f "$ui/_shell.html" && -d "$ui/assets" ]] || { echo "$ui is not a built HQ web UI" >&2; exit 1; }
  cp -R "$ui" "$stage/ui"
  find "$stage/ui" -name '*.map' -delete
fi
find "$stage" -name node_modules -prune -exec rm -rf {} +
COPYFILE_DISABLE=1 tar -czf "$out" -C "$work" "agent-bot-hq-$version"
if command -v sha256sum >/dev/null; then sha256sum "$out"; else shasum -a 256 "$out"; fi | awk '{print $1}'
