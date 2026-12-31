#!/usr/bin/env bash
# Every part must carry the same version as the release. Usage: check-version.sh 0.0.1
set -euo pipefail
cd "$(dirname "$0")/.."
v=${1#v}
ok=1
check() { grep -qF "$2" "$1" || { echo "$1 does not say $v" >&2; ok=0; }; }
grep -qx "version = \"$v\"" Cargo.toml || { echo "Cargo.toml: package version is not $v" >&2; ok=0; }
check Cargo.toml "berid-core = { version = \"$v\""
check server/main.go "var version = \"$v\""
check relay-php/index.php "const VERSION = '$v';"
grep -A1 '^name = "berid-core"$' Cargo.lock | grep -qx "version = \"$v\"" || { echo "Cargo.lock is not at $v" >&2; ok=0; }
grep -qx "version = \"$v\"" desktop/Cargo.toml || { echo "desktop/Cargo.toml is not at $v" >&2; ok=0; }
grep -A1 '^name = "berid-desktop"$' desktop/Cargo.lock | grep -qx "version = \"$v\"" || { echo "desktop/Cargo.lock is not at $v" >&2; ok=0; }
check desktop/tauri.conf.json "\"version\": \"$v\""
check site/index.html "data-version=\"$v\""
check site/index.html "class=\"version\">$v<"
cmp -s desktop/ui/tile.js site/tile.js || { echo "site/tile.js differs from the one in the app" >&2; ok=0; }
[ "$ok" = 1 ] && echo "version $v everywhere"
