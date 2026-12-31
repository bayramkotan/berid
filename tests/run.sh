#!/usr/bin/env bash
# Runs every test: unit tests, the protocol tests and real chats, against the Go
# server and the PHP relay. Used by the release workflow.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
pids=()
trap 'kill "${pids[@]}" 2>/dev/null || true; rm -rf "$tmp"' EXIT

wait_for() {
  for _ in $(seq 100); do curl -fsS "$1/v1/info" >/dev/null 2>&1 && return; sleep 0.1; done
  echo "relay $1 did not start" >&2; exit 1
}

cargo test --workspace --locked
(cd server && go vet ./... && go test ./... && go build -o "$tmp/berid-server" .)

"$tmp/berid-server" -listen 127.0.0.1:18787 -data "$tmp/go" -prefix /relay -rate 100000 & pids+=($!)
mkdir -p "$tmp/www/relay" && cp relay-php/index.php "$tmp/www/relay/"
PHP_CLI_SERVER_WORKERS=4 BERID_RATE=100000 BERID_DATA="$tmp/php" php -S 127.0.0.1:18788 -t "$tmp/www" "$tmp/www/relay/index.php" >"$tmp/php.log" 2>&1 & pids+=($!)

for url in http://127.0.0.1:18787/relay http://127.0.0.1:18788/relay; do
  wait_for "$url"
  echo "== $url"
  (cd server && BERID_TEST_RELAY=$url go test -count=1 ./...) || { tail -20 "$tmp/php.log"; exit 1; }
  BERID_TEST_RELAY=$url cargo test --locked -p berid-core --test two_people -- --test-threads=2 || { tail -20 "$tmp/php.log"; exit 1; }
done
echo "all tests passed"
