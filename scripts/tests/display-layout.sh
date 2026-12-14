#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../ui/frontend"
test_bundle=$(mktemp /tmp/osixia-atoll-display-layout-test-XXXXXXXX.mjs)
trap 'rm -f -- "$test_bundle"' EXIT
node_modules/.bin/esbuild tests/display-layout.ts --bundle --platform=node --format=esm --log-level=error --outfile="$test_bundle"
node "$test_bundle"
