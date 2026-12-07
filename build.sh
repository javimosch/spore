#!/usr/bin/env bash
# build.sh [outdir]: the supervisor and the small test guests.
set -euo pipefail
cd "$(dirname "$0")"
out=${1:-build}; mkdir -p "$out/guests"; out=$(cd "$out" && pwd)
machin=${MACHIN:-machin}
"$machin" encode src/bzimage.src src/uart.src src/blk.src src/policy.src src/dns.src src/netstack.src src/tcp.src src/netdev.src src/relay.src src/resolve.src src/host.src src/cli.src src/vmm.src src/iso.src src/main.src > "$out/spore.mfl"
"$machin" build "$out/spore.mfl" --race-safe -o "$out/spore" >/dev/null
tests/mkguests.py "$out/guests"
