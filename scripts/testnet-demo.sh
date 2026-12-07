#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
: "${ZYRONIX_SOURCE_SECRET:?Set ZYRONIX_SOURCE_SECRET to a funded Stellar Testnet key}"
umask 077
artifact_dir="${ZYRONIX_ARTIFACT_DIR:-artifacts}"
mkdir -p -- "$artifact_dir"
run_dir="$(mktemp -d "$artifact_dir/testnet.XXXXXX")"

cargo build --locked --release --target wasm32v1-none -p zyronix-contract
cargo build --locked -p zyronix-prover
npm ci --ignore-scripts
npm run build
target_dir="${CARGO_TARGET_DIR:-target}"
node dist/cli/main.js demo "$target_dir/wasm32v1-none/release/zyronix_contract.wasm" \
  "$target_dir/debug/zyronix-prover" "$run_dir" | tee "$run_dir/receipt.json"
printf 'Deployment receipt saved in %s\n' "$run_dir/receipt.json" >&2
