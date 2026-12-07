#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
: "${1:?usage: bash scripts/ml-proof-smoke.sh PATH_TO_PROVER}"
prover="$(realpath "$1")"
umask 077
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
python3 tools/ml/prepare.py train examples/ml/training.csv "$work/model.secret"
python3 tools/ml/prepare.py prepare "$work/model.secret" examples/ml/benchmark.csv "$work/witness.secret"
"$prover" commitments "$work/witness.secret" > "$work/commitments.json"
"$prover" setup "$work/key.secret" > "$work/vk.json"
"$prover" prove "$work/key.secret" "$work/witness.secret" "$(printf '%064d' 1)" > "$work/evaluation.json"
python3 - "$work" <<'PY'
import json,sys,pathlib
p=pathlib.Path(sys.argv[1])
e=json.loads((p/"evaluation.json").read_text())
c=json.loads((p/"commitments.json").read_text())
assert e["score"]==4
assert all(e[k]==v for k,v in c.items())
assert e["context"]=="0"*63+"1"
assert {k:len(v) for k,v in e["proof"].items()}=={"a":128,"b":256,"c":128}
print("Fresh ML witness and Arkworks proof: score 4/4, commitments and wire format match.")
PY
if [ -n "${ZYRONIX_VERIFY_PYTHON:-}" ]; then
  "$ZYRONIX_VERIFY_PYTHON" tools/verify/verify.py "$work/vk.json" "$work/evaluation.json"
fi

"$prover" describe > "$work/r1cs-a.json"
"$prover" describe > "$work/r1cs-b.json"
cmp "$work/r1cs-a.json" "$work/r1cs-b.json"
"$prover" key-info "$work/key.secret" > "$work/key-info.json"
cmp "$work/vk.json" "$work/key-info.json"
python3 tools/provenance/manifest.py create --prover "$prover" --vk "$work/vk.json" --pk "$work/key.secret" > "$work/manifest.json"
python3 tools/provenance/manifest.py verify --prover "$prover" --vk "$work/vk.json" --pk "$work/key.secret" --manifest "$work/manifest.json"
cp "$work/key.secret" "$work/trailing.secret"
printf x >> "$work/trailing.secret"
if "$prover" key-info "$work/trailing.secret" >/dev/null 2>&1; then
  echo "ERROR: key-info accepted trailing bytes" >&2
  exit 1
fi
echo "Constraint descriptor and setup integrity checks passed."
