#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
: "${1:?usage: bash scripts/atlas-proof-smoke.sh PATH_TO_PROVER}"
prover="$(realpath "$1")"
umask 077
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
python3 tools/ml/prepare.py prepare-atlas examples/ml/model.json examples/ml/atlas16.csv "$work/witness.secret"
"$prover" atlas-setup "$work/key.secret" > "$work/vk.json"
"$prover" atlas-commitments "$work/witness.secret" > "$work/commitments.json"
"$prover" atlas-prove "$work/key.secret" "$work/witness.secret" "$(printf '%064d' 1)" 12 > "$work/evaluation.json"
python3 - "$work" <<'PY'
import json,sys,pathlib
p=pathlib.Path(sys.argv[1]);e=json.loads((p/"evaluation.json").read_text())
c=json.loads((p/"commitments.json").read_text())
assert e["minimum_correct"]==12 and "score" not in e
assert all(e[k]==v for k,v in c.items())
assert set(e)=={"model_commitment","benchmark_commitment","context","minimum_correct","evidence","proof"}
print("Atlas16 proof: public minimum 12/16; exact score not exported.")
PY
if "$prover" atlas-prove "$work/key.secret" "$work/witness.secret" "$(printf '%064d' 1)" 16 >/dev/null 2>&1; then
  echo "ERROR: unsatisfied Atlas threshold accepted" >&2
  exit 1
fi
if [ -n "${ZYRONIX_VERIFY_PYTHON:-}" ]; then
  "$ZYRONIX_VERIFY_PYTHON" tools/verify/verify.py --relation atlas16-threshold "$work/vk.json" "$work/evaluation.json"
fi
"$prover" atlas-describe

"$prover" setup "$work/reference-key.secret" > "$work/reference-vk.json"
if "$prover" atlas-prove "$work/reference-key.secret" "$work/witness.secret" "$(printf '%064d' 1)" 12 > /dev/null 2> "$work/rejected.log"; then
  echo "ERROR: reference key accepted by Atlas prover" >&2
  exit 1
fi
grep -q "proving key shape differs" "$work/rejected.log"
python3 tools/ml/prepare.py prepare examples/ml/model.json examples/ml/benchmark.csv "$work/reference-witness.secret"
if "$prover" prove "$work/key.secret" "$work/reference-witness.secret" "$(printf '%064d' 1)" > /dev/null 2> "$work/rejected.log"; then
  echo "ERROR: Atlas key accepted by reference prover" >&2
  exit 1
fi
grep -q "proving key shape differs" "$work/rejected.log"
echo "Cross-relation key rejection passed."
