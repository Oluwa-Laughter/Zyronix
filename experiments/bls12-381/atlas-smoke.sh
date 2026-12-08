#!/usr/bin/env bash
set -euo pipefail
prover="$(realpath "${1:?path to atlas prover}")"
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
umask 077
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
python3 - "$work/witness.secret" <<'PY'
import json,secrets,sys
r=0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001
a,b=secrets.randbelow(r-1)+1,secrets.randbelow(r-1)+1
while a==b: b=secrets.randbelow(r-1)+1
rows=[{"features":[0,0],"label":False} for _ in range(16)]
rows[0]["label"]=True
with open(sys.argv[1],"x") as f:
    json.dump({"weights":[0,0],"bias":0,"threshold":1,"rows":rows,
               "model_salt":f"{a:064x}","benchmark_salt":f"{b:064x}"},f)
PY
"$prover" setup "$work/key.secret" > "$work/vk.json"
"$prover" prove "$work/key.secret" "$work/witness.secret" "$(printf '%064d' 1)" 12 > "$work/evaluation.json"
python3 - "$work" <<'PY'
import json,pathlib,sys
p=pathlib.Path(sys.argv[1]);e=json.loads((p/"evaluation.json").read_text())
assert e.pop("curve")=="BLS12-381"
assert e.pop("relation")=="atlas16-bls12-381-threshold-v1"
assert e["minimum_correct"]==12 and "score" not in e
v={"curve":"bls12-381","relation":"atlas16-bls12-381-threshold-v1","key":json.loads((p/"vk.json").read_text()),"evaluation":e}
(p/"atlas-vector.json").write_text(json.dumps(v))
PY
python3 verify.py "$work/atlas-vector.json" atlas16-bls12-381-threshold-v1
ZYRONIX_ATLAS_VECTOR="$work/atlas-vector.json" python3 -m unittest -v test_atlas_verify
"$prover" describe
