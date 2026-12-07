# Developer usage guide

This guide uses synthetic public CSV files and a local development setup. It requires no signing secret until an explicitly chosen Testnet write. The reference proof is not a production credential.

## 1. Install and inspect

Use Rust via rustup and the repository's pinned toolchain. Install Python 3.10+, Node 22.12+ and optional Stellar CLI. From repository root:

```sh
cargo build --locked -p zyronix-prover
python3 -m venv .venv-verify
.venv-verify/bin/python -m pip install -r tools/verify/requirements.txt
```

For a single reproducible end-to-end local workflow:

```sh
ZYRONIX_VERIFY_PYTHON="$PWD/.venv-verify/bin/python" \
  bash scripts/ml-proof-smoke.sh target/debug/zyronix-prover
```

This produces a fresh proof, verifies it locally twice and checks setup artifact integrity. No chain transaction is submitted. The script uses a temporary directory and removes it on exit.

## 2. Train a restricted classifier

Create an independent private work directory:

```sh
umask 077
work="$(mktemp -d)"
python3 tools/ml/prepare.py train examples/ml/training.csv "$work/model.secret"
```

CSV must contain x0,x1,label with exact integers 0–255 and labels 0/1. Training searches a finite nonnegative weight grid and thresholds 0–255 with bias fixed to zero. This is deterministic constrained classifier training, not general ML. Use a governed holdout dataset rather than choosing data to make a score look good.

Alternatively, use a pre-existing exact integer model in the shape of [model.json](../examples/ml/model.json). No implicit float quantization is performed. Model JSON contains weights (two integers), bias and threshold.

## 3. Prepare a private witness

```sh
python3 tools/ml/prepare.py prepare "$work/model.secret" examples/ml/benchmark.csv "$work/witness.secret"
```

The benchmark has exactly four ordered rows. The tool samples independent nonzero BN254 scalar salts and exclusively creates the witness file with mode 0600 on POSIX. Each preparation generates new commitments, even for the same model; retain the existing witness/salts securely if you need to reproduce a registered commitment. Freshness of the proof is not dataset freshness.

Local metrics (explicitly disclosed to stdout, not proven):

```sh
python3 tools/ml/prepare.py evaluate "$work/model.secret" examples/ml/benchmark.csv
```

Accuracy, precision, recall, and F1 are reported as exact ratios; undefined metrics are null. The proof only establishes score for the current reference relation.

## 4. Create development setup and proof

```sh
target/debug/zyronix-prover setup "$work/key.secret" > "$work/vk.json"
target/debug/zyronix-prover commitments "$work/witness.secret" > "$work/commitments.json"
context="$(printf '%064d' 1)"
target/debug/zyronix-prover prove "$work/key.secret" "$work/witness.secret" "$context" > "$work/evaluation.json"
```

Context 1 is for an offline demo only. On-chain context must be read from the registered profile and exact subject and nonce. The prove command internally checks its generated Groth16 proof before returning public evaluation JSON.

Artifact handling:

| File | Sensitivity |
| --- | --- |
| model.secret | Private model |
| witness.secret | Private model, rows and salts |
| key.secret | Local proving artifact; protect under project policy |
| vk.json | Public verification key |
| commitments.json | Public field commitments |
| evaluation.json | Public proof and statement, including score/context |
| manifest.json | Public integrity information, if approved for disclosure |

Never commit the private files. Groth16 proving keys are not themselves toxic waste, but a development key is not an independently verified ceremony output. Keep setup internals and any ceremony contributions protected.

## 5. Independently verify and inspect

```sh
.venv-verify/bin/python tools/verify/verify.py "$work/vk.json" "$work/evaluation.json"
target/debug/zyronix-prover describe > "$work/constraints.json"
target/debug/zyronix-prover key-info "$work/key.secret" > "$work/embedded-vk.json"
```

Verification exit codes: 0 valid pairing equation, 1 invalid proof, 2 malformed input. These checks do not authenticate the key or prove current chain policy validity.

```sh
python3 tools/provenance/manifest.py create --prover target/debug/zyronix-prover \
  --vk "$work/vk.json" --pk "$work/key.secret" > "$work/manifest.json"
python3 tools/provenance/manifest.py verify --prover target/debug/zyronix-prover \
  --vk "$work/vk.json" --pk "$work/key.secret" --manifest "$work/manifest.json"
```

The manifest is local_unreviewed. Pin its digest through an independently trusted channel. It cannot verify that toxic waste was destroyed, or that the setup generated the exact relation.

## 6. Stellar Testnet integration

Read [Testnet deployment](testnet.md) for the existing receipt, unsigned reads and a fresh funded Testnet account workflow. The demo creates a new deployment and sends transactions; use an explicitly selected Testnet identity only. The current single-signer helper assumes the same account can supply all needed authorization. Distinct model/benchmark owners require the Stellar SDK's authorization flow.

CLI read commands (after npm ci and npm run build):

```text
context CONTRACT PROFILE SUBJECT NONCE
certificate CONTRACT CERTIFICATE
policy CONTRACT POLICY
check CONTRACT POLICY CERTIFICATE SUBJECT
```

Write commands require a signing account:

```text
deploy WASM
demo WASM PROVER WORK_DIRECTORY [CIRCUIT_SOURCE]
certify CONTRACT PROFILE NONCE EVALUATION_JSON
```

Configure ZYRONIX_SOURCE_ACCOUNT for read-only simulation; ZYRONIX_RPC_URL and ZYRONIX_NETWORK_PASSPHRASE select the network. Never send a signing secret to a browser, remote API, or command-line argument. Use secure signer workflows. See [protocol reference](protocol-reference.md) for method semantics.

## 7. History and storage operations

Use a fresh database and actual retained ledger for the chosen contract.

```sh
python3 services/indexer/indexer.py --db /tmp/zyronix-history.db \
  --contract CCI4WYGO5RZUI2XVN4UMUMEHVIUIXJBUGMZNX432SIDQQVUE7UHVBMXE \
  sync --start-ledger 6126228 --window 1
python3 services/indexer/api.py --db /tmp/zyronix-history.db
```

The historical start ledger may age out of RPC retention. The API is local loopback only; see [indexer documentation](../services/indexer/README.md). A sticky gap requires investigation, not silent checkpoint skipping.

```sh
python3 scripts/storage_maintenance.py docs/deployments/testnet.json --offline
python3 scripts/storage_maintenance.py docs/deployments/testnet.json
```

The Python planner is read-only. Use `node dist/cli/main.js maintenance --help` for simulation and fee-capped submission. See [storage maintenance](storage-maintenance.md).

## 8. Troubleshooting

| Problem | Action |
| --- | --- |
| Invalid CSV or witness | Check exact columns, integer limits and four benchmark rows |
| Existing private file | Use a new private path; never overwrite or silently replace salts |
| Noncanonical scalar/point | Check fixed-width big-endian encoding and curve field modulus |
| Proof invalid after score change | Expected security behavior; regenerate only for a correct statement |
| Manifest mismatch | Investigate source/binary/key changes; do not bypass |
| RPC error or missing certificate | Confirm network, deployment, retention and storage state |
| Policy false | Verify expected subject, profile, score, age, active flags, revocation |
| Index gap | Preserve the database, check ledger hash/retention, recover using known history |
| Browser cannot read Testnet | Check RPC connectivity and use local CLI; do not display sample results as live |

See [security](../SECURITY.md) for vulnerability reporting.
