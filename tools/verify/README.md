# Independent Groth16 verifier

This optional Python implementation verifies the exact five-input reference relation using py_ecc, not Arkworks or the Soroban host. It checks canonical scalar/coordinate encodings, on-curve points, G2 subgroup membership, key shape, and the four-pair Groth16 equation. It does not authenticate setup provenance, verify model quality, read chain state, or authorize an AI capability.

Install in a separate environment:

    python3 -m venv .venv-verify
    .venv-verify/bin/python -m pip install -r tools/verify/requirements.txt
    .venv-verify/bin/python tools/verify/verify.py path/to/vk.json path/to/evaluation.json
    .venv-verify/bin/python -m unittest discover -s tools/verify -v

Exit 0: pairing equation accepted; 1: well-formed but invalid proof; 2: malformed artifact. Public JSON only. Never send the witness or proving key to this verifier. The fixtures are generated with a local development setup; their key must not be admitted to a production profile.

References: [CAP-0074](https://github.com/stellar/stellar-protocol/blob/master/core/cap-0074.md), [py_ecc](https://github.com/ethereum/py_ecc), [Groth16](https://eprint.iacr.org/2016/260).

For the experimental Atlas16 relation, select `--relation atlas16-threshold`. It requires a public `minimum_correct` in 1–16 and does not accept a `score` field. See [Atlas16](../../docs/atlas.md). This is an explicit local proof format, not a v1 certificate claim.
