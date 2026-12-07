# Local machine learning preparation

This dependency-free tool connects bounded integer binary classification data to the existing Arkworks reference circuit. It does not itself prove or certify anything. The included CSVs are synthetic and public.

Use a separately controlled private directory outside the repository. From the repository root:

    umask 077
    work=$(mktemp -d)
    python3 tools/ml/prepare.py train examples/ml/training.csv "$work/model.secret"
    python3 tools/ml/prepare.py prepare examples/ml/model.json examples/ml/benchmark.csv "$work/witness.secret"
    cargo build --locked -p zyronix-prover
    target/debug/zyronix-prover commitments "$work/witness.secret"
    target/debug/zyronix-prover setup "$work/key.secret" > "$work/vk.json"

The prepare example deliberately uses the known reference model rather than the trained model. To evaluate your fitted model, pass "$work/model.secret" instead. The training command searches a documented finite grid of nonnegative weights, fits an integer threshold and fixes bias to zero. It is not a general neural-network trainer. Keep training and evaluation data independently governed; never tune on a sealed benchmark and report the resulting score as an independent result.

CSV fields: x0,x1,label. Features and model parameters are exact unsigned integers 0–255. Labels are 0 or 1. The reference witness contains exactly four ordered benchmark rows and independently sampled nonzero BN254 scalar salts. The output is created exclusively with mode 0600 on POSIX. On a shared or untrusted host, OS permissions alone are insufficient.

To see local (unproven) accuracy, precision, recall and F1 explicitly:

    python3 tools/ml/prepare.py evaluate examples/ml/model.json examples/ml/benchmark.csv

Only the count of correct predictions is proved in the current circuit; the other metrics are diagnostics. The evaluate command prints sensitive aggregate data, so do not redirect its output into public logs for confidential datasets. See [Testnet workflow](../../docs/testnet.md) for profile registration, context binding and proof submission. Never share private witnesses or salts.

Tests: python3 -m unittest discover -s tools/ml -v

## Atlas16 experiment

Use `prepare-atlas` instead of `prepare` with exactly sixteen rows. See [Atlas16](../../docs/atlas.md). The v1 witness and Atlas witness are not interchangeable. The same CSV integer domain and private file creation rules apply.
