# Veil16 private metric thresholds (experimental)

Three separately keyed BLS12-381 Groth16 relations prove a positive minimum in basis points (1..10,000) over sixteen ordered rows of the same bounded classifier used in Atlas16. Precision = TP/(TP+FP), recall = TP/(TP+FN), F1 = 2TP/(2TP+FP+FN). A zero denominator is undefined and always denied, including when the numerator is zero. No division or floating-point arithmetic is used in the circuit.

The constrained prediction and label bits determine mutually exclusive confusion indicators. Counts are private. The denominator is constrained to 1..32, public minimum to 1..10000, and numerator*10000 - denominator*minimum to be nonnegative using a 20-bit offset comparison. All values are far below the scalar modulus. The model and benchmark commitments are compatible with Atlas16 (domains 2011/2012); evidence uses distinct domains 3013/3014/3015. The public input order remains model, benchmark, context, minimum_bps, evidence. Each metric relation has its own proving and verification key, and only the expected externally chosen relation is verified. Never admit these keys under existing accuracy profiles.

From experiments/bls12-381:

    cargo test --locked -p zyronix-bls-prover
    cargo build --locked -p zyronix-bls-prover
    python3 -m pip install -r requirements.txt
    bash metrics-smoke.sh target/debug/zyronix-bls-prover

CLI metrics-setup KIND KEY creates a local development setup. metrics-prove KIND KEY WITNESS CONTEXT_HEX MINIMUM_BPS emits the public envelope with its key. metrics-describe KIND measures constraints. The smoke checks actual proofs with py_ecc and rejects altered statements. No private counts, model or dataset rows are exported. Repeated threshold probes can reveal a metric; salts, data quality, reviewed setup and approved relation admission remain necessary. The metrics are off-chain supplied-key research only; no production certification, arbitrary ML model support or deployed contract claim.
