"""Structural inspection only; never a proof, key-provenance or policy check."""
import re

BN_FR = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001
BN_FP = 0x30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47
BLS_FR = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001
BLS_FP = 0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab
RELATIONS = {
    "bn254-reference-exact-v1": ("bn254", 4, "score", 0, 32, BN_FR, BN_FP),
    "atlas16-threshold-v1": ("bn254", 16, "minimum_correct", 1, 32, BN_FR, BN_FP),
    "bls-reference-exact-v1": ("bls12-381", 4, "score", 0, 48, BLS_FR, BLS_FP),
    "atlas16-bls12-381-threshold-v1": ("bls12-381", 16, "minimum_correct", 1, 48, BLS_FR, BLS_FP),
}


def record(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        raise ValueError("Unexpected proof-package fields")
    return value


def hex_value(value, width):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{%d}" % (2 * width), value):
        raise ValueError("Noncanonical hexadecimal encoding")
    return value


def scalar(value, modulus):
    s = hex_value(value, 32)
    if int(s, 16) >= modulus:
        raise ValueError("Noncanonical scalar")
    return s


def point(value, limbs, width, modulus):
    s = hex_value(value, limbs * width)
    if not any(c != "0" for c in s):
        raise ValueError("Identity or zero point encoding")
    if any(int(s[i:i + 2 * width], 16) >= modulus for i in range(0, len(s), 2 * width)):
        raise ValueError("Noncanonical coordinate")


def inspect_public_proof(value, expected):
    """Expected relation must come from caller configuration, not the package."""
    if not isinstance(expected, str) or expected not in RELATIONS:
        raise ValueError("Unsupported expected relation")
    curve, rows, metric, minimum, width, fr, fp = RELATIONS[expected]
    p = record(value, ("curve", "relation", "key", "evaluation"))
    if p["curve"] != curve or p["relation"] != expected:
        raise ValueError("Curve or relation mismatch")
    k = record(p["key"], ("alpha", "beta", "gamma", "delta", "ic"))
    e = record(p["evaluation"], ("model_commitment", "benchmark_commitment", "context", metric, "evidence", "proof"))
    proof = record(e["proof"], ("a", "b", "c"))
    count = e[metric]
    if type(count) is not int or not minimum <= count <= rows:
        raise ValueError("Metric outside relation bounds")
    if not isinstance(k["ic"], list) or len(k["ic"]) != 6:
        raise ValueError("Expected six IC points")
    for p in (k["alpha"], *k["ic"], proof["a"], proof["c"]):
        point(p, 2, width, fp)
    for p in (k["beta"], k["gamma"], k["delta"], proof["b"]):
        point(p, 4, width, fp)
    public_inputs = [scalar(e["model_commitment"], fr), scalar(e["benchmark_commitment"], fr),
                     scalar(e["context"], fr), f"{count:064x}", scalar(e["evidence"], fr)]
    return {"scope": "encoding_only", "curve": curve, "relation": expected,
            "benchmarkRows": rows, "metric": metric, "publicInputs": public_inputs}
