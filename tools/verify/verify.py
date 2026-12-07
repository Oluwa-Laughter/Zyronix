"""Independent Groth16 verification of Zyronix reference artifacts using py_ecc.

This verifies a mathematical statement under a supplied key. It does not authenticate
the circuit, setup, benchmark, deployment, certificate, or subject.
"""
import argparse
import json
import re
import sys
from pathlib import Path

from py_ecc.optimized_bn128 import (
    FQ, FQ2, FQ12, Z1, add, multiply, neg, is_inf, is_on_curve,
    b, b2, curve_order, field_modulus, pairing, final_exponentiate,
)


def limbs(value, count, modulus):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-fA-F]{"+str(64*count)+r"}",value):
        raise ValueError(f"expected {count*32} bytes of hexadecimal")
    result = [int(value[i:i+64],16) for i in range(0,len(value),64)]
    if any(x >= modulus for x in result):
        raise ValueError("noncanonical field element")
    return result


def scalar(value):
    return limbs(value,1,curve_order)[0]


def g1(value):
    x,y = limbs(value,2,field_modulus)
    point = (FQ(x),FQ(y),FQ.one())
    if (x == 0 and y == 0) or not is_on_curve(point,b):
        raise ValueError("invalid or identity G1 point")
    return point


def g2(value):
    x1,x0,y1,y0 = limbs(value,4,field_modulus)
    # CAP-0074 wire format is imaginary/real; py_ecc takes real/imaginary.
    point = (FQ2([x0,x1]),FQ2([y0,y1]),FQ2.one())
    if not any((x0,x1,y0,y1)) or not is_on_curve(point,b2):
        raise ValueError("invalid or identity G2 point")
    if not is_inf(multiply(point,curve_order)):
        raise ValueError("G2 point outside prime-order subgroup")
    return point


def exact(value, keys):
    if not isinstance(value,dict) or set(value)!=set(keys):
        raise ValueError("unexpected JSON fields")
    return value


def public_inputs(e):
    exact(e,("model_commitment","benchmark_commitment","context","score","evidence","proof"))
    if type(e["score"]) is not int or not 0<=e["score"]<=4:
        raise ValueError("reference score must be an integer 0..4")
    return [scalar(e["model_commitment"]),scalar(e["benchmark_commitment"]),
            scalar(e["context"]),e["score"],scalar(e["evidence"])]


def atlas_inputs(e):
    exact(e,("model_commitment","benchmark_commitment","context","minimum_correct","evidence","proof"))
    if type(e["minimum_correct"]) is not int or not 1<=e["minimum_correct"]<=16:
        raise ValueError("Atlas minimum must be an integer 1..16")
    return [scalar(e["model_commitment"]),scalar(e["benchmark_commitment"]),
            scalar(e["context"]),e["minimum_correct"],scalar(e["evidence"])]


def verify(key,evaluation,relation="reference"):
    if relation=="reference":
        inputs=public_inputs(evaluation)
    elif relation=="atlas16-threshold":
        inputs=atlas_inputs(evaluation)
    else:
        raise ValueError("unsupported relation")
    exact(key,("alpha","beta","gamma","delta","ic"))
    if not isinstance(key["ic"],list) or len(key["ic"])!=6:
        raise ValueError("reference key requires six IC points")
    proof=exact(evaluation["proof"],("a","b","c"))
    alpha,beta,gamma,delta=g1(key["alpha"]),g2(key["beta"]),g2(key["gamma"]),g2(key["delta"])
    pa,pb,pc=g1(proof["a"]),g2(proof["b"]),g1(proof["c"])
    ic=[g1(p) for p in key["ic"]]
    acc=ic[0]
    for point,s in zip(ic[1:],inputs):
        acc=add(acc,multiply(point,s))
    miller=FQ12.one()
    for q,p in ((pb,neg(pa)),(beta,alpha),(gamma,acc),(delta,pc)):
        miller*=pairing(q,p,final_exponentiate=False)
    return final_exponentiate(miller)==FQ12.one()


def read_json(path):
    with path.open("rb") as f:
        raw=f.read(65537)
    if len(raw)>65536:
        raise ValueError("artifact exceeds 64 KiB")
    def reject_duplicates(pairs):
        out={}
        for k,v in pairs:
            if k in out: raise ValueError("duplicate JSON field")
            out[k]=v
        return out
    return json.loads(raw,object_pairs_hook=reject_duplicates)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--relation",choices=("reference","atlas16-threshold"),default="reference")
    p.add_argument("key",type=Path)
    p.add_argument("evaluation",type=Path)
    args=p.parse_args()
    try:
        valid=verify(read_json(args.key),read_json(args.evaluation),args.relation)
    except (OSError,ValueError,TypeError,KeyError):
        print(json.dumps({"valid":False,"error":"malformed_artifact","scope":"supplied_key_only"}))
        return 2
    print(json.dumps({"valid":valid,"scope":"supplied_key_only","relation":args.relation,"on_chain":False}))
    return 0 if valid else 1


if __name__=="__main__": sys.exit(main())
