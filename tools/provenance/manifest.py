"""Local, unreviewed setup integrity manifest. Never an MPC ceremony verifier."""
import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

SOURCES = ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml",
           "crates/prover/Cargo.toml", "crates/prover/src/lib.rs", "crates/prover/src/main.rs", "crates/prover/src/atlas.rs")
PUBLIC_INPUTS = ["model_commitment", "benchmark_commitment", "context", "score", "evidence"]
VERSION = "zyronix-setup-manifest-v1"
HEX64 = re.compile(r"[a-f0-9]{64}")


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()


def sha(value):
    return hashlib.sha256(value).hexdigest()


def file_hash(path, maximum=64*1024*1024):
    h=hashlib.sha256()
    total=0
    with Path(path).open("rb") as f:
        while chunk:=f.read(65536):
            total+=len(chunk)
            if total>maximum:
                raise ValueError("file exceeds allowed size")
            h.update(chunk)
    return h.hexdigest()


def json_file(path):
    with Path(path).open("rb") as f:
        raw=f.read(1048577)
    if len(raw)>1048576:
        raise ValueError("JSON artifact exceeds allowed size")
    def unique(pairs):
        out={}
        for k,v in pairs:
            if k in out: raise ValueError("duplicate JSON key")
            out[k]=v
        return out
    return json.loads(raw,object_pairs_hook=unique)


def invoke(prover,*args):
    # The caller explicitly selects a trusted local binary. No shell expansion.
    proc=subprocess.run([str(Path(prover).resolve()),*map(str,args)],capture_output=True,check=True,timeout=120)
    if len(proc.stdout)>16*1024*1024:
        raise ValueError("prover output exceeds allowed size")
    return json.loads(proc.stdout)


def validate_key(key):
    if not isinstance(key,dict) or set(key)!={"alpha","beta","gamma","delta","ic"}:
        raise ValueError("invalid verification key shape")
    def point(value,width):
        if not isinstance(value,str) or not re.fullmatch(r"[a-f0-9]{"+str(width)+r"}",value):
            raise ValueError("expected canonical lowercase point encoding")
    point(key["alpha"],128)
    for k in ("beta","gamma","delta"): point(key[k],256)
    if not isinstance(key["ic"],list) or len(key["ic"])!=6:
        raise ValueError("expected six IC points")
    for value in key["ic"]: point(value,128)


def public_fields(root,prover,vk):
    root=Path(root)
    sources={p:file_hash(root/p) for p in SOURCES}
    shape=invoke(prover,"describe")
    if shape.get("format")!="zyronix-r1cs-v1" or shape.get("public_inputs")!=PUBLIC_INPUTS:
        raise ValueError("unsupported circuit descriptor")
    counts={k:shape[k] for k in ("instance_variables","witness_variables","constraints")}
    if any(type(v) is not int or v<1 for v in counts.values()) or counts["instance_variables"]!=6:
        raise ValueError("invalid constraint counts")
    if any(len(shape[k])!=counts["constraints"] for k in ("a","b","c")):
        raise ValueError("constraint matrix length mismatch")
    key=json_file(vk)
    validate_key(key)
    return {"format":VERSION,"setup_status":"local_unreviewed","sources":sources,
            "profile_circuit":sources["crates/prover/src/lib.rs"],
            "prover_sha256":file_hash(prover),
            "constraints_sha256":sha(canonical(shape)),"constraint_counts":counts,
            "verification_key_sha256":sha(canonical(key)),
            "public_inputs":PUBLIC_INPUTS}


def create(root,prover,vk,pk):
    fields=public_fields(root,prover,vk)
    if invoke(prover,"key-info",pk)!=json_file(vk):
        raise ValueError("verification key differs from the proving key's embedded key")
    return {**fields,"proving_key_sha256":file_hash(pk)}


def verify(manifest,root,prover,vk,pk=None):
    expected=public_fields(root,prover,vk)
    if not isinstance(manifest,dict) or set(manifest)!=set(expected)|{"proving_key_sha256"}:
        raise ValueError("unexpected manifest schema")
    for k,v in expected.items():
        if manifest[k]!=v:
            raise ValueError("manifest mismatch: "+k)
    digest=manifest["proving_key_sha256"]
    if not isinstance(digest,str) or not HEX64.fullmatch(digest):
        raise ValueError("invalid proving key digest")
    if pk is not None:
        if file_hash(pk)!=digest or invoke(prover,"key-info",pk)!=json_file(vk):
            raise ValueError("proving key integrity or key correspondence failed")
    return {"integrity":"matched","proving_key_checked":pk is not None,
            "ceremony_verified":False,"production_ready":False,
            "manifest_sha256":sha(canonical(manifest))}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command",choices=("create","verify"))
    parser.add_argument("--root",type=Path,default=Path("."))
    parser.add_argument("--prover",type=Path,required=True)
    parser.add_argument("--vk",type=Path,required=True)
    parser.add_argument("--pk",type=Path)
    parser.add_argument("--manifest",type=Path)
    args=parser.parse_args()
    try:
        if args.command=="create":
            if args.pk is None: raise ValueError("create requires --pk")
            output=create(args.root,args.prover,args.vk,args.pk)
        else:
            if args.manifest is None: raise ValueError("verify requires --manifest")
            output=verify(json_file(args.manifest),args.root,args.prover,args.vk,args.pk)
        print(json.dumps(output,indent=2,sort_keys=True))
        return 0
    except (ValueError,OSError,KeyError,TypeError,subprocess.SubprocessError) as e:
        print(f"provenance: {e}",file=sys.stderr)
        return 2


if __name__=="__main__": sys.exit(main())
