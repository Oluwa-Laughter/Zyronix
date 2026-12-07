"""Prepare private reference-circuit witnesses from bounded integer ML data."""
import argparse
import csv
import json
import os
import secrets
import sys
from pathlib import Path

FR = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001
MAX_TRAIN = 4096
GRID = (0, 1, 2, 3, 4, 8, 16, 32, 64, 128, 255)


def byte(value):
    if type(value) is not int or not 0 <= value <= 255:
        raise ValueError("expected unsigned 8-bit integer")
    return value


def model(value):
    if not isinstance(value, dict) or set(value) != {"weights", "bias", "threshold"}:
        raise ValueError("model must contain weights, bias, threshold")
    if not isinstance(value["weights"], list) or len(value["weights"]) != 2:
        raise ValueError("expected exactly two weights")
    return {"weights": [byte(x) for x in value["weights"]],
            "bias": byte(value["bias"]), "threshold": byte(value["threshold"])}


def read_rows(path, maximum):
    with open(path, newline="", encoding="utf-8") as handle:
        reader = csv.reader(handle)
        if next(reader, None) != ["x0", "x1", "label"]:
            raise ValueError("CSV header must be x0,x1,label")
        rows = []
        for line in reader:
            if len(rows) >= maximum:
                raise ValueError("row limit exceeded")
            if len(line) != 3 or any(not x.isascii() or not x.isdecimal() or len(x) > 3 for x in line):
                raise ValueError("expected three unsigned decimal integers per row")
            x, y, label = map(int, line)
            if label not in (0, 1):
                raise ValueError("label must be 0 or 1")
            rows.append({"features": [byte(x), byte(y)], "label": bool(label)})
    if not rows:
        raise ValueError("empty dataset")
    return rows


def predict(m, row):
    return sum(w*x for w, x in zip(m["weights"], row["features"])) + m["bias"] >= m["threshold"]


def metrics(m, rows):
    tp = tn = fp = fn = 0
    for row in rows:
        prediction = predict(m, row)
        if prediction and row["label"]: tp += 1
        elif not prediction and not row["label"]: tn += 1
        elif prediction: fp += 1
        else: fn += 1
    def ratio(a, b):
        return {"numerator": a, "denominator": b} if b else None
    return {"rows": len(rows), "score": tp+tn, "tp": tp, "tn": tn, "fp": fp, "fn": fn,
            "accuracy": ratio(tp+tn, len(rows)), "precision": ratio(tp, tp+fp),
            "recall": ratio(tp, tp+fn), "f1": ratio(2*tp, 2*tp+fp+fn),
            "cryptographically_verified": False}


def fit(rows):
    """Deterministic coarse grid weights, exact threshold search, zero bias.

    Uses training rows only. Histograms reduce threshold search to O(256)
    per pair of weights, and cap the work regardless of feature magnitude.
    """
    best = None
    for a in GRID:
        for b in GRID:
            pos, neg = [0]*256, [0]*256
            for row in rows:
                x, y = row["features"]
                bucket = min(255, a*x+b*y)
                (pos if row["label"] else neg)[bucket] += 1
            correct = sum(pos)
            for t in range(256):
                if t:
                    correct += neg[t-1]-pos[t-1]
                # Stable tie break: lower complexity, then lexicographic order.
                rank = (-correct, a+b, a, b, t)
                if best is None or rank < best[0]:
                    best = (rank, {"weights": [a,b], "bias": 0, "threshold": t})
    return best[1]


def salt():
    return f"{secrets.randbelow(FR-1)+1:064x}"


def private_write(path, value):
    # Exclusive creation and mode 0600 at creation, never overwrite or follow a symlink.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(value, handle, indent=2)
        handle.write("\n")


def prepare(m, rows, path, expected_rows=4):
    m = model(m)
    if expected_rows not in (4, 16) or len(rows) != expected_rows:
        raise ValueError("benchmark row count does not match selected relation")
    a, b = salt(), salt()
    while a == b:
        b = salt()
    private_write(path, {**m, "rows": rows, "model_salt": a, "benchmark_salt": b})


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)
    train = sub.add_parser("train", help="fit a restricted model on private training CSV")
    train.add_argument("training", type=Path)
    train.add_argument("output", type=Path)
    witness = sub.add_parser("prepare", help="write a private four-row prover witness")
    witness.add_argument("model", type=Path)
    witness.add_argument("benchmark", type=Path)
    witness.add_argument("output", type=Path)
    atlas = sub.add_parser("prepare-atlas", help="write a private 16-row experimental threshold witness")
    atlas.add_argument("model", type=Path)
    atlas.add_argument("benchmark", type=Path)
    atlas.add_argument("output", type=Path)
    report = sub.add_parser("evaluate", help="explicitly reveal local metrics to stdout; not a proof")
    report.add_argument("model", type=Path)
    report.add_argument("dataset", type=Path)
    try:
        args = p.parse_args()
        if args.command == "train":
            private_write(args.output, fit(read_rows(args.training, MAX_TRAIN)))
        elif args.command in ("prepare", "prepare-atlas"):
            size = 16 if args.command == "prepare-atlas" else 4
            prepare(model(json.loads(args.model.read_text())), read_rows(args.benchmark, size), args.output, size)
        else:
            print(json.dumps(metrics(model(json.loads(args.model.read_text())), read_rows(args.dataset, MAX_TRAIN)), indent=2))
        return 0
    except (ValueError, OSError, csv.Error) as exc:
        # Do not echo raw input rows or model values.
        print(f"zyronix-ml: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
