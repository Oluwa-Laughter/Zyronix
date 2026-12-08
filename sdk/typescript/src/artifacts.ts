/** Structural proof-package inspection only. No cryptographic trust decision. */
const BN_FR = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001n;
const BN_FP = 0x30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47n;
const BLS_FR = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;
const BLS_FP = 0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaabn;
const RELATIONS = {
  "bn254-reference-exact-v1": { curve: "bn254", rows: 4, metric: "score", min: 0, width: 32, fr: BN_FR, fp: BN_FP },
  "atlas16-threshold-v1": { curve: "bn254", rows: 16, metric: "minimum_correct", min: 1, width: 32, fr: BN_FR, fp: BN_FP },
  "bls-reference-exact-v1": { curve: "bls12-381", rows: 4, metric: "score", min: 0, width: 48, fr: BLS_FR, fp: BLS_FP },
  "atlas16-bls12-381-threshold-v1": { curve: "bls12-381", rows: 16, metric: "minimum_correct", min: 1, width: 48, fr: BLS_FR, fp: BLS_FP },
} as const;
export type PublicRelation = keyof typeof RELATIONS;

function record(value: unknown, keys: readonly string[]): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw new Error("Expected object");
  const obj = value as Record<string, unknown>;
  if (Object.keys(obj).length !== keys.length || keys.some(k => !Object.hasOwn(obj, k))) {
    throw new Error("Unexpected proof-package fields");
  }
  return obj;
}
function hex(value: unknown, width: number): string {
  if (typeof value !== "string" || value.length !== width * 2 || /[^0-9a-f]/.test(value)) {
    throw new Error("Noncanonical hexadecimal encoding");
  }
  return value;
}
function scalar(value: unknown, modulus: bigint): string {
  const s = hex(value, 32);
  if (BigInt(`0x${s}`) >= modulus) throw new Error("Noncanonical scalar");
  return s;
}
function point(value: unknown, limbs: number, width: number, modulus: bigint): void {
  const s = hex(value, limbs * width);
  if (!/[1-9a-f]/.test(s)) throw new Error("Identity or zero point encoding");
  for (let i = 0; i < s.length; i += 2 * width) {
    if (BigInt(`0x${s.slice(i, i + 2 * width)}`) >= modulus) throw new Error("Noncanonical coordinate");
  }
}
/** The expected relation must come from caller configuration, not the supplied package. */
export function inspectPublicProof(value: unknown, expected: PublicRelation) {
  if (!Object.hasOwn(RELATIONS, expected)) throw new Error("Unsupported expected relation");
  const spec = RELATIONS[expected];
  const p = record(value, ["curve", "relation", "key", "evaluation"]);
  if (p.curve !== spec.curve || p.relation !== expected) throw new Error("Curve or relation mismatch");
  const k = record(p.key, ["alpha", "beta", "gamma", "delta", "ic"]);
  const e = record(p.evaluation, ["model_commitment", "benchmark_commitment", "context", spec.metric, "evidence", "proof"]);
  const proof = record(e.proof, ["a", "b", "c"]);
  const metric = e[spec.metric];
  if (typeof metric !== "number" || !Number.isInteger(metric) || metric < spec.min || metric > spec.rows) {
    throw new Error("Metric outside relation bounds");
  }
  if (!Array.isArray(k.ic) || k.ic.length !== 6) throw new Error("Expected six IC points");
  for (const p of [k.alpha, ...k.ic, proof.a, proof.c]) point(p, 2, spec.width, spec.fp);
  for (const p of [k.beta, k.gamma, k.delta, proof.b]) point(p, 4, spec.width, spec.fp);
  const publicInputs = [scalar(e.model_commitment, spec.fr), scalar(e.benchmark_commitment, spec.fr),
    scalar(e.context, spec.fr), metric.toString(16).padStart(64, "0"), scalar(e.evidence, spec.fr)];
  return { scope: "encoding_only" as const, curve: spec.curve, relation: expected,
    benchmarkRows: spec.rows, metric: spec.metric, publicInputs };
}
