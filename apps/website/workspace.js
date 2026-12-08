/** Read-only workspace helpers. No signing, authorization verdicts or storage. */
import { inspectPublicProof } from "../../sdk/typescript/src/artifacts.js";

export function inspectFiles(key, evaluation, relation) {
  const curve = relation === "bls-reference-exact-v1" || relation === "atlas16-bls12-381-threshold-v1"
    ? "bls12-381" : "bn254";
  if (!evaluation || typeof evaluation !== "object" || Array.isArray(evaluation)) throw new Error("Invalid evaluation");
  const clean = { ...evaluation };
  if (Object.hasOwn(clean, "curve") || Object.hasOwn(clean, "relation")) {
    if (clean.curve !== (curve === "bls12-381" ? "BLS12-381" : "BN254") || clean.relation !== relation) {
      throw new Error("Embedded curve or relation does not match expected relation");
    }
    delete clean.curve;
    delete clean.relation;
  }
  return inspectPublicProof({ curve, relation, key, evaluation: clean }, relation);
}

export function dashboardSnapshot(ledger, certificate, active) {
  if (!Number.isSafeInteger(ledger?.sequence) || ledger.sequence < 1) throw new Error("Invalid live ledger response");
  if (certificate && (!Number.isSafeInteger(certificate.issued_at) || certificate.issued_at < 1 ||
      certificate.issued_at > ledger.sequence || typeof certificate.revoked !== "boolean" || typeof active !== "boolean")) {
    throw new Error("Inconsistent live certificate response");
  }
  return { ledger: ledger.sequence, certificate: certificate ? (certificate.revoked ? "Revoked" : active ? "Profile active" : "Profile disabled") : "Unavailable",
    issuedAt: certificate?.issued_at ?? null, scope: "live_state_only" };
}

export function inspectHistory(body) {
  if (!body || body.status?.authoritative !== false || !Array.isArray(body.events) || body.events.length > 20) throw new Error("Invalid history response");
  const s = body.status;
  if (typeof s.contract !== "string" || typeof s.network !== "string" ||
      !Number.isSafeInteger(s.event_count) || s.event_count < 0 ||
      (s.indexed_through !== null && (!Number.isSafeInteger(s.indexed_through) || s.indexed_through < 1)) ||
      (s.gap !== null && typeof s.gap !== "string")) throw new Error("Invalid index coverage");
  const cursor = x => typeof x === "string" && /^[0-9]{19}-[0-9]{10}$/.test(x);
  if (body.next_cursor !== null && !cursor(body.next_cursor)) throw new Error("Invalid index cursor");
  if (body.events.some(e => !cursor(e?.id) || !["certified","revoked"].includes(e.kind) ||
      typeof e.certificate !== "string" || !/^[0-9a-f]{64}$/.test(e.certificate))) throw new Error("Invalid indexed event");
  return body;
}
