import { test } from "node:test";
import assert from "node:assert/strict";
import { policyVerdict } from "./logic.ts";

const baseline = { reference: true, policyId: "policy", expectedSubject: "subject",
  revoked: false, profileActive: true, policyExists: true, satisfied: true };

test("only reference policy with explicit subject and true verdict succeeds", () => {
  assert.equal(policyVerdict(baseline).style, "good");
  assert.equal(policyVerdict({...baseline, expectedSubject: ""}).label, "Subject required");
  assert.equal(policyVerdict({...baseline, policyId: ""}).style, "");
});
test("arbitrary contract cannot supply trusted positive verdict", () => {
  assert.equal(policyVerdict({...baseline, reference: false}).label, "Untrusted contract");
  assert.equal(policyVerdict({...baseline, reference: false}).style, "bad");
});
test("revocation and disabled profile override positive results", () => {
  assert.equal(policyVerdict({...baseline, revoked: true}).label, "Revoked");
  assert.equal(policyVerdict({...baseline, profileActive: false}).label, "Profile disabled");
});
test("missing or unsatisfied policy never succeeds", () => {
  assert.equal(policyVerdict({...baseline, policyExists: false}).label, "Policy unavailable");
  assert.equal(policyVerdict({...baseline, satisfied: false}).label, "Policy unsatisfied");
  assert.equal(policyVerdict({...baseline, satisfied: undefined}).style, "bad");
});
