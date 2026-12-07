export type Verdict = { label: string; description: string; style: "" | "good" | "bad" };

export function policyVerdict(input: {
  reference: boolean;
  policyId: string;
  expectedSubject: string;
  revoked: boolean;
  profileActive: boolean;
  policyExists?: boolean;
  satisfied?: boolean;
}): Verdict {
  if (!input.reference) return { label: "Untrusted contract",
    description: "This is an arbitrary contract response, not a Zyronix reference verification. No policy verdict is asserted.", style: "bad" };
  if (input.revoked) return { label: "Revoked", description: "The certificate is revoked and cannot authorize a trust policy.", style: "bad" };
  if (!input.profileActive) return { label: "Profile disabled", description: "The evaluation profile is not active.", style: "bad" };
  if (!input.policyId) return { label: "Certificate found", description: "Provide a policy and independently expected subject to evaluate current trust rules.", style: "" };
  if (!input.expectedSubject) return { label: "Subject required", description: "Enter the address you intend to authorize; a certificate's own subject is not independent identity evidence.", style: "" };
  if (!input.policyExists) return { label: "Policy unavailable", description: "The reference contract returned no policy for this ID.", style: "bad" };
  if (input.satisfied === true) return { label: "Policy satisfied", description: "The reference contract returned true for the explicitly supplied subject and policy.", style: "good" };
  return { label: "Policy unsatisfied", description: "The reference contract returned false for the supplied subject, certificate and policy.", style: "bad" };
}
