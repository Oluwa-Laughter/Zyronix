import { StrKey } from "@stellar/stellar-sdk";
import { ZyronixClient } from "../sdk/typescript/src/index.js";
import { policyVerdict } from "./logic.js";

interface Example {
  contract: string;
  certificate: string;
  policy: string;
  source: string;
  stored: { subject: string };
  transactions: { certify: { hash: string } };
}

const element = <T extends HTMLElement>(name: string) => document.getElementById(name) as T;
const form = element<HTMLFormElement>("lookup");
const contract = element<HTMLInputElement>("contract");
const certificate = element<HTMLInputElement>("certificate");
const policy = element<HTMLInputElement>("policy");
const expected = element<HTMLInputElement>("expected-subject");
const sampleButton = element<HTMLButtonElement>("sample");
const submitButton = element<HTMLButtonElement>("submit");
const status = element("status");
const message = element("message");
const details = element("details");
const transaction = element<HTMLAnchorElement>("transaction");

function renderStatus(label: string, description: string, style = "") {
  status.textContent = label;
  status.className = style ? `tag ${style}` : "tag";
  message.textContent = description;
}

let example: Example | undefined;

async function lookup() {
  const contractId = contract.value.trim();
  const certificateId = certificate.value.trim().toLowerCase();
  const policyId = policy.value.trim().toLowerCase();
  const expectedSubject = expected.value.trim();
  details.hidden = true;
  transaction.hidden = true;
  if (!example) return;
  const reference = contractId === example.contract;
  element("scope").textContent = reference
    ? "Reference deployment (Testnet; experimental)"
    : "Custom contract — untrusted response";
  if (!StrKey.isValidContract(contractId) || !/^[a-f0-9]{64}$/.test(certificateId) ||
      (policyId && !/^[a-f0-9]{64}$/.test(policyId)) ||
      (expectedSubject && !StrKey.isValidEd25519PublicKey(expectedSubject) && !StrKey.isValidContract(expectedSubject))) {
    renderStatus("Check the inputs", "Enter valid Stellar addresses and 64-character hexadecimal identifiers.", "bad");
    return;
  }

  submitButton.disabled = sampleButton.disabled = true;
  renderStatus("Checking", "Reading the selected contract from Stellar Testnet…");
  try {
    const client = new ZyronixClient(contractId, example.source);
    const cert = await client.certificate(certificateId);
    if (!cert) {
      renderStatus("Certificate unavailable", "The contract returned no certificate for this ID.", "bad");
      return;
    }
    element("score").textContent = String(cert.score);
    element("denominator").textContent = reference ? " / 4 (reference circuit)" : " (reported)";
    element("subject").textContent = cert.subject;
    element("profile").textContent = cert.profile;
    element("issued").textContent = cert.issued_at.toLocaleString();
    element("evidence").textContent = cert.evidence;
    element("nonce").textContent = cert.nonce;
    const active = await client.profileActive(cert.profile);
    element("certificate-status").textContent = cert.revoked ? "Revoked" : active ? "Profile active" : "Profile disabled";
    transaction.hidden = !(reference && certificateId === example.certificate);
    transaction.href = `https://stellar.expert/explorer/testnet/tx/${example.transactions.certify.hash}`;
    details.hidden = false;

    let policyExists: boolean | undefined;
    let satisfied: boolean | undefined;
    if (reference && policyId && expectedSubject && !cert.revoked && active) {
      const rules = await client.policy(policyId);
      policyExists = rules !== null;
      if (policyExists) satisfied = await client.satisfies(policyId, certificateId, expectedSubject);
    }
    const verdict = policyVerdict({ reference, policyId, expectedSubject, revoked: cert.revoked,
      profileActive: active, policyExists, satisfied });
    renderStatus(verdict.label, verdict.description, verdict.style);
    const url = new URL(window.location.href);
    url.search = new URLSearchParams({ contract: contractId, certificate: certificateId, policy: policyId, subject: expectedSubject }).toString();
    window.history.replaceState(null, "", url);
  } catch (error) {
    details.hidden = true;
    transaction.hidden = true;
    const description = error instanceof Error && /restoration/i.test(error.message)
      ? "The contract or its records require ledger restoration. No trust verdict is available."
      : "Confirm the contract is on Testnet and try again. Testnet resets can remove older deployments.";
    renderStatus("Ledger read failed", description, "bad");
  } finally {
    submitButton.disabled = sampleButton.disabled = false;
  }
}

function loadExample() {
  if (!example) return;
  contract.value = example.contract;
  certificate.value = example.certificate;
  policy.value = example.policy;
  expected.value = example.stored.subject;
}

form.addEventListener("submit", (event) => { event.preventDefault(); void lookup(); });
sampleButton.addEventListener("click", () => { loadExample(); void lookup(); });

async function initialize() {
  submitButton.disabled = sampleButton.disabled = true;
  try {
    const response = await fetch("./testnet.json");
    if (!response.ok) throw new Error("Example unavailable");
    example = await response.json() as Example;
    const query = new URLSearchParams(window.location.search);
    if (query.has("contract") && query.has("certificate")) {
      contract.value = query.get("contract") ?? "";
      certificate.value = query.get("certificate") ?? "";
      policy.value = query.get("policy") ?? "";
      expected.value = query.get("subject") ?? "";
    } else {
      loadExample();
    }
    submitButton.disabled = sampleButton.disabled = false;
    await lookup();
  } catch {
    renderStatus("Configuration unavailable", "Reload this page to try again.", "bad");
  }
}

void initialize();
