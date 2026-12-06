import { StrKey } from "@stellar/stellar-sdk";
import { ZyronixClient } from "../sdk/typescript/src/index.js";

interface Example {
  contract: string;
  certificate: string;
  policy: string;
  source: string;
  transactions: { certify: { hash: string } };
}

const element = <T extends HTMLElement>(name: string) => document.getElementById(name) as T;
const form = element<HTMLFormElement>("lookup");
const contract = element<HTMLInputElement>("contract");
const certificate = element<HTMLInputElement>("certificate");
const policy = element<HTMLInputElement>("policy");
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
  details.hidden = true;
  if (!example) return;
  if (!StrKey.isValidContract(contractId) || !/^[a-f0-9]{64}$/.test(certificateId) ||
      (policyId && !/^[a-f0-9]{64}$/.test(policyId))) {
    renderStatus("Check the inputs", "Enter a Stellar contract address and 64-character hexadecimal identifiers.", "bad");
    return;
  }

  submitButton.disabled = sampleButton.disabled = true;
  renderStatus("Checking", "Reading the contract from Stellar Testnet…");
  try {
    const client = new ZyronixClient(contractId, example.source);
    const cert = await client.certificate(certificateId);
    if (!cert) {
      renderStatus("Certificate unavailable", "The contract returned no certificate for this ID.", "bad");
      return;
    }
    element("score").textContent = String(cert.score);
    element("subject").textContent = cert.subject;
    element("profile").textContent = cert.profile;
    element("issued").textContent = cert.issued_at.toLocaleString();
    const active = await client.profileActive(cert.profile);
    element("certificate-status").textContent = cert.revoked ? "Revoked" : active ? "Active" : "Profile disabled";
    transaction.hidden = !(contractId === example.contract && certificateId === example.certificate);
    transaction.href = `https://stellar.expert/explorer/testnet/tx/${example.transactions.certify.hash}`;
    details.hidden = false;

    if (!policyId) {
      renderStatus("Certificate found", "Enter a policy ID to evaluate the current trust rules.");
    } else {
      const rules = await client.policy(policyId);
      if (!rules) {
        renderStatus("Policy unavailable", "The certificate exists. The contract returned no policy for this ID.", "bad");
      } else if (await client.satisfies(policyId, certificateId, cert.subject)) {
        renderStatus("Policy satisfied", "The certificate satisfies the contract’s current trust rules.", "good");
      } else {
        renderStatus("Policy unsatisfied", "The contract returned false for this certificate and policy.", "bad");
      }
    }
    const url = new URL(window.location.href);
    url.search = new URLSearchParams({ contract: contractId, certificate: certificateId, policy: policyId }).toString();
    window.history.replaceState(null, "", url);
  } catch (error) {
    const description = error instanceof Error && /restoration/i.test(error.message)
      ? "The contract or its records require ledger restoration."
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
    } else {
      loadExample();
    }
    await lookup();
  } catch {
    renderStatus("Configuration unavailable", "Reload this page to try again.", "bad");
  }
}

void initialize();
