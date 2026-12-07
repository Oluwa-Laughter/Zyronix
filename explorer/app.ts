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
const kindSelect = element<HTMLSelectElement>("record-kind");
const policy = element<HTMLInputElement>("policy");
const expected = element<HTMLInputElement>("expected-subject");
const sampleButton = element<HTMLButtonElement>("sample");
const submitButton = element<HTMLButtonElement>("submit");
const status = element("status");
const message = element("message");
const details = element("details");
const registryDetails = element("registry-details");
const transaction = element<HTMLAnchorElement>("transaction");

function renderStatus(label: string, description: string, style = "") {
  status.textContent = label;
  status.className = style ? `tag ${style}` : "tag";
  message.textContent = description;
}

let example: Example | undefined;
const recordNames = {
  certificate: "Certificate", model: "Model", benchmark: "Benchmark", profile: "Profile", policy: "Policy",
} as const;
type RecordKind = keyof typeof recordNames;

function updateKind(value: string) {
  const kind = Object.hasOwn(recordNames, value) ? value as RecordKind : "certificate";
  kindSelect.value = kind;
  element("record-id-label").textContent = `${recordNames[kind]} ID`;
  element("policy-fields").hidden = kind !== "certificate";
  submitButton.textContent = kind === "certificate" ? "Check certificate" : "Look up record";
}

async function registryRows(client: ZyronixClient, kind: Exclude<RecordKind, "certificate">, identifier: string) {
  if (kind === "model" || kind === "benchmark") {
    const artifact = await client.artifact(kind, identifier);
    return artifact && { Owner: artifact.owner, Commitment: artifact.commitment };
  }
  if (kind === "profile") {
    const profile = await client.profile(identifier);
    return profile && {
      Model: profile.model, Benchmark: profile.benchmark, Circuit: profile.circuit,
      Status: await client.profileActive(identifier) ? "Active" : "Disabled",
    };
  }
  const rule = await client.policy(identifier);
  return rule && {
    Profile: rule.profile, "Minimum correct rows": String(rule.min_score),
    "Maximum age in ledgers": String(rule.max_age_ledgers), Status: rule.active ? "Active" : "Inactive",
  };
}

async function lookup() {
  const contractId = contract.value.trim();
  const certificateId = certificate.value.trim().toLowerCase();
  const kind = kindSelect.value as RecordKind;
  const policyId = kind === "certificate" ? policy.value.trim().toLowerCase() : "";
  const expectedSubject = kind === "certificate" ? expected.value.trim() : "";
  details.hidden = true;
  registryDetails.hidden = true;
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
    const url = new URL(window.location.href);
    if (kind !== "certificate") {
      const rows = await registryRows(client, kind, certificateId);
      if (!rows) {
        renderStatus("Record unavailable", "The contract returned no record for this ID.", "bad");
        return;
      }
      registryDetails.replaceChildren(...Object.entries(rows).map(([name, value]) => {
        const row = document.createElement("div");
        const label = document.createElement("dt");
        const detail = document.createElement("dd");
        label.textContent = name;
        detail.textContent = value;
        row.append(label, detail);
        return row;
      }));
      registryDetails.hidden = false;
      renderStatus("Record found", "Read from the selected contract on Stellar Testnet.");
      url.search = new URLSearchParams({ contract: contractId, type: kind, id: certificateId }).toString();
      window.history.replaceState(null, "", url);
      return;
    }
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
    url.search = new URLSearchParams({ contract: contractId, certificate: certificateId, policy: policyId, subject: expectedSubject }).toString();
    window.history.replaceState(null, "", url);
  } catch (error) {
    details.hidden = true;
    registryDetails.hidden = true;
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
  updateKind("certificate");
  contract.value = example.contract;
  certificate.value = example.certificate;
  policy.value = example.policy;
  expected.value = example.stored.subject;
}

form.addEventListener("submit", (event) => { event.preventDefault(); void lookup(); });
kindSelect.addEventListener("change", () => updateKind(kindSelect.value));
sampleButton.addEventListener("click", () => { loadExample(); void lookup(); });

async function initialize() {
  submitButton.disabled = sampleButton.disabled = true;
  try {
    const response = await fetch("./testnet.json");
    if (!response.ok) throw new Error("Example unavailable");
    example = await response.json() as Example;
    const query = new URLSearchParams(window.location.search);
    if (query.has("contract") && (query.has("certificate") || query.has("id"))) {
      updateKind(query.get("type") ?? "certificate");
      contract.value = query.get("contract") ?? "";
      certificate.value = query.get("certificate") ?? query.get("id") ?? "";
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
