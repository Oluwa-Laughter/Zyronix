import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { setTimeout as wait } from "node:timers/promises";
import { Keypair, Networks, rpc } from "@stellar/stellar-sdk";
import { ZyronixClient, submit } from "../dist/sdk/typescript/src/index.js";
import {
  inspectMaintenance, maintain, maintenanceKeys, parseMaintenanceReceipt,
} from "../dist/cli/maintenance.js";

const [path] = process.argv.slice(2);
const raw = JSON.parse(readFileSync(path, "utf8"));
const rpcUrl = new URL(raw.rpc);
assert.equal(raw.network, "standalone");
assert.equal(rpcUrl.protocol, "http:");
assert.equal(rpcUrl.hostname, "127.0.0.1");
const server = new rpc.Server(rpcUrl.toString(), { allowHttp: true });
const { passphrase, protocolVersion } = await server.getNetwork();
assert.equal(passphrase, Networks.STANDALONE);
assert.ok(Number(protocolVersion) >= 25);
const signer = Keypair.fromSecret(process.env.ZYRONIX_SOURCE_SECRET);
const source = signer.publicKey();
assert.equal(source, raw.source);
const client = new ZyronixClient(raw.contract, source, server, passphrase);
const receipt = parseMaintenanceReceipt(raw);
const initial = await client.certificate(raw.certificate);
assert.equal(initial?.revoked, false);
assert.equal(await client.satisfies(raw.policy, raw.certificate, source), true);

const revocation = await submit(server, client.revoke(raw.certificate), signer, passphrase);
const revoked = await client.certificate(raw.certificate);
assert.equal(revoked?.revoked, true);
const certificateKey = maintenanceKeys(receipt).find(({ name }) => name === "certificate").key;
const [before] = (await server.getLedgerEntries(certificateKey)).entries;
assert.ok(before?.liveUntilLedgerSeq >= revocation.ledger);
const valueBefore = before.val.toXDR("base64");

const options = { maxFee: 1_000_000, source, signer };
const rest = parseMaintenanceReceipt({ ...raw, certificate: undefined });
const renewal = await maintain(server, rest, passphrase, { ...options, action: "renew", extendTo: 250 });
assert.equal(renewal.status, "confirmed");
for (const entry of renewal.after.entries) {
  assert.ok(entry.live_until_ledger >= renewal.transaction.ledger + 250);
}

const deadline = Date.now() + 120_000;
let archived;
while (Date.now() < deadline) {
  const inspected = await inspectMaintenance(server, receipt);
  if (inspected.entries.find(({ name }) => name === "certificate").status === "unavailable") {
    assert.ok(inspected.latest_ledger > before.liveUntilLedgerSeq);
    assert.ok(inspected.entries.filter(({ name }) => name !== "certificate").every(({ status }) => status === "live"));
    archived = inspected;
    break;
  }
  await wait(1_000);
}
assert.ok(archived, "the certificate never expired on the local ledger");
const simulated = await maintain(server, receipt, passphrase, {
  ...options, action: "restore", signer: undefined,
});
assert.equal(simulated.status, "simulated");
assert.deepEqual(simulated.entries, ["certificate"]);

const restored = await maintain(server, receipt, passphrase, { ...options, action: "restore" });
assert.equal(restored.status, "confirmed");
assert.deepEqual(restored.entries, ["certificate"]);
const [after] = (await server.getLedgerEntries(certificateKey)).entries;
assert.equal(after.key.toXDR("base64"), before.key.toXDR("base64"));
assert.equal(after.val.toXDR("base64"), valueBefore);
assert.ok(after.liveUntilLedgerSeq > before.liveUntilLedgerSeq);
assert.deepEqual(await client.certificate(raw.certificate), revoked);
assert.equal(await client.satisfies(raw.policy, raw.certificate, source), false);
const nextRestore = await maintain(server, receipt, passphrase, { ...options, action: "restore" });
assert.equal(nextRestore.status, "no-op");

console.log(JSON.stringify({
  protocol: Number(protocolVersion),
  contract: raw.contract,
  wasm_sha256: raw.wasm_sha256,
  certificate: raw.certificate,
  issued_ledger: initial.issued_at,
  revoke: { hash: revocation.hash, ledger: revocation.ledger },
  initial_ttl_ledger: before.liveUntilLedgerSeq,
  unavailable_ledger: archived.latest_ledger,
  renew: { ...renewal.transaction, ...renewal.estimate },
  restore: { ...restored.transaction, ...restored.estimate },
  restored_ttl_ledger: after.liveUntilLedgerSeq,
  same_key_and_value: true,
  revoked_after_restore: true,
  policy_satisfied_after_restore: false,
}, null, 2));
