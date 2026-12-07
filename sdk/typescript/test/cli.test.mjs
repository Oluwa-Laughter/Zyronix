import { strict as assert } from "node:assert";
import { spawnSync } from "node:child_process";
import { test } from "node:test";
import { Keypair, Networks, StrKey } from "@stellar/stellar-sdk";

const fixtureSigner = Keypair.fromRawEd25519Seed(new Uint8Array(32));
const contract = StrKey.encodeContract(new Uint8Array(32));
const id = "01".repeat(32);

function cli(args, overrides = {}) {
  return spawnSync(process.execPath, ["dist/cli/main.js", ...args], {
    encoding: "utf8",
    env: {
      ...process.env,
      ZYRONIX_SOURCE_SECRET: "",
      ZYRONIX_SOURCE_ACCOUNT: fixtureSigner.publicKey(),
      ZYRONIX_RPC_URL: "http://127.0.0.1:1",
      ZYRONIX_NETWORK_PASSPHRASE: Networks.STANDALONE,
      ...overrides,
    },
  });
}

test("CLI reports governance and maintenance commands without a secret", () => {
  const help = cli(["--help"]);
  assert.equal(help.status, 0);
  assert.match(help.stdout, /nominate-admin CONTRACT SUCCESSOR EXPIRES_LEDGER/);
  const maintenance = cli(["maintenance", "--help"]);
  assert.equal(maintenance.status, 0);
  assert.match(maintenance.stdout, /maintenance restore RECEIPT/);
});

test("CLI rejects unconfigured writes and out-of-range policy versions before RPC", () => {
  const write = cli(["revoke", contract, id]);
  assert.equal(write.status, 1);
  assert.match(write.stderr, /requires ZYRONIX_SOURCE_SECRET/);
  const version = cli(["policy", contract, id, "4294967296"]);
  assert.equal(version.status, 1);
  assert.match(version.stderr, /Version must be an unsigned 32-bit integer/);
});

test("CLI blocks the BN254 Mainnet deployment before reading a WASM file", () => {
  const result = cli(["deploy", "nonexistent.wasm"], {
    ZYRONIX_SOURCE_SECRET: fixtureSigner.secret(),
    ZYRONIX_NETWORK_PASSPHRASE: Networks.PUBLIC,
  });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /BN254 demo deployment is disabled on Stellar Mainnet/);
});
