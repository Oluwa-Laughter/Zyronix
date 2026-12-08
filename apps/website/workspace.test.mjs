import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { build } from "esbuild";
const output = await build({entryPoints:["apps/website/workspace.js"], bundle:true, write:false, platform:"node", format:"esm"});
const {inspectFiles,dashboardSnapshot,inspectHistory} = await import("data:text/javascript;base64," + Buffer.from(output.outputFiles[0].text).toString("base64"));
const fixture = async (p) => JSON.parse(await readFile(new URL("../../tools/verify/fixtures/"+p,import.meta.url)));
test("actual reference public artifacts preflight", async () => {
  const k=await fixture("vk.json"),e=await fixture("evaluation.json");
  assert.equal(inspectFiles(k,e,"bn254-reference-exact-v1").scope,"encoding_only");
  assert.throws(()=>inspectFiles(k,e,"atlas16-threshold-v1"));
  assert.throws(()=>inspectFiles(k,{...e,curve:"BLS12-381",relation:"bn254-reference-exact-v1"},"bn254-reference-exact-v1"));
});
test("actual Atlas public artifacts preserve threshold semantics", async () => {
  const k=await fixture("atlas16/vk.json"),e=await fixture("atlas16/evaluation.json");
  assert.equal(inspectFiles(k,e,"atlas16-threshold-v1").metric,"minimum_correct");
  assert.throws(()=>inspectFiles(k,{...e,score:12},"atlas16-threshold-v1"));
});
test("dashboard never computes policy", () => {
  assert.deepEqual(dashboardSnapshot({sequence:20},{issued_at:19,revoked:false},true),
    {ledger:20,certificate:"Profile active",issuedAt:19,scope:"live_state_only"});
  assert.equal(dashboardSnapshot({sequence:20},null,null).certificate,"Unavailable");
  assert.throws(()=>dashboardSnapshot({sequence:10},{issued_at:19,revoked:false},true));
});
test("history refuses authoritative response, invalid cursors and malformed events",()=>{
  const body={status:{authoritative:false,contract:"C",network:"testnet",event_count:0,indexed_through:null,gap:null},events:[],next_cursor:null};
  assert.equal(inspectHistory(body),body);
  assert.throws(()=>inspectHistory({...body,status:{...body.status,authoritative:true}}));
  assert.throws(()=>inspectHistory({...body,next_cursor:"bad"}));
  assert.throws(()=>inspectHistory({...body,events:[{id:"bad"}]}));
});
