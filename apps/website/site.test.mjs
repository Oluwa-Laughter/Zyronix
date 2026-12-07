import { readFile } from "node:fs/promises";
import { test } from "node:test";
import assert from "node:assert/strict";

const html = await readFile(new URL("index.html", import.meta.url), "utf8");
const css = await readFile(new URL("styles.css", import.meta.url), "utf8");
const js = await readFile(new URL("site.js", import.meta.url), "utf8");

test("navigation targets exist and IDs are unique", () => {
  const ids = [...html.matchAll(/\bid="([^"]+)"/g)].map(m => m[1]);
  assert.equal(new Set(ids).size, ids.length);
  for (const [, id] of html.matchAll(/href="#([^"]+)"/g)) assert.ok(ids.includes(id), id);
  assert.match(html, /href="\.\/explorer\/"/);
});
test("approved palette and accessibility basics", () => {
  for (const colour of ["#000000","#14213d","#fca311","#e5e5e5","#ffffff"]) assert.ok(css.includes(colour));
  assert.match(css, /:focus-visible/);
  assert.match(css, /prefers-reduced-motion/);
  assert.match(html, /lang="en"/);
  assert.match(html, /aria-live="polite"/);
  assert.match(html, /Skip to content/);
});
test("reference scope is clearly disclosed", () => {
  assert.match(html, /BN254 demonstrations only/);
  assert.match(html, /Independent audit pending/);
  assert.match(html, /bn254-security-warning/);
  assert.match(html, /Four private rows/);
  assert.match(html, /Testnet can reset/);
  assert.doesNotMatch(html, /production-ready/i);
});
test("legacy root certificate links are passed to the explorer", () => {
  assert.match(js, /searchParams.has\("contract"\).*searchParams.has\("certificate"\)/);
  assert.match(js, /location.replace\(explorer\)/);
});
test("copy control has an accessible fallback", () => {
  assert.match(html, /id="copy"/);
  assert.match(js, /navigator\.clipboard\.writeText/);
  assert.match(js, /manually/);
});
