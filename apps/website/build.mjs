import { cp, mkdir } from "node:fs/promises";
import { resolve } from "node:path";

const target = resolve(process.argv[2] ?? "dist/site");
await mkdir(target, { recursive: true });
await Promise.all(["index.html", "styles.css", "site.js"].map(
  name => cp(new URL(name, import.meta.url), resolve(target, name)),
));
await cp("assets/brand/zyronix.webp", resolve(target, "zyronix.webp"));
console.log("Built Zyronix website:", target);
