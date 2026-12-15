// Bundles the phone page script: src/approver/app.ts plus its imports
// (@simplewebauthn/browser 14.0.0, ../canonical-terms.ts, ../protocol.ts) into
// one ESM file the page loads. Output is gitignored (build/) and rebuilt by
// wrangler's [build] command before every dev/deploy.

import { build } from "esbuild";
import { fileURLToPath } from "node:url";

await build({
  entryPoints: [fileURLToPath(new URL("../src/approver/app.ts", import.meta.url))],
  outfile: fileURLToPath(new URL("../public/build/approver.js", import.meta.url)),
  bundle: true,
  format: "esm",
  // ES2022: iOS Safari 16.4 (the first with home-screen web push) supports it.
  target: "es2022",
  logLevel: "warning",
});
