// Generates a VAPID key pair in the format @block65/webcrypto-web-push 2.0.0
// reads (its lib/vapid.ts): publicKey = base64url of the 65-byte uncompressed
// P-256 point (also what PushManager.subscribe's applicationServerKey takes),
// privateKey = the JWK "d" value (base64url of the 32-byte scalar).
//
//   pnpm generate-vapid-keys
//
// Prints .dev.vars lines and the `wrangler secret put` commands. Also imported
// by vitest.config.ts to make throwaway keys for tests.

import { pathToFileURL } from "node:url";

export async function generateVapidKeys() {
  const keyPair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, [
    "sign",
    "verify",
  ]);
  const publicKeyRaw = new Uint8Array(await crypto.subtle.exportKey("raw", keyPair.publicKey));
  const privateKeyJwk = await crypto.subtle.exportKey("jwk", keyPair.privateKey);
  return {
    VAPID_PUBLIC_KEY: Buffer.from(publicKeyRaw).toString("base64url"),
    VAPID_PRIVATE_KEY: privateKeyJwk.d,
  };
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  const keys = await generateVapidKeys();
  console.log("# Add to .dev.vars (gitignored) for `wrangler dev`:");
  console.log(`VAPID_PUBLIC_KEY=${keys.VAPID_PUBLIC_KEY}`);
  console.log(`VAPID_PRIVATE_KEY=${keys.VAPID_PRIVATE_KEY}`);
  console.log("VAPID_SUBJECT=mailto:you@example.com");
  console.log("");
  console.log("# For the deployed relay, run each and paste the value when asked:");
  console.log("npx wrangler secret put VAPID_PUBLIC_KEY");
  console.log("npx wrangler secret put VAPID_PRIVATE_KEY");
  console.log("npx wrangler secret put VAPID_SUBJECT");
}
