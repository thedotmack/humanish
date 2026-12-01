// Tests run inside workerd via @cloudflare/vitest-plugin 1.10.1 (plan Phase 0:
// cloudflareTest({ wrangler: { configPath } })). This package uses vitest 5.0.4,
// the version the plugin itself is developed against (its devDependencies);
// the rest of the workspace stays on vitest 2.
import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";
import { generateVapidKeys } from "./scripts/generate-vapid-keys.mjs";

const testVapidKeys: { VAPID_PUBLIC_KEY: string; VAPID_PRIVATE_KEY: string } = await generateVapidKeys();

export default defineConfig({
  plugins: [
    cloudflareTest({
      wrangler: { configPath: "./wrangler.toml" },
      // Secrets are not in wrangler.toml; tests get throwaway keys.
      miniflare: {
        bindings: { ...testVapidKeys, VAPID_SUBJECT: "mailto:relay-tests@example.com" },
      },
    }),
  ],
  test: {
    include: ["test/**/*.test.ts"],
  },
});
