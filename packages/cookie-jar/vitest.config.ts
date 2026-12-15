import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    environment: "node",
    include: ["src/**/*.test.ts"],
    // Runner tests launch Chrome and load pages (about 1-3 s each on this Mac).
    // 30 s matches Playwright's default action/navigation timeout, so a hung
    // browser fails the test with Playwright's own error instead of vitest's 5 s.
    testTimeout: 30_000,
    hookTimeout: 30_000,
  },
});
