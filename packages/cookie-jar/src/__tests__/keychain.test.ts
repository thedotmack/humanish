// Touches the REAL macOS login Keychain, so it only runs when asked:
//   COOKIE_JAR_KEYCHAIN_TEST=1 pnpm --filter cookie-jar test
// It uses its own service name (never the real "Cookie Jar" item) and
// deletes the item it created.

import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { getOrCreateJarKey, type KeychainItemLocation } from "../keychain.js";
import { decryptSession, encryptSession } from "../session-crypto.js";

const execFileAsync = promisify(execFile);

const TEST_KEYCHAIN_LOCATION: KeychainItemLocation = {
  service: "Cookie Jar (automated test)",
  account: "jar-key-test",
};

async function deleteTestKeychainItem(): Promise<void> {
  await execFileAsync("security", [
    "delete-generic-password",
    "-s",
    TEST_KEYCHAIN_LOCATION.service,
    "-a",
    TEST_KEYCHAIN_LOCATION.account,
  ]).catch(() => undefined); // absent item is fine here
}

async function readTestKeychainItem(): Promise<string> {
  const { stdout } = await execFileAsync("security", [
    "find-generic-password",
    "-s",
    TEST_KEYCHAIN_LOCATION.service,
    "-a",
    TEST_KEYCHAIN_LOCATION.account,
    "-w",
  ]);
  return stdout.trim();
}

describe.skipIf(process.env.COOKIE_JAR_KEYCHAIN_TEST !== "1")("getOrCreateJarKey (real Keychain)", () => {
  beforeAll(deleteTestKeychainItem);
  afterAll(deleteTestKeychainItem);

  it("creates a 32-byte key on first use and returns the same key afterwards", async () => {
    const createdKey = await getOrCreateJarKey(TEST_KEYCHAIN_LOCATION);
    expect(Buffer.from(await readTestKeychainItem(), "base64").length).toBe(32);

    const blob = await encryptSession(createdKey, "s1", "github.com", "round trip through the Keychain");
    const reloadedKey = await getOrCreateJarKey(TEST_KEYCHAIN_LOCATION);
    expect(await decryptSession(reloadedKey, "s1", "github.com", blob)).toBe("round trip through the Keychain");
  });
});
