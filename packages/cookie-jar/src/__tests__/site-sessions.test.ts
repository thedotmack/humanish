// Saved sessions on disk: values encrypted, index free of cookie names and
// values. Files go under the repo's gitignored .scratch/ folder.

import { promises as fs } from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { importJarKey } from "../session-crypto.js";
import { listSiteSessions, loadSiteSession, saveSiteSession, type SiteSessionRecord, type SiteSessionStoreLocation } from "../site-sessions.js";

const SCRATCH_TEST_ROOT = fileURLToPath(new URL("../../../../.scratch/cookie-jar-tests/", import.meta.url));
const KNOWN_COOKIE_NAME = "user_session_fixture_name";
const KNOWN_COOKIE_VALUE = "known-fixture-cookie-value-0123456789";

let testDirectory: string;
let storeLocation: SiteSessionStoreLocation;

function fixtureRecord(id: string): SiteSessionRecord {
  return {
    id,
    site: "github.com",
    kind: "clone",
    cookies: [{ name: KNOWN_COOKIE_NAME, value: KNOWN_COOKIE_VALUE, domain: "github.com", path: "/", expires: -1, httpOnly: true, secure: true, sameSite: "Lax" }],
    userAgent: "fixture-agent",
    locale: "en-US",
    timezoneId: "America/Los_Angeles",
    created_at: "2026-12-01T00:00:00.000Z",
  };
}

beforeEach(async () => {
  await fs.mkdir(SCRATCH_TEST_ROOT, { recursive: true });
  testDirectory = await fs.mkdtemp(path.join(SCRATCH_TEST_ROOT, "site-sessions-"));
  storeLocation = {
    jarKey: await importJarKey(globalThis.crypto.getRandomValues(new Uint8Array(32))),
    sessionsDirectory: path.join(testDirectory, "sessions"),
  };
});

afterEach(async () => {
  await fs.rm(testDirectory, { recursive: true, force: true });
});

describe("saveSiteSession", () => {
  it("retains every site when saves overlap", async () => {
    const records = Array.from({ length: 12 }, (_, i) => ({ ...fixtureRecord("s" + i), site: i + ".example.test" }));
    await Promise.all(records.map((record) => saveSiteSession(storeLocation, record, "ready")));
    const entries = await listSiteSessions(storeLocation.sessionsDirectory);
    expect(entries.map((e) => e.site).sort()).toEqual(records.map((e) => e.site).sort());
    for (const record of records) expect(await loadSiteSession(storeLocation, record.site)).toEqual(record);
  });
  it("writes no cookie name or value in plaintext anywhere in the jar folder", async () => {
    await saveSiteSession(storeLocation, fixtureRecord("s1"), "ready");
    const fileNames = await fs.readdir(storeLocation.sessionsDirectory);
    expect(fileNames.sort()).toEqual([".save-lock.sqlite", "index.json", "s1.bin"]);
    for (const fileName of fileNames) {
      const fileText = (await fs.readFile(path.join(storeLocation.sessionsDirectory, fileName))).toString("latin1");
      expect(fileText.includes(KNOWN_COOKIE_VALUE)).toBe(false);
      expect(fileText.includes(KNOWN_COOKIE_NAME)).toBe(false);
    }
    expect((await loadSiteSession(storeLocation, "github.com")).cookies[0]?.value === KNOWN_COOKIE_VALUE).toBe(true);
  });

  it("keeps one session per site: saving the site again replaces its index entry", async () => {
    await saveSiteSession(storeLocation, fixtureRecord("s1"), "unchecked");
    await saveSiteSession(storeLocation, fixtureRecord("s1"), "signed_out");
    const entries = await listSiteSessions(storeLocation.sessionsDirectory);
    expect(entries.map(({ id, site, status, cookie_count }) => ({ id, site, status, cookie_count }))).toEqual([
      { id: "s1", site: "github.com", status: "signed_out", cookie_count: 1 },
    ]);
  });
});
