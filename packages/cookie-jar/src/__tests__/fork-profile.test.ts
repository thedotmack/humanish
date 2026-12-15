// Fork profile folders: sealed (tar + AES-GCM) and unpacked into 0700
// folders; caches left out; a blob only opens as its own session's profile;
// leftovers of stopped processes are deleted. Files go under the repo's
// gitignored .scratch/ folder. Plus the local status page's Host check.

import { randomBytes } from "node:crypto";
import { promises as fs } from "node:fs";
import * as http from "node:http";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  createForkWorkFolder,
  removeAbandonedForkWorkFolders,
  sealForkProfile,
  unsealForkProfile,
} from "../fork-profile.js";
import { PersonStatusPage } from "../person-page.js";
import { importJarKey } from "../session-crypto.js";
import type { SiteSessionStoreLocation } from "../site-sessions.js";

const SCRATCH_TEST_ROOT = fileURLToPath(new URL("../../../../.scratch/cookie-jar-tests/", import.meta.url));
const PROFILE_SECRET = `profile-secret-${randomBytes(8).toString("hex")}`;

let testDirectory: string;
let storeLocation: SiteSessionStoreLocation;
let openForksDirectory: string;

beforeEach(async () => {
  await fs.mkdir(SCRATCH_TEST_ROOT, { recursive: true });
  testDirectory = await fs.mkdtemp(path.join(SCRATCH_TEST_ROOT, "fork-profile-"));
  storeLocation = {
    jarKey: await importJarKey(new Uint8Array(randomBytes(32))),
    sessionsDirectory: path.join(testDirectory, "sessions"),
  };
  openForksDirectory = path.join(testDirectory, "open-forks");
});

afterEach(async () => {
  await fs.rm(testDirectory, { recursive: true, force: true });
});

async function makeProfileFolder(): Promise<string> {
  const folder = await createForkWorkFolder(openForksDirectory);
  await fs.mkdir(path.join(folder, "Default", "Cache"), { recursive: true });
  await fs.writeFile(path.join(folder, "Default", "Cookies"), PROFILE_SECRET);
  await fs.writeFile(path.join(folder, "Default", "Cache", "data_0"), "cache bytes");
  return folder;
}

describe("fork profile archive", () => {
  it("round-trips the folder (minus caches) through an encrypted archive into a new 0700 folder", async () => {
    const folder = await makeProfileFolder();
    expect((await fs.stat(folder)).mode & 0o777).toBe(0o700);
    await sealForkProfile(storeLocation, { id: "session-a", site: "github.com" }, folder);

    const archive = await fs.readFile(path.join(storeLocation.sessionsDirectory, "session-a.profile.bin"));
    expect(archive.includes(PROFILE_SECRET), "profile bytes stored in plaintext").toBe(false);
    expect((await fs.stat(path.join(storeLocation.sessionsDirectory, "session-a.profile.bin"))).mode & 0o777).toBe(0o600);

    const unpacked = await unsealForkProfile(storeLocation, { id: "session-a", site: "github.com" }, openForksDirectory);
    expect(unpacked).not.toBe(folder);
    expect((await fs.stat(unpacked)).mode & 0o777).toBe(0o700);
    expect(await fs.readFile(path.join(unpacked, "Default", "Cookies"), "utf8")).toBe(PROFILE_SECRET);
    await expect(fs.stat(path.join(unpacked, "Default", "Cache"))).rejects.toMatchObject({ code: "ENOENT" });
  });

  it("only opens as the session and site it was sealed for", async () => {
    const folder = await makeProfileFolder();
    await sealForkProfile(storeLocation, { id: "session-a", site: "github.com" }, folder);
    await expect(unsealForkProfile(storeLocation, { id: "session-a", site: "example.com" }, openForksDirectory)).rejects.toThrow();
    await fs.copyFile(
      path.join(storeLocation.sessionsDirectory, "session-a.profile.bin"),
      path.join(storeLocation.sessionsDirectory, "session-b.profile.bin"),
    );
    await expect(unsealForkProfile(storeLocation, { id: "session-b", site: "github.com" }, openForksDirectory)).rejects.toThrow();
    // A failed unseal leaves no plaintext folder behind (only the source folder remains).
    expect(await fs.readdir(openForksDirectory)).toEqual([path.basename(folder)]);
  });

  it("deletes folders of stopped processes and keeps this process's", async () => {
    const ownFolder = await createForkWorkFolder(openForksDirectory);
    // Pid 2^22 + 1 is above macOS's and Linux's default pid limits, so no process has it.
    const abandonedFolderName = `${2 ** 22 + 1}-0123456789abcdef`;
    await fs.mkdir(path.join(openForksDirectory, abandonedFolderName));
    expect(await removeAbandonedForkWorkFolders(openForksDirectory)).toEqual([abandonedFolderName]);
    expect(await fs.readdir(openForksDirectory)).toEqual([path.basename(ownFolder)]);
  });
});

describe("person status page", () => {
  it("answers only on its own 127.0.0.1 host", async () => {
    const statusPage = await PersonStatusPage.start({
      describe: (decisionId) => (decisionId === "known" ? { site: "github.com", title: "Log in to github.com", instructions: "x", finished: false } : null),
      answer: () => undefined,
    });
    try {
      expect(statusPage.origin).toMatch(/^http:\/\/127\.0\.0\.1:\d+$/);
      expect((await fetch(statusPage.urlFor("known"))).status).toBe(200);
      const port = Number(new URL(statusPage.origin).port);
      const rebound = await new Promise<number>((resolve, reject) => {
        http
          .get({ host: "127.0.0.1", port, path: "/person/known", headers: { host: `attacker.example:${port}` } }, (response) => {
            response.resume();
            resolve(response.statusCode ?? 0);
          })
          .on("error", reject);
      });
      expect(rebound).toBe(421);
    } finally {
      await statusPage.close();
    }
  });
});
