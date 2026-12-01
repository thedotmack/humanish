// Session files are written under the repo's gitignored .scratch/ folder,
// never the real ~/Library folder or the system temp directory.

import { promises as fs } from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { importJarKey } from "../session-crypto.js";
import { InvalidSessionId, readSession, writeSessionAtomic } from "../session-store.js";

const SCRATCH_TEST_ROOT = fileURLToPath(
  new URL("../../../../.scratch/cookie-jar-tests/", import.meta.url),
);

let testDirectory: string;
let sessionsDirectory: string;
let jarKey: CryptoKey;

beforeEach(async () => {
  await fs.mkdir(SCRATCH_TEST_ROOT, { recursive: true });
  testDirectory = await fs.mkdtemp(path.join(SCRATCH_TEST_ROOT, "store-"));
  sessionsDirectory = path.join(testDirectory, "Cookie Jar", "sessions");
  jarKey = await importJarKey(globalThis.crypto.getRandomValues(new Uint8Array(32)));
});

afterEach(async () => {
  await fs.rm(testDirectory, { recursive: true, force: true });
});

const plaintextJson = JSON.stringify({ cookies: [{ name: "user_session", value: "very-secret-cookie-value" }] });

describe("writeSessionAtomic / readSession", () => {
  it("round-trips a session and leaves no .tmp file behind", async () => {
    const result = await writeSessionAtomic({ jarKey, sessionsDirectory, sessionId: "s1", site: "github.com", plaintextJson });
    expect(result.bytes).toBeGreaterThan(plaintextJson.length);
    expect(await readSession({ jarKey, sessionsDirectory, sessionId: "s1", site: "github.com" })).toBe(plaintextJson);
    expect(await fs.readdir(sessionsDirectory)).toEqual(["s1.bin"]);
  });

  it("writes the file 0600 and the directory 0700", async () => {
    await writeSessionAtomic({ jarKey, sessionsDirectory, sessionId: "s1", site: "github.com", plaintextJson });
    expect((await fs.stat(path.join(sessionsDirectory, "s1.bin"))).mode & 0o777).toBe(0o600);
    expect((await fs.stat(sessionsDirectory)).mode & 0o777).toBe(0o700);
  });

  it("tightens an existing sessions directory to 0700", async () => {
    await fs.mkdir(sessionsDirectory, { recursive: true, mode: 0o755 });
    await fs.chmod(sessionsDirectory, 0o755);
    await writeSessionAtomic({ jarKey, sessionsDirectory, sessionId: "s1", site: "github.com", plaintextJson });
    expect((await fs.stat(sessionsDirectory)).mode & 0o777).toBe(0o700);
  });

  it("never writes the plaintext to disk", async () => {
    await writeSessionAtomic({ jarKey, sessionsDirectory, sessionId: "s1", site: "github.com", plaintextJson });
    const onDisk = await fs.readFile(path.join(sessionsDirectory, "s1.bin"));
    expect(onDisk.includes("very-secret-cookie-value")).toBe(false);
    expect(onDisk.includes("user_session")).toBe(false);
  });

  it("a file renamed to another session id fails to decrypt", async () => {
    await writeSessionAtomic({ jarKey, sessionsDirectory, sessionId: "s1", site: "github.com", plaintextJson });
    await fs.rename(path.join(sessionsDirectory, "s1.bin"), path.join(sessionsDirectory, "s2.bin"));
    await expect(readSession({ jarKey, sessionsDirectory, sessionId: "s2", site: "github.com" })).rejects.toThrow();
  });

  it("reading with the wrong site fails", async () => {
    await writeSessionAtomic({ jarKey, sessionsDirectory, sessionId: "s1", site: "github.com", plaintextJson });
    await expect(readSession({ jarKey, sessionsDirectory, sessionId: "s1", site: "gitlab.com" })).rejects.toThrow();
  });

  it("a missing session throws", async () => {
    await expect(readSession({ jarKey, sessionsDirectory, sessionId: "nope", site: "github.com" })).rejects.toThrow(/ENOENT/);
  });

  it.each(["", "../escape", "a/b", "a.b", "a\nb", "x".repeat(65)])(
    "rejects unsafe session id %j",
    async (sessionId) => {
      await expect(
        writeSessionAtomic({ jarKey, sessionsDirectory, sessionId, site: "github.com", plaintextJson }),
      ).rejects.toThrow(InvalidSessionId);
      await expect(readSession({ jarKey, sessionsDirectory, sessionId, site: "github.com" })).rejects.toThrow(
        InvalidSessionId,
      );
    },
  );
});
