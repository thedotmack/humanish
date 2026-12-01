// Cases copied from packages/box/action-runner/src/__tests__/crypto.test.ts,
// adapted to the key-as-parameter API and the `${sessionId}\n${site}` AAD.

import { describe, expect, it } from "vitest";
import { decryptSession, encryptSession, importJarKey } from "../session-crypto.js";

function randomBytes(length: number): Uint8Array {
  return globalThis.crypto.getRandomValues(new Uint8Array(length));
}

async function freshJarKey(): Promise<CryptoKey> {
  return importJarKey(randomBytes(32));
}

describe("encryptSession / decryptSession round-trip", () => {
  it("recovers the exact plaintext for the same session id and site", async () => {
    const jarKey = await freshJarKey();
    const plaintext = "hello cookie jar — UTF-8 with é, ü, 漢";
    const blob = await encryptSession(jarKey, "s1", "github.com", plaintext);
    expect(await decryptSession(jarKey, "s1", "github.com", blob)).toBe(plaintext);
  });

  it("AAD tampering: a blob saved for one session id cannot be read as another", async () => {
    const jarKey = await freshJarKey();
    const blob = await encryptSession(jarKey, "s1", "github.com", "secret");
    await expect(decryptSession(jarKey, "s2", "github.com", blob)).rejects.toThrow();
  });

  it("AAD tampering: a blob saved for one site cannot be read as another site", async () => {
    const jarKey = await freshJarKey();
    const blob = await encryptSession(jarKey, "s1", "github.com", "secret");
    await expect(decryptSession(jarKey, "s1", "gitlab.com", blob)).rejects.toThrow();
  });

  it("rejects a session id containing a newline (it would make the AAD ambiguous)", async () => {
    const jarKey = await freshJarKey();
    await expect(encryptSession(jarKey, "a\nb", "c", "x")).rejects.toThrow(/newline/);
    const blob = await encryptSession(jarKey, "a", "b\nc", "x");
    await expect(decryptSession(jarKey, "a\nb", "c", blob)).rejects.toThrow(/newline/);
  });

  it("wrong key: a blob cannot be decrypted with a different jar key", async () => {
    const blob = await encryptSession(await freshJarKey(), "s1", "github.com", "secret");
    await expect(decryptSession(await freshJarKey(), "s1", "github.com", blob)).rejects.toThrow();
  });

  it("ciphertext tampering: flipping one byte in the blob causes decrypt to throw", async () => {
    const jarKey = await freshJarKey();
    const blob = await encryptSession(jarKey, "s1", "github.com", "payload");
    // Index 20 is past the 12-byte IV, inside the ciphertext+tag region.
    const tampered = Buffer.from(blob);
    tampered[20] = (tampered[20] ?? 0) ^ 0xff;
    await expect(decryptSession(jarKey, "s1", "github.com", tampered)).rejects.toThrow();
  });

  it("IV uniqueness: two encryptions of the same plaintext produce different blobs", async () => {
    const jarKey = await freshJarKey();
    const blobA = await encryptSession(jarKey, "s1", "github.com", "same");
    const blobB = await encryptSession(jarKey, "s1", "github.com", "same");
    expect(Buffer.compare(blobA, blobB)).not.toBe(0);
    expect(Buffer.compare(blobA.subarray(0, 12), blobB.subarray(0, 12))).not.toBe(0);
  });

  it("empty plaintext round-trips", async () => {
    const jarKey = await freshJarKey();
    const blob = await encryptSession(jarKey, "s1", "github.com", "");
    // 12B IV + 16B GCM tag, no ciphertext bytes.
    expect(blob.length).toBe(12 + 16);
    expect(await decryptSession(jarKey, "s1", "github.com", blob)).toBe("");
  });

  it("256 KB plaintext round-trips", async () => {
    const jarKey = await freshJarKey();
    const plaintext = "x".repeat(256 * 1024);
    const blob = await encryptSession(jarKey, "s1", "github.com", plaintext);
    expect(await decryptSession(jarKey, "s1", "github.com", blob)).toBe(plaintext);
  });

  it("blob too short to be valid AES-GCM ciphertext throws with a clear message", async () => {
    const jarKey = await freshJarKey();
    await expect(
      decryptSession(jarKey, "s1", "github.com", Buffer.alloc(10)),
    ).rejects.toThrow(/too short/i);
  });
});

describe("importJarKey validation", () => {
  it("rejects a 16-byte key (must be exactly 32 bytes)", async () => {
    await expect(importJarKey(randomBytes(16))).rejects.toThrow(/32 bytes/);
  });

  it("rejects an empty key", async () => {
    await expect(importJarKey(new Uint8Array(0))).rejects.toThrow(/32 bytes/);
  });
});
