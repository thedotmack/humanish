import { describe, expect, it } from "vitest";
import {
  base64UrlToBytes,
  bytesToBase64Url,
  canonicalJson,
  computePairingMatchCode,
  computeTermsChallengeBytes,
  doesChallengeMatchTerms,
  type CanonicalJsonValue,
} from "../src/canonical-terms.js";
import type { SitePassTerms } from "../src/protocol.js";

// Expected values below were computed independently with Node's crypto:
//   createHash("sha256").update(<canonical string>, "utf8").digest("base64url")
const EXPECTED_CANONICAL = String.raw`{"a":[1,"x",null,true],"b":{"c":2.5,"d":"é\n"},"é":0}`;
const EXPECTED_CANONICAL_SHA256_BASE64URL = "YY352K5ax31VeCaCZp4CRlRAo9chyDbXoCjvwtg1cKs";

const sampleTerms: SitePassTerms = {
  kind: "site_pass",
  decision_id: "dec_1",
  site: "github.com",
  access: "read",
  duration: "4h",
  purpose: "list my notifications",
  requested_by: { client_name: "Claude Code", command: "claude", working_directory: "~/projects/foo" },
  nonce: "bm9uY2U",
  expires_at: "2026-12-01T12:00:00.000Z",
};

describe("canonicalJson", () => {
  it("sorts keys at every depth, keeps array order, and writes no whitespace", () => {
    const input = { "é": 0, b: { d: "é\n", c: 2.5 }, a: [1, "x", null, true] };
    expect(canonicalJson(input)).toBe(EXPECTED_CANONICAL);
  });

  it("does not depend on the order keys were inserted", () => {
    const reordered = Object.fromEntries(Object.entries(sampleTerms).reverse()) as CanonicalJsonValue;
    expect(canonicalJson(reordered)).toBe(canonicalJson(sampleTerms));
  });

  it("orders keys by UTF-16 code units (RFC 8785), not by code point", () => {
    // U+1F600 is the surrogate pair D83D DE00; D83D < FFFD in UTF-16 order,
    // although the code point 1F600 > FFFD.
    expect(canonicalJson({ "�": 1, "\u{1F600}": 2 })).toBe('{"\u{1F600}":2,"�":1}');
  });

  it("rejects values JSON cannot represent exactly instead of changing them", () => {
    expect(() => canonicalJson({ a: undefined } as unknown as CanonicalJsonValue)).toThrow(/undefined/);
    expect(() => canonicalJson(Number.NaN)).toThrow(/exact JSON form/);
    expect(() => canonicalJson(Number.POSITIVE_INFINITY)).toThrow(/exact JSON form/);
    expect(() => canonicalJson(new Date(0) as unknown as CanonicalJsonValue)).toThrow(/plain objects/);
    expect(() => canonicalJson(10n as unknown as CanonicalJsonValue)).toThrow(/no JSON form/);
  });
});

describe("challenge bytes", () => {
  it("is the raw 32-byte sha256 of the canonical JSON", async () => {
    const challenge = await computeTermsChallengeBytes({ "é": 0, b: { d: "é\n", c: 2.5 }, a: [1, "x", null, true] });
    expect(challenge).toBeInstanceOf(Uint8Array);
    expect(challenge.length).toBe(32);
    expect(bytesToBase64Url(challenge)).toBe(EXPECTED_CANONICAL_SHA256_BASE64URL);
  });

  it("doesChallengeMatchTerms catches any change to the terms", async () => {
    const challenge = bytesToBase64Url(await computeTermsChallengeBytes(sampleTerms));
    expect(await doesChallengeMatchTerms(sampleTerms, challenge)).toBe(true);
    expect(await doesChallengeMatchTerms({ ...sampleTerms, duration: "day" }, challenge)).toBe(false);
    expect(await doesChallengeMatchTerms({ ...sampleTerms, nonce: "other" }, challenge)).toBe(false);
  });
});

describe("base64url", () => {
  it("matches RFC 4648 §5 without padding and round-trips", () => {
    // Node: Buffer.from([0xfb, 0xff, 0xfe, 0x00]).toString("base64url") === "-__-AA"
    expect(bytesToBase64Url(new Uint8Array([0xfb, 0xff, 0xfe, 0x00]))).toBe("-__-AA");
    expect([...base64UrlToBytes("-__-AA")]).toEqual([0xfb, 0xff, 0xfe, 0x00]);
    expect(() => base64UrlToBytes("a+b/")).toThrow(/not a base64url/);
  });
});

describe("computePairingMatchCode", () => {
  it("is 6 digits from the first 4 bytes of sha256(canonical JSON)", async () => {
    // Node: sha256('{"a":1}').readUInt32BE(0) % 1e6 = 723967
    expect(await computePairingMatchCode({ a: 1 })).toBe("723967");
  });

  it("is the same for the same response regardless of key order", async () => {
    const response = { id: "cred", rawId: "cred", response: { clientDataJSON: "x", attestationObject: "y" }, type: "public-key" };
    const reordered = { type: "public-key", response: { attestationObject: "y", clientDataJSON: "x" }, rawId: "cred", id: "cred" };
    expect(await computePairingMatchCode(response)).toBe(await computePairingMatchCode(reordered));
    expect(await computePairingMatchCode(response)).toMatch(/^\d{6}$/);
  });
});
