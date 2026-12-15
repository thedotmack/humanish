// Mac-side approval checks against real passkey assertions: the software
// authenticator signs, and the production @simplewebauthn/server verification
// (through ApprovalVerifier) decides. Nothing is mocked.

import { randomBytes } from "node:crypto";
import { bytesToBase64Url, computeTermsChallengeBytes } from "cookie-jar-relay/canonical-terms";
import type { RevokeTerms, SitePassTerms } from "cookie-jar-relay/protocol";
import { describe, expect, it } from "vitest";
import {
  ApprovalVerifier,
  buildTermsVariant,
  parseRevokeTerms,
  phoneRelyingPartyFromConfig,
  PHONE_CLOCK_SKEW_ALLOWANCE_MS,
  PHONE_REVOKE_TERMS_LIFETIME_MS,
  type PhoneRelyingParty,
} from "../approvals.js";
import type { JarConfig } from "../jar-config.js";
import { SoftwareAuthenticator } from "./helpers/software-authenticator.js";

const RELAY_ORIGIN = "https://cookie-jar-relay.example.workers.dev";
const RELAY_RP_ID = "cookie-jar-relay.example.workers.dev";
// Decisions live 10 minutes (spec §15); the exact value does not matter here.
const TEN_MINUTES_MS = 10 * 60_000;

function pairedConfig(authenticator: SoftwareAuthenticator): JarConfig {
  return {
    relay_url: RELAY_ORIGIN,
    jar_id: "jar-under-test",
    rp_id: RELAY_RP_ID,
    expected_origin: RELAY_ORIGIN,
    phone_credential: {
      id: authenticator.credentialId,
      public_key_base64url: authenticator.publicKeyBase64Url,
      counter: 0,
      transports: ["internal"],
    },
    paired_at: new Date().toISOString(),
  };
}

function sitePassTerms(overrides: Partial<SitePassTerms> = {}): SitePassTerms {
  return {
    kind: "site_pass",
    decision_id: randomBytes(16).toString("base64url"),
    site: "github.com",
    access: "read",
    duration: "4h",
    purpose: "list my 5 newest notifications",
    requested_by: { client_name: "Claude Code", command: "claude", working_directory: "~/projects/demo" },
    nonce: randomBytes(16).toString("base64url"),
    expires_at: new Date(Date.now() + TEN_MINUTES_MS).toISOString(),
    ...overrides,
  };
}

async function challengeFor(terms: SitePassTerms | RevokeTerms): Promise<string> {
  return bytesToBase64Url(await computeTermsChallengeBytes(terms));
}

function setUp(): { phone: SoftwareAuthenticator; relyingParty: PhoneRelyingParty; verifier: ApprovalVerifier } {
  const phone = new SoftwareAuthenticator();
  const relyingParty = phoneRelyingPartyFromConfig(pairedConfig(phone));
  return { phone, relyingParty, verifier: new ApprovalVerifier(relyingParty) };
}

describe("ApprovalVerifier.checkSignedTerms", () => {
  it("accepts the paired phone's Face ID approval of the exact terms the Mac built", async () => {
    const { phone, relyingParty, verifier } = setUp();
    const terms = sitePassTerms();
    const variant = await buildTermsVariant(relyingParty, "as_requested", "Approve 4 hours", terms);
    // The challenge the phone is asked to sign is sha256(canonical terms).
    expect(variant.authentication_options.challenge).toBe(await challengeFor(terms));

    const assertion = phone.signAssertion({ challengeBase64Url: variant.authentication_options.challenge, origin: RELAY_ORIGIN, rpID: RELAY_RP_ID });
    expect(await verifier.checkSignedTerms(terms, assertion)).toEqual({ accepted: true });
  });

  it("rejects the same approval a second time (replayed nonce)", async () => {
    const { phone, verifier } = setUp();
    const terms = sitePassTerms();
    const assertion = phone.signAssertion({ challengeBase64Url: await challengeFor(terms), origin: RELAY_ORIGIN, rpID: RELAY_RP_ID });

    expect(await verifier.checkSignedTerms(terms, assertion)).toEqual({ accepted: true });
    expect(await verifier.checkSignedTerms(terms, assertion)).toEqual({ accepted: false, reason: "nonce already used (replay)" });
  });

  it("rejects two copies of one approval arriving together: only one is accepted", async () => {
    const { phone, verifier } = setUp();
    const terms = sitePassTerms();
    const assertion = phone.signAssertion({ challengeBase64Url: await challengeFor(terms), origin: RELAY_ORIGIN, rpID: RELAY_RP_ID });

    const results = await Promise.all([verifier.checkSignedTerms(terms, assertion), verifier.checkSignedTerms(terms, assertion)]);
    expect(results.filter((result) => result.accepted)).toHaveLength(1);
  });

  it("rejects a signature over different terms (tampered access, purpose or site)", async () => {
    const { phone, verifier } = setUp();
    const signedTerms = sitePassTerms({ access: "read" });
    const assertion = phone.signAssertion({ challengeBase64Url: await challengeFor(signedTerms), origin: RELAY_ORIGIN, rpID: RELAY_RP_ID });

    for (const tamperedTerms of [
      { ...signedTerms, access: "act" as const },
      { ...signedTerms, purpose: "delete every repository" },
      { ...signedTerms, site: "evil.example" },
      { ...signedTerms, duration: "day" as const },
    ]) {
      const check = await verifier.checkSignedTerms(tamperedTerms, assertion);
      expect(check.accepted).toBe(false);
      expect(check).toMatchObject({ reason: expect.stringContaining("passkey check failed") });
    }
    // A failed check does not burn the nonce: the genuine terms still verify.
    expect(await verifier.checkSignedTerms(signedTerms, assertion)).toEqual({ accepted: true });
  });

  it("rejects terms whose expires_at has passed, even with a valid signature", async () => {
    const { phone, relyingParty } = setUp();
    const terms = sitePassTerms();
    const assertion = phone.signAssertion({ challengeBase64Url: await challengeFor(terms), origin: RELAY_ORIGIN, rpID: RELAY_RP_ID });
    // The answer reaches the Mac one millisecond after the terms expired.
    const verifierAfterExpiry = new ApprovalVerifier(relyingParty, () => Date.parse(terms.expires_at) + 1);

    expect(await verifierAfterExpiry.checkSignedTerms(terms, assertion)).toEqual({ accepted: false, reason: "the signed terms have expired" });
  });

  it("rejects an assertion made without user verification (no Face ID)", async () => {
    const { phone, verifier } = setUp();
    const terms = sitePassTerms();
    const assertion = phone.signAssertion({
      challengeBase64Url: await challengeFor(terms),
      origin: RELAY_ORIGIN,
      rpID: RELAY_RP_ID,
      userVerified: false,
    });

    const check = await verifier.checkSignedTerms(terms, assertion);
    expect(check.accepted).toBe(false);
    expect(check).toMatchObject({ reason: expect.stringMatching(/user.*verif/i) });
  });

  it("rejects an approval signed by another passkey (different credential id)", async () => {
    const { verifier } = setUp();
    const forgerPhone = new SoftwareAuthenticator();
    const terms = sitePassTerms();
    const assertion = forgerPhone.signAssertion({ challengeBase64Url: await challengeFor(terms), origin: RELAY_ORIGIN, rpID: RELAY_RP_ID });

    expect(await verifier.checkSignedTerms(terms, assertion)).toEqual({
      accepted: false,
      reason: "signed by a passkey that is not the paired phone's",
    });
  });

  it("rejects a forged key that claims the paired phone's credential id", async () => {
    const { phone, verifier } = setUp();
    const forgerPhone = new SoftwareAuthenticator();
    const terms = sitePassTerms();
    const forgedAssertion = forgerPhone.signAssertion({ challengeBase64Url: await challengeFor(terms), origin: RELAY_ORIGIN, rpID: RELAY_RP_ID });
    const assertionClaimingPairedId = { ...forgedAssertion, id: phone.credentialId, rawId: phone.credentialId };

    const check = await verifier.checkSignedTerms(terms, assertionClaimingPairedId);
    expect(check.accepted).toBe(false);
    expect(check).toMatchObject({ reason: expect.stringMatching(/did not verify|passkey check failed/) });
  });

  it("rejects an assertion made for another origin or RP ID", async () => {
    const { phone, verifier } = setUp();
    const terms = sitePassTerms();
    const challengeBase64Url = await challengeFor(terms);

    const wrongOrigin = phone.signAssertion({ challengeBase64Url, origin: "https://evil.example", rpID: RELAY_RP_ID });
    expect((await verifier.checkSignedTerms(terms, wrongOrigin)).accepted).toBe(false);
    const wrongRpId = phone.signAssertion({ challengeBase64Url, origin: RELAY_ORIGIN, rpID: "evil.example" });
    expect((await verifier.checkSignedTerms(terms, wrongRpId)).accepted).toBe(false);
  });

  it("rejects garbage instead of an assertion without throwing", async () => {
    const { verifier } = setUp();
    expect((await verifier.checkSignedTerms(sitePassTerms(), null)).accepted).toBe(false);
    expect((await verifier.checkSignedTerms(sitePassTerms(), { id: 42 })).accepted).toBe(false);
  });
});

describe("ApprovalVerifier.checkRevoke", () => {
  function revokeTerms(expiresAtMs: number): RevokeTerms {
    return {
      kind: "revoke",
      decision_id: randomBytes(16).toString("base64url"),
      scope: "all_passes",
      pass_id: null,
      nonce: randomBytes(16).toString("base64url"),
      expires_at: new Date(expiresAtMs).toISOString(),
    };
  }

  it("accepts a phone-signed revoke that expires within the phone's 5-minute window (plus clock skew)", async () => {
    const nowMs = Date.now();
    const { phone, relyingParty } = setUp();
    const verifier = new ApprovalVerifier(relyingParty, () => nowMs);

    for (const expiresAtMs of [nowMs + PHONE_REVOKE_TERMS_LIFETIME_MS, nowMs + PHONE_REVOKE_TERMS_LIFETIME_MS + PHONE_CLOCK_SKEW_ALLOWANCE_MS]) {
      const terms = revokeTerms(expiresAtMs);
      const assertion = phone.signAssertion({ challengeBase64Url: await challengeFor(terms), origin: RELAY_ORIGIN, rpID: RELAY_RP_ID });
      expect(await verifier.checkRevoke(terms, assertion)).toEqual({ accepted: true });
    }
  });

  it("rejects a revoke whose expiry is further out than the phone ever sets (a long-lived captured revoke)", async () => {
    const nowMs = Date.now();
    const { phone, relyingParty } = setUp();
    const verifier = new ApprovalVerifier(relyingParty, () => nowMs);
    const terms = revokeTerms(nowMs + PHONE_REVOKE_TERMS_LIFETIME_MS + PHONE_CLOCK_SKEW_ALLOWANCE_MS + 1);
    const assertion = phone.signAssertion({ challengeBase64Url: await challengeFor(terms), origin: RELAY_ORIGIN, rpID: RELAY_RP_ID });

    expect(await verifier.checkRevoke(terms, assertion)).toEqual({
      accepted: false,
      reason: "revoke expires_at is further in the future than the phone allows",
    });
  });

  it("rejects an expired revoke and a replayed revoke", async () => {
    const nowMs = Date.now();
    const { phone, relyingParty } = setUp();
    const verifier = new ApprovalVerifier(relyingParty, () => nowMs);

    const expiredTerms = revokeTerms(nowMs - 1);
    const expiredAssertion = phone.signAssertion({ challengeBase64Url: await challengeFor(expiredTerms), origin: RELAY_ORIGIN, rpID: RELAY_RP_ID });
    expect(await verifier.checkRevoke(expiredTerms, expiredAssertion)).toEqual({ accepted: false, reason: "the signed terms have expired" });

    const terms = revokeTerms(nowMs + PHONE_REVOKE_TERMS_LIFETIME_MS);
    const assertion = phone.signAssertion({ challengeBase64Url: await challengeFor(terms), origin: RELAY_ORIGIN, rpID: RELAY_RP_ID });
    expect(await verifier.checkRevoke(terms, assertion)).toEqual({ accepted: true });
    expect(await verifier.checkRevoke(terms, assertion)).toEqual({ accepted: false, reason: "nonce already used (replay)" });
  });
});

describe("parseRevokeTerms", () => {
  const validRevoke: RevokeTerms = {
    kind: "revoke",
    decision_id: "d1",
    scope: "one_pass",
    pass_id: "p1",
    nonce: "n1",
    expires_at: new Date().toISOString(),
  };

  it("keeps only the known fields, so an added field cannot ride along", () => {
    expect(parseRevokeTerms({ ...validRevoke, extra: "x" })).toEqual(validRevoke);
  });

  it("rejects malformed revoke terms", () => {
    expect(parseRevokeTerms(null)).toBeNull();
    expect(parseRevokeTerms({ ...validRevoke, kind: "site_pass" })).toBeNull();
    expect(parseRevokeTerms({ ...validRevoke, scope: "everything" })).toBeNull();
    expect(parseRevokeTerms({ ...validRevoke, pass_id: null })).toBeNull(); // one_pass needs a pass id
    expect(parseRevokeTerms({ ...validRevoke, nonce: 7 })).toBeNull();
  });
});
