// Mac-side approval checks. The relay only carries messages; every approval
// is a passkey signature over terms the Mac built (or, for revokes, terms the
// phone built), and this file is where the Mac checks it itself.
//
// challenge = sha256(canonicalJson(terms)) (cookie-jar-relay/canonical-terms,
// the same code the phone runs). The Mac passes the raw 32 bytes to
// generateAuthenticationOptions({ challenge }) and later compares
// isoBase64URL.fromBuffer(challenge) as expectedChallenge (plan Phase 0,
// Passkeys; passing an already-base64url string would double-encode).
//
// @simplewebauthn/server 14.1.0 APIs used (esm/*.d.ts in the installed package):
//   generateAuthenticationOptions({ rpID, allowCredentials, challenge, userVerification })
//   verifyAuthenticationResponse({ response, expectedChallenge, expectedOrigin,
//     expectedRPID, credential, requireUserVerification })  -> { verified }
//   isoBase64URL.fromBuffer / toBuffer   (@simplewebauthn/server/helpers)
//
// Replay protection: synced passkeys report counter 0, so the counter cannot
// be relied on. Each signed terms object carries a random single-use nonce
// and an expires_at; a nonce is accepted once per process and never after
// expires_at.

import {
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
  type AuthenticationResponseJSON,
  type WebAuthnCredential,
} from "@simplewebauthn/server";
import { isoBase64URL } from "@simplewebauthn/server/helpers";
import { computeTermsChallengeBytes } from "cookie-jar-relay/canonical-terms";
import type { HoldTerms, RevokeTerms, SignedTerms, SitePassTerms, TermsVariant } from "cookie-jar-relay/protocol";
import type { JarConfig } from "./jar-config.js";

// The phone signs revoke terms that expire 5 minutes after it builds them
// (cookie-jar-relay src/approver/app.ts REVOKE_TERMS_LIFETIME_MS).
export const PHONE_REVOKE_TERMS_LIFETIME_MS = 5 * 60_000;
// Phone and Mac clocks are both network-synced; 60 s tolerates a phone whose
// clock is off by up to a minute without letting a captured revoke live much
// longer than the phone intended.
export const PHONE_CLOCK_SKEW_ALLOWANCE_MS = 60_000;

export interface PhoneRelyingParty {
  rpID: string;
  expectedOrigin: string;
  credential: WebAuthnCredential;
}

export function phoneRelyingPartyFromConfig(config: JarConfig): PhoneRelyingParty {
  return {
    rpID: config.rp_id,
    expectedOrigin: config.expected_origin,
    credential: {
      id: config.phone_credential.id,
      publicKey: isoBase64URL.toBuffer(config.phone_credential.public_key_base64url),
      counter: config.phone_credential.counter,
      transports: config.phone_credential.transports,
    },
  };
}

/** One choice the phone can sign, with its own challenge. */
export async function buildTermsVariant(
  relyingParty: PhoneRelyingParty,
  variantId: string,
  label: string,
  terms: SitePassTerms | HoldTerms,
): Promise<TermsVariant> {
  const authenticationOptions = await generateAuthenticationOptions({
    rpID: relyingParty.rpID,
    allowCredentials: [{ id: relyingParty.credential.id }],
    challenge: await computeTermsChallengeBytes(terms),
    userVerification: "required",
  });
  return { variant_id: variantId, label, terms, authentication_options: authenticationOptions };
}

export type ApprovalCheck = { accepted: true } | { accepted: false; reason: string };

export class ApprovalVerifier {
  private readonly usedNonces = new Set<string>();

  constructor(
    private readonly relyingParty: PhoneRelyingParty,
    private readonly now: () => number = Date.now,
  ) {}

  /**
   * Accept a passkey assertion over `terms` only if: the nonce was never used
   * in this process, expires_at has not passed, it was made by the paired
   * passkey, and @simplewebauthn verifies it with user verification (Face ID)
   * required. Any throw from the library is a rejection. Never throws.
   * On acceptance the nonce is consumed.
   */
  async checkSignedTerms(terms: SignedTerms, authenticationResponse: unknown): Promise<ApprovalCheck> {
    if (this.usedNonces.has(terms.nonce)) return { accepted: false, reason: "nonce already used (replay)" };
    const expiresAtMs = Date.parse(terms.expires_at);
    if (!Number.isFinite(expiresAtMs) || expiresAtMs <= this.now()) {
      return { accepted: false, reason: "the signed terms have expired" };
    }
    const response = authenticationResponse as AuthenticationResponseJSON;
    // verifyAuthenticationResponse checks the signature with the key we pass
    // but does not compare response.id with credential.id, so do it here.
    if (typeof response?.id !== "string" || response.id !== this.relyingParty.credential.id) {
      return { accepted: false, reason: "signed by a passkey that is not the paired phone's" };
    }
    // Reserve the nonce before the first await so two copies of the same
    // answer arriving together cannot both pass; released if verification fails.
    this.usedNonces.add(terms.nonce);
    try {
      const verification = await verifyAuthenticationResponse({
        response,
        expectedChallenge: isoBase64URL.fromBuffer(await computeTermsChallengeBytes(terms)),
        expectedOrigin: this.relyingParty.expectedOrigin,
        expectedRPID: this.relyingParty.rpID,
        credential: this.relyingParty.credential,
        requireUserVerification: true,
      });
      if (verification.verified) return { accepted: true };
      this.usedNonces.delete(terms.nonce);
      return { accepted: false, reason: "passkey signature did not verify" };
    } catch (error) {
      this.usedNonces.delete(terms.nonce);
      return { accepted: false, reason: `passkey check failed: ${error instanceof Error ? error.message : String(error)}` };
    }
  }

  /** Revoke terms are built on the phone, so also check their expiry is not
   * further out than the phone ever sets it (plus clock skew). */
  async checkRevoke(terms: RevokeTerms, authenticationResponse: unknown): Promise<ApprovalCheck> {
    const latestAllowedExpiryMs = this.now() + PHONE_REVOKE_TERMS_LIFETIME_MS + PHONE_CLOCK_SKEW_ALLOWANCE_MS;
    if (Date.parse(terms.expires_at) > latestAllowedExpiryMs) {
      return { accepted: false, reason: "revoke expires_at is further in the future than the phone allows" };
    }
    return this.checkSignedTerms(terms, authenticationResponse);
  }
}

/** Revoke terms arrive from the relay as untrusted JSON. Rebuild them from
 * validated fields only (an extra or missing field makes the signature fail),
 * or return null. */
export function parseRevokeTerms(untrustedTerms: unknown): RevokeTerms | null {
  const candidate = untrustedTerms as Record<string, unknown> | null;
  if (typeof candidate !== "object" || candidate === null) return null;
  const { kind, decision_id, scope, pass_id, nonce, expires_at } = candidate;
  if (kind !== "revoke" || (scope !== "all_passes" && scope !== "one_pass")) return null;
  if (typeof decision_id !== "string" || typeof nonce !== "string" || typeof expires_at !== "string") return null;
  if (!(pass_id === null || typeof pass_id === "string")) return null;
  if (scope === "one_pass" && pass_id === null) return null;
  return { kind, decision_id, scope, pass_id, nonce, expires_at };
}
