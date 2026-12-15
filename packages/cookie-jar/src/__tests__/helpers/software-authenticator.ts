// A test-only passkey: a real P-256 key pair that produces WebAuthn-shaped
// registration and assertion responses, so tests exercise the production
// @simplewebauthn/server verification (no verifier is mocked).
//
// Byte layouts from the WebAuthn Level 3 spec (https://www.w3.org/TR/webauthn-3/):
//   authenticatorData = sha256(rpID) ‖ flags ‖ signCount(u32 BE) [‖ attestedCredentialData]
//     flags: UP 0x01, UV 0x04, AT 0x40
//     attestedCredentialData = aaguid(16) ‖ credIdLen(u16 BE) ‖ credId ‖ COSE_Key
//   assertion signature = ECDSA-SHA256 (DER) over authenticatorData ‖ sha256(clientDataJSON)
//   COSE EC2 key (RFC 9053): { 1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x, -3: y }
//   "none" attestation object = CBOR { fmt: "none", attStmt: {}, authData }

import { createHash, generateKeyPairSync, randomBytes, sign, type KeyObject } from "node:crypto";
import type { AuthenticationResponseJSON, RegistrationResponseJSON } from "@simplewebauthn/server";
import { isoCBOR } from "@simplewebauthn/server/helpers";

type CborValue = Parameters<typeof isoCBOR.encode>[0];

const FLAG_USER_PRESENT = 0x01;
const FLAG_USER_VERIFIED = 0x04;
const FLAG_ATTESTED_CREDENTIAL_DATA = 0x40;

function sha256(bytes: Uint8Array | string): Buffer {
  return createHash("sha256").update(bytes).digest();
}

export class SoftwareAuthenticator {
  readonly credentialId = randomBytes(16).toString("base64url");
  readonly cosePublicKey: Uint8Array;
  private readonly privateKey: KeyObject;

  constructor() {
    const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    this.privateKey = privateKey;
    const jwk = publicKey.export({ format: "jwk" });
    const coseKey = new Map<number, number | Uint8Array>([
      [1, 2],
      [3, -7],
      [-1, 1],
      [-2, new Uint8Array(Buffer.from(jwk.x!, "base64url"))],
      [-3, new Uint8Array(Buffer.from(jwk.y!, "base64url"))],
    ]);
    this.cosePublicKey = isoCBOR.encode(coseKey as unknown as CborValue);
  }

  get publicKeyBase64Url(): string {
    return Buffer.from(this.cosePublicKey).toString("base64url");
  }

  signAssertion(options: { challengeBase64Url: string; origin: string; rpID: string; userVerified?: boolean }): AuthenticationResponseJSON {
    const clientDataJson = JSON.stringify({ type: "webauthn.get", challenge: options.challengeBase64Url, origin: options.origin, crossOrigin: false });
    const flags = FLAG_USER_PRESENT | (options.userVerified === false ? 0 : FLAG_USER_VERIFIED);
    const authenticatorData = Buffer.concat([sha256(options.rpID), Buffer.from([flags]), Buffer.alloc(4)]);
    const signature = sign("sha256", Buffer.concat([authenticatorData, sha256(clientDataJson)]), this.privateKey);
    return {
      id: this.credentialId,
      rawId: this.credentialId,
      type: "public-key",
      response: {
        clientDataJSON: Buffer.from(clientDataJson).toString("base64url"),
        authenticatorData: authenticatorData.toString("base64url"),
        signature: signature.toString("base64url"),
      },
      clientExtensionResults: {},
    };
  }

  createRegistration(options: { challengeBase64Url: string; origin: string; rpID: string }): RegistrationResponseJSON {
    const clientDataJson = JSON.stringify({ type: "webauthn.create", challenge: options.challengeBase64Url, origin: options.origin, crossOrigin: false });
    const credentialIdBytes = Buffer.from(this.credentialId, "base64url");
    const credentialIdLength = Buffer.alloc(2);
    credentialIdLength.writeUInt16BE(credentialIdBytes.length);
    const authenticatorData = Buffer.concat([
      sha256(options.rpID),
      Buffer.from([FLAG_USER_PRESENT | FLAG_USER_VERIFIED | FLAG_ATTESTED_CREDENTIAL_DATA]),
      Buffer.alloc(4),
      Buffer.alloc(16), // aaguid: all zeros (no attestation)
      credentialIdLength,
      credentialIdBytes,
      Buffer.from(this.cosePublicKey),
    ]);
    const attestationObject = isoCBOR.encode(
      new Map<string, unknown>([
        ["fmt", "none"],
        ["attStmt", new Map()],
        ["authData", new Uint8Array(authenticatorData)],
      ]) as unknown as CborValue,
    );
    return {
      id: this.credentialId,
      rawId: this.credentialId,
      type: "public-key",
      response: {
        clientDataJSON: Buffer.from(clientDataJson).toString("base64url"),
        attestationObject: Buffer.from(attestationObject).toString("base64url"),
        transports: ["internal"],
      },
      clientExtensionResults: {},
    };
  }
}
