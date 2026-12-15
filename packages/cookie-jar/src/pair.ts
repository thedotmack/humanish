// `cookie-jar pair --relay <url>`: make the phone's passkey the jar's approver
// (spec §4 "Pairing, once"; plan Phase 4 item 3; cookie-jar-relay README).
//
//   1. POST <relay>/api/jars -> { jar_id, mac_device_secret } (keep the candidate in memory)
//   2. Mac WebSocket; registration options generated HERE (rpID = relay host)
//      and published with pairing_start; the person opens the pairing link
//   3. the phone creates a passkey; the relay forwards pairing_response
//   4. the Mac verifies it (verifyRegistrationResponse), shows the 6-digit
//      match code; the person confirms both screens show the same code, so a
//      relay cannot swap in its own passkey
//   5. pairing_finish { confirmed }, and the public key goes in jar-config.json
//
// @simplewebauthn/server 14.1.0 (esm/registration/*.d.ts):
//   generateRegistrationOptions({ rpName, rpID, userName, userID, challenge, authenticatorSelection })
//   verifyRegistrationResponse({ response, expectedChallenge, expectedOrigin, expectedRPID,
//     requireUserVerification }) -> registrationInfo.credential { id, publicKey, counter, transports }

import { randomBytes } from "node:crypto";
import {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  type RegistrationResponseJSON,
} from "@simplewebauthn/server";
import { isoBase64URL } from "@simplewebauthn/server/helpers";
import { computePairingMatchCode, type CanonicalJsonValue } from "cookie-jar-relay/canonical-terms";
import type { CreateJarResponse, RelayToMacMessage } from "cookie-jar-relay/protocol";
import { relayPaths } from "cookie-jar-relay/protocol";
import { writeJarConfig, type JarConfig } from "./jar-config.js";
import { RelayConnection } from "./relay-client.js";

// Spec §15: one 10-minute approval clock for the human; the same window to
// open the link, add the app to the Home Screen and create the passkey.
const PAIRING_LIFETIME_MS = 10 * 60_000;
// 32 random bytes as base64url = 43 characters, above the relay's 22-character
// (128-bit) minimum for pairing codes (relay README / protocol.ts).
const PAIRING_CODE_BYTES = 32;

export interface PairPhoneOptions {
  relayUrl: string;
  configFile: string;
  readRelayDeviceSecret: () => Promise<string | null>;
  storeRelayDeviceSecret: (secret: string) => Promise<void>;
  /** Show the code; resolve true only when the person says the phone shows the same one. */
  confirmMatchCode: (matchCode: string) => Promise<boolean>;
  print: (line: string) => void;
}

export async function pairPhone(options: PairPhoneOptions): Promise<JarConfig | null> {
  const relayOrigin = new URL(options.relayUrl).origin;
  const rpID = new URL(options.relayUrl).hostname;

  const createResponse = await fetch(new URL(relayPaths.createJar, relayOrigin), { method: "POST" });
  if (createResponse.status !== 201) {
    throw new Error(`the relay refused to create a jar: HTTP ${createResponse.status} ${await createResponse.text()}`);
  }
  const created = (await createResponse.json()) as CreateJarResponse;

  const pairingCode = randomBytes(PAIRING_CODE_BYTES).toString("base64url");
  const registrationOptions = await generateRegistrationOptions({
    rpName: "Cookie Jar",
    rpID,
    userName: "cookie-jar",
    userID: new Uint8Array(randomBytes(16)),
    challenge: new Uint8Array(randomBytes(32)),
    authenticatorSelection: { residentKey: "required", userVerification: "required" },
  });

  let resolveRegistration: (response: RegistrationResponseJSON) => void = () => undefined;
  const registrationArrived = new Promise<RegistrationResponseJSON>((resolve) => (resolveRegistration = resolve));
  const relay = new RelayConnection({
    relayUrl: relayOrigin,
    jarId: created.jar_id,
    macDeviceSecret: created.mac_device_secret,
    onMessage: (message: RelayToMacMessage) => {
      // The relay re-sends phone messages on reconnect; only this code's first answer counts.
      if (message.type === "pairing_response" && message.pairing_code === pairingCode) {
        resolveRegistration(message.registration_response as RegistrationResponseJSON);
      } else if (message.type === "relay_error") {
        options.print(`relay error: ${message.error}`);
      }
    },
    log: () => undefined, // connection churn is not interesting during pairing
  });
  relay.start();
  try {
    const expiresAtMs = Date.now() + PAIRING_LIFETIME_MS;
    await relay.send({
      type: "pairing_start",
      pairing_code: pairingCode,
      registration_options: registrationOptions,
      expires_at: new Date(expiresAtMs).toISOString(),
    });
    options.print("Open this link on your iPhone, add it to the Home Screen, open it from there and create the passkey:");
    options.print(new URL(relayPaths.pairingPage(created.jar_id, pairingCode), relayOrigin).toString());
    options.print(`Waiting up to ${PAIRING_LIFETIME_MS / 60_000} minutes...`);

    let pairingTimer: NodeJS.Timeout | undefined;
    const registrationResponse = await Promise.race([
      registrationArrived,
      new Promise<null>((resolve) => (pairingTimer = setTimeout(() => resolve(null), expiresAtMs - Date.now()))),
    ]);
    clearTimeout(pairingTimer);
    if (registrationResponse === null) {
      options.print("Pairing expired before the phone answered. Run cookie-jar pair again.");
      return null;
    }

    let verification: Awaited<ReturnType<typeof verifyRegistrationResponse>>;
    try {
      verification = await verifyRegistrationResponse({
        response: registrationResponse,
        expectedChallenge: registrationOptions.challenge,
        expectedOrigin: relayOrigin,
        expectedRPID: rpID,
        requireUserVerification: true,
      });
    } catch (error) {
      options.print(`The phone's passkey did not verify: ${error instanceof Error ? error.message : String(error)}`);
      await relay.send({ type: "pairing_finish", pairing_code: pairingCode, confirmed: false });
      return null;
    }
    if (!verification.verified) {
      options.print("The phone's passkey did not verify.");
      await relay.send({ type: "pairing_finish", pairing_code: pairingCode, confirmed: false });
      return null;
    }

    const matchCode = await computePairingMatchCode(registrationResponse as unknown as CanonicalJsonValue);
    const confirmed = await options.confirmMatchCode(matchCode);
    await relay.send({ type: "pairing_finish", pairing_code: pairingCode, confirmed });
    if (!confirmed) {
      options.print("Not paired: the codes did not match (or you said no). Nothing was saved.");
      return null;
    }

    const credential = verification.registrationInfo.credential;
    const config: JarConfig = {
      relay_url: relayOrigin,
      jar_id: created.jar_id,
      rp_id: rpID,
      expected_origin: relayOrigin,
      phone_credential: {
        id: credential.id,
        public_key_base64url: isoBase64URL.fromBuffer(credential.publicKey),
        counter: credential.counter,
        transports: credential.transports ?? [],
      },
      paired_at: new Date().toISOString(),
    };
    // Never replace a working pairing on timeout, denial or failed verification.
    const previous = await options.readRelayDeviceSecret();
    try {
      await options.storeRelayDeviceSecret(created.mac_device_secret);
      await writeJarConfig(options.configFile, config);
    } catch (error) {
      if (previous !== null) await options.storeRelayDeviceSecret(previous);
      throw error;
    }
    options.print("Paired. Approvals from this phone's passkey are the only ones the jar accepts.");
    return config;
  } finally {
    relay.close();
  }
}
