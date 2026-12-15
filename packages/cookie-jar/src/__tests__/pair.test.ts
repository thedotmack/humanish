// `cookie-jar pair` against a local fake relay that speaks the real wire
// protocol. The test plays the phone: it creates a passkey with the software
// authenticator from the Mac-generated registration options, and the Mac
// verifies it with the production @simplewebauthn/server code.

import { promises as fs } from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { computePairingMatchCode, bytesToBase64Url, computeTermsChallengeBytes, type CanonicalJsonValue } from "cookie-jar-relay/canonical-terms";
import type { MacToRelayMessage, SitePassTerms } from "cookie-jar-relay/protocol";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { ApprovalVerifier, phoneRelyingPartyFromConfig } from "../approvals.js";
import { readJarConfig } from "../jar-config.js";
import { pairPhone } from "../pair.js";
import { FakeRelay } from "./helpers/fake-relay.js";
import { SoftwareAuthenticator } from "./helpers/software-authenticator.js";

const SCRATCH_TEST_ROOT = fileURLToPath(new URL("../../../../.scratch/cookie-jar-tests/", import.meta.url));
const MAC_DEVICE_SECRET = "mac-device-secret-for-tests";

type PairingStart = Extract<MacToRelayMessage, { type: "pairing_start" }>;
type PairingFinish = Extract<MacToRelayMessage, { type: "pairing_finish" }>;

let fakeRelay: FakeRelay;
let testDirectory: string;
let configFile: string;
let storedDeviceSecrets: string[];
let printedLines: string[];

beforeEach(async () => {
  fakeRelay = await FakeRelay.start({ jarId: "jar-pair-test", macDeviceSecret: MAC_DEVICE_SECRET });
  await fs.mkdir(SCRATCH_TEST_ROOT, { recursive: true });
  testDirectory = await fs.mkdtemp(path.join(SCRATCH_TEST_ROOT, "pair-"));
  configFile = path.join(testDirectory, "jar-config.json");
  storedDeviceSecrets = [];
  printedLines = [];
});

afterEach(async () => {
  await fakeRelay.close();
  await fs.rm(testDirectory, { recursive: true, force: true });
});

function startPairing(confirmMatchCode: (matchCode: string) => Promise<boolean>) {
  return pairPhone({
    relayUrl: fakeRelay.url,
    configFile,
    readRelayDeviceSecret: async () => "previous-device",
    storeRelayDeviceSecret: async (secret) => {
      storedDeviceSecrets.push(secret);
    },
    confirmMatchCode,
    print: (line) => printedLines.push(line),
  });
}

/** Play the phone: wait for the published pairing, create a passkey for it and answer through the relay. */
async function answerPairingAsPhone(phone: SoftwareAuthenticator, origin: string = fakeRelay.url) {
  const pairingStart = await fakeRelay.waitForMacMessage<PairingStart>((message) => message.type === "pairing_start");
  const registrationOptions = pairingStart.registration_options as { challenge: string; rp: { id: string } };
  const registrationResponse = phone.createRegistration({
    challengeBase64Url: registrationOptions.challenge,
    origin,
    rpID: registrationOptions.rp.id,
  });
  fakeRelay.sendToMac({ type: "pairing_response", pairing_code: pairingStart.pairing_code, registration_response: registrationResponse });
  return { pairingStart, registrationResponse };
}

describe("pairPhone", () => {
  it("pairs the phone's passkey after the person confirms the match code, and that key then approves passes", async () => {
    const phone = new SoftwareAuthenticator();
    const matchCodesShownOnMac: string[] = [];
    const pairing = startPairing(async (matchCode) => {
      matchCodesShownOnMac.push(matchCode);
      return true;
    });
    const { pairingStart, registrationResponse } = await answerPairingAsPhone(phone);
    const config = await pairing;

    // The device secret went to the (injected) Keychain writer, never into the config file.
    expect(storedDeviceSecrets).toEqual([MAC_DEVICE_SECRET]);
    const configText = await fs.readFile(configFile, "utf8");
    expect(configText).not.toContain(MAC_DEVICE_SECRET);
    expect((await fs.stat(configFile)).mode & 0o777).toBe(0o600);

    // The person compared the same code the phone computes from its own response.
    expect(matchCodesShownOnMac).toEqual([await computePairingMatchCode(registrationResponse as unknown as CanonicalJsonValue)]);
    expect(matchCodesShownOnMac[0]).toMatch(/^\d{6}$/);

    const relayHost = new URL(fakeRelay.url).hostname;
    expect(config).not.toBeNull();
    expect(await readJarConfig(configFile)).toEqual(config);
    expect(config).toMatchObject({
      relay_url: fakeRelay.url,
      jar_id: "jar-pair-test",
      rp_id: relayHost,
      expected_origin: fakeRelay.url,
      phone_credential: { id: phone.credentialId, public_key_base64url: phone.publicKeyBase64Url, counter: 0 },
    });
    // The pairing link the person opens is the relay's pairing page for this code.
    expect(printedLines).toContain(`${fakeRelay.url}/pair/jar-pair-test/${pairingStart.pairing_code}`);
    expect(pairingStart.pairing_code.length).toBeGreaterThanOrEqual(22);

    const finish = await fakeRelay.waitForMacMessage<PairingFinish>((message) => message.type === "pairing_finish");
    expect(finish).toEqual({ type: "pairing_finish", pairing_code: pairingStart.pairing_code, confirmed: true });

    // The saved public key is the one the Mac now accepts approvals from.
    const verifier = new ApprovalVerifier(phoneRelyingPartyFromConfig(config!));
    const terms: SitePassTerms = {
      kind: "site_pass",
      decision_id: "d1",
      site: "github.com",
      access: "read",
      duration: "4h",
      purpose: "read notifications",
      requested_by: { client_name: "Claude Code", command: "claude", working_directory: "~" },
      nonce: "n1",
      expires_at: new Date(Date.now() + 60_000).toISOString(),
    };
    const assertion = phone.signAssertion({
      challengeBase64Url: bytesToBase64Url(await computeTermsChallengeBytes(terms)),
      origin: config!.expected_origin,
      rpID: config!.rp_id,
    });
    expect(await verifier.checkSignedTerms(terms, assertion)).toEqual({ accepted: true });
  });

  it("restores the working device if the new config cannot be committed", async () => {
    await fs.mkdir(configFile);
    const pairing = startPairing(async () => true);
    await answerPairingAsPhone(new SoftwareAuthenticator());
    await expect(pairing).rejects.toThrow();
    expect(storedDeviceSecrets).toEqual([MAC_DEVICE_SECRET, "previous-device"]);
  });

  it("saves nothing and tells the relay to discard the phone when the person says the codes differ", async () => {
    const pairing = startPairing(async () => false);
    const { pairingStart } = await answerPairingAsPhone(new SoftwareAuthenticator());

    expect(await pairing).toBeNull();
    expect(storedDeviceSecrets).toEqual([]);
    await expect(fs.access(configFile)).rejects.toMatchObject({ code: "ENOENT" });
    const finish = await fakeRelay.waitForMacMessage<PairingFinish>((message) => message.type === "pairing_finish");
    expect(finish).toEqual({ type: "pairing_finish", pairing_code: pairingStart.pairing_code, confirmed: false });
  });

  it("rejects a passkey created for another origin without asking the person", async () => {
    let askedPerson = false;
    const pairing = startPairing(async () => {
      askedPerson = true;
      return true;
    });
    await answerPairingAsPhone(new SoftwareAuthenticator(), "https://evil.example");

    expect(await pairing).toBeNull();
    expect(askedPerson).toBe(false);
    expect(storedDeviceSecrets).toEqual([]);
    await expect(fs.access(configFile)).rejects.toMatchObject({ code: "ENOENT" });
    const finish = await fakeRelay.waitForMacMessage<PairingFinish>((message) => message.type === "pairing_finish");
    expect(finish.confirmed).toBe(false);
    expect(printedLines.some((line) => line.startsWith("The phone's passkey did not verify"))).toBe(true);
  });
});
