import { SELF, evictDurableObject, runInDurableObject } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { afterEach, describe, expect, it, vi } from "vitest";
import { bytesToBase64Url, computeTermsChallengeBytes } from "../src/canonical-terms.js";
import type {
  CreateJarResponse,
  DecisionForPhoneResponse,
  DecisionRequest,
  MacToRelayMessage,
  PairingOptionsResponse,
  PairingSubmitResponse,
  PhoneStatusResponse,
  PushSubscriptionJson,
  RelayToMacMessage,
  SitePassTerms,
  TermsVariant,
} from "../src/protocol.js";
import { relayPaths } from "../src/protocol.js";

const RELAY_ORIGIN = "https://relay.test";
const PUSH_ENDPOINT = "https://push.example.com/send/abc123";
const fakeRegistrationResponse = {
  id: "credential-id",
  rawId: "credential-id",
  type: "public-key",
  response: { clientDataJSON: "e30", attestationObject: "o2M" },
  clientExtensionResults: {},
};

afterEach(() => {
  vi.restoreAllMocks();
});

// ---- helpers ---------------------------------------------------------------

function relayFetch(path: string, init: RequestInit = {}, phoneSecret?: string): Promise<Response> {
  const headers = new Headers(init.headers);
  if (phoneSecret) headers.set("Authorization", `Bearer ${phoneSecret}`);
  if (init.body) headers.set("Content-Type", "application/json");
  return SELF.fetch(`${RELAY_ORIGIN}${path}`, { ...init, headers });
}

async function createJar(): Promise<CreateJarResponse> {
  const response = await relayFetch(relayPaths.createJar, { method: "POST" });
  expect(response.status).toBe(201);
  return response.json();
}

class MacConnection {
  private readonly unreadMessages: RelayToMacMessage[] = [];
  private readonly waitingReaders: Array<(message: RelayToMacMessage) => void> = [];

  constructor(readonly socket: WebSocket) {
    // Test-side client socket: accept()/addEventListener are fine here (the
    // hibernation rules apply to the Durable Object's end only).
    socket.accept();
    socket.addEventListener("message", (event) => {
      const message = JSON.parse(event.data as string) as RelayToMacMessage;
      const reader = this.waitingReaders.shift();
      if (reader) reader(message);
      else this.unreadMessages.push(message);
    });
  }

  send(message: MacToRelayMessage | { type: string }): void {
    this.socket.send(JSON.stringify(message));
  }

  nextMessage(): Promise<RelayToMacMessage> {
    const unread = this.unreadMessages.shift();
    if (unread) return Promise.resolve(unread);
    return new Promise((resolve) => this.waitingReaders.push(resolve));
  }

  /**
   * Test-only barrier: the relay handles one socket's messages in order and
   * answers an unknown type with relay_error, so once that error arrives every
   * earlier message has been processed.
   */
  async waitUntilRelayProcessedEarlierMessages(): Promise<void> {
    this.send({ type: "test_barrier" });
    const message = await this.nextMessage();
    expect(message).toMatchObject({ type: "relay_error", rejected_message_type: "test_barrier" });
  }
}

async function connectMac(jarId: string, macDeviceSecret: string, owner?: string): Promise<MacConnection> {
  const response = await relayFetch(relayPaths.macWebSocket(jarId), {
    headers: { Upgrade: "websocket", Authorization: `Bearer ${macDeviceSecret}`, ...(owner ? { "X-Jar-Connection": owner } : {}) },
  });
  expect(response.status).toBe(101);
  return new MacConnection(response.webSocket!);
}

function futureIso(millisecondsFromNow: number): string {
  return new Date(Date.now() + millisecondsFromNow).toISOString();
}

async function makePushSubscription(): Promise<PushSubscriptionJson> {
  // A real P-256 public key and 16-byte auth secret, so the library can encrypt to it.
  const browserKeyPair = (await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, [
    "deriveBits",
  ])) as CryptoKeyPair;
  const publicKeyRaw = new Uint8Array((await crypto.subtle.exportKey("raw", browserKeyPair.publicKey)) as ArrayBuffer);
  return {
    endpoint: PUSH_ENDPOINT,
    expirationTime: null,
    keys: {
      p256dh: bytesToBase64Url(publicKeyRaw),
      auth: bytesToBase64Url(crypto.getRandomValues(new Uint8Array(16))),
    },
  };
}

/** Runs the whole pairing flow and returns the confirmed phone's secret. */
async function pairPhone(mac: MacConnection, jarId: string): Promise<string> {
  const pairingCode = bytesToBase64Url(crypto.getRandomValues(new Uint8Array(16)));
  mac.send({
    type: "pairing_start",
    pairing_code: pairingCode,
    registration_options: { challenge: "cmVnaXN0cmF0aW9u", rp: { id: "relay.test", name: "Cookie Jar" } },
    expires_at: futureIso(5 * 60_000),
  });
  await mac.waitUntilRelayProcessedEarlierMessages();

  const submitted = await relayFetch(relayPaths.pairingResponse(jarId, pairingCode), {
    method: "POST",
    body: JSON.stringify({ registration_response: fakeRegistrationResponse }),
  });
  expect(submitted.status).toBe(201);
  const { phone_secret: phoneSecret } = (await submitted.json()) as PairingSubmitResponse;
  expect(await mac.nextMessage()).toMatchObject({ type: "pairing_response", pairing_code: pairingCode });

  const subscribed = await relayFetch(
    relayPaths.pushSubscription(jarId),
    { method: "POST", body: JSON.stringify({ push_subscription: await makePushSubscription() }) },
    phoneSecret,
  );
  expect(subscribed.status).toBe(204);

  mac.send({ type: "pairing_finish", pairing_code: pairingCode, confirmed: true });
  await mac.waitUntilRelayProcessedEarlierMessages();
  return phoneSecret;
}

async function makeDecision(decisionId: string, expiresAt: string): Promise<DecisionRequest> {
  const requestedTerms: SitePassTerms = {
    kind: "site_pass",
    decision_id: decisionId,
    site: "github.com",
    access: "read",
    duration: "4h",
    purpose: "list my notifications",
    requested_by: { client_name: "Claude Code", command: "claude", working_directory: "~/projects/foo" },
    nonce: "bm9uY2UtMQ",
    expires_at: expiresAt,
  };
  const shorterTerms: SitePassTerms = { ...requestedTerms, duration: "1h" };
  const variant = async (variantId: string, label: string, terms: SitePassTerms): Promise<TermsVariant> => ({
    variant_id: variantId,
    label,
    terms,
    authentication_options: { challenge: bytesToBase64Url(await computeTermsChallengeBytes(terms)) },
  });
  return {
    decision_id: decisionId,
    expires_at: expiresAt,
    notification: { title: "Read github.com?", body: "Claude Code: list my notifications (4 hours)" },
    terms_variants: [
      await variant("as_requested", "Approve 4 hours", requestedTerms),
      await variant("shorter_1h", "Approve 1 hour", shorterTerms),
    ],
    hold_screenshot_png_base64: null,
  };
}

function mockPushService(status: number) {
  const originalFetch = globalThis.fetch;
  return vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = input instanceof Request ? input.url : String(input);
    if (url.startsWith("https://push.example.com/")) return new Response(null, { status });
    return originalFetch(input, init);
  });
}

// ---- tests -----------------------------------------------------------------

describe("approver web app files", () => {
  it("serves the manifest (standalone), the service worker, and index.html for app paths", async () => {
    const manifest = await relayFetch("/manifest.webmanifest");
    expect(manifest.status).toBe(200);
    expect(JSON.parse(await manifest.text())).toMatchObject({ display: "standalone", scope: "/" });

    const serviceWorker = await relayFetch("/sw.js");
    expect(await serviceWorker.text()).toContain("showNotification");

    for (const appPath of [relayPaths.pairingPage("jar", "code"), relayPaths.decisionPage("jar", "decision")]) {
      const page = await relayFetch(appPath, { headers: { "Sec-Fetch-Mode": "navigate", Accept: "text/html" } });
      expect(page.status).toBe(200);
      expect(await page.text()).toContain('<script type="module" src="/build/approver.js">');
    }

    const unknownApi = await relayFetch("/api/nothing-here");
    expect(unknownApi.status).toBe(404);
    expect(await unknownApi.json()).toEqual({ error: "no such route" });
  });
});

describe("Mac WebSocket authentication", () => {
  it("accepts the Mac with the device secret created with the jar", async () => {
    const jar = await createJar();
    expect(jar.jar_id).toMatch(/^[0-9a-f]{32}$/);
    expect(jar.mac_device_secret).toMatch(/^[0-9a-f]{64}$/);
    const mac = await connectMac(jar.jar_id, jar.mac_device_secret);
    mac.socket.close(1000, "done");
  });

  it("stores only the sha256 of the device secret", async () => {
    const jar = await createJar();
    const storedColumns = await runInDurableObject(env.RELAY.getByName(jar.jar_id), (_instance, state) =>
      state.storage.sql.exec("SELECT * FROM jar").one(),
    );
    expect(JSON.stringify(storedColumns)).not.toContain(jar.mac_device_secret);
    expect(storedColumns.mac_device_secret_sha256_hex).toMatch(/^[0-9a-f]{64}$/);
  });

  it("rejects an unknown device secret, a missing secret, an unknown jar, and a non-upgrade request", async () => {
    const jar = await createJar();
    const otherJar = await createJar();
    const upgrade = { Upgrade: "websocket" };

    const wrongSecret = await relayFetch(relayPaths.macWebSocket(jar.jar_id), {
      headers: { ...upgrade, Authorization: `Bearer ${otherJar.mac_device_secret}` },
    });
    expect(wrongSecret.status).toBe(401);
    expect(await wrongSecret.json()).toEqual({ error: "unknown Mac device secret" });

    const noSecret = await relayFetch(relayPaths.macWebSocket(jar.jar_id), { headers: upgrade });
    expect(noSecret.status).toBe(401);

    const unknownJar = await relayFetch(relayPaths.macWebSocket("0123456789abcdef0123456789abcdef"), {
      headers: { ...upgrade, Authorization: `Bearer ${jar.mac_device_secret}` },
    });
    expect(unknownJar.status).toBe(404);

    const notUpgrade = await relayFetch(relayPaths.macWebSocket(jar.jar_id), {
      headers: { Authorization: `Bearer ${jar.mac_device_secret}` },
    });
    expect(notUpgrade.status).toBe(426);
  });
});

describe("pairing", () => {
  it("relays Mac-generated options to the phone and the phone's response back to the Mac", async () => {
    const jar = await createJar();
    const mac = await connectMac(jar.jar_id, jar.mac_device_secret);
    const pairingCode = "pairing-code-with-128-bits-xx";
    const registrationOptions = { challenge: "cmVn", rp: { id: "relay.test", name: "Cookie Jar" } };
    mac.send({
      type: "pairing_start",
      pairing_code: pairingCode,
      registration_options: registrationOptions,
      expires_at: futureIso(60_000),
    });
    await mac.waitUntilRelayProcessedEarlierMessages();

    const options = await relayFetch(relayPaths.pairingOptions(jar.jar_id, pairingCode));
    expect(options.status).toBe(200);
    expect((await options.json()) as PairingOptionsResponse).toEqual({
      registration_options: registrationOptions,
      vapid_public_key: env.VAPID_PUBLIC_KEY,
    });

    const submitted = await relayFetch(relayPaths.pairingResponse(jar.jar_id, pairingCode), {
      method: "POST",
      body: JSON.stringify({ registration_response: fakeRegistrationResponse }),
    });
    expect(submitted.status).toBe(201);
    const { phone_secret: phoneSecret } = (await submitted.json()) as PairingSubmitResponse;
    expect(await mac.nextMessage()).toEqual({
      type: "pairing_response",
      pairing_code: pairingCode,
      registration_response: fakeRegistrationResponse,
    });

    // The code is single use.
    const reused = await relayFetch(relayPaths.pairingOptions(jar.jar_id, pairingCode));
    expect(reused.status).toBe(409);

    const statusBefore = await relayFetch(relayPaths.phoneStatus(jar.jar_id), {}, phoneSecret);
    expect((await statusBefore.json()) as PhoneStatusResponse).toEqual({ paired: false });

    const watch = await relayFetch(relayPaths.phoneStatus(jar.jar_id) + "?watch=1", {}, phoneSecret);
    expect(watch.status).toBe(200);
    mac.send({ type: "pairing_finish", pairing_code: pairingCode, confirmed: true });
    expect(await watch.json()).toEqual({ paired: true });
    const caughtUp = await relayFetch(relayPaths.phoneStatus(jar.jar_id) + "?watch=1", {}, phoneSecret);
    expect(await caughtUp.json()).toEqual({ paired: true });
    await mac.waitUntilRelayProcessedEarlierMessages();
    const statusAfter = await relayFetch(relayPaths.phoneStatus(jar.jar_id), {}, phoneSecret);
    expect((await statusAfter.json()) as PhoneStatusResponse).toEqual({ paired: true });
    mac.socket.close(1000, "done");
  });

  it("forgets a phone the Mac rejects (codes did not match)", async () => {
    const jar = await createJar();
    const mac = await connectMac(jar.jar_id, jar.mac_device_secret);
    const pairingCode = "another-pairing-code-128-bits";
    mac.send({ type: "pairing_start", pairing_code: pairingCode, registration_options: {}, expires_at: futureIso(60_000) });
    await mac.waitUntilRelayProcessedEarlierMessages();
    const submitted = await relayFetch(relayPaths.pairingResponse(jar.jar_id, pairingCode), {
      method: "POST",
      body: JSON.stringify({ registration_response: fakeRegistrationResponse }),
    });
    const { phone_secret: phoneSecret } = (await submitted.json()) as PairingSubmitResponse;
    await mac.nextMessage();

    const watch = await relayFetch(relayPaths.phoneStatus(jar.jar_id) + "?watch=1", {}, phoneSecret);
    expect(watch.status).toBe(200);
    mac.send({ type: "pairing_finish", pairing_code: pairingCode, confirmed: false });
    expect(await watch.json()).toEqual({ paired: false });
    await mac.waitUntilRelayProcessedEarlierMessages();
    const status = await relayFetch(relayPaths.phoneStatus(jar.jar_id), {}, phoneSecret);
    expect(status.status).toBe(401);
    mac.socket.close(1000, "done");
  });

  it("rejects a guessable pairing code", async () => {
    const jar = await createJar();
    const mac = await connectMac(jar.jar_id, jar.mac_device_secret);
    mac.send({ type: "pairing_start", pairing_code: "123456", registration_options: {}, expires_at: futureIso(60_000) });
    expect(await mac.nextMessage()).toMatchObject({ type: "relay_error", rejected_message_type: "pairing_start" });
    mac.socket.close(1000, "done");
  });
});

describe("malformed Mac messages", () => {
  it("answers each with relay_error and keeps the connection usable", async () => {
    const jar = await createJar();
    const mac = await connectMac(jar.jar_id, jar.mac_device_secret);

    mac.socket.send("not json");
    expect(await mac.nextMessage()).toEqual({
      type: "relay_error",
      error: "message is not valid JSON",
      rejected_message_type: null,
    });
    mac.socket.send("null");
    expect(await mac.nextMessage()).toMatchObject({ type: "relay_error", error: "message must be a JSON object" });
    const decisionWithBrokenVariant = { ...(await makeDecision("decision-broken", futureIso(60_000))), terms_variants: [null] };
    mac.send({ type: "decision_create", decision: decisionWithBrokenVariant } as unknown as MacToRelayMessage);
    expect(await mac.nextMessage()).toMatchObject({ type: "relay_error", rejected_message_type: "decision_create" });
    mac.send({ type: "pairing_finish", pairing_code: 42 } as unknown as MacToRelayMessage);
    expect(await mac.nextMessage()).toMatchObject({ type: "relay_error", rejected_message_type: "pairing_finish" });

    await mac.waitUntilRelayProcessedEarlierMessages();
    mac.socket.close(1000, "done");
  });
});

describe("decisions", () => {
  it("stores the decision, pushes it with the right shape, and forwards the phone's approval to the Mac", async () => {
    const jar = await createJar();
    const mac = await connectMac(jar.jar_id, jar.mac_device_secret);
    const phoneSecret = await pairPhone(mac, jar.jar_id);
    const pushServiceMock = mockPushService(201);

    const decision = await makeDecision("decision-approve", futureIso(10 * 60_000));
    mac.send({ type: "decision_create", decision });
    expect(await mac.nextMessage()).toEqual({
      type: "push_delivery_report",
      decision_id: "decision-approve",
      deliveries: [{ push_service_status: 201, error: null }],
    });

    // Push request shape: @block65/webcrypto-web-push buildPushPayload output sent to the endpoint.
    expect(pushServiceMock).toHaveBeenCalledTimes(1);
    const [pushUrl, pushInit] = pushServiceMock.mock.calls[0]!;
    expect(pushUrl).toBe(PUSH_ENDPOINT);
    const pushHeaders = new Headers(pushInit!.headers);
    expect(pushInit!.method).toBe("post");
    expect(pushHeaders.get("content-encoding")).toBe("aes128gcm");
    expect(pushHeaders.get("content-type")).toBe("application/octet-stream");
    expect(pushHeaders.get("urgency")).toBe("high");
    const timeToLiveSeconds = Number(pushHeaders.get("ttl"));
    expect(timeToLiveSeconds).toBeGreaterThan(590);
    expect(timeToLiveSeconds).toBeLessThanOrEqual(600);
    expect(pushHeaders.get("authorization")).toMatch(
      new RegExp(`^vapid t=[\\w-]+\\.[\\w-]+\\.[\\w-]+, k=${env.VAPID_PUBLIC_KEY}$`),
    );
    // RFC 8188 record: 4096-byte padded plaintext, so the body never reveals the payload length.
    expect((pushInit!.body as Uint8Array).byteLength).toBe(Number(pushHeaders.get("content-length")));

    // Stored and readable by the paired phone.
    const fetched = await relayFetch(relayPaths.decision(jar.jar_id, "decision-approve"), {}, phoneSecret);
    expect(fetched.status).toBe(200);
    expect((await fetched.json()) as DecisionForPhoneResponse).toEqual({ decision, phone_response_received: false });

    const authenticationResponse = { id: "credential-id", response: { signature: "c2ln" }, type: "public-key" };
    const answered = await relayFetch(
      relayPaths.decisionResponse(jar.jar_id, "decision-approve"),
      {
        method: "POST",
        body: JSON.stringify({ type: "approve", variant_id: "shorter_1h", authentication_response: authenticationResponse }),
      },
      phoneSecret,
    );
    expect(answered.status).toBe(202);
    expect(await answered.json()).toEqual({ delivered_to_mac_now: true });
    expect(await mac.nextMessage()).toEqual({
      type: "decision_response",
      decision_id: "decision-approve",
      response: { type: "approve", variant_id: "shorter_1h", authentication_response: authenticationResponse },
    });

    const answeredAgain = await relayFetch(
      relayPaths.decisionResponse(jar.jar_id, "decision-approve"),
      { method: "POST", body: JSON.stringify({ type: "deny" }) },
      phoneSecret,
    );
    expect(answeredAgain.status).toBe(409);
    mac.socket.close(1000, "done");
  });

  it("keeps a phone answer made while the Mac is offline and sends it when the Mac reconnects", async () => {
    const jar = await createJar();
    const mac = await connectMac(jar.jar_id, jar.mac_device_secret);
    const phoneSecret = await pairPhone(mac, jar.jar_id);
    mockPushService(201);
    mac.send({ type: "decision_create", decision: await makeDecision("decision-offline", futureIso(60_000)) });
    await mac.nextMessage(); // push_delivery_report
    mac.socket.close(1000, "Mac going offline");

    const answered = await relayFetch(
      relayPaths.decisionResponse(jar.jar_id, "decision-offline"),
      { method: "POST", body: JSON.stringify({ type: "deny" }) },
      phoneSecret,
    );
    expect(answered.status).toBe(202);

    const reconnectedMac = await connectMac(jar.jar_id, jar.mac_device_secret);
    const replayed: RelayToMacMessage[] = [await reconnectedMac.nextMessage(), await reconnectedMac.nextMessage()];
    expect(replayed[0]).toMatchObject({ type: "pairing_response" });
    expect(replayed[1]).toEqual({ type: "decision_response", decision_id: "decision-offline", response: { type: "deny" } });
    reconnectedMac.socket.close(1000, "done");
  });

  it("refuses to show or answer a decision after it expires", async () => {
    const jar = await createJar();
    const mac = await connectMac(jar.jar_id, jar.mac_device_secret);
    const phoneSecret = await pairPhone(mac, jar.jar_id);
    mockPushService(201);
    mac.send({ type: "decision_create", decision: await makeDecision("decision-expiring", futureIso(1_000)) });
    await mac.nextMessage(); // push_delivery_report

    await new Promise((resolve) => setTimeout(resolve, 1_100));
    const fetched = await relayFetch(relayPaths.decision(jar.jar_id, "decision-expiring"), {}, phoneSecret);
    expect(fetched.status).toBe(410);
    const answered = await relayFetch(
      relayPaths.decisionResponse(jar.jar_id, "decision-expiring"),
      { method: "POST", body: JSON.stringify({ type: "deny" }) },
      phoneSecret,
    );
    expect(answered.status).toBe(410);

    // The relay also refuses a decision that is already expired when created.
    mac.send({ type: "decision_create", decision: await makeDecision("decision-stale", futureIso(-1_000)) });
    expect(await mac.nextMessage()).toMatchObject({ type: "relay_error", rejected_message_type: "decision_create" });
    mac.socket.close(1000, "done");
  });

  it("requires a paired phone secret to read or answer a decision", async () => {
    const jar = await createJar();
    const mac = await connectMac(jar.jar_id, jar.mac_device_secret);
    await pairPhone(mac, jar.jar_id);
    mockPushService(201);
    mac.send({ type: "decision_create", decision: await makeDecision("decision-auth", futureIso(60_000)) });
    await mac.nextMessage();

    expect((await relayFetch(relayPaths.decision(jar.jar_id, "decision-auth"))).status).toBe(401);
    expect((await relayFetch(relayPaths.decision(jar.jar_id, "decision-auth"), {}, "not-a-secret")).status).toBe(401);
    mac.socket.close(1000, "done");
  });

  it("drops a push subscription the push service says is gone and reports it", async () => {
    const jar = await createJar();
    const mac = await connectMac(jar.jar_id, jar.mac_device_secret);
    const phoneSecret = await pairPhone(mac, jar.jar_id);
    mockPushService(410);
    mac.send({ type: "decision_create", decision: await makeDecision("decision-gone", futureIso(60_000)) });
    expect(await mac.nextMessage()).toEqual({
      type: "push_delivery_report",
      decision_id: "decision-gone",
      deliveries: [{ push_service_status: 410, error: "push service answered 410" }],
    });

    mac.send({ type: "decision_create", decision: await makeDecision("decision-after-gone", futureIso(60_000)) });
    expect(await mac.nextMessage()).toEqual({
      type: "push_delivery_report",
      decision_id: "decision-after-gone",
      deliveries: [{ push_service_status: null, error: "phone has no push subscription" }],
    });
    expect(phoneSecret).toBeTruthy();
    mac.socket.close(1000, "done");
  });
});

describe("revocations and live passes", () => {
  it("keeps each process visible through other connects, replacements and empty updates", async () => {
    const jar = await createJar();
    const connect = (name: string) => connectMac(jar.jar_id, jar.mac_device_secret, name);
    const first = await connect("first");
    const phone = await pairPhone(first, jar.jar_id);
    const pass = { pass_id: "one", site: "example.test", access: "read" as const, purpose: "review",
      requested_by: { client_name: "client", command: "test", working_directory: "/test" }, expires_at: futureIso(60000) };
    const list = async () => (await relayFetch(relayPaths.livePasses(jar.jar_id), {}, phone)).json();
    first.send({ type: "live_passes_update", live_passes: [pass] });
    await first.waitUntilRelayProcessedEarlierMessages();
    const second = await connect("second");
    expect(await second.nextMessage()).toMatchObject({ type: "pairing_response" });
    second.send({ type: "live_passes_update", live_passes: [] });
    await second.waitUntilRelayProcessedEarlierMessages();
    expect(await list()).toMatchObject({ live_passes: [pass] });
    const other = { ...pass, pass_id: "two" };
    second.send({ type: "live_passes_update", live_passes: [other] });
    await second.waitUntilRelayProcessedEarlierMessages();
    expect(await list()).toMatchObject({ live_passes: [pass, other] });
    const again = await connect("first");
    expect(await again.nextMessage()).toMatchObject({ type: "pairing_response" });
    again.send({ type: "live_passes_update", live_passes: [] });
    await again.waitUntilRelayProcessedEarlierMessages();
    expect(await list()).toMatchObject({ live_passes: [other] });
    second.socket.close(1000, "done");
    again.socket.close(1000, "done");
  });
  it("forwards a phone-signed revoke request and serves the Mac's live-pass list", async () => {
    const jar = await createJar();
    const mac = await connectMac(jar.jar_id, jar.mac_device_secret);
    const phoneSecret = await pairPhone(mac, jar.jar_id);

    const livePasses = [
      {
        pass_id: "pass-1",
        site: "github.com",
        access: "read" as const,
        purpose: "list my notifications",
        requested_by: { client_name: "Claude Code", command: "claude", working_directory: "~/projects/foo" },
        expires_at: futureIso(4 * 60 * 60_000),
      },
    ];
    mac.send({ type: "live_passes_update", live_passes: livePasses });
    await mac.waitUntilRelayProcessedEarlierMessages();
    const listed = await relayFetch(relayPaths.livePasses(jar.jar_id), {}, phoneSecret);
    expect(await listed.json()).toMatchObject({ live_passes: livePasses });

    const revokeTerms = {
      kind: "revoke" as const,
      decision_id: "revoke-1",
      scope: "all_passes" as const,
      pass_id: null,
      nonce: "cmV2b2tlLW5vbmNl",
      expires_at: futureIso(5 * 60_000),
    };
    const authenticationResponse = { id: "credential-id", response: { signature: "c2ln" } };
    const revoked = await relayFetch(
      relayPaths.revocations(jar.jar_id),
      { method: "POST", body: JSON.stringify({ terms: revokeTerms, authentication_response: authenticationResponse }) },
      phoneSecret,
    );
    expect(revoked.status).toBe(202);
    expect(await mac.nextMessage()).toEqual({
      type: "revoke_request",
      terms: revokeTerms,
      authentication_response: authenticationResponse,
    });
    mac.socket.close(1000, "done");
  });
});

describe("WebSocket hibernation", () => {
  it("keeps the Mac connection usable after the Durable Object is evicted with hibernated sockets", async () => {
    const jar = await createJar();
    const relayStub = env.RELAY.getByName(jar.jar_id);
    const mac = await connectMac(jar.jar_id, jar.mac_device_secret);
    const phoneSecret = await pairPhone(mac, jar.jar_id);
    mockPushService(201);

    await runInDurableObject(relayStub, (instance) => {
      (instance as unknown as { inMemoryMarker: string }).inMemoryMarker = "before eviction";
    });
    await evictDurableObject(relayStub, { webSockets: "hibernate" });
    const markerAfterEviction = await runInDurableObject(
      relayStub,
      (instance) => (instance as unknown as { inMemoryMarker?: string }).inMemoryMarker,
    );
    expect(markerAfterEviction).toBeUndefined(); // a fresh instance: memory was really dropped

    // Mac -> relay after eviction: the hibernated socket wakes the object.
    mac.send({ type: "decision_create", decision: await makeDecision("decision-hibernate", futureIso(60_000)) });
    expect(await mac.nextMessage()).toMatchObject({ type: "push_delivery_report", decision_id: "decision-hibernate" });

    await evictDurableObject(relayStub, { webSockets: "hibernate" });

    // Phone -> relay -> Mac after eviction: getWebSockets("mac") still finds the socket.
    const answered = await relayFetch(
      relayPaths.decisionResponse(jar.jar_id, "decision-hibernate"),
      { method: "POST", body: JSON.stringify({ type: "deny" }) },
      phoneSecret,
    );
    expect(await answered.json()).toEqual({ delivered_to_mac_now: true });
    expect(await mac.nextMessage()).toEqual({
      type: "decision_response",
      decision_id: "decision-hibernate",
      response: { type: "deny" },
    });
    mac.socket.close(1000, "done");
  });
});
