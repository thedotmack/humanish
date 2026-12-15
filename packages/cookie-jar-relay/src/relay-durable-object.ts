// One SQLite Durable Object per jar (env.RELAY.getByName(jarId)). It carries
// messages between the Mac and the phone and stores only what it must:
// pending pairings and decisions, push subscriptions, the latest live-pass
// list, and sha256 hashes of the Mac and phone secrets. It never verifies a
// signature and never decides anything (see protocol.ts "Trust model").
//
// APIs (plan Phase 0, Cloudflare Durable Object relay):
//   - hibernating WebSockets: this.ctx.acceptWebSocket(server, [tag]),
//     webSocketMessage / webSocketClose handlers, this.ctx.getWebSockets(tag).
//     Never ws.accept()/addEventListener here: those pin the object in memory.
//   - SQLite: this.ctx.storage.sql.exec(query, ...bindings).toArray(), and
//     this.ctx.storage.transactionSync() instead of BEGIN.
// Storage limits that apply without extra checks here (Cloudflare Durable
// Objects limits page): a string or row can be at most 8 MB and a received
// WebSocket message at most 32 MiB. Exceeding either throws, which reaches the
// sender as a relay_error or an HTTP 500, never a silent drop.

import { DurableObject } from "cloudflare:workers";
import { buildPushPayload } from "@block65/webcrypto-web-push";
import { constantTimeEqual, randomTokenHex, sha256Hex } from "./crypto-util.js";
import type {
  CreateJarResponse,
  DecisionForPhoneResponse,
  DecisionRequest,
  DecisionResponseAccepted,
  LivePassesResponse,
  MacToRelayMessage,
  PairingOptionsResponse,
  PairingSubmitResponse,
  PhoneDecisionResponse,
  PhoneStatusResponse,
  PushDelivery,
  PushNotificationPayload,
  PushSubscriptionJson,
  RelayToMacMessage,
  RevokeTerms,
} from "./protocol.js";
import { relayPaths } from "./protocol.js";
import type { RelayEnv } from "./relay-env.js";

const MAC_SOCKET_TAG = "mac";
// 32 random bytes = 256 bits: a bearer secret that cannot be guessed online.
const DEVICE_SECRET_BYTES = 32;
// 128 bits: the pairing code is the only secret in the pairing link (QR), so
// it must be unguessable; 22 base64url characters carry 132 bits.
const MINIMUM_PAIRING_CODE_LENGTH = 22;
// WebSocket close code in the 4000-4999 range RFC 6455 §7.4.2 reserves for
// applications: an older Mac connection replaced by a newer one.
const CLOSE_CODE_REPLACED_BY_NEWER_MAC_CONNECTION = 4000;

class HttpError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

class RejectedMacMessage extends Error {}

type PhoneRow = {
  phone_secret_sha256_hex: string;
  pairing_code: string;
  pairing_expires_at_ms: number;
  paired_at_ms: number | null;
  push_subscription_json: string | null;
};

type DecisionRow = {
  decision_id: string;
  decision_json: string;
  expires_at_ms: number;
  phone_response_json: string | null;
};

type PairingRow = {
  pairing_code: string;
  registration_options_json: string;
  expires_at_ms: number;
  phone_registered: number;
};

const SCHEMA_SQL = `
CREATE TABLE jar (
  singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
  jar_id TEXT NOT NULL,
  mac_device_secret_sha256_hex TEXT NOT NULL,
  created_at_ms INTEGER NOT NULL
);
CREATE TABLE pairings (
  pairing_code TEXT PRIMARY KEY,
  registration_options_json TEXT NOT NULL,
  expires_at_ms INTEGER NOT NULL,
  phone_registered INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE phones (
  phone_secret_sha256_hex TEXT PRIMARY KEY,
  pairing_code TEXT NOT NULL,
  pairing_expires_at_ms INTEGER NOT NULL,
  paired_at_ms INTEGER,
  push_subscription_json TEXT
);
CREATE TABLE decisions (
  decision_id TEXT PRIMARY KEY,
  decision_json TEXT NOT NULL,
  expires_at_ms INTEGER NOT NULL,
  phone_response_json TEXT
);
CREATE TABLE mac_outbox (
  outbox_message_id INTEGER PRIMARY KEY AUTOINCREMENT,
  message_json TEXT NOT NULL,
  expires_at_ms INTEGER NOT NULL
);
CREATE TABLE live_passes (
  singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
  live_passes_json TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
`;

export class Relay extends DurableObject<RelayEnv> {
  /** RPC from the Worker's POST /api/jars only; not reachable by URL. */
  async claimNewJar(jarId: string): Promise<CreateJarResponse> {
    if (this.isJarClaimed()) {
      // Jar ids are 128 random bits; a collision means a bug, not bad luck.
      throw new Error(`jar ${jarId} is already claimed`);
    }
    const macDeviceSecret = randomTokenHex(DEVICE_SECRET_BYTES);
    const macDeviceSecretSha256Hex = await sha256Hex(macDeviceSecret);
    this.ctx.storage.transactionSync(() => {
      this.ctx.storage.sql.exec(SCHEMA_SQL);
      this.ctx.storage.sql.exec(
        "INSERT INTO jar (singleton, jar_id, mac_device_secret_sha256_hex, created_at_ms) VALUES (1, ?, ?, ?)",
        jarId,
        macDeviceSecretSha256Hex,
        Date.now(),
      );
    });
    return { jar_id: jarId, mac_device_secret: macDeviceSecret };
  }

  override async fetch(request: Request): Promise<Response> {
    try {
      return await this.routeHttpRequest(request);
    } catch (error) {
      if (error instanceof HttpError) return jsonResponse(error.status, { error: error.message });
      throw error;
    }
  }

  private async routeHttpRequest(request: Request): Promise<Response> {
    // Schema is created only when a jar is claimed, so requests for random
    // jar ids never create storage.
    if (!this.isJarClaimed()) throw new HttpError(404, "unknown jar");
    const pathSegments = new URL(request.url).pathname.split("/").filter((segment) => segment !== "");
    const route = (method: string, pattern: string): Record<string, string> | null =>
      request.method === method ? matchPath(pathSegments, pattern) : null;

    let params: Record<string, string> | null;
    if ((params = route("GET", "ws/mac/:jar"))) return this.acceptMacWebSocket(request);
    if ((params = route("GET", "api/jars/:jar/pairings/:code"))) return this.getPairingOptions(params.code!);
    if ((params = route("POST", "api/jars/:jar/pairings/:code/response")))
      return this.submitPairingResponse(request, params.code!);
    if ((params = route("GET", "api/jars/:jar/phone"))) return this.getPhoneStatus(request);
    if ((params = route("POST", "api/jars/:jar/push-subscription"))) return this.savePushSubscription(request);
    if ((params = route("GET", "api/jars/:jar/decisions/:decision")))
      return this.getDecisionForPhone(request, params.decision!);
    if ((params = route("POST", "api/jars/:jar/decisions/:decision/response")))
      return this.submitDecisionResponse(request, params.decision!);
    if ((params = route("POST", "api/jars/:jar/revocations"))) return this.submitRevocation(request);
    if ((params = route("GET", "api/jars/:jar/live-passes"))) return this.getLivePasses(request);
    throw new HttpError(404, "no such route");
  }

  // ---- Mac WebSocket -------------------------------------------------------

  private async acceptMacWebSocket(request: Request): Promise<Response> {
    if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
      throw new HttpError(426, "expected a WebSocket upgrade");
    }
    const presentedSecret = readBearerToken(request);
    const storedHash = this.ctx.storage.sql
      .exec<{ mac_device_secret_sha256_hex: string }>("SELECT mac_device_secret_sha256_hex FROM jar")
      .one().mac_device_secret_sha256_hex;
    if (presentedSecret === null || !constantTimeEqual(await sha256Hex(presentedSecret), storedHash)) {
      throw new HttpError(401, "unknown Mac device secret");
    }

    // A reconnect replaces only the socket for this MCP process. The header
    // is a routing key within the authenticated jar, never a credential.
    const owner = request.headers.get("X-Jar-Connection") ?? "legacy";
    if (!/^[A-Za-z0-9_-]{1,64}$/.test(owner)) throw new HttpError(400, "invalid connection id");
    for (const olderMacSocket of this.ctx.getWebSockets(MAC_SOCKET_TAG)) {
      if ((olderMacSocket.deserializeAttachment()?.owner ?? "legacy") !== owner) continue;
      olderMacSocket.close(CLOSE_CODE_REPLACED_BY_NEWER_MAC_CONNECTION, "replaced by a newer Mac connection");
    }
    const { 0: macEnd, 1: relayEnd } = new WebSocketPair();
    this.ctx.acceptWebSocket(relayEnd, [MAC_SOCKET_TAG]);
    relayEnd.serializeAttachment({ owner });

    // Re-send everything the phone said while the Mac was away, oldest first.
    this.deleteExpiredRows(Date.now());
    const outbox = this.ctx.storage.sql
      .exec<{ message_json: string }>("SELECT message_json FROM mac_outbox ORDER BY outbox_message_id")
      .toArray();
    for (const row of outbox) relayEnd.send(row.message_json);

    return new Response(null, { status: 101, webSocket: macEnd });
  }

  override async webSocketMessage(macSocket: WebSocket, rawMessage: string | ArrayBuffer): Promise<void> {
    let messageType: string | null = null;
    try {
      if (typeof rawMessage !== "string") throw new RejectedMacMessage("messages must be JSON text frames");
      let message: MacToRelayMessage;
      try {
        message = JSON.parse(rawMessage) as MacToRelayMessage;
      } catch {
        throw new RejectedMacMessage("message is not valid JSON");
      }
      if (!isJsonObject(message)) throw new RejectedMacMessage("message must be a JSON object");
      messageType = typeof message.type === "string" ? message.type : null;
      this.deleteExpiredRows(Date.now());
      await this.handleMacMessage(message, macSocket.deserializeAttachment()?.owner ?? "legacy");
    } catch (error) {
      // Every failure is reported to the Mac. Unexpected ones (bugs, storage
      // limits) are also rethrown so they show up in the Worker's logs.
      const reply: RelayToMacMessage = {
        type: "relay_error",
        error: error instanceof Error ? error.message : String(error),
        rejected_message_type: messageType,
      };
      macSocket.send(JSON.stringify(reply));
      if (!(error instanceof RejectedMacMessage)) throw error;
    }
  }

  override async webSocketClose(macSocket: WebSocket, code: number, reason: string): Promise<void> {
    // Complete the close handshake (plan Phase 0: webSocketClose must call
    // ws.close()). 1005 "no status" and 1006 "abnormal" are reserved codes
    // that may be received but never sent (RFC 6455 §7.4.1), so answer 1000.
    macSocket.close(code === 1005 || code === 1006 ? 1000 : code, reason);
  }

  private async handleMacMessage(message: MacToRelayMessage, owner: string): Promise<void> {
    switch (message.type) {
      case "pairing_start":
        return this.startPairing(message);
      case "pairing_finish":
        return this.finishPairing(message);
      case "decision_create":
        return this.createDecision(message.decision);
      case "live_passes_update":
        if (!Array.isArray(message.live_passes)) throw new RejectedMacMessage("live_passes must be an array");
        this.ctx.storage.sql.exec(
          "INSERT OR REPLACE INTO live_passes (singleton, live_passes_json, updated_at) VALUES (1, ?, ?)",
          JSON.stringify([
            ...this.passSnapshot().passes.filter((p) => (p.owner ?? "legacy") !== owner),
            ...message.live_passes.map((p) => ({ ...p, owner })),
          ]),
          new Date().toISOString(),
        );
        return;
      default:
        throw new RejectedMacMessage("unknown message type");
    }
  }

  private startPairing(message: Extract<MacToRelayMessage, { type: "pairing_start" }>): void {
    if (!isUrlSafeId(message.pairing_code) || message.pairing_code.length < MINIMUM_PAIRING_CODE_LENGTH) {
      throw new RejectedMacMessage(
        `pairing_code must be at least ${MINIMUM_PAIRING_CODE_LENGTH} URL-safe characters`,
      );
    }
    if (!isJsonObject(message.registration_options)) {
      throw new RejectedMacMessage("registration_options must be an object");
    }
    const expiresAtMs = requireFutureTimestamp(message.expires_at, "expires_at");
    this.ctx.storage.sql.exec(
      "INSERT OR REPLACE INTO pairings (pairing_code, registration_options_json, expires_at_ms, phone_registered) VALUES (?, ?, ?, 0)",
      message.pairing_code,
      JSON.stringify(message.registration_options),
      expiresAtMs,
    );
  }

  // Only pending phones have listeners. Persisted status covers a reconnect.
  private readonly pairingListeners = new Map<string, Set<(paired: boolean) => void>>();

  private finishPairing(message: Extract<MacToRelayMessage, { type: "pairing_finish" }>): void {
    if (!isUrlSafeId(message.pairing_code) || typeof message.confirmed !== "boolean") {
      throw new RejectedMacMessage("pairing_finish needs a pairing_code and a boolean confirmed");
    }
    const phone = this.ctx.storage.sql
      .exec<{ phone_secret_sha256_hex: string }>(
        "SELECT phone_secret_sha256_hex FROM phones WHERE pairing_code = ? AND paired_at_ms IS NULL",
        message.pairing_code,
      )
      .toArray()[0];
    if (!phone) throw new RejectedMacMessage("no phone is waiting on this pairing code (expired or unknown)");
    this.ctx.storage.transactionSync(() => {
      if (message.confirmed === true) {
        // v0.1 has one approver per jar: the newly confirmed phone replaces any older one.
        this.ctx.storage.sql.exec(
          "DELETE FROM phones WHERE phone_secret_sha256_hex != ?",
          phone.phone_secret_sha256_hex,
        );
        this.ctx.storage.sql.exec(
          "UPDATE phones SET paired_at_ms = ? WHERE phone_secret_sha256_hex = ?",
          Date.now(),
          phone.phone_secret_sha256_hex,
        );
      } else {
        this.ctx.storage.sql.exec(
          "DELETE FROM phones WHERE phone_secret_sha256_hex = ?",
          phone.phone_secret_sha256_hex,
        );
      }
      this.ctx.storage.sql.exec("DELETE FROM pairings WHERE pairing_code = ?", message.pairing_code);
    });
    for (const [owner, listeners] of this.pairingListeners) {
      const match = owner === phone.phone_secret_sha256_hex;
      if (match || message.confirmed) {
        for (const finish of listeners) finish(match && message.confirmed);
      }
    }
  }

  private async createDecision(decision: DecisionRequest | undefined): Promise<void> {
    if (!isJsonObject(decision) || !isUrlSafeId(decision.decision_id)) {
      throw new RejectedMacMessage("decision.decision_id must be a URL-safe id");
    }
    const expiresAtMs = requireFutureTimestamp(decision.expires_at, "decision.expires_at");
    const variantsAreWellFormed =
      Array.isArray(decision.terms_variants) &&
      decision.terms_variants.length > 0 &&
      decision.terms_variants.every(
        (variant) => isJsonObject(variant) && typeof variant.variant_id === "string" && isJsonObject(variant.terms),
      );
    if (!variantsAreWellFormed) {
      throw new RejectedMacMessage("decision.terms_variants must be a non-empty array of { variant_id, terms, ... }");
    }
    if (typeof decision.notification?.title !== "string" || typeof decision.notification?.body !== "string") {
      throw new RejectedMacMessage("decision.notification needs a title and a body");
    }
    const alreadyExists =
      this.ctx.storage.sql.exec("SELECT 1 FROM decisions WHERE decision_id = ?", decision.decision_id).toArray()
        .length > 0;
    if (alreadyExists) throw new RejectedMacMessage("decision_id already exists");
    this.ctx.storage.sql.exec(
      "INSERT INTO decisions (decision_id, decision_json, expires_at_ms) VALUES (?, ?, ?)",
      decision.decision_id,
      JSON.stringify(decision),
      expiresAtMs,
    );

    const deliveries = await this.pushDecisionToPairedPhones(decision, expiresAtMs);
    this.sendToMac({ type: "push_delivery_report", decision_id: decision.decision_id, deliveries });
  }

  /** Web Push via @block65/webcrypto-web-push 2.0.0: buildPushPayload(...) then fetch(endpoint, payload). */
  private async pushDecisionToPairedPhones(
    decision: DecisionRequest,
    expiresAtMs: number,
  ): Promise<PushDelivery[]> {
    const jarId = this.readJarId();
    const payload: PushNotificationPayload = {
      title: decision.notification.title,
      body: decision.notification.body,
      url: relayPaths.decisionPage(jarId, decision.decision_id),
    };
    // TTL: the push service may hold the message only while the decision can
    // still be answered; delivering it later would open an expired page.
    // createDecision already required expires_at to be in the future, so this
    // is at least 1 (the library replaces a ttl of 0 with 60).
    const timeToLiveSeconds = Math.max(1, Math.ceil((expiresAtMs - Date.now()) / 1000));
    const pairedPhones = this.ctx.storage.sql
      .exec<Pick<PhoneRow, "phone_secret_sha256_hex" | "push_subscription_json">>(
        "SELECT phone_secret_sha256_hex, push_subscription_json FROM phones WHERE paired_at_ms IS NOT NULL",
      )
      .toArray();

    const deliveries: PushDelivery[] = [];
    for (const phone of pairedPhones) {
      if (phone.push_subscription_json === null) {
        deliveries.push({ push_service_status: null, error: "phone has no push subscription" });
        continue;
      }
      const subscription = JSON.parse(phone.push_subscription_json) as PushSubscriptionJson;
      try {
        const pushRequest = await buildPushPayload(
          { data: payload, options: { ttl: timeToLiveSeconds, urgency: "high" } },
          subscription,
          {
            subject: this.env.VAPID_SUBJECT,
            publicKey: this.env.VAPID_PUBLIC_KEY,
            privateKey: this.env.VAPID_PRIVATE_KEY,
          },
        );
        const pushResponse = await fetch(subscription.endpoint, pushRequest);
        // 404/410: the subscription is gone for good (RFC 8030 §7.3); stop using it.
        // The phone re-subscribes the next time the app is opened.
        if (pushResponse.status === 404 || pushResponse.status === 410) {
          this.ctx.storage.sql.exec(
            "UPDATE phones SET push_subscription_json = NULL WHERE phone_secret_sha256_hex = ?",
            phone.phone_secret_sha256_hex,
          );
        }
        deliveries.push({
          push_service_status: pushResponse.status,
          error: pushResponse.ok ? null : `push service answered ${pushResponse.status}`,
        });
      } catch (error) {
        // Reported to the Mac in push_delivery_report, which also always has
        // the approval link to show (plan Phase 4 item 7).
        deliveries.push({ push_service_status: null, error: String(error) });
      }
    }
    return deliveries;
  }

  // ---- Phone HTTP ----------------------------------------------------------

  private getPairingOptions(pairingCode: string): Response {
    const pairing = this.readOpenPairing(pairingCode);
    const body: PairingOptionsResponse = {
      registration_options: JSON.parse(pairing.registration_options_json) as object,
      vapid_public_key: this.env.VAPID_PUBLIC_KEY,
    };
    return jsonResponse(200, body);
  }

  private async submitPairingResponse(request: Request, pairingCode: string): Promise<Response> {
    const pairing = this.readOpenPairing(pairingCode);
    const body = await readJsonBody(request);
    if (!isJsonObject(body.registration_response)) {
      throw new HttpError(400, "registration_response must be an object");
    }
    const phoneSecret = randomTokenHex(DEVICE_SECRET_BYTES);
    const phoneSecretSha256Hex = await sha256Hex(phoneSecret);
    this.ctx.storage.transactionSync(() => {
      this.ctx.storage.sql.exec(
        "UPDATE pairings SET phone_registered = 1 WHERE pairing_code = ?",
        pairingCode,
      );
      this.ctx.storage.sql.exec(
        "INSERT INTO phones (phone_secret_sha256_hex, pairing_code, pairing_expires_at_ms) VALUES (?, ?, ?)",
        phoneSecretSha256Hex,
        pairingCode,
        pairing.expires_at_ms,
      );
    });
    this.enqueueForMac(
      {
        type: "pairing_response",
        pairing_code: pairingCode,
        registration_response: body.registration_response,
      },
      pairing.expires_at_ms,
    );
    const response: PairingSubmitResponse = { phone_secret: phoneSecret };
    return jsonResponse(201, response);
  }

  private async getPhoneStatus(request: Request): Promise<Response> {
    const phone = await this.authenticatePhone(request, "pending_or_paired");
    if (new URL(request.url).searchParams.get("watch") === "1" && phone.paired_at_ms === null) {
      const key = phone.phone_secret_sha256_hex;
      // Recheck synchronously before registering, covering a decision during authentication.
      const current = this.ctx.storage.sql.exec<PhoneRow>(
        "SELECT * FROM phones WHERE phone_secret_sha256_hex = ?", key,
      ).toArray()[0];
      if (!current) throw new HttpError(401, "unknown phone secret");
      if (current.paired_at_ms !== null) return jsonResponse(200, { paired: true });
      const remaining = current.pairing_expires_at_ms - Date.now();
      if (remaining <= 0) throw new HttpError(401, "expired pairing");
      const listeners = this.pairingListeners.get(key) ?? new Set<(paired: boolean) => void>();
      if (listeners.size >= 4) throw new HttpError(429, "too many pairing screens");
      const encode = new TextEncoder();
      let cleanup = () => {};
      const stream = new ReadableStream<Uint8Array>({
        start: (controller) => {
          // Send headers now. The only JSON value arrives on the decision.
          controller.enqueue(encode.encode(" "));
          const finish = (paired: boolean) => {
            if (!listeners.has(finish)) return;
            cleanup();
            controller.enqueue(encode.encode(JSON.stringify({ paired })));
            controller.close();
          };
          const expiry = setTimeout(() => finish(false), remaining);
          cleanup = () => {
            clearTimeout(expiry);
            listeners.delete(finish);
            if (!listeners.size) this.pairingListeners.delete(key);
          };
          listeners.add(finish);
          this.pairingListeners.set(key, listeners);
        },
        cancel: () => cleanup(),
      });
      return new Response(stream, { headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } });
    }
    const body: PhoneStatusResponse = { paired: phone.paired_at_ms !== null };
    return jsonResponse(200, body);
  }

  private async savePushSubscription(request: Request): Promise<Response> {
    const phone = await this.authenticatePhone(request, "pending_or_paired");
    const body = await readJsonBody(request);
    const subscription = body.push_subscription as PushSubscriptionJson | undefined;
    const endpointIsHttps =
      typeof subscription?.endpoint === "string" && subscription.endpoint.startsWith("https://");
    if (
      !endpointIsHttps ||
      typeof subscription?.keys?.p256dh !== "string" ||
      typeof subscription?.keys?.auth !== "string"
    ) {
      throw new HttpError(400, "push_subscription needs an https endpoint and keys.p256dh + keys.auth");
    }
    const storedSubscription: PushSubscriptionJson = {
      endpoint: subscription.endpoint,
      expirationTime: subscription.expirationTime ?? null,
      keys: { p256dh: subscription.keys.p256dh, auth: subscription.keys.auth },
    };
    this.ctx.storage.sql.exec(
      "UPDATE phones SET push_subscription_json = ? WHERE phone_secret_sha256_hex = ?",
      JSON.stringify(storedSubscription),
      phone.phone_secret_sha256_hex,
    );
    return new Response(null, { status: 204 });
  }

  private async getDecisionForPhone(request: Request, decisionId: string): Promise<Response> {
    await this.authenticatePhone(request, "paired");
    const decision = this.readAnswerableDecision(decisionId);
    const body: DecisionForPhoneResponse = {
      decision: JSON.parse(decision.decision_json) as DecisionRequest,
      phone_response_received: decision.phone_response_json !== null,
    };
    return jsonResponse(200, body);
  }

  private async submitDecisionResponse(request: Request, decisionId: string): Promise<Response> {
    await this.authenticatePhone(request, "paired");
    const decisionRow = this.readAnswerableDecision(decisionId);
    if (decisionRow.phone_response_json !== null) throw new HttpError(409, "decision already answered");
    const decision = JSON.parse(decisionRow.decision_json) as DecisionRequest;
    const body = await readJsonBody(request);

    let phoneResponse: PhoneDecisionResponse;
    if (body.type === "deny") {
      phoneResponse = { type: "deny" };
    } else if (body.type === "approve") {
      const variantExists = decision.terms_variants.some((variant) => variant.variant_id === body.variant_id);
      if (!variantExists) throw new HttpError(400, "variant_id is not one of this decision's variants");
      if (!isJsonObject(body.authentication_response)) {
        throw new HttpError(400, "authentication_response must be an object");
      }
      phoneResponse = {
        type: "approve",
        variant_id: body.variant_id as string,
        authentication_response: body.authentication_response,
      };
    } else {
      throw new HttpError(400, 'type must be "approve" or "deny"');
    }

    this.ctx.storage.sql.exec(
      "UPDATE decisions SET phone_response_json = ? WHERE decision_id = ?",
      JSON.stringify(phoneResponse),
      decisionId,
    );
    const deliveredToMacNow = this.enqueueForMac(
      { type: "decision_response", decision_id: decisionId, response: phoneResponse },
      decisionRow.expires_at_ms,
    );
    const accepted: DecisionResponseAccepted = { delivered_to_mac_now: deliveredToMacNow };
    return jsonResponse(202, accepted);
  }

  private async submitRevocation(request: Request): Promise<Response> {
    await this.authenticatePhone(request, "paired");
    const body = await readJsonBody(request);
    const terms = body.terms as RevokeTerms | undefined;
    if (terms?.kind !== "revoke" || !isUrlSafeId(terms.decision_id) || typeof terms.nonce !== "string") {
      throw new HttpError(400, 'terms must be revoke terms with kind "revoke", a decision_id and a nonce');
    }
    if (!isJsonObject(body.authentication_response)) {
      throw new HttpError(400, "authentication_response must be an object");
    }
    let expiresAtMs: number;
    try {
      expiresAtMs = requireFutureTimestamp(terms.expires_at, "terms.expires_at");
    } catch (error) {
      throw new HttpError(400, (error as Error).message);
    }
    const deliveredToMacNow = this.enqueueForMac(
      { type: "revoke_request", terms, authentication_response: body.authentication_response },
      expiresAtMs,
    );
    const accepted: DecisionResponseAccepted = { delivered_to_mac_now: deliveredToMacNow };
    return jsonResponse(202, accepted);
  }

  private passSnapshot() {
    const row = this.ctx.storage.sql
      .exec<{ live_passes_json: string; updated_at: string }>(
        "SELECT live_passes_json, updated_at FROM live_passes",
      )
      .toArray()[0];
    type StoredPass = LivePassesResponse["live_passes"][number] & { owner?: string };
    const passes: StoredPass[] = row ? JSON.parse(row.live_passes_json) : [];
    const now = Date.now();
    return { passes: passes.filter((p) => Date.parse(p.expires_at) > now), updated_at: row?.updated_at ?? null };
  }

  private async getLivePasses(request: Request): Promise<Response> {
    await this.authenticatePhone(request, "paired");
    const { passes, updated_at } = this.passSnapshot();
    const body: LivePassesResponse = {
      live_passes: passes.map(({ owner: _owner, ...pass }) => pass), updated_at,
    };
    return jsonResponse(200, body);
  }

  // ---- helpers -------------------------------------------------------------

  private isJarClaimed(): boolean {
    return (
      this.ctx.storage.sql.exec("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'jar'").toArray()
        .length > 0
    );
  }

  private readJarId(): string {
    return this.ctx.storage.sql.exec<{ jar_id: string }>("SELECT jar_id FROM jar").one().jar_id;
  }

  private async authenticatePhone(
    request: Request,
    requirement: "pending_or_paired" | "paired",
  ): Promise<PhoneRow> {
    const phoneSecret = readBearerToken(request);
    if (phoneSecret === null) throw new HttpError(401, "missing phone secret");
    // Looked up by sha256: comparing hashes of a 256-bit secret leaks nothing useful through timing.
    const phone = this.ctx.storage.sql
      .exec<PhoneRow>("SELECT * FROM phones WHERE phone_secret_sha256_hex = ?", await sha256Hex(phoneSecret))
      .toArray()[0];
    const pendingPhoneExpired = phone && phone.paired_at_ms === null && phone.pairing_expires_at_ms <= Date.now();
    if (!phone || pendingPhoneExpired) throw new HttpError(401, "unknown phone secret");
    if (requirement === "paired" && phone.paired_at_ms === null) {
      throw new HttpError(403, "this phone is not confirmed on the Mac yet");
    }
    return phone;
  }

  private readOpenPairing(pairingCode: string): PairingRow {
    const pairing = this.ctx.storage.sql
      .exec<PairingRow>("SELECT * FROM pairings WHERE pairing_code = ?", pairingCode)
      .toArray()[0];
    if (!pairing) throw new HttpError(404, "unknown pairing code");
    if (pairing.expires_at_ms <= Date.now()) throw new HttpError(410, "pairing code expired");
    if (pairing.phone_registered === 1) throw new HttpError(409, "pairing code already used");
    return pairing;
  }

  private readAnswerableDecision(decisionId: string): DecisionRow {
    const decision = this.ctx.storage.sql
      .exec<DecisionRow>("SELECT * FROM decisions WHERE decision_id = ?", decisionId)
      .toArray()[0];
    if (!decision) throw new HttpError(404, "unknown decision");
    if (decision.expires_at_ms <= Date.now()) throw new HttpError(410, "decision expired");
    return decision;
  }

  /** Stores the message until it expires (re-sent on every Mac connect) and sends it now if the Mac is connected. */
  private enqueueForMac(message: RelayToMacMessage, expiresAtMs: number): boolean {
    this.ctx.storage.sql.exec(
      "INSERT INTO mac_outbox (message_json, expires_at_ms) VALUES (?, ?)",
      JSON.stringify(message),
      expiresAtMs,
    );
    return this.sendToMac(message);
  }

  /** True when at least one connected Mac socket took the message. */
  private sendToMac(message: RelayToMacMessage): boolean {
    let delivered = false;
    for (const macSocket of this.ctx.getWebSockets(MAC_SOCKET_TAG)) {
      try {
        macSocket.send(JSON.stringify(message));
        delivered = true;
      } catch (error) {
        // A socket that is closing throws on send. Not lost: phone-originated
        // messages stay in mac_outbox and are re-sent on the next connect,
        // and the caller reports delivered=false.
        console.warn(`relay: send to Mac socket failed: ${String(error)}`);
      }
    }
    return delivered;
  }

  private deleteExpiredRows(nowMs: number): void {
    this.ctx.storage.sql.exec("DELETE FROM decisions WHERE expires_at_ms <= ?", nowMs);
    this.ctx.storage.sql.exec("DELETE FROM pairings WHERE expires_at_ms <= ?", nowMs);
    this.ctx.storage.sql.exec(
      "DELETE FROM phones WHERE paired_at_ms IS NULL AND pairing_expires_at_ms <= ?",
      nowMs,
    );
    this.ctx.storage.sql.exec("DELETE FROM mac_outbox WHERE expires_at_ms <= ?", nowMs);
  }
}

function jsonResponse(status: number, body: unknown): Response {
  return Response.json(body, { status });
}

/** Matches "a/b/:name" against path segments; returns the named segments or null. */
function matchPath(pathSegments: string[], pattern: string): Record<string, string> | null {
  const patternSegments = pattern.split("/");
  if (patternSegments.length !== pathSegments.length) return null;
  const params: Record<string, string> = {};
  for (let index = 0; index < patternSegments.length; index++) {
    const patternSegment = patternSegments[index]!;
    const pathSegment = pathSegments[index]!;
    if (patternSegment.startsWith(":")) {
      if (!isUrlSafeId(pathSegment)) return null;
      params[patternSegment.slice(1)] = pathSegment;
    } else if (patternSegment !== pathSegment) {
      return null;
    }
  }
  return params;
}

function readBearerToken(request: Request): string | null {
  const match = /^Bearer (\S+)$/.exec(request.headers.get("Authorization") ?? "");
  return match ? match[1]! : null;
}

async function readJsonBody(request: Request): Promise<Record<string, unknown>> {
  let body: unknown;
  try {
    body = await request.json();
  } catch {
    throw new HttpError(400, "body is not valid JSON");
  }
  if (!isJsonObject(body)) throw new HttpError(400, "body must be a JSON object");
  return body as Record<string, unknown>;
}

function isUrlSafeId(value: unknown): value is string {
  return typeof value === "string" && /^[A-Za-z0-9_-]+$/.test(value);
}

function isJsonObject<Value>(value: Value): value is Value & object {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function requireFutureTimestamp(isoTimestamp: unknown, fieldName: string): number {
  const timestampMs = typeof isoTimestamp === "string" ? Date.parse(isoTimestamp) : Number.NaN;
  if (Number.isNaN(timestampMs)) throw new RejectedMacMessage(`${fieldName} must be an ISO 8601 timestamp`);
  if (timestampMs <= Date.now()) throw new RejectedMacMessage(`${fieldName} is already in the past`);
  return timestampMs;
}
