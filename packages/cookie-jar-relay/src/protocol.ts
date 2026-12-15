// Wire protocol between the Mac (cookie-jar), the relay (this Worker) and the
// phone (approver web app). Types and path builders only: no imports, no
// runtime dependencies, erasable TypeScript, so the Mac can import it later.
//
// Trust model: the relay only carries and stores messages. It never verifies
// a passkey signature and never decides anything. The Mac verifies every
// approval itself (@simplewebauthn/server verifyAuthenticationResponse with
// requireUserVerification: true) against terms it built, and checks the nonce
// is unused and expires_at has not passed. A hacked relay can drop or delay
// messages; it cannot forge an approval.
//
// Conventions: all ids are URL-safe (A-Z a-z 0-9 _ -). All timestamps are ISO
// 8601 UTC strings (new Date().toISOString()), never numbers, so canonical
// JSON never has to agree on number formatting.

// ---------------------------------------------------------------------------
// WebAuthn JSON, kept opaque so this file needs no @simplewebauthn import.
// The Mac produces/consumes the real types from @simplewebauthn/server 14.1.0,
// the phone from @simplewebauthn/browser 14.0.0.
// ---------------------------------------------------------------------------

/** generateRegistrationOptions() output (PublicKeyCredentialCreationOptionsJSON). */
export type RegistrationOptionsJson = object;
/** startRegistration() output (RegistrationResponseJSON). */
export type RegistrationResponseJson = object;
/** startAuthentication() output (AuthenticationResponseJSON). */
export type AuthenticationResponseJson = object;
/**
 * generateAuthenticationOptions() output (PublicKeyCredentialRequestOptionsJSON).
 * `challenge` = base64url(sha256(canonicalJson(terms))) — see canonical-terms.ts.
 */
export type AuthenticationOptionsJson = { readonly challenge: string };

// ---------------------------------------------------------------------------
// Signed terms: the exact objects the passkey signs (via their challenge).
// `type` aliases, not interfaces, so they are assignable to CanonicalJsonValue.
// Every field is required (use null, never omit or undefined): canonicalJson
// rejects undefined so both sides always hash the same bytes.
// ---------------------------------------------------------------------------

export type PassAccess = "read" | "act";
/** one_task = until end_pass or 1h; 1h = the phone's "shorter" variant; day = local midnight. */
export type PassDuration = "one_task" | "1h" | "4h" | "day";

/** Who is asking, shown on the phone (spec §4 "Who's asking"). */
export type RequestingAgent = {
  /** e.g. "Claude Code" */
  readonly client_name: string;
  /** parent process command, e.g. "claude" */
  readonly command: string;
  /** parent process working directory, e.g. "~/projects/foo" */
  readonly working_directory: string;
};

export type SitePassTerms = {
  readonly kind: "site_pass";
  readonly decision_id: string;
  readonly site: string;
  readonly access: PassAccess;
  readonly duration: PassDuration;
  readonly purpose: string;
  readonly requested_by: RequestingAgent;
  /** Random, single use; the Mac consumes it on the first valid approval. */
  readonly nonce: string;
  /** The approval must reach the Mac before this instant. */
  readonly expires_at: string;
};

export type HoldTerms = {
  readonly kind: "hold";
  readonly decision_id: string;
  readonly pass_id: string;
  readonly site: string;
  /** Accessible name of the held button, e.g. "Delete this gist". */
  readonly action_label: string;
  /** Accessible role of the held element, e.g. "button". */
  readonly action_role: string;
  /** Page URL without the query string. */
  readonly page_url: string;
  /** Hex sha256 of DecisionRequest.hold_screenshot_png_base64's bytes, or null. */
  readonly screenshot_sha256_hex: string | null;
  readonly requested_by: RequestingAgent;
  readonly nonce: string;
  readonly expires_at: string;
};

/** Built and signed on the phone ("End all passes" / "End this pass"). */
export type RevokeTerms = {
  readonly kind: "revoke";
  /** Random id chosen by the phone. */
  readonly decision_id: string;
  readonly scope: "all_passes" | "one_pass";
  /** Set when scope is "one_pass", else null. */
  readonly pass_id: string | null;
  readonly nonce: string;
  readonly expires_at: string;
};

export type SignedTerms = SitePassTerms | HoldTerms | RevokeTerms;

// ---------------------------------------------------------------------------
// Decisions (Mac -> relay -> phone)
// ---------------------------------------------------------------------------

/**
 * One choice the phone can sign. v0.1 sends the requested terms plus a
 * "shorter (1h)" variant for site passes (plan Phase 4 item 5). Each variant
 * has its own challenge because its terms differ.
 */
export type TermsVariant = {
  /** e.g. "as_requested", "shorter_1h" */
  readonly variant_id: string;
  /** Button text, e.g. "Approve 4 hours" */
  readonly label: string;
  readonly terms: SitePassTerms | HoldTerms;
  readonly authentication_options: AuthenticationOptionsJson;
};

export type DecisionRequest = {
  readonly decision_id: string;
  /** The relay refuses phone answers and drops the decision after this. */
  readonly expires_at: string;
  /** Shown in the push notification. The push payload limit is 3993 bytes (@block65/webcrypto-web-push 2.0.0). */
  readonly notification: { readonly title: string; readonly body: string };
  /** First entry = as requested. */
  readonly terms_variants: readonly TermsVariant[];
  /** Holds only: PNG of the page with the held element outlined, else null. */
  readonly hold_screenshot_png_base64: string | null;
};

/** The phone's answer. A deny is unsigned: it can only make things safer. */
export type PhoneDecisionResponse =
  | {
      readonly type: "approve";
      readonly variant_id: string;
      readonly authentication_response: AuthenticationResponseJson;
    }
  | { readonly type: "deny" };

/** A pass the Mac reports as live, listed on the phone with an "End" button. */
export type LivePassSummary = {
  readonly pass_id: string;
  readonly site: string;
  readonly access: PassAccess;
  readonly purpose: string;
  readonly requested_by: RequestingAgent;
  readonly expires_at: string;
};

// ---------------------------------------------------------------------------
// Mac <-> relay WebSocket (GET /ws/mac/<jar_id>, Authorization: Bearer <mac_device_secret>)
// One JSON object per text frame.
// ---------------------------------------------------------------------------

export type MacToRelayMessage =
  | {
      /** Publish a pairing link. Options are generated on the Mac (rpID = relay host). */
      readonly type: "pairing_start";
      /** Random, at least 22 base64url characters (128 bits): it is the only secret in the pairing link. */
      readonly pairing_code: string;
      readonly registration_options: RegistrationOptionsJson;
      readonly expires_at: string;
    }
  | {
      /** After the Mac verified the registration and Alex compared the 6-digit codes. */
      readonly type: "pairing_finish";
      readonly pairing_code: string;
      /** true = this phone becomes the jar's only approver; false = discard it. */
      readonly confirmed: boolean;
    }
  | { readonly type: "decision_create"; readonly decision: DecisionRequest }
  /** Full replacement of the list the phone shows. */
  | { readonly type: "live_passes_update"; readonly live_passes: readonly LivePassSummary[] };

export type PushDelivery = {
  /** HTTP status from the push service, or null when no request was made. */
  readonly push_service_status: number | null;
  /** Why the push was not sent or failed, else null. */
  readonly error: string | null;
};

/**
 * Phone-originated messages (pairing_response, decision_response,
 * revoke_request) are kept in the relay's outbox until their expires_at and
 * re-sent every time the Mac connects, in order. The Mac must ignore
 * duplicates (it already rejects reused nonces and finished pairings).
 */
export type RelayToMacMessage =
  | {
      readonly type: "pairing_response";
      readonly pairing_code: string;
      /** Verify with verifyRegistrationResponse, then show computePairingMatchCode(registration_response). */
      readonly registration_response: RegistrationResponseJson;
    }
  | {
      readonly type: "decision_response";
      readonly decision_id: string;
      readonly response: PhoneDecisionResponse;
    }
  | {
      readonly type: "revoke_request";
      readonly terms: RevokeTerms;
      /** Verify against base64url(sha256(canonicalJson(terms))). */
      readonly authentication_response: AuthenticationResponseJson;
    }
  | {
      /** Sent after each decision_create. No deliveries = no confirmed phone with a push subscription. */
      readonly type: "push_delivery_report";
      readonly decision_id: string;
      readonly deliveries: readonly PushDelivery[];
    }
  | {
      /** A Mac message the relay could not accept. */
      readonly type: "relay_error";
      readonly error: string;
      readonly rejected_message_type: string | null;
    };

// ---------------------------------------------------------------------------
// HTTP bodies. Phone calls after pairing send Authorization: Bearer <phone_secret>.
// Errors are { error: string } with a 4xx/5xx status.
// ---------------------------------------------------------------------------

/** POST /api/jars (no auth) -> 201. The Mac keeps mac_device_secret; the relay stores only its sha256. */
export type CreateJarResponse = { readonly jar_id: string; readonly mac_device_secret: string };

/** GET /api/jars/<jar>/pairings/<code> (no auth: the code is the secret). */
export type PairingOptionsResponse = {
  readonly registration_options: RegistrationOptionsJson;
  /** For PushManager.subscribe({ applicationServerKey }). */
  readonly vapid_public_key: string;
};

/** POST /api/jars/<jar>/pairings/<code>/response */
export type PairingSubmitRequest = { readonly registration_response: RegistrationResponseJson };
/** The phone keeps phone_secret; the relay stores only its sha256. */
export type PairingSubmitResponse = { readonly phone_secret: string };

/** GET /api/jars/<jar>/phone (phone auth; pending phones allowed). */
export type PhoneStatusResponse = { readonly paired: boolean };

/** PushSubscription.toJSON() shape, as @block65/webcrypto-web-push expects it. */
export type PushSubscriptionJson = {
  readonly endpoint: string;
  readonly expirationTime: number | null;
  readonly keys: { readonly p256dh: string; readonly auth: string };
};
/** POST /api/jars/<jar>/push-subscription (phone auth; pending phones allowed) -> 204. */
export type PushSubscriptionRequest = { readonly push_subscription: PushSubscriptionJson };

/** GET /api/jars/<jar>/decisions/<id> (phone auth, paired). 410 once expired. */
export type DecisionForPhoneResponse = {
  readonly decision: DecisionRequest;
  readonly phone_response_received: boolean;
};

/** POST /api/jars/<jar>/decisions/<id>/response (phone auth, paired), body = PhoneDecisionResponse -> 202. 409 if already answered, 410 if expired. */
export type DecisionResponseAccepted = { readonly delivered_to_mac_now: boolean };

/** POST /api/jars/<jar>/revocations (phone auth, paired) -> 202 DecisionResponseAccepted. */
export type RevokeRequest = {
  readonly terms: RevokeTerms;
  readonly authentication_response: AuthenticationResponseJson;
};

/** GET /api/jars/<jar>/live-passes (phone auth, paired). updated_at null = the Mac never sent a list. */
export type LivePassesResponse = {
  readonly live_passes: readonly LivePassSummary[];
  readonly updated_at: string | null;
};

/** GET /api/push/vapid-public-key (no auth). */
export type VapidPublicKeyResponse = { readonly vapid_public_key: string };

export type ErrorResponse = { readonly error: string };

// ---------------------------------------------------------------------------
// Paths
// ---------------------------------------------------------------------------

export const relayPaths = {
  createJar: "/api/jars",
  vapidPublicKey: "/api/push/vapid-public-key",
  macWebSocket: (jarId: string) => `/ws/mac/${jarId}`,
  pairingPage: (jarId: string, pairingCode: string) => `/pair/${jarId}/${pairingCode}`,
  decisionPage: (jarId: string, decisionId: string) => `/a/${jarId}/${decisionId}`,
  pairingOptions: (jarId: string, pairingCode: string) => `/api/jars/${jarId}/pairings/${pairingCode}`,
  pairingResponse: (jarId: string, pairingCode: string) =>
    `/api/jars/${jarId}/pairings/${pairingCode}/response`,
  phoneStatus: (jarId: string) => `/api/jars/${jarId}/phone`,
  pushSubscription: (jarId: string) => `/api/jars/${jarId}/push-subscription`,
  decision: (jarId: string, decisionId: string) => `/api/jars/${jarId}/decisions/${decisionId}`,
  decisionResponse: (jarId: string, decisionId: string) =>
    `/api/jars/${jarId}/decisions/${decisionId}/response`,
  revocations: (jarId: string) => `/api/jars/${jarId}/revocations`,
  livePasses: (jarId: string) => `/api/jars/${jarId}/live-passes`,
} as const;

/** Push payload JSON the service worker reads. */
export type PushNotificationPayload = {
  readonly title: string;
  readonly body: string;
  /** Opened on tap: relayPaths.decisionPage(jar, decision). */
  readonly url: string;
};
