// Phone approver web app (home-screen web app on iOS). Bundled by
// scripts/build-approver.mjs into public/build/approver.js.
//
// Screens, routed on location.pathname:
//   /pair/<jar>/<code>  create the passkey, show the 6-digit match code, turn on notifications
//   /a/<jar>/<decision> show the terms, Face ID to approve one variant, or deny
//   anything else       live passes for the last paired jar, "End this pass" / "End all passes"
//
// iOS rules this follows (plan Phase 0, Web Push + Passkeys):
//   - WebAuthn and PushManager.subscribe run first thing inside a tap handler;
//     everything they need (options, service worker registration, challenge
//     checks) is loaded before the button is shown.
//   - getSubscription() on every open; re-subscribe if null (WebKit has no
//     pushsubscriptionchange event).
//   - Pairing must happen inside the home-screen app: its storage (phone
//     secret) is separate from Safari's. The manifest has no start_url, so the
//     home-screen icon opens the page it was added from (/pair/<jar>/<code>).

import { choicesMatch } from "../choices";
import {
  startAuthentication,
  startRegistration,
  type PublicKeyCredentialCreationOptionsJSON,
  type PublicKeyCredentialRequestOptionsJSON,
} from "@simplewebauthn/browser";
import {
  base64UrlToBytes,
  bytesToBase64Url,
  computePairingMatchCode,
  computeTermsChallengeBytes,
  doesChallengeMatchTerms,
  type CanonicalJsonValue,
} from "../canonical-terms.js";
import {
  relayPaths,
  type DecisionForPhoneResponse,
  type DecisionResponseAccepted,
  type LivePassSummary,
  type LivePassesResponse,
  type PairingOptionsResponse,
  type PairingSubmitResponse,
  type PassDuration,
  type PhoneDecisionResponse,
  type PhoneStatusResponse,
  type RevokeTerms,
  type RevokeRequest,
  type TermsVariant,
  type VapidPublicKeyResponse,
} from "../protocol.js";

const appRoot = document.getElementById("app")!;
const LAST_PAIRED_JAR_STORAGE_KEY = "cookie-jar:last-paired-jar-id";
const phoneSecretStorageKey = (jarId: string) => `cookie-jar:phone-secret:${jarId}`;
// Pairing-status poll while Alex compares the two codes: one small request
// every 2 s for the minute or so pairing takes is negligible Worker usage,
// and a faster poll would not be noticeable to someone reading a code.
const PAIRING_STATUS_POLL_INTERVAL_MS = 2_000;
// A phone-signed revoke is valid for 5 minutes: enough for Face ID plus a
// brief Mac reconnect, short enough that a captured request is soon useless
// (the Mac also rejects a reused nonce).
const REVOKE_TERMS_LIFETIME_MS = 5 * 60_000;

const serviceWorkerReady: Promise<ServiceWorkerRegistration> = navigator.serviceWorker
  .register("/sw.js")
  .then(() => navigator.serviceWorker.ready);

// ---- DOM helpers (textContent only: terms come through the relay) -----------

type Child = Node | string | null;

function element(tag: string, className: string | null, ...children: Child[]): HTMLElement {
  const created = document.createElement(tag);
  if (className) created.className = className;
  for (const child of children) if (child !== null) created.append(child);
  return created;
}

function button(label: string, onTap: () => Promise<void>, className: string | null = null): HTMLButtonElement {
  const created = element("button", className, label) as HTMLButtonElement;
  created.addEventListener("click", () => {
    created.disabled = true;
    onTap()
      .catch((error: unknown) => showError(error))
      .finally(() => {
        created.disabled = false;
      });
  });
  return created;
}

function show(...nodes: Child[]): void {
  appRoot.replaceChildren(...nodes.filter((node): node is Node | string => node !== null));
}

function showError(error: unknown): void {
  const message = error instanceof Error ? error.message : String(error);
  appRoot.append(element("p", "error", message));
}

// ---- relay API ---------------------------------------------------------------

class RelayApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

async function relayApi<ResponseBody>(
  path: string,
  options: { method?: "GET" | "POST"; phoneSecret?: string | null; body?: unknown } = {},
): Promise<ResponseBody> {
  const headers: Record<string, string> = {};
  if (options.phoneSecret) headers.Authorization = `Bearer ${options.phoneSecret}`;
  if (options.body !== undefined) headers["Content-Type"] = "application/json";
  const response = await fetch(path, {
    method: options.method ?? "GET",
    headers,
    ...(options.body !== undefined ? { body: JSON.stringify(options.body) } : {}),
  });
  if (!response.ok) {
    const errorBody = (await response.json().catch(() => null)) as { error?: string } | null;
    throw new RelayApiError(response.status, `Relay said ${response.status}: ${errorBody?.error ?? response.statusText}`);
  }
  return (response.status === 204 ? undefined : await response.json()) as ResponseBody;
}

function readPhoneSecret(jarId: string): string | null {
  return localStorage.getItem(phoneSecretStorageKey(jarId));
}

function isStandaloneApp(): boolean {
  const navigatorWithStandalone = navigator as Navigator & { standalone?: boolean };
  return window.matchMedia("(display-mode: standalone)").matches || navigatorWithStandalone.standalone === true;
}

async function subscribeToPush(
  registration: ServiceWorkerRegistration,
  vapidPublicKey: string,
  jarId: string,
  phoneSecret: string,
): Promise<void> {
  // Must be the first await inside the tap (iOS needs the user gesture).
  const subscription = await registration.pushManager.subscribe({
    userVisibleOnly: true,
    applicationServerKey: base64UrlToBytes(vapidPublicKey),
  });
  await relayApi<void>(relayPaths.pushSubscription(jarId), {
    method: "POST",
    phoneSecret,
    body: { push_subscription: subscription.toJSON() },
  });
}

// ---- pairing -------------------------------------------------------------------

async function showPairingScreen(jarId: string, pairingCode: string): Promise<void> {
  const existingPhoneSecret = readPhoneSecret(jarId);
  if (existingPhoneSecret) {
    try {
      const status = await relayApi<PhoneStatusResponse>(relayPaths.phoneStatus(jarId), {
        phoneSecret: existingPhoneSecret,
      });
      return status.paired ? showHomeScreen(jarId) : showWaitingForMacScreen(jarId, null);
    } catch (error) {
      if (!(error instanceof RelayApiError && error.status === 401)) throw error;
      localStorage.removeItem(phoneSecretStorageKey(jarId)); // rejected or expired: pair again
    }
  }

  const pairingOptions = await relayApi<PairingOptionsResponse>(relayPaths.pairingOptions(jarId, pairingCode));
  const createPasskey = async () => {
    const registrationResponse = await startRegistration({
      optionsJSON: pairingOptions.registration_options as PublicKeyCredentialCreationOptionsJSON,
    });
    // Hash exactly what travels, so the Mac computes the same match code.
    const registrationResponseAsJson = JSON.parse(JSON.stringify(registrationResponse)) as CanonicalJsonValue;
    const submitted = await relayApi<PairingSubmitResponse>(relayPaths.pairingResponse(jarId, pairingCode), {
      method: "POST",
      body: { registration_response: registrationResponseAsJson },
    });
    localStorage.setItem(phoneSecretStorageKey(jarId), submitted.phone_secret);
    localStorage.setItem(LAST_PAIRED_JAR_STORAGE_KEY, jarId);
    await showWaitingForMacScreen(jarId, await computePairingMatchCode(registrationResponseAsJson));
  };

  show(
    element("h1", null, "Pair this phone with Cookie Jar"),
    isStandaloneApp()
      ? null
      : element(
          "div",
          "card",
          element("p", null, "On iPhone: tap Share, then “Add to Home Screen”. Open Cookie Jar from your Home Screen and pair there."),
          element("p", "muted", "Notifications only work in the Home Screen app, and it keeps its own storage."),
        ),
    element("p", null, "This creates a passkey on this phone. Your Mac will only accept approvals signed by it."),
    button("Create passkey", createPasskey),
  );
}

async function showWaitingForMacScreen(jarId: string, matchCode: string | null): Promise<void> {
  const phoneSecret = readPhoneSecret(jarId)!;
  const registration = await serviceWorkerReady;
  const { vapid_public_key: vapidPublicKey } = await relayApi<VapidPublicKeyResponse>(relayPaths.vapidPublicKey);
  const notificationsStatus = element("p", "muted", "");
  const turnOnNotifications = async () => {
    await subscribeToPush(registration, vapidPublicKey, jarId, phoneSecret);
    notificationsStatus.textContent = "Notifications are on.";
  };

  show(
    element("h1", null, "Check your Mac"),
    matchCode
      ? element("div", null, element("p", null, "Your Mac should show the same code:"), element("p", "code", matchCode))
      : element("p", null, "Waiting for you to confirm the code on your Mac."),
    element("p", null, "If the codes match, confirm on the Mac. If not, reject it there."),
    button("Turn on notifications", turnOnNotifications),
    notificationsStatus,
  );

  for (;;) {
    await new Promise((resolve) => setTimeout(resolve, PAIRING_STATUS_POLL_INTERVAL_MS));
    try {
      const status = await relayApi<PhoneStatusResponse>(relayPaths.phoneStatus(jarId), { phoneSecret });
      if (status.paired) return showHomeScreen(jarId);
    } catch (error) {
      if (error instanceof RelayApiError && error.status === 401) {
        localStorage.removeItem(phoneSecretStorageKey(jarId));
        show(
          element("h1", null, "Pairing ended"),
          element("p", null, "The Mac rejected this phone or the pairing link expired. Run the pairing again on your Mac."),
        );
        return;
      }
      throw error;
    }
  }
}

// ---- decisions -------------------------------------------------------------------

const DURATION_LABELS: Record<PassDuration, string> = {
  one_task: "one task (up to 1 hour)",
  "1h": "1 hour",
  "4h": "4 hours",
  day: "until midnight",
};

async function sha256HexOfStandardBase64(base64: string): Promise<string> {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index++) bytes[index] = binary.charCodeAt(index);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return [...digest].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

function describeTerms(variant: TermsVariant): Child[] {
  const terms = variant.terms;
  const who = `${terms.requested_by.client_name} (${terms.requested_by.command} in ${terms.requested_by.working_directory})`;
  if (terms.kind === "site_pass") {
    return [
      element("h1", null, `${terms.access === "read" ? "Read" : "Act on"} ${terms.site}?`),
      element("p", null, `“${terms.purpose}”`),
      element("p", "muted", `Asked by ${who}`),
      element("p", "muted", `Requested for ${DURATION_LABELS[terms.duration]}`),
    ];
  }
  return [
    element("h1", null, `Click “${terms.action_label}” on ${terms.site}?`),
    element("p", "muted", `${terms.action_role} on ${terms.page_url}`),
    element("p", "muted", `Asked by ${who}`),
  ];
}

async function showDecisionScreen(jarId: string, decisionId: string): Promise<void> {
  const phoneSecret = readPhoneSecret(jarId);
  if (!phoneSecret) {
    show(element("h1", null, "Not paired"), element("p", null, "This phone is not paired with this Cookie Jar."));
    return;
  }
  let fetched: DecisionForPhoneResponse;
  try {
    fetched = await relayApi<DecisionForPhoneResponse>(relayPaths.decision(jarId, decisionId), { phoneSecret });
  } catch (error) {
    if (error instanceof RelayApiError && (error.status === 410 || error.status === 404)) {
      show(element("h1", null, "This request expired"), element("p", null, "Nothing was approved."));
      return;
    }
    throw error;
  }
  const { decision } = fetched;
  if (fetched.phone_response_received) {
    show(element("h1", null, "Already answered"), element("p", "muted", "This request already has an answer."));
    return;
  }

  // Check, before offering Face ID, that each challenge is the hash of the
  // terms shown, and the screenshot is the one the terms name. A relay that
  // swapped either is caught here.
  for (const variant of decision.terms_variants) {
    if (!(await doesChallengeMatchTerms(variant.terms, variant.authentication_options.challenge))) {
      show(
        element("h1", null, "Not signing this"),
        element("p", "error", `The request's "${variant.label}" choice asks for a signature over different terms than it shows.`),
      );
      return;
    }
  }
  const firstVariant = decision.terms_variants[0];
  if (!firstVariant || !choicesMatch(decision.terms_variants, decisionId, decision.expires_at) ||
      (firstVariant.terms.kind === "hold" && firstVariant.terms.screenshot_sha256_hex !== null &&
       decision.hold_screenshot_png_base64 === null)) {
    show(element("h1", null, "Not signing this"), element("p", "error", "The approval choices do not match."));
    return;
  }
  let screenshot: HTMLElement | null = null;
  if (decision.hold_screenshot_png_base64 !== null) {
    const expectedHash = firstVariant.terms.kind === "hold" ? firstVariant.terms.screenshot_sha256_hex : null;
    if (expectedHash !== (await sha256HexOfStandardBase64(decision.hold_screenshot_png_base64))) {
      show(element("h1", null, "Not signing this"), element("p", "error", "The screenshot does not match the request."));
      return;
    }
    const image = document.createElement("img");
    image.alt = "The page, with the held button outlined";
    image.src = `data:image/png;base64,${decision.hold_screenshot_png_base64}`;
    screenshot = image;
  }

  const answer = async (response: PhoneDecisionResponse, doneMessage: string) => {
    await relayApi<DecisionResponseAccepted>(relayPaths.decisionResponse(jarId, decisionId), {
      method: "POST",
      phoneSecret,
      body: response,
    });
    show(element("h1", null, doneMessage), element("p", "muted", "Your Mac checks your passkey itself before anything happens."));
  };

  show(
    ...describeTerms(firstVariant),
    screenshot,
    element("p", "muted", `Answer before ${new Date(decision.expires_at).toLocaleTimeString()}`),
    ...decision.terms_variants.map((variant) =>
      button(variant.terms.kind === "site_pass" ? "Approve " + DURATION_LABELS[variant.terms.duration] : "Approve this action", async () => {
        const authenticationResponse = await startAuthentication({
          optionsJSON: variant.authentication_options as PublicKeyCredentialRequestOptionsJSON,
        });
        await answer(
          { type: "approve", variant_id: variant.variant_id, authentication_response: authenticationResponse },
          "Approved",
        );
      }),
    ),
    button("Deny", () => answer({ type: "deny" }, "Denied"), "secondary"),
  );
}

// ---- home: live passes + revoke -----------------------------------------------------

type PreparedRevoke = { terms: RevokeTerms; authenticationOptions: PublicKeyCredentialRequestOptionsJSON };

async function prepareRevoke(scope: RevokeTerms["scope"], passId: string | null): Promise<PreparedRevoke> {
  const randomId = () => bytesToBase64Url(crypto.getRandomValues(new Uint8Array(16)));
  const terms: RevokeTerms = {
    kind: "revoke",
    decision_id: randomId(),
    scope,
    pass_id: passId,
    nonce: randomId(),
    expires_at: new Date(Date.now() + REVOKE_TERMS_LIFETIME_MS).toISOString(),
  };
  return {
    terms,
    authenticationOptions: {
      challenge: bytesToBase64Url(await computeTermsChallengeBytes(terms)),
      rpId: location.hostname,
      userVerification: "required",
    },
  };
}

async function showHomeScreen(jarId: string): Promise<void> {
  const phoneSecret = readPhoneSecret(jarId);
  if (!phoneSecret) {
    show(element("h1", null, "Cookie Jar"), element("p", null, "Not paired. On your Mac run: cookie-jar pair"));
    return;
  }
  const registration = await serviceWorkerReady;
  const { vapid_public_key: vapidPublicKey } = await relayApi<VapidPublicKeyResponse>(relayPaths.vapidPublicKey);
  const existingSubscription = await registration.pushManager.getSubscription();
  if (existingSubscription) {
    // Re-send on every open: the relay drops a subscription the push service reports gone.
    await relayApi<void>(relayPaths.pushSubscription(jarId), {
      method: "POST",
      phoneSecret,
      body: { push_subscription: existingSubscription.toJSON() },
    });
  }
  const { live_passes: livePasses } = await relayApi<LivePassesResponse>(relayPaths.livePasses(jarId), { phoneSecret });

  const revokeButton = async (label: string, scope: RevokeTerms["scope"], passId: string | null, className: string | null) => {
    let prepared = await prepareRevoke(scope, passId);
    return button(
      label,
      async () => {
        if (Date.parse(prepared.terms.expires_at) <= Date.now()) {
          prepared = await prepareRevoke(scope, passId);
          throw new Error("That screen was open too long. Tap again.");
        }
        const authenticationResponse = await startAuthentication({ optionsJSON: prepared.authenticationOptions });
        const revokeRequest: RevokeRequest = { terms: prepared.terms, authentication_response: authenticationResponse };
        await relayApi<DecisionResponseAccepted>(relayPaths.revocations(jarId), {
          method: "POST",
          phoneSecret,
          body: revokeRequest,
        });
        show(
          element("h1", null, scope === "all_passes" ? "Ending all passes" : "Ending this pass"),
          element("p", "muted", "Your Mac checks your passkey, then closes the agent's tabs."),
          button("Back", () => showHomeScreen(jarId), "secondary"),
        );
      },
      className,
    );
  };

  const passCards = await Promise.all(
    livePasses.map(async (pass: LivePassSummary) =>
      element(
        "div",
        "card",
        element("strong", null, `${pass.access === "read" ? "Read" : "Act"} · ${pass.site}`),
        element("p", null, `“${pass.purpose}”`),
        element("p", "muted", `${pass.requested_by.client_name} · ends ${new Date(pass.expires_at).toLocaleTimeString()}`),
        await revokeButton("End this pass", "one_pass", pass.pass_id, "secondary"),
      ),
    ),
  );

  show(
    element("h1", null, "Cookie Jar"),
    existingSubscription
      ? null
      : button("Turn on notifications", async () => {
          await subscribeToPush(registration, vapidPublicKey, jarId, phoneSecret);
          await showHomeScreen(jarId);
        }),
    element("p", "muted", livePasses.length === 0 ? "No live passes." : `${livePasses.length} live pass(es)`),
    ...passCards,
    livePasses.length > 0 ? await revokeButton("End all passes", "all_passes", null, null) : null,
  );
}

// ---- router ------------------------------------------------------------------------

async function route(): Promise<void> {
  const [screen, jarId, itemId, ...rest] = location.pathname.split("/").filter((segment) => segment !== "");
  if (screen === "pair" && jarId && itemId && rest.length === 0) return showPairingScreen(jarId, itemId);
  if (screen === "a" && jarId && itemId && rest.length === 0) return showDecisionScreen(jarId, itemId);
  const lastPairedJarId = localStorage.getItem(LAST_PAIRED_JAR_STORAGE_KEY);
  if (lastPairedJarId) return showHomeScreen(lastPairedJarId);
  show(element("h1", null, "Cookie Jar"), element("p", null, "Not paired. On your Mac run: cookie-jar pair"));
}

route().catch((error: unknown) => {
  show(element("h1", null, "Something went wrong"));
  showError(error);
});
