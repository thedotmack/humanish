// Passes (spec §5), decisions and holds (spec §3b, §3d, §3e), bound to this
// MCP process: each Claude Code session runs its own stdio server, so a pass
// id from another process is simply unknown here (`out_of_scope`).
//
// Flow: request_site_pass builds signed terms + variants and sends a
// decision_create through the relay; the phone signs one variant with its
// passkey; the relay forwards the answer; ApprovalVerifier checks it here.
// Holds work the same way, per click. Revokes are built and signed on the
// phone. Nothing the relay says is trusted without that signature check.
//
// No session yet (spec §3c, plan Phase 6): request_site_pass opens a Chrome
// window on the Mac for the person to log in, returns needs_login with a
// decision id, saves the login as a fork once the recipe's check passes (or
// the person closes the window / presses Done), then asks the phone for the
// pass under the same decision id. hand_browser_to_human (spec §6) lends the
// pass's session to such a window for a captcha or 2FA step; meanwhile the
// pass's browser tools return human_has_control (spec §8).

import { createHash, randomBytes, randomUUID } from "node:crypto";
import type { Locator, Page } from "playwright";
import type {
  DecisionRequest,
  HoldTerms,
  LivePassSummary,
  MacToRelayMessage,
  PassAccess,
  PassDuration,
  RelayToMacMessage,
  RequestingAgent,
  SitePassTerms,
  TermsVariant,
} from "cookie-jar-relay/protocol";
import { relayPaths } from "cookie-jar-relay/protocol";
import {
  ApprovalVerifier,
  buildTermsVariant,
  parseRevokeTerms,
  PHONE_CLOCK_SKEW_ALLOWANCE_MS,
  PHONE_REVOKE_TERMS_LIFETIME_MS,
  type PhoneRelyingParty,
} from "./approvals.js";
import type { AuditLog } from "./audit.js";
import { createForkWorkFolder, removeForkWorkFolder, sealForkProfile, unsealForkProfile } from "./fork-profile.js";
import type { JarConfig } from "./jar-config.js";
import { PersonStatusPage, type PersonAnswer, type PersonTaskView } from "./person-page.js";
import { isLoginPageUrl, type SiteRecipe } from "./recipes.js";
import { RelayUnreachable } from "./relay-client.js";
import {
  contextIsSignedIn,
  JarRefusal,
  openForkSession,
  urlWithoutQuery,
  type JarBrowserRunner,
  type NetworkRequestRecord,
  type PersonWindow,
  type SiteSessionBrowser,
} from "./runner.js";
import {
  findSiteSessionEntry,
  listSiteSessions,
  loadSiteSession,
  saveRotatedSiteCookies,
  saveSiteSession,
  type SiteSessionIndexEntry,
  type SiteSessionRecord,
  type SiteSessionStoreLocation,
  type StoredCookie,
} from "./site-sessions.js";

/** Errors the agent can act on (spec §6 "Errors the agent can act on"). */
export type JarErrorCode =
  | "needs_login"
  | "denied"
  | "expired"
  | "pass_revoked"
  | "out_of_scope"
  | "held"
  | "held_denied"
  | "blocked_always"
  | "site_signed_out"
  | "human_has_control"
  | "phone_unreachable"
  | "runner_offline";

export class JarToolError extends Error {
  constructor(
    readonly code: JarErrorCode,
    message: string,
    readonly details: Record<string, unknown> = {},
  ) {
    super(message);
  }
}

// Spec §15: approval requests and holds both expire after 10 minutes (one
// approval clock for the human; Grok Bot's ask TTL). A login window and a
// hand-off use the same clock: the person is asked once, then it ends.
export const DECISION_LIFETIME_MS = 10 * 60_000;
const ONE_HOUR_MS = 60 * 60_000;
// Spec §5: "One task — when the agent calls end_pass, or after 1h".
export const ONE_TASK_PASS_LIFETIME_MS = ONE_HOUR_MS;
// Display text sent to the phone (notification title/body, hold label) is
// shortened past 200 characters, with an explicit "(+N characters)" marker:
// the push payload limit is 3993 bytes (protocol.ts, @block65/webcrypto-web-push
// 2.0.0) and must hold the title, the body and the decision URL.
const LONGEST_DISPLAY_TEXT_CHARACTERS = 200;
// The relay stores each decision in one Durable Object SQLite row, and
// Cloudflare limits a row to 2 MB. A hold screenshot (base64) over 1,500,000
// characters is not sent (the phone then shows the terms without it, and the
// tool result says so) so the row always fits with the terms.
const LARGEST_HOLD_SCREENSHOT_BASE64_CHARACTERS = 1_500_000;

// Plan Phase 5: clicks on these words wait for Face ID on an act pass.
const GENERIC_HOLD_WORDS = [
  "send",
  "post",
  "publish",
  "delete",
  "remove",
  "cancel",
  "transfer",
  "confirm",
  "submit order",
  "place order",
  "merge",
  "close issue",
  "archive",
];

const DURATION_LABELS: Record<PassDuration, string> = {
  one_task: "one task (up to 1 hour)",
  "1h": "1 hour",
  "4h": "4 hours",
  day: "until midnight",
};

function randomId(): string {
  // 16 bytes = 128 bits: ids are unguessable and URL-safe.
  return randomBytes(16).toString("base64url");
}

function shortenForDisplay(text: string): string {
  if (text.length <= LONGEST_DISPLAY_TEXT_CHARACTERS) return text;
  return `${text.slice(0, LONGEST_DISPLAY_TEXT_CHARACTERS)}… (+${text.length - LONGEST_DISPLAY_TEXT_CHARACTERS} characters)`;
}

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export function matchesHoldWord(text: string, recipeHoldWords: readonly string[]): string | null {
  const lowercaseText = text.toLowerCase();
  for (const holdWord of [...GENERIC_HOLD_WORDS, ...recipeHoldWords]) {
    if (new RegExp(`\\b${escapeRegExp(holdWord.toLowerCase())}\\b`).test(lowercaseText)) return holdWord;
  }
  return null;
}

/** When a pass approved now ends (spec §5 "Durations"). */
export function passEndsAtMs(duration: PassDuration, approvedAtMs: number, oneTaskLifetimeMs: number): number {
  switch (duration) {
    case "one_task":
      return approvedAtMs + oneTaskLifetimeMs;
    case "1h":
      return approvedAtMs + ONE_HOUR_MS;
    case "4h":
      return approvedAtMs + 4 * ONE_HOUR_MS;
    case "day": {
      const nextLocalMidnight = new Date(approvedAtMs);
      nextLocalMidnight.setHours(24, 0, 0, 0);
      return nextLocalMidnight.getTime();
    }
  }
}

type PassStatus = "active" | "ended" | "expired" | "revoked";

interface OpenedPassBrowser {
  siteBrowser: SiteSessionBrowser;
  session: SiteSessionRecord;
  recipe: SiteRecipe | null;
  pages: Page[];
  currentPageIndex: number;
  siteSignedOut: boolean;
  /** Forks only: the unpacked profile folder, sealed and deleted when the pass ends. */
  forkFolder: string | null;
}

interface LivePass {
  passId: string;
  site: string;
  access: PassAccess;
  duration: PassDuration;
  purpose: string;
  approvedAtMs: number;
  expiresAtMs: number;
  status: PassStatus;
  opened: OpenedPassBrowser | null;
  expiryTimer: NodeJS.Timeout;
  /** Set while the person has the session in a hand-off window. */
  humanControlDecisionId: string | null;
}

type DecisionOutcome =
  | { type: "pass_granted"; pass: LivePass }
  | { type: "hold_approved"; snapshot: string }
  | { type: "hold_action_failed"; message: string }
  | { type: "handed_back"; snapshot: string }
  | { type: "denied"; reason: string }
  | { type: "expired" };

interface PassRequest {
  purpose: string;
  access: PassAccess;
  duration: PassDuration;
}

/** A Chrome window the person is using (login or hand-off). */
interface PersonTask {
  window: PersonWindow;
  folder: string;
  view: PersonTaskView;
  recipe: SiteRecipe | null;
  /** Logins only: the pass to ask the phone for once the login is saved. */
  loginPassRequest: PassRequest | null;
  /** True while Done is being handled, so a second signal is ignored. */
  finishing: boolean;
}

interface PendingDecision {
  decisionId: string;
  /** A login becomes a site_pass decision once the login is saved. */
  kind: "site_pass" | "hold" | "login" | "handoff";
  site: string | null;
  variants: readonly TermsVariant[];
  expiresAtMs: number;
  approvalLink: string;
  pushNote: string | null;
  outcome: DecisionOutcome | null;
  settled: Promise<void>;
  markSettled: () => void;
  expiryTimer: NodeJS.Timeout;
  /** Holds and hand-offs: the pass they belong to. */
  relatedPassId: string | null;
  /** Holds only: what to do once approved. */
  performHeldAction: (() => Promise<string>) | null;
  personTask: PersonTask | null;
}

export interface RelaySender {
  send(message: MacToRelayMessage): Promise<void>;
  isConnected(): boolean;
}

export interface PassManagerOptions {
  /** null = no phone paired yet. */
  pairing: { config: JarConfig; relyingParty: PhoneRelyingParty; relay: RelaySender } | null;
  sessionStore: SiteSessionStoreLocation;
  /** Where fork profiles are unpacked while in use (fork-profile.ts). */
  openForksDirectory: string;
  audit: AuditLog;
  launchRunner: () => Promise<JarBrowserRunner>;
  /** Opens a Chrome window for the person (headed in the jar; tests pass a headless one). */
  openPersonWindow: (options: { profileFolder: string; startUrl: string; cookies: StoredCookie[] }) => Promise<PersonWindow>;
  loadRecipe: (site: string) => Promise<SiteRecipe | null>;
  describeRequestingAgent: () => Promise<RequestingAgent>;
  oneTaskLifetimeMs: number;
  log: (line: string) => void;
}

export interface PassGrant {
  status: "granted";
  pass_id: string;
  site: string;
  access: PassAccess;
  expires_at: string;
  rules: string[];
}

export interface PendingApproval {
  status: "waiting_for_approval";
  decision_id: string;
  approval_link: string;
  expires_at: string;
  message: string;
}

export class PassManager {
  private readonly passes = new Map<string, LivePass>();
  private readonly decisions = new Map<string, PendingDecision>();
  private readonly verifier: ApprovalVerifier | null;
  private runner: Promise<JarBrowserRunner> | null = null;
  private requestingAgent: Promise<RequestingAgent> | null = null;
  private personStatusPage: Promise<PersonStatusPage> | null = null;

  constructor(private readonly options: PassManagerOptions) {
    this.verifier = options.pairing === null ? null : new ApprovalVerifier(options.pairing.relyingParty);
  }

  // ---- jar contents --------------------------------------------------------

  listSites(): Promise<SiteSessionIndexEntry[]> {
    return listSiteSessions(this.options.sessionStore.sessionsDirectory);
  }

  // ---- requesting a pass ---------------------------------------------------

  async requestSitePass(request: {
    site: string;
    purpose: string;
    access: PassAccess;
    duration: PassDuration;
  }): Promise<PassGrant | PendingApproval> {
    const site = request.site.toLowerCase();
    const sessionEntry = await findSiteSessionEntry(this.options.sessionStore.sessionsDirectory, site);
    const coveringPass = [...this.passes.values()].find(
      (pass) =>
        this.isLive(pass) && pass.site === site && (pass.access === request.access || pass.access === "act"),
    );
    if (coveringPass !== undefined) {
      await this.options.audit.record({
        event: "pass_granted",
        pass_id: coveringPass.passId,
        site,
        access: coveringPass.access,
        duration: coveringPass.duration,
        expires_at: new Date(coveringPass.expiresAtMs).toISOString(),
        how: "covered_by_live_pass",
        decision_id: null,
      });
      return this.describeGrant(coveringPass);
    }
    // Spec §3c and §9: no session, or the saved one is signed out → log in
    // fresh in the jar (a fork).
    if (sessionEntry === undefined || sessionEntry.status === "signed_out") {
      return this.startLogin(site, request);
    }

    const decision = await this.buildSitePassDecision(site, request, randomId());
    const pending = await this.publishDecision(decision, "site_pass", null, null);
    return this.describePendingApproval(pending);
  }

  private async buildSitePassDecision(site: string, request: PassRequest, decisionId: string): Promise<DecisionRequest> {
    const pairing = this.requirePairing();
    const requestedBy = await this.describeRequestingAgentOnce();
    const expiresAt = new Date(Date.now() + DECISION_LIFETIME_MS).toISOString();
    const termsFor = (duration: PassDuration): SitePassTerms => ({
      kind: "site_pass",
      decision_id: decisionId,
      site,
      access: request.access,
      duration,
      purpose: request.purpose,
      requested_by: requestedBy,
      nonce: randomId(),
      expires_at: expiresAt,
    });
    const variants: TermsVariant[] = [
      await buildTermsVariant(pairing.relyingParty, "as_requested", `Approve ${DURATION_LABELS[request.duration]}`, termsFor(request.duration)),
    ];
    // Plan Phase 4 item 5: v0.1 offers the requested terms + "shorter (1h)".
    if (request.duration === "4h" || request.duration === "day") {
      variants.push(await buildTermsVariant(pairing.relyingParty, "shorter_1h", "Approve 1 hour only", termsFor("1h")));
    }
    await this.options.audit.record({
      event: "pass_requested",
      decision_id: decisionId,
      site,
      access: request.access,
      duration: request.duration,
      purpose: request.purpose,
      requested_by: `${requestedBy.client_name} (${requestedBy.command} in ${requestedBy.working_directory})`,
    });
    return {
      decision_id: decisionId,
      expires_at: expiresAt,
      notification: {
        title: shortenForDisplay(`${requestedBy.client_name} wants to ${request.access} ${site}`),
        body: shortenForDisplay(`“${request.purpose}” · ${DURATION_LABELS[request.duration]}`),
      },
      terms_variants: variants,
      hold_screenshot_png_base64: null,
    };
  }

  private describePendingApproval(pending: PendingDecision): PendingApproval {
    return {
      status: "waiting_for_approval",
      decision_id: pending.decisionId,
      approval_link: pending.approvalLink,
      expires_at: new Date(pending.expiresAtMs).toISOString(),
      message:
        "The person's phone was asked. Keep working on other parts of the task; call wait_for_human_decision only when you have nothing else to do. If no notification arrives, the person can open the approval link on the phone.",
    };
  }

  // ---- the person's window: login (spec §3c) and hand-off (spec §6) ---------------

  private getPersonStatusPage(): Promise<PersonStatusPage> {
    this.personStatusPage ??= PersonStatusPage.start({
      describe: (decisionId) => this.decisions.get(decisionId)?.personTask?.view ?? null,
      answer: (decisionId, answer) => {
        const pending = this.decisions.get(decisionId);
        if (pending !== undefined) void this.finishPersonTask(pending, answer);
      },
    }).catch((error: unknown) => {
      this.personStatusPage = null;
      throw error;
    });
    return this.personStatusPage;
  }

  /** Open a window for the person and track it as a decision. */
  private async openPersonTask(fields: {
    kind: "login" | "handoff";
    site: string;
    startUrl: string;
    cookies: StoredCookie[];
    view: Omit<PersonTaskView, "finished">;
    recipe: SiteRecipe | null;
    loginPassRequest: PassRequest | null;
    relatedPassId: string | null;
  }): Promise<PendingDecision> {
    const statusPage = await this.getPersonStatusPage();
    const folder = await createForkWorkFolder(this.options.openForksDirectory);
    let window: PersonWindow;
    try {
      window = await this.options.openPersonWindow({ profileFolder: folder, startUrl: fields.startUrl, cookies: fields.cookies });
    } catch (error) {
      await removeForkWorkFolder(folder);
      throw new JarToolError("runner_offline", `The Cookie Jar window could not open: ${error instanceof Error ? error.message : String(error)}`);
    }
    const decisionId = randomId();
    const pending = this.trackDecision({
      decisionId,
      kind: fields.kind,
      site: fields.site,
      variants: [],
      expiresAtMs: Date.now() + DECISION_LIFETIME_MS,
      approvalLink: statusPage.urlFor(decisionId),
      relatedPassId: fields.relatedPassId,
      performHeldAction: null,
      personTask: {
        window,
        folder,
        view: { ...fields.view, finished: false },
        recipe: fields.recipe,
        loginPassRequest: fields.loginPassRequest,
        finishing: false,
      },
    });
    void window.closed.then(() => this.finishPersonTask(pending, "done"));
    return pending;
  }

  private async startLogin(site: string, request: PassRequest): Promise<never> {
    this.requirePairing(); // the pass still needs the phone: fail before the person logs in
    const loginInProgress = [...this.decisions.values()].find(
      (pending) => pending.kind === "login" && pending.site === site && pending.outcome === null,
    );
    if (loginInProgress !== undefined) throw this.needsLoginError(loginInProgress);
    const recipe = await this.options.loadRecipe(site);
    const pending = await this.openPersonTask({
      kind: "login",
      site,
      startUrl: recipe?.login_url ?? `https://${site}/`,
      cookies: [],
      view: {
        site,
        title: `Log in to ${site}`,
        instructions:
          recipe === null
            ? `Log in to ${site} in the Cookie Jar window on your Mac. When you are signed in, close that window (or press Done).`
            : `Log in to ${site} in the Cookie Jar window on your Mac. It closes by itself once you are signed in.`,
      },
      recipe,
      loginPassRequest: request,
      relatedPassId: null,
    });
    if (recipe !== null) {
      // The jar notices the sign-in itself (spec §3c): after each page load,
      // check the recipe's signed-in URL with the window's cookies.
      let checkRunning = false;
      pending.personTask!.window.onPageLoaded(() => {
        if (checkRunning || pending.personTask === null || pending.personTask.finishing) return;
        checkRunning = true;
        void contextIsSignedIn(pending.personTask.window.context, recipe)
          .then((signedIn) => (signedIn ? this.finishPersonTask(pending, "done") : undefined))
          .catch((error: unknown) => this.options.log(`signed-in check failed: ${String(error)}`))
          .finally(() => (checkRunning = false));
      });
    }
    await this.options.audit.record({ event: "login_started", decision_id: pending.decisionId, site });
    throw this.needsLoginError(pending);
  }

  private needsLoginError(pending: PendingDecision): JarToolError {
    const site = pending.site ?? "the site";
    return new JarToolError(
      "needs_login",
      `${site} has no working login in the jar. A Cookie Jar window opened on the person's Mac for them to log in. ` +
        `Tell the person: "Log in to ${site} in the Cookie Jar window on your Mac." (status page: ${pending.approvalLink}). ` +
        "Then call wait_for_human_decision with this decision_id: once the login is saved, the person's phone asks for the pass as usual. Keep working on other parts of the task meanwhile.",
      { decision_id: pending.decisionId, status_page: pending.approvalLink, expires_at: new Date(pending.expiresAtMs).toISOString() },
    );
  }

  /** Lend the pass's session to a Chrome window on the Mac (spec §6
   * hand_browser_to_human): for a captcha, 2FA or other manual step. */
  async handBrowserToHuman(passId: string, reason: string): Promise<Record<string, unknown>> {
    const { pass, opened, page } = this.requireOpenedPass(passId);
    const pending = await this.openPersonTask({
      kind: "handoff",
      site: pass.site,
      startUrl: page.url().startsWith("http") ? page.url() : `https://${pass.site}/`,
      cookies: await opened.siteBrowser.collectSiteCookies(),
      view: {
        site: pass.site,
        title: `${pass.site}: your turn`,
        instructions: `The agent asks: “${shortenForDisplay(reason)}”. Do it in the Cookie Jar window on your Mac, then close that window (or press Done). Press Cancel to decline.`,
      },
      recipe: opened.recipe,
      loginPassRequest: null,
      relatedPassId: pass.passId,
    });
    pass.humanControlDecisionId = pending.decisionId;
    await this.options.audit.record({ event: "handoff_started", pass_id: pass.passId, decision_id: pending.decisionId, reason: shortenForDisplay(reason) });
    return {
      status: "human_has_control",
      decision_id: pending.decisionId,
      status_page: pending.approvalLink,
      expires_at: new Date(pending.expiresAtMs).toISOString(),
      message:
        `A Cookie Jar window opened on the person's Mac with this pass's session. Tell the person what to do there (status page: ${pending.approvalLink}). ` +
        "Browser tools on this pass return human_has_control until they finish. Call wait_for_human_decision with this decision_id: handed_back (with a fresh snapshot) or dismissed.",
    };
  }

  /** The person is done with the window (closed it, pressed Done, or the
   * recipe check passed) or pressed Cancel. */
  private async finishPersonTask(pending: PendingDecision, answer: PersonAnswer): Promise<void> {
    const task = pending.personTask;
    if (task === null || pending.outcome !== null || task.finishing) return;
    task.finishing = true;
    try {
      if (answer === "cancel") {
        return await this.settleDecision(pending, {
          type: "denied",
          reason: pending.kind === "login" ? "the person cancelled the login" : "the person declined",
        });
      }
      if (pending.kind === "login") return await this.saveLogin(pending, task);
      return await this.handBack(pending, task);
    } catch (error) {
      await this.settleDecision(pending, { type: "denied", reason: `the window could not be finished: ${error instanceof Error ? error.message : String(error)}` });
    }
  }

  private async saveLogin(pending: PendingDecision, task: PersonTask): Promise<void> {
    const site = pending.site!;
    if (task.recipe !== null && !(task.window.isOpen && (await contextIsSignedIn(task.window.context, task.recipe)))) {
      if (task.window.isOpen && task.window.currentUrl() !== null) {
        // Done pressed too early: keep the window and say so on the status page.
        task.view.instructions = `Still signed out of ${site}. Finish logging in in the Cookie Jar window; it closes by itself once you are signed in.`;
        task.finishing = false;
        return;
      }
      return this.settleDecision(pending, { type: "denied", reason: `the login window was closed before ${site} showed you as signed in` });
    }
    const cookies = await task.window.collectSiteCookies(site);
    await task.window.close();
    const existingEntry = await findSiteSessionEntry(this.options.sessionStore.sessionsDirectory, site);
    const intlOptions = Intl.DateTimeFormat().resolvedOptions();
    const record: SiteSessionRecord = {
      id: existingEntry?.id ?? randomUUID(),
      site,
      kind: "fork",
      cookies,
      userAgent: task.window.userAgent,
      locale: intlOptions.locale,
      timezoneId: intlOptions.timeZone,
      created_at: new Date().toISOString(),
    };
    let archiveBytes: number;
    try {
      archiveBytes = (await sealForkProfile(this.options.sessionStore, record, task.folder)).bytes;
    } finally {
      await removeForkWorkFolder(task.folder);
    }
    const status = task.recipe === null ? "unchecked" : "ready";
    await saveSiteSession(this.options.sessionStore, record, status);
    await this.options.audit.record({
      event: "login_saved",
      decision_id: pending.decisionId,
      site,
      kind: "fork",
      status,
      cookie_count: cookies.length,
      profile_archive_bytes: archiveBytes,
    });
    task.view.finished = true;
    // Spec §3c step 4: the same decision now asks the phone for the pass.
    const decision = await this.buildSitePassDecision(site, task.loginPassRequest!, pending.decisionId);
    await this.sendToPhone(decision);
    const pairing = this.requirePairing();
    clearTimeout(pending.expiryTimer);
    pending.kind = "site_pass";
    pending.personTask = null;
    pending.variants = decision.terms_variants;
    pending.expiresAtMs = Date.parse(decision.expires_at);
    pending.approvalLink = new URL(relayPaths.decisionPage(pairing.config.jar_id, pending.decisionId), pairing.config.relay_url).toString();
    pending.expiryTimer = setTimeout(() => void this.settleDecision(pending, { type: "expired" }), pending.expiresAtMs - Date.now());
  }

  private async handBack(pending: PendingDecision, task: PersonTask): Promise<void> {
    const pass = pending.relatedPassId === null ? undefined : this.passes.get(pending.relatedPassId);
    const cookies = await task.window.collectSiteCookies(pending.site!);
    await task.window.close();
    await removeForkWorkFolder(task.folder);
    if (pass === undefined || !this.isLive(pass) || pass.opened === null) {
      return this.settleDecision(pending, { type: "denied", reason: "the pass ended while the person had the window" });
    }
    pass.humanControlDecisionId = null;
    const opened = pass.opened;
    // No cookies means Chrome was quit, not just the window closed: keep the
    // pass's own cookies rather than wiping them.
    if (cookies.length > 0) await opened.siteBrowser.replaceSiteCookies(cookies);
    const page = opened.pages[opened.currentPageIndex];
    let snapshot = "(this pass has no open tab)";
    if (page !== undefined) {
      if (page.url().startsWith("http")) await page.reload();
      await this.afterPageChange(pass, opened, page);
      snapshot = await opened.siteBrowser.snapshot(page);
    }
    return this.settleDecision(pending, { type: "handed_back", snapshot });
  }

  private requirePairing(): NonNullable<PassManagerOptions["pairing"]> {
    if (this.options.pairing === null) {
      throw new JarToolError("phone_unreachable", "No phone is paired with this jar. Ask the person to run: cookie-jar pair --relay <relay url>");
    }
    return this.options.pairing;
  }

  private describeRequestingAgentOnce(): Promise<RequestingAgent> {
    this.requestingAgent ??= this.options.describeRequestingAgent();
    return this.requestingAgent;
  }

  private async sendToPhone(decision: DecisionRequest): Promise<void> {
    const pairing = this.requirePairing();
    try {
      await pairing.relay.send({ type: "decision_create", decision });
    } catch (error) {
      if (error instanceof RelayUnreachable) {
        throw new JarToolError("phone_unreachable", `Could not reach the relay to ask the phone: ${error.message}`);
      }
      throw error;
    }
  }

  private async publishDecision(
    decision: DecisionRequest,
    kind: "site_pass" | "hold",
    relatedPassId: string | null,
    performHeldAction: PendingDecision["performHeldAction"],
  ): Promise<PendingDecision> {
    await this.sendToPhone(decision);
    const pairing = this.requirePairing();
    return this.trackDecision({
      decisionId: decision.decision_id,
      kind,
      site: null,
      variants: decision.terms_variants,
      expiresAtMs: Date.parse(decision.expires_at),
      approvalLink: new URL(relayPaths.decisionPage(pairing.config.jar_id, decision.decision_id), pairing.config.relay_url).toString(),
      relatedPassId,
      performHeldAction,
      personTask: null,
    });
  }

  private trackDecision(
    fields: Omit<PendingDecision, "pushNote" | "outcome" | "settled" | "markSettled" | "expiryTimer">,
  ): PendingDecision {
    let markSettled: () => void = () => undefined;
    const settled = new Promise<void>((resolve) => (markSettled = resolve));
    const pending: PendingDecision = {
      ...fields,
      pushNote: null,
      outcome: null,
      settled,
      markSettled,
      expiryTimer: setTimeout(() => void this.settleDecision(pending, { type: "expired" }), fields.expiresAtMs - Date.now()),
    };
    this.decisions.set(fields.decisionId, pending);
    return pending;
  }

  private async settleDecision(pending: PendingDecision, outcome: DecisionOutcome): Promise<void> {
    if (pending.outcome !== null) return;
    pending.outcome = outcome;
    clearTimeout(pending.expiryTimer);
    const task = pending.personTask;
    if (task !== null) {
      // The person's window never outlives its decision, and its plaintext
      // profile folder is deleted with it.
      pending.personTask = null;
      task.view.finished = true;
      await task.window.close().catch((error: unknown) => this.options.log(`closing the Cookie Jar window failed: ${String(error)}`));
      await removeForkWorkFolder(task.folder);
    }
    if (pending.kind === "handoff" && pending.relatedPassId !== null) {
      const pass = this.passes.get(pending.relatedPassId);
      if (pass?.humanControlDecisionId === pending.decisionId) pass.humanControlDecisionId = null;
    }
    pending.markSettled();
    await this.options.audit.record({
      event: "decision_settled",
      decision_id: pending.decisionId,
      kind: pending.kind,
      outcome: outcome.type === "denied" || outcome.type === "expired" || outcome.type === "handed_back" ? outcome.type : "approved",
      reason: outcome.type === "denied" ? outcome.reason : outcome.type === "hold_action_failed" ? outcome.message : null,
    });
  }

  // ---- messages from the relay ---------------------------------------------

  async handleRelayMessage(message: RelayToMacMessage): Promise<void> {
    switch (message.type) {
      case "decision_response":
        return this.handleDecisionResponse(message.decision_id, message.response);
      case "revoke_request":
        return this.handleRevokeRequest(message.terms, message.authentication_response);
      case "push_delivery_report": {
        const pending = this.decisions.get(message.decision_id);
        if (pending === undefined || !Array.isArray(message.deliveries)) return;
        const delivered = message.deliveries.filter((delivery) => delivery.error === null).length;
        if (delivered === 0) {
          pending.pushNote =
            message.deliveries.length === 0
              ? "No phone has notifications turned on, so no notification was sent: the person must open the approval link."
              : `The notification could not be delivered (${message.deliveries.map((delivery) => delivery.error ?? delivery.push_service_status).join("; ")}): the person must open the approval link.`;
        }
        return;
      }
      case "relay_error":
        this.options.log(`relay refused a ${message.rejected_message_type ?? "message"}: ${message.error}`);
        return;
      case "pairing_response":
        return; // handled by `cookie-jar pair`; the relay re-sends it until it expires
      default:
        this.options.log("relay: ignored a message of unknown type");
    }
  }

  private async handleDecisionResponse(decisionId: unknown, response: unknown): Promise<void> {
    const pending = typeof decisionId === "string" ? this.decisions.get(decisionId) : undefined;
    // Unknown (another process's, or from before a restart) or already
    // settled: the relay re-sends phone answers on every connect.
    if (pending === undefined || pending.outcome !== null) return;
    const answer = response as { type?: unknown; variant_id?: unknown; authentication_response?: unknown } | null;
    if (answer?.type === "deny") {
      return this.settleDecision(pending, { type: "denied", reason: "denied on the phone" });
    }
    if (answer?.type !== "approve") return this.settleDecision(pending, { type: "denied", reason: "malformed answer" });
    const variant = pending.variants.find((candidate) => candidate.variant_id === answer.variant_id);
    if (variant === undefined) {
      return this.settleDecision(pending, { type: "denied", reason: "the answer names a choice that was not offered" });
    }
    const check = await this.verifier!.checkSignedTerms(variant.terms, answer.authentication_response);
    if (pending.outcome !== null) return; // settled while verifying
    if (!check.accepted) {
      // Treated as a deny (a hacked relay can only make things safer).
      return this.settleDecision(pending, { type: "denied", reason: `approval rejected: ${check.reason}` });
    }
    if (variant.terms.kind === "site_pass") {
      return this.settleDecision(pending, { type: "pass_granted", pass: await this.startPass(variant.terms, pending.decisionId) });
    }
    const holdPass = pending.relatedPassId === null ? undefined : this.passes.get(pending.relatedPassId);
    if (holdPass === undefined || !this.isLive(holdPass) || pending.performHeldAction === null) {
      return this.settleDecision(pending, { type: "denied", reason: "the pass ended before the hold was approved" });
    }
    try {
      const snapshot = await pending.performHeldAction();
      await this.options.audit.record({ event: "hold_clicked", pass_id: holdPass.passId, decision_id: pending.decisionId });
      return this.settleDecision(pending, { type: "hold_approved", snapshot });
    } catch (error) {
      return this.settleDecision(pending, {
        type: "hold_action_failed",
        message: error instanceof Error ? error.message : String(error),
      });
    }
  }

  private async handleRevokeRequest(untrustedTerms: unknown, authenticationResponse: unknown): Promise<void> {
    const terms = parseRevokeTerms(untrustedTerms);
    if (terms === null || this.verifier === null) {
      this.options.log("relay: ignored a malformed revoke request");
      return;
    }
    const check = await this.verifier.checkRevoke(terms, authenticationResponse);
    const revokedPassIds: string[] = [];
    if (check.accepted) {
      // The relay re-sends a revoke on every connect until it expires, so a
      // process started later (with a fresh nonce list) would see it again.
      // A revoke therefore only ends passes approved before it was signed:
      // the phone signs at expires_at - 5 min; the skew allowance errs on
      // the side of ending a pass.
      const signedAtLatestMs = Date.parse(terms.expires_at) - PHONE_REVOKE_TERMS_LIFETIME_MS + PHONE_CLOCK_SKEW_ALLOWANCE_MS;
      for (const pass of this.passes.values()) {
        const inScope = terms.scope === "all_passes" || pass.passId === terms.pass_id;
        if (inScope && this.isLive(pass) && pass.approvedAtMs <= signedAtLatestMs) {
          revokedPassIds.push(pass.passId);
          await this.finishPass(pass, "revoked");
        }
      }
    }
    await this.options.audit.record({
      event: "revoke_received",
      decision_id: terms.decision_id,
      scope: terms.scope,
      accepted: check.accepted,
      reason: check.accepted ? null : check.reason,
      revoked_pass_ids: revokedPassIds,
    });
  }

  // ---- waiting ---------------------------------------------------------------

  async waitForHumanDecision(decisionId: string, waitSeconds: number): Promise<Record<string, unknown>> {
    const pending = this.decisions.get(decisionId);
    if (pending === undefined) {
      throw new JarToolError("out_of_scope", "No decision with this id in this Cookie Jar connection.");
    }
    // Raced even when the outcome is already known: `settled` resolves only
    // after settling finished (e.g. the person's window is closed and its
    // folder deleted), so the agent never acts before that.
    let waitTimer: NodeJS.Timeout | undefined;
    await Promise.race([
      pending.settled,
      new Promise<void>((resolve) => (waitTimer = setTimeout(resolve, waitSeconds * 1000))),
    ]);
    clearTimeout(waitTimer);
    const outcome = pending.outcome as DecisionOutcome | null;
    if (outcome === null) {
      const waitingFor =
        pending.kind === "login"
          ? `The person is logging in to ${pending.site} in the Cookie Jar window on the Mac; the phone asks for the pass after that.`
          : pending.kind === "handoff"
            ? "The person has the Cookie Jar window on the Mac."
            : "No answer yet.";
      return {
        status: "waiting",
        decision_id: decisionId,
        approval_link: pending.approvalLink,
        expires_at: new Date(pending.expiresAtMs).toISOString(),
        push_note: pending.pushNote,
        message: `${waitingFor} Call wait_for_human_decision again, or keep working on something else first.`,
      };
    }
    if (pending.kind === "handoff") {
      if (outcome.type === "handed_back") return { status: "handed_back", decision_id: decisionId, snapshot: outcome.snapshot };
      return {
        status: "dismissed",
        decision_id: decisionId,
        message: outcome.type === "denied" ? `Not done: ${outcome.reason}.` : "No answer before the hand-off expired.",
      };
    }
    const isHold = pending.kind === "hold";
    switch (outcome.type) {
      case "pass_granted":
        return { ...this.describeGrant(outcome.pass), decision_id: decisionId };
      case "hold_approved":
        return { status: "approved_and_done", decision_id: decisionId, snapshot: outcome.snapshot };
      case "handed_back": // only for hand-offs, answered above
        throw new Error("unreachable: handed_back outside a hand-off");
      case "hold_action_failed":
        return { status: "approved_but_action_failed", decision_id: decisionId, message: outcome.message };
      case "denied":
        throw new JarToolError(isHold ? "held_denied" : "denied", `${isHold ? "The held action was not done" : "The pass was not granted"}: ${outcome.reason}.`, { decision_id: decisionId });
      case "expired":
        throw new JarToolError(
          isHold ? "held_denied" : "expired",
          isHold
            ? "No answer before the hold expired; nothing was done."
            : pending.kind === "login"
              ? "The login was not finished in time; the window was closed. Request the pass again to reopen it."
              : "The approval request expired unanswered. Request a new pass if still needed.",
          { decision_id: decisionId },
        );
    }
  }

  // ---- pass lifecycle ------------------------------------------------------------

  private async startPass(terms: SitePassTerms, decisionId: string): Promise<LivePass> {
    const approvedAtMs = Date.now();
    const expiresAtMs = passEndsAtMs(terms.duration, approvedAtMs, this.options.oneTaskLifetimeMs);
    const pass: LivePass = {
      passId: randomId(),
      site: terms.site,
      access: terms.access,
      duration: terms.duration,
      purpose: terms.purpose,
      approvedAtMs,
      expiresAtMs,
      status: "active",
      opened: null,
      humanControlDecisionId: null,
      expiryTimer: setTimeout(() => void this.finishPass(pass, "expired").catch((error: unknown) => this.options.log(`pass expiry failed: ${String(error)}`)), expiresAtMs - approvedAtMs),
    };
    this.passes.set(pass.passId, pass);
    await this.options.audit.record({
      event: "pass_granted",
      pass_id: pass.passId,
      site: pass.site,
      access: pass.access,
      duration: pass.duration,
      expires_at: new Date(expiresAtMs).toISOString(),
      how: "phone_approval",
      decision_id: decisionId,
    });
    await this.publishLivePasses();
    return pass;
  }

  private isLive(pass: LivePass): boolean {
    return pass.status === "active" && Date.now() < pass.expiresAtMs;
  }

  private describeGrant(pass: LivePass): PassGrant {
    return {
      status: "granted",
      pass_id: pass.passId,
      site: pass.site,
      access: pass.access,
      expires_at: new Date(pass.expiresAtMs).toISOString(),
      rules: [
        `Only ${pass.site} (and its subdomains) can be opened; other sites are out_of_scope.`,
        pass.access === "read"
          ? "Read access: form posts and other state-changing requests are blocked."
          : "Act access: clicks on send/post/delete/cancel/confirm-type buttons and pressing Enter are held until the person approves on the phone.",
        "Password fields, security/token/2FA pages and account deletion/export are always blocked.",
        "The pass works only in this MCP connection. Call end_pass when done.",
      ],
    };
  }

  private requireLivePass(passId: string): LivePass {
    const pass = this.passes.get(passId);
    if (pass === undefined) {
      throw new JarToolError("out_of_scope", "No pass with this id in this Cookie Jar connection (a pass works only on the connection that asked for it).");
    }
    if (pass.status === "active" && Date.now() >= pass.expiresAtMs) {
      // The timer has not fired yet; treat the pass as expired now.
      void this.finishPass(pass, "expired").catch((error: unknown) => this.options.log(`pass expiry failed: ${String(error)}`));
      throw new JarToolError("expired", "This pass has expired. Request a new one with request_site_pass.");
    }
    switch (pass.status) {
      case "active":
        return pass;
      case "expired":
        throw new JarToolError("expired", "This pass has expired. Request a new one with request_site_pass.");
      case "revoked":
        throw new JarToolError("pass_revoked", "The person ended this pass from the phone.");
      case "ended":
        throw new JarToolError("out_of_scope", "This pass was ended with end_pass. Request a new one if needed.");
    }
  }

  private requireAgentPass(passId: string): LivePass {
    const pass = this.requireLivePass(passId);
    for (const decision of this.decisions.values()) {
      if (decision.kind === "hold" && decision.relatedPassId === passId && decision.outcome === null) {
        throw new JarToolError("held", "Wait for the pending action before using this pass.", { decision_id: decision.decisionId });
      }
    }
    if (pass.humanControlDecisionId !== null) {
      throw new JarToolError("human_has_control", "The person is using this pass's session in the Cookie Jar window. Call wait_for_human_decision with the hand-off decision_id.", {
        decision_id: pass.humanControlDecisionId,
      });
    }
    return pass;
  }

  private requireOpenedPass(passId: string): { pass: LivePass; opened: OpenedPassBrowser; page: Page } {
    const pass = this.requireAgentPass(passId);
    if (pass.opened === null) throw new JarToolError("out_of_scope", "Call open_site_with_pass first.");
    const page = pass.opened.pages[pass.opened.currentPageIndex];
    if (page === undefined) throw new JarToolError("out_of_scope", "This pass has no open tab. Use browser_tabs with action new.");
    return { pass, opened: pass.opened, page };
  }

  /** End, expire or revoke: close the tabs and save the cookies the site
   * rotated during the pass (never roll back to the imported values). */
  private async finishPass(pass: LivePass, reason: "end_pass" | "expired" | "revoked" | "server_shutdown"): Promise<void> {
    if (pass.status !== "active") return;
    pass.status = reason === "end_pass" || reason === "server_shutdown" ? "ended" : reason;
    clearTimeout(pass.expiryTimer);
    for (const pending of this.decisions.values()) {
      if (pending.relatedPassId === pass.passId) {
        await this.settleDecision(pending, { type: "denied", reason: `the pass ended (${reason})` });
      }
    }
    let rotatedCookieCount: number | null = null;
    if (pass.opened !== null) {
      const opened = pass.opened;
      pass.opened = null;
      const rotatedCookies = await opened.siteBrowser.closeAndCollectSiteCookies();
      if (opened.forkFolder !== null) {
        // Spec §9: the fork's profile folder is sealed again and the
        // plaintext copy deleted as soon as no pass uses it.
        try {
          await sealForkProfile(this.options.sessionStore, opened.session, opened.forkFolder);
        } finally {
          await removeForkWorkFolder(opened.forkFolder);
        }
      }
      await saveRotatedSiteCookies(this.options.sessionStore, opened.session, rotatedCookies, opened.siteSignedOut ? "signed_out" : "ready");
      rotatedCookieCount = rotatedCookies.length;
    }
    await this.options.audit.record({ event: "pass_ended", pass_id: pass.passId, site: pass.site, reason, rotated_cookie_count: rotatedCookieCount });
    await this.publishLivePasses();
  }

  async endPass(passId: string): Promise<Record<string, unknown>> {
    const pass = this.requireLivePass(passId);
    await this.finishPass(pass, "end_pass");
    return { status: "ended", pass_id: passId, message: "Tabs closed; cookies the site rotated were saved to the jar." };
  }

  /** Full list of live passes for the phone (sent on change and on every relay connect). */
  async publishLivePasses(): Promise<void> {
    const pairing = this.options.pairing;
    if (pairing === null || !pairing.relay.isConnected()) return; // re-sent on the next connect
    const requestedBy = await this.describeRequestingAgentOnce();
    const livePasses: LivePassSummary[] = [...this.passes.values()]
      .filter((pass) => this.isLive(pass))
      .map((pass) => ({
        pass_id: pass.passId,
        site: pass.site,
        access: pass.access,
        purpose: pass.purpose,
        requested_by: requestedBy,
        expires_at: new Date(pass.expiresAtMs).toISOString(),
      }));
    await pairing.relay.send({ type: "live_passes_update", live_passes: livePasses }).catch((error: unknown) => {
      this.options.log(`relay: live passes not sent (${String(error)}); they are re-sent on the next connect`);
    });
  }

  async shutdown(): Promise<void> {
    for (const pass of this.passes.values()) {
      await this.finishPass(pass, "server_shutdown").catch((error: unknown) => this.options.log(`saving ${pass.site} on shutdown failed: ${String(error)}`));
    }
    for (const pending of this.decisions.values()) {
      if (pending.personTask !== null) await this.settleDecision(pending, { type: "denied", reason: "the Cookie Jar server stopped" });
      clearTimeout(pending.expiryTimer);
    }
    if (this.personStatusPage !== null) await (await this.personStatusPage).close();
    if (this.runner !== null) await (await this.runner).close();
  }

  // ---- browser actions -------------------------------------------------------------

  private async withGuardRefusals<T>(pass: LivePass, action: () => Promise<T>): Promise<T> {
    try {
      return await action();
    } catch (error) {
      if (error instanceof JarRefusal) {
        const refused = pass.opened?.siteBrowser.blockedRequests.at(-1);
        await this.options.audit.record({
          event: "request_refused",
          pass_id: pass.passId,
          code: error.code,
          method: refused?.method ?? "GET",
          url: refused?.url ?? "(not recorded)",
        });
        throw new JarToolError(error.code, error.message);
      }
      throw error;
    }
  }

  /** After a page loads: a page on the recipe's login URL means the saved
   * session no longer works (spec §6 `site_signed_out`). */
  private async afterPageChange(pass: LivePass, opened: OpenedPassBrowser, page: Page): Promise<void> {
    await this.withGuardRefusals(pass, () => opened.siteBrowser.assertPageIsInScope(page));
    if (page.url() !== "about:blank") {
      await this.options.audit.record({ event: "navigated", pass_id: pass.passId, url: urlWithoutQuery(page.url()) });
    }
    if (opened.recipe !== null && page.url().startsWith("http") && isLoginPageUrl(page.url(), opened.recipe)) {
      opened.siteSignedOut = true;
      throw new JarToolError("site_signed_out", `${pass.site} sent the browser to its login page: the saved session is signed out. End this pass; the next request_site_pass opens a login window for the person (or they run: cookie-jar add ${pass.site}).`);
    }
  }

  private getRunner(): Promise<JarBrowserRunner> {
    if (this.runner === null) {
      this.runner = this.options.launchRunner().catch((error: unknown) => {
        this.runner = null;
        throw new JarToolError("runner_offline", `The jar browser could not start: ${error instanceof Error ? error.message : String(error)}`);
      });
    }
    return this.runner;
  }

  async openSiteWithPass(passId: string, url: string | undefined): Promise<{ tab_id: number; url: string; snapshot: string }> {
    const pass = this.requireAgentPass(passId);
    if (pass.opened === null) {
      const session = await loadSiteSession(this.options.sessionStore, pass.site);
      const recipe = await this.options.loadRecipe(pass.site);
      if (session.kind === "fork") {
        const forkFolder = await unsealForkProfile(this.options.sessionStore, session, this.options.openForksDirectory);
        let siteBrowser: SiteSessionBrowser;
        try {
          siteBrowser = await openForkSession({ session, profileFolder: forkFolder, recipe, access: pass.access });
        } catch (error) {
          await removeForkWorkFolder(forkFolder);
          throw new JarToolError("runner_offline", `The jar browser could not start: ${error instanceof Error ? error.message : String(error)}`);
        }
        try {
          this.requireAgentPass(passId);
          if (pass.opened !== null) throw new JarToolError("out_of_scope", "This pass was already opened.");
        } catch (error) {
          try { await siteBrowser.closeAndCollectSiteCookies(); } finally { await removeForkWorkFolder(forkFolder); }
          throw error;
        }
        pass.opened = { siteBrowser, session, recipe, pages: [], currentPageIndex: 0, siteSignedOut: false, forkFolder };
      } else {
        const runner = await this.getRunner();
        const siteBrowser = await runner.openSiteSession({ session, recipe, access: pass.access });
        try {
          this.requireAgentPass(passId);
          if (pass.opened !== null) throw new JarToolError("out_of_scope", "This pass was already opened.");
        } catch (error) {
          await siteBrowser.closeAndCollectSiteCookies();
          throw error;
        }
        pass.opened = { siteBrowser, session, recipe, pages: [], currentPageIndex: 0, siteSignedOut: false, forkFolder: null };
      }
    }
    const opened = pass.opened;
    const page = await opened.siteBrowser.newPage();
    try { this.requireAgentPass(passId); }
    catch (error) { await page.close().catch(() => undefined); throw error; }
    opened.pages.push(page);
    opened.currentPageIndex = opened.pages.length - 1;
    await this.withGuardRefusals(pass, () => opened.siteBrowser.navigate(page, url ?? `https://${pass.site}/`));
    await this.afterPageChange(pass, opened, page);
    this.requireAgentPass(passId);
    const snapshot = await opened.siteBrowser.snapshot(page);
    this.requireAgentPass(passId);
    return { tab_id: opened.currentPageIndex, url: urlWithoutQuery(page.url()), snapshot };
  }

  async navigate(passId: string, url: string): Promise<{ url: string; snapshot: string }> {
    const { pass, opened, page } = this.requireOpenedPass(passId);
    await this.withGuardRefusals(pass, () => opened.siteBrowser.navigate(page, url));
    await this.afterPageChange(pass, opened, page);
    return { url: urlWithoutQuery(page.url()), snapshot: await opened.siteBrowser.snapshot(page) };
  }

  async snapshot(passId: string): Promise<{ url: string; snapshot: string }> {
    const { opened, page } = this.requireOpenedPass(passId);
    return { url: urlWithoutQuery(page.url()), snapshot: await opened.siteBrowser.snapshot(page) };
  }

  /** Accessible role + name of a snapshot ref, from the element's own AI
   * snapshot (first line looks like `- button "Delete this gist" [ref=e12]`). */
  private async describeTarget(locator: Locator): Promise<{ role: string; name: string; fullText: string }> {
    // mode "ai" does not wait: it throws at once when the ref matches nothing.
    const elementSnapshot = await locator.ariaSnapshot({ mode: "ai" });
    const firstLine = /^- ([a-z]+)(?: "((?:[^"\\]|\\.)*)")?/.exec(elementSnapshot.trimStart());
    const role = firstLine?.[1] ?? "element";
    let name = firstLine?.[2] === undefined ? "" : (JSON.parse(`"${firstLine[2]}"`) as string);
    if (name === "") name = (await locator.innerText()).replace(/\s+/g, " ").trim();
    return { role, name, fullText: `${name}\n${elementSnapshot.replace(/\[ref=[a-z0-9]+\]/g, "")}` };
  }

  /** Hold an act-pass action for Face ID (spec §3d): return `held` at once. */
  private async holdForApproval(
    pass: LivePass,
    page: Page,
    action: { label: string; role: string; outline: Locator | null },
    performHeldAction: () => Promise<string>,
  ): Promise<never> {
    const pairing = this.requirePairing();
    const requestedBy = await this.describeRequestingAgentOnce();
    let screenshotPng: Buffer;
    if (action.outline === null) {
      screenshotPng = await page.screenshot({ type: "png" });
    } else {
      // Outline the held element for the phone, then restore its style.
      const previousOutline = await action.outline.evaluate((element: HTMLElement) => {
        const previous = element.style.outline;
        element.style.outline = "4px solid #e5484d";
        return previous;
      });
      screenshotPng = await page.screenshot({ type: "png" });
      await action.outline.evaluate((element: HTMLElement, previous: string) => {
        element.style.outline = previous;
      }, previousOutline);
    }
    const screenshotBase64 = screenshotPng.toString("base64");
    const screenshotFits = screenshotBase64.length <= LARGEST_HOLD_SCREENSHOT_BASE64_CHARACTERS;
    const decisionId = randomId();
    const expiresAt = new Date(Date.now() + DECISION_LIFETIME_MS).toISOString();
    const actionLabel = shortenForDisplay(action.label);
    const terms: HoldTerms = {
      kind: "hold",
      decision_id: decisionId,
      pass_id: pass.passId,
      site: pass.site,
      action_label: actionLabel,
      action_role: action.role,
      page_url: urlWithoutQuery(page.url()),
      screenshot_sha256_hex: screenshotFits ? createHash("sha256").update(screenshotPng).digest("hex") : null,
      requested_by: requestedBy,
      nonce: randomId(),
      expires_at: expiresAt,
    };
    const decision: DecisionRequest = {
      decision_id: decisionId,
      expires_at: expiresAt,
      notification: {
        title: shortenForDisplay(`Hold on ${pass.site}: “${actionLabel}”`),
        body: shortenForDisplay(`${requestedBy.client_name} wants to ${action.role === "keyboard" ? "press" : "click"} “${actionLabel}”. Approve or deny.`),
      },
      terms_variants: [await buildTermsVariant(pairing.relyingParty, "approve", `Approve “${actionLabel}”`, terms)],
      hold_screenshot_png_base64: screenshotFits ? screenshotBase64 : null,
    };
    const pending = await this.publishDecision(decision, "hold", pass.passId, performHeldAction);
    await this.options.audit.record({
      event: "hold_requested",
      pass_id: pass.passId,
      decision_id: decisionId,
      action_label: actionLabel,
      action_role: action.role,
      page_url: terms.page_url,
    });
    throw new JarToolError(
      "held",
      `“${actionLabel}” needs the person's approval on the phone. Nothing was done yet. Call wait_for_human_decision with this decision_id: approve clicks it and returns the next snapshot; deny or no answer returns held_denied.` +
        (screenshotFits ? "" : ` (The screenshot was not sent: ${screenshotBase64.length} base64 characters is over the ${LARGEST_HOLD_SCREENSHOT_BASE64_CHARACTERS} limit.)`),
      { decision_id: decisionId, approval_link: pending.approvalLink, expires_at: expiresAt },
    );
  }

  async click(passId: string, target: string): Promise<{ url: string; snapshot: string }> {
    const { pass, opened, page } = this.requireOpenedPass(passId);
    const locator = page.getByRef(target);
    const doClick = async () => {
      await this.withGuardRefusals(pass, () => locator.click());
      await this.afterPageChange(pass, opened, page);
      return opened.siteBrowser.snapshot(page);
    };
    if (pass.access === "act") {
      const description = await this.describeTarget(locator);
      if (matchesHoldWord(description.fullText, opened.recipe?.hold_words ?? []) !== null) {
        await this.holdForApproval(pass, page, { label: description.name, role: description.role, outline: locator }, doClick);
      }
    }
    // Act first: the URL must be read after the action (it may navigate).
    const snapshot = await doClick();
    return { url: urlWithoutQuery(page.url()), snapshot };
  }

  async typeText(passId: string, target: string, text: string): Promise<void> {
    const { pass, opened, page } = this.requireOpenedPass(passId);
    await this.withGuardRefusals(pass, () => opened.siteBrowser.typeText(page, target, text));
  }

  async fillForm(
    passId: string,
    fields: ReadonlyArray<{ target: string; type: "textbox" | "checkbox" | "radio" | "combobox"; value: string }>,
  ): Promise<void> {
    const { pass, opened, page } = this.requireOpenedPass(passId);
    for (const field of fields) {
      const locator = page.getByRef(field.target);
      await this.withGuardRefusals(pass, async () => {
        if (field.type === "textbox") await opened.siteBrowser.typeText(page, field.target, field.value);
        else if (field.type === "combobox") await locator.selectOption(field.value);
        else await locator.setChecked(field.value === "true");
      });
    }
  }

  async selectOption(passId: string, target: string, values: string[]): Promise<void> {
    const { pass, page } = this.requireOpenedPass(passId);
    await this.withGuardRefusals(pass, () => page.getByRef(target).selectOption(values));
  }

  async pressKey(passId: string, key: string): Promise<{ url: string; snapshot: string }> {
    const { pass, opened, page } = this.requireOpenedPass(passId);
    const doPress = async () => {
      await this.withGuardRefusals(pass, () => page.keyboard.press(key));
      await this.afterPageChange(pass, opened, page);
      return opened.siteBrowser.snapshot(page);
    };
    // Enter (alone or with modifiers) can submit a form or post a comment
    // without any button click, so on an act pass it is held like one.
    if (pass.access === "act" && /(^|\+)enter$/i.test(key)) {
      await this.holdForApproval(pass, page, { label: `Press ${key}`, role: "keyboard", outline: null }, doPress);
    }
    // Act first: the URL must be read after the action (it may navigate).
    const snapshot = await doPress();
    return { url: urlWithoutQuery(page.url()), snapshot };
  }

  async waitFor(passId: string, condition: { text?: string | undefined; textGone?: string | undefined; timeSeconds?: number | undefined }): Promise<void> {
    const { page } = this.requireOpenedPass(passId);
    if (condition.timeSeconds !== undefined) await page.waitForTimeout(condition.timeSeconds * 1000);
    // Playwright's default 30 s action timeout applies to the text waits.
    if (condition.text !== undefined) await page.getByText(condition.text).first().waitFor({ state: "visible" });
    if (condition.textGone !== undefined) await page.getByText(condition.textGone).first().waitFor({ state: "hidden" });
  }

  async takeScreenshot(passId: string): Promise<string> {
    const { page } = this.requireOpenedPass(passId);
    return (await page.screenshot({ type: "png" })).toString("base64");
  }

  async tabs(passId: string, action: "list" | "new" | "select" | "close", index: number | undefined): Promise<Record<string, unknown>> {
    const { pass, opened } = this.requireOpenedPass(passId);
    const requireIndex = (): number => {
      if (index === undefined || opened.pages[index] === undefined) throw new JarToolError("out_of_scope", `No tab with index ${String(index)}.`);
      return index;
    };
    if (action === "new") return this.openSiteWithPass(passId, undefined);
    if (action === "select") opened.currentPageIndex = requireIndex();
    if (action === "close") {
      const closingIndex = requireIndex();
      const [closingPage] = opened.pages.splice(closingIndex, 1);
      await closingPage?.close();
      opened.currentPageIndex = Math.max(0, Math.min(opened.currentPageIndex, opened.pages.length - 1));
    }
    return {
      site: pass.site,
      tabs: await Promise.all(
        opened.pages.map(async (page, tabIndex) => ({
          tab_id: tabIndex,
          current: tabIndex === opened.currentPageIndex,
          url: page.url().startsWith("http") ? urlWithoutQuery(page.url()) : page.url(),
          title: await page.title(),
        })),
      ),
    };
  }

  networkRequests(passId: string): NetworkRequestRecord[] {
    const { opened } = this.requireOpenedPass(passId);
    return opened.siteBrowser.listNetworkRequests();
  }

  async fetchWithPass(
    passId: string,
    request: { url: string; method: string; body: string | null; headers: Record<string, string> },
  ): Promise<{ status: number; headers: Record<string, string>; body: string }> {
    const { pass, opened } = this.requireOpenedPass(passId);
    const response = await this.withGuardRefusals(pass, () => opened.siteBrowser.fetchWithSession(request));
    await this.options.audit.record({ event: "fetched", pass_id: passId, method: request.method.toUpperCase(), url: urlWithoutQuery(request.url), status: response.status });
    // Save the cookies the response rotated now, not only at the end of the pass.
    const rotatedCookies = await opened.siteBrowser.collectSiteCookies();
    opened.session = await saveRotatedSiteCookies(this.options.sessionStore, opened.session, rotatedCookies, opened.siteSignedOut ? "signed_out" : "ready");
    return { status: response.status, headers: response.headers, body: response.bodyText };
  }
}
