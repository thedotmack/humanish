// Plan Phase 6: no session → the person logs in in a Cookie Jar window →
// saved as an encrypted fork → phone approval → the agent uses the fork; and
// hand_browser_to_human. Runs in-process (PassManager + the MCP tools over
// the SDK's in-memory transport) so the test can play the person in the
// window. The window is headless here (CI has no screen); the jar opens a
// headed one. The phone is a software passkey checked by the production
// verifier; a local Node http server is the site ("localhost").

import { randomBytes } from "node:crypto";
import { promises as fs } from "node:fs";
import * as http from "node:http";
import type { AddressInfo } from "node:net";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { ElicitRequestSchema, type CallToolResult, type ElicitRequest } from "@modelcontextprotocol/sdk/types.js";
import type { DecisionRequest, MacToRelayMessage } from "cookie-jar-relay/protocol";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { phoneRelyingPartyFromConfig } from "../approvals.js";
import { AuditLog } from "../audit.js";
import type { JarConfig } from "../jar-config.js";
import { createCookieJarMcpServer } from "../mcp-tools.js";
import { JarToolError, ONE_TASK_PASS_LIFETIME_MS, PassManager, type RelaySender } from "../passes.js";
import type { SiteRecipe } from "../recipes.js";
import { JarBrowserRunner, PersonWindow } from "../runner.js";
import { importJarKey } from "../session-crypto.js";
import { listSiteSessions, saveSiteSession, type SiteSessionStoreLocation } from "../site-sessions.js";
import { SoftwareAuthenticator } from "./helpers/software-authenticator.js";

const SCRATCH_TEST_ROOT = fileURLToPath(new URL("../../../../.scratch/cookie-jar-tests/", import.meta.url));
const SIGNED_IN_SESSION_VALUE = `signed-in-${randomBytes(12).toString("hex")}`;
const VERIFIED_VALUE = `verified-${randomBytes(12).toString("hex")}`;
const RELAY_ORIGIN = "https://relay.test";
// Each flow launches up to three headless Chromes and loads a handful of
// pages: 3-8 s on an idle Mac, but closing a Chrome profile measured 0.4-3 s
// idle and about 10 s under heavy load (load average 46 seen while writing
// these tests). Waits are 30 s and a flow 120 s, so only a hang fails.
const FLOW_TEST_TIMEOUT_MS = 120_000;
const WAIT_SECONDS = 30;
// Polling for an async step (a relay message, a deleted folder): 20 ms is far
// below any step here.
const POLL_INTERVAL_MS = 20;
const WAIT_TIMEOUT_MS = WAIT_SECONDS * 1000;

// ---- fixture site: a login form, a page that needs the session, a verify step ----

let fixtureServer: http.Server;
let fixturePort: number;
let fixtureRequests: Array<{ path: string; signedIn: boolean; verified: boolean }> = [];

function siteUrl(pathName: string): string {
  return `http://localhost:${fixturePort}${pathName}`;
}

function handleFixtureRequest(request: http.IncomingMessage, response: http.ServerResponse): void {
  const requestPath = new URL(request.url ?? "/", "http://fixture").pathname;
  const cookieHeader = request.headers.cookie ?? "";
  const signedIn = cookieHeader.includes(`session=${SIGNED_IN_SESSION_VALUE}`);
  const verified = cookieHeader.includes(`verified=${VERIFIED_VALUE}`);
  fixtureRequests.push({ path: requestPath, signedIn, verified });
  const sendHtml = (html: string, headers: http.OutgoingHttpHeaders = {}) => {
    response.writeHead(200, { "content-type": "text/html", ...headers }).end(html);
  };
  if (requestPath === "/login" && request.method === "GET") {
    sendHtml(`<!doctype html><title>Sign in</title><form method="post" action="/login">
      <label>Username <input name="username"></label><label>Password <input name="password" type="password"></label>
      <button type="submit">Sign in</button></form>`);
    return;
  }
  if (requestPath === "/login" && request.method === "POST") {
    response.writeHead(303, { location: "/", "set-cookie": `session=${SIGNED_IN_SESSION_VALUE}; Path=/; HttpOnly` }).end();
    return;
  }
  if (!signedIn && requestPath !== "/") {
    response.writeHead(302, { location: "/login" }).end();
    return;
  }
  if (requestPath === "/") {
    sendHtml(`<!doctype html><title>Home</title><h1>${signedIn ? "Signed in" : "Signed out"}</h1>`);
    return;
  }
  if (requestPath === "/account") {
    sendHtml(`<!doctype html><title>Account</title><h1>Your account</h1><p>${verified ? "check passed" : "check missing"}</p>`);
    return;
  }
  if (requestPath === "/verify") {
    // The step only a person can do (a captcha, say): it sets a cookie.
    sendHtml(`<!doctype html><title>Verified</title><h1>Thanks</h1>`, { "set-cookie": `verified=${VERIFIED_VALUE}; Path=/; HttpOnly` });
    return;
  }
  response.writeHead(404).end();
}

function fixtureRecipe(): SiteRecipe {
  return { check_url: siteUrl("/account"), login_url: siteUrl("/login"), always_blocked: [], hold_words: [], extra_hosts: [] };
}

// ---- the jar under test -----------------------------------------------------------------

interface JarUnderTest {
  passes: PassManager;
  client: Client;
  phone: SoftwareAuthenticator;
  relayMessages: MacToRelayMessage[];
  personWindows: PersonWindow[];
  elicitations: ElicitRequest["params"][];
  homeDirectory: string;
  sessionsDirectory: string;
  openForksDirectory: string;
  storeLocation: SiteSessionStoreLocation;
  toolResultTexts: string[];
}

let jar: JarUnderTest;

async function startJar(): Promise<JarUnderTest> {
  await fs.mkdir(SCRATCH_TEST_ROOT, { recursive: true });
  const homeDirectory = await fs.mkdtemp(path.join(SCRATCH_TEST_ROOT, "login-"));
  const phone = new SoftwareAuthenticator();
  const config: JarConfig = {
    relay_url: RELAY_ORIGIN,
    jar_id: "jar-test",
    rp_id: new URL(RELAY_ORIGIN).hostname,
    expected_origin: RELAY_ORIGIN,
    phone_credential: { id: phone.credentialId, public_key_base64url: phone.publicKeyBase64Url, counter: 0, transports: ["internal"] },
    paired_at: new Date().toISOString(),
  };
  const relayMessages: MacToRelayMessage[] = [];
  const relay: RelaySender = {
    send: async (message) => void relayMessages.push(message),
    isConnected: () => true,
  };
  const storeLocation: SiteSessionStoreLocation = {
    jarKey: await importJarKey(new Uint8Array(randomBytes(32))),
    sessionsDirectory: path.join(homeDirectory, "sessions"),
  };
  const personWindows: PersonWindow[] = [];
  const openForksDirectory = path.join(homeDirectory, "open-forks");
  const passes = new PassManager({
    pairing: { config, relyingParty: phoneRelyingPartyFromConfig(config), relay },
    sessionStore: storeLocation,
    openForksDirectory,
    audit: new AuditLog(path.join(homeDirectory, "audit")),
    launchRunner: () => JarBrowserRunner.launch(),
    openPersonWindow: async (options) => {
      const personWindow = await PersonWindow.open({ ...options, headless: true });
      personWindows.push(personWindow);
      return personWindow;
    },
    loadRecipe: async (site) => (site === "localhost" ? fixtureRecipe() : null),
    describeRequestingAgent: async () => ({ client_name: "login-test", command: "node", working_directory: "~/project" }),
    oneTaskLifetimeMs: ONE_TASK_PASS_LIFETIME_MS,
    log: () => undefined,
  });

  // The MCP tools over the SDK's in-memory transport, with a client that
  // supports URL elicitation (as Claude Code does) and records what it is asked.
  const elicitations: ElicitRequest["params"][] = [];
  const client = new Client({ name: "login-test", version: "0.0.0" }, { capabilities: { elicitation: { url: {} } } });
  client.setRequestHandler(ElicitRequestSchema, (request) => {
    elicitations.push(request.params);
    return { action: "accept" };
  });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await createCookieJarMcpServer(passes).connect(serverTransport);
  await client.connect(clientTransport);

  return {
    passes,
    client,
    phone,
    relayMessages,
    personWindows,
    elicitations,
    homeDirectory,
    sessionsDirectory: storeLocation.sessionsDirectory,
    openForksDirectory,
    storeLocation,
    toolResultTexts: [],
  };
}

async function callTool(name: string, args: Record<string, unknown>): Promise<Record<string, unknown>> {
  const result = (await jar.client.callTool({ name, arguments: args })) as CallToolResult;
  jar.toolResultTexts.push(JSON.stringify(result));
  const first = result.content[0];
  return JSON.parse(first?.type === "text" ? first.text : "{}") as Record<string, unknown>;
}

async function waitUntil<T>(probe: () => Promise<T | undefined> | T | undefined, what: string): Promise<T> {
  const deadline = Date.now() + WAIT_TIMEOUT_MS;
  for (;;) {
    const value = await probe();
    if (value !== undefined) return value;
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}`);
    await new Promise((resolve) => setTimeout(resolve, POLL_INTERVAL_MS));
  }
}

async function folderNames(directory: string): Promise<string[]> {
  try {
    return await fs.readdir(directory);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return [];
    throw error;
  }
}

async function approveAsPhone(decisionId: string): Promise<void> {
  const message = await waitUntil(
    () => jar.relayMessages.find((candidate): candidate is Extract<MacToRelayMessage, { type: "decision_create" }> => candidate.type === "decision_create" && candidate.decision.decision_id === decisionId),
    "the pass request to reach the relay",
  );
  const variant: DecisionRequest["terms_variants"][number] = message.decision.terms_variants[0]!;
  await jar.passes.handleRelayMessage({
    type: "decision_response",
    decision_id: decisionId,
    response: {
      type: "approve",
      variant_id: variant.variant_id,
      authentication_response: jar.phone.signAssertion({
        challengeBase64Url: variant.authentication_options.challenge,
        origin: RELAY_ORIGIN,
        rpID: new URL(RELAY_ORIGIN).hostname,
      }),
    },
  });
}

/** Every file the jar wrote, as raw bytes: the session value must be in none. */
async function jarFilesContain(secret: string): Promise<boolean> {
  const entries = await fs.readdir(jar.homeDirectory, { recursive: true, withFileTypes: true });
  for (const entry of entries) {
    if (!entry.isFile()) continue;
    const bytes = await fs.readFile(path.join(entry.parentPath, entry.name));
    if (bytes.includes(secret)) return true;
  }
  return false;
}

beforeAll(async () => {
  fixtureServer = http.createServer(handleFixtureRequest);
  await new Promise<void>((resolve) => fixtureServer.listen(0, resolve));
  fixturePort = (fixtureServer.address() as AddressInfo).port;
});

afterAll(async () => {
  await new Promise<void>((resolve) => fixtureServer.close(() => resolve()));
});

beforeEach(async () => {
  fixtureRequests = [];
  jar = await startJar();
});

afterEach(async () => {
  await jar.client.close();
  await jar.passes.shutdown();
  await fs.rm(jar.homeDirectory, { recursive: true, force: true });
});

describe("no session: log in on the Mac, saved as a fork", () => {
  it(
    "needs_login → the person signs in → encrypted fork, plaintext deleted → phone approves → the agent uses the fork → end_pass",
    async () => {
      const needsLogin = await callTool("request_site_pass", { site: "localhost", purpose: "read my account", access: "read", duration: "one_task" });
      expect(needsLogin).toMatchObject({ error: "needs_login", person_told_by_elicitation: true });
      const decisionId = needsLogin.decision_id as string;
      const statusPage = needsLogin.status_page as string;
      expect(statusPage).toMatch(new RegExp(`^http://127\\.0\\.0\\.1:\\d+/person/${decisionId}$`));
      // The client was asked to show the person the status page (URL elicitation).
      await waitUntil(() => (jar.elicitations.length > 0 ? true : undefined), "the elicitation");
      expect(jar.elicitations[0]).toMatchObject({ mode: "url", elicitationId: decisionId, url: statusPage });

      // The window is open on the login page; the profile folder exists while it is.
      expect(jar.personWindows).toHaveLength(1);
      const loginPage = jar.personWindows[0]!.context.pages()[0]!;
      expect(loginPage.url()).toBe(siteUrl("/login"));
      expect(await folderNames(jar.openForksDirectory)).toHaveLength(1);
      expect(await (await fetch(statusPage)).text()).toContain("Log in to localhost");

      // Asking again while the person is logging in reuses the same window.
      expect(await callTool("request_site_pass", { site: "localhost", purpose: "read my account", access: "read", duration: "one_task" })).toMatchObject({
        error: "needs_login",
        decision_id: decisionId,
      });
      expect(jar.personWindows).toHaveLength(1);
      expect(await callTool("wait_for_human_decision", { decision_id: decisionId, wait_seconds: 1 })).toMatchObject({ status: "waiting" });

      // The person signs in. The jar notices (recipe check), closes the window and saves a fork.
      await loginPage.fill("input[name=username]", "fixture-user");
      await loginPage.fill("input[name=password]", "fixture-password");
      await loginPage.click("button[type=submit]");
      await approveAsPhone(decisionId); // waits for the pass request the jar sends after saving
      expect(jar.personWindows[0]!.isOpen).toBe(false);
      expect(await listSiteSessions(jar.sessionsDirectory)).toMatchObject([{ site: "localhost", kind: "fork", status: "ready" }]);
      const sessionFiles = await folderNames(jar.sessionsDirectory);
      expect(sessionFiles.some((fileName) => fileName.endsWith(".profile.bin"))).toBe(true);
      expect(await folderNames(jar.openForksDirectory)).toEqual([]);
      expect(await jarFilesContain(SIGNED_IN_SESSION_VALUE), "session value in a plaintext jar file").toBe(false);

      // One Face ID and the agent continues with the fork.
      const grant = await callTool("wait_for_human_decision", { decision_id: decisionId, wait_seconds: WAIT_SECONDS });
      expect(grant).toMatchObject({ status: "granted", site: "localhost", access: "read" });
      const passId = grant.pass_id as string;
      const opened = (await jar.client.callTool({ name: "open_site_with_pass", arguments: { pass_id: passId, url: siteUrl("/account") } })) as CallToolResult;
      jar.toolResultTexts.push(JSON.stringify(opened));
      expect(JSON.stringify(opened.content)).toContain("Your account");
      expect(fixtureRequests.filter((entry) => entry.path === "/account").at(-1)?.signedIn).toBe(true);
      // The profile is unpacked only while the pass uses it.
      expect(await folderNames(jar.openForksDirectory)).toHaveLength(1);

      expect(await callTool("end_pass", { pass_id: passId })).toMatchObject({ status: "ended" });
      expect(await folderNames(jar.openForksDirectory)).toEqual([]);
      expect((await folderNames(jar.sessionsDirectory)).some((fileName) => fileName.endsWith(".profile.bin"))).toBe(true);
      expect(await jarFilesContain(SIGNED_IN_SESSION_VALUE), "session value in a plaintext jar file").toBe(false);
      expect(jar.toolResultTexts.join("\n").includes(SIGNED_IN_SESSION_VALUE), "session value in a tool result").toBe(false);
    },
    FLOW_TEST_TIMEOUT_MS,
  );

  it(
    "Cancel on the status page ends the login: window closed, nothing saved, the agent gets denied",
    async () => {
      const needsLogin = await callTool("request_site_pass", { site: "localhost", purpose: "read my account", access: "read", duration: "one_task" });
      const statusPage = needsLogin.status_page as string;
      const cancelled = await fetch(`${statusPage}/cancel`, { method: "POST", redirect: "manual" });
      expect(cancelled.status).toBe(303);
      expect(await callTool("wait_for_human_decision", { decision_id: needsLogin.decision_id, wait_seconds: WAIT_SECONDS })).toMatchObject({
        error: "denied",
        message: expect.stringContaining("cancelled the login"),
      });
      expect(jar.personWindows[0]!.isOpen).toBe(false);
      expect(await folderNames(jar.openForksDirectory)).toEqual([]);
      expect(await listSiteSessions(jar.sessionsDirectory)).toEqual([]);
      // A status page path without a live decision is not found.
      expect((await fetch(statusPage.replace(/[^/]+$/, "unknown-decision"))).status).toBe(404);
    },
    FLOW_TEST_TIMEOUT_MS,
  );
});

describe("hand_browser_to_human", () => {
  it(
    "lends the session to the person's window; tools say human_has_control; the window's cookies come back; Cancel dismisses",
    async () => {
      await saveSiteSession(
        jar.storeLocation,
        {
          id: "fixture-clone",
          site: "localhost",
          kind: "clone",
          cookies: [{ name: "session", value: SIGNED_IN_SESSION_VALUE, domain: "localhost", path: "/", expires: -1, httpOnly: true, secure: false, sameSite: "Lax" }],
          userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36",
          locale: "en-US",
          timezoneId: "America/Los_Angeles",
          created_at: new Date().toISOString(),
        },
        "ready",
      );
      const request = await callTool("request_site_pass", { site: "localhost", purpose: "check my account", access: "read", duration: "one_task" });
      expect(request.status).toBe("waiting_for_approval");
      await approveAsPhone(request.decision_id as string);
      const passId = (await callTool("wait_for_human_decision", { decision_id: request.decision_id, wait_seconds: WAIT_SECONDS })).pass_id as string;
      await callTool("open_site_with_pass", { pass_id: passId, url: siteUrl("/account") });

      const handed = await callTool("hand_browser_to_human", { pass_id: passId, reason: "solve the captcha" });
      expect(handed).toMatchObject({ status: "human_has_control", person_told_by_elicitation: true });
      expect(await callTool("browser_snapshot", { pass_id: passId })).toMatchObject({ error: "human_has_control", decision_id: handed.decision_id });
      expect(await callTool("open_site_with_pass", { pass_id: passId })).toMatchObject({ error: "human_has_control", decision_id: handed.decision_id });

      // The person's window has the pass's session and page; they do the step and close it.
      const personPage = jar.personWindows[0]!.context.pages()[0]!;
      expect(personPage.url()).toBe(siteUrl("/account"));
      await personPage.goto(siteUrl("/verify"));
      await personPage.close();
      const handedBack = (await jar.client.callTool({ name: "wait_for_human_decision", arguments: { decision_id: handed.decision_id, wait_seconds: WAIT_SECONDS } })) as CallToolResult;
      jar.toolResultTexts.push(JSON.stringify(handedBack));
      expect(JSON.parse((handedBack.content[0] as { text: string }).text)).toMatchObject({ status: "handed_back" });
      // The agent's tab was reloaded with the cookie the person's window got.
      expect(JSON.stringify(handedBack.content)).toContain("check passed");
      expect(fixtureRequests.filter((entry) => entry.path === "/account").at(-1)).toMatchObject({ signedIn: true, verified: true });
      expect(await folderNames(jar.openForksDirectory)).toEqual([]);

      // A second hand-off, declined with Cancel: dismissed, and the tools work again.
      const second = await callTool("hand_browser_to_human", { pass_id: passId, reason: "approve the 2FA prompt" });
      await fetch(`${second.status_page as string}/cancel`, { method: "POST", redirect: "manual" });
      expect(await callTool("wait_for_human_decision", { decision_id: second.decision_id, wait_seconds: WAIT_SECONDS })).toMatchObject({ status: "dismissed" });
      expect(await callTool("browser_snapshot", { pass_id: passId })).toMatchObject({ status: "ok" });
      expect(await folderNames(jar.openForksDirectory)).toEqual([]);

      await callTool("end_pass", { pass_id: passId });
      const everything = jar.toolResultTexts.join("\n");
      expect(everything.includes(SIGNED_IN_SESSION_VALUE), "session value in a tool result").toBe(false);
      expect(everything.includes(VERIFIED_VALUE), "verify cookie value in a tool result").toBe(false);
    },
    FLOW_TEST_TIMEOUT_MS,
  );

  it("is out_of_scope for an unknown pass", async () => {
    await expect(jar.passes.handBrowserToHuman("no-such-pass", "anything")).rejects.toBeInstanceOf(JarToolError);
  });
});
