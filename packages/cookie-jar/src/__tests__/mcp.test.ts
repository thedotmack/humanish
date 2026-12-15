// End-to-end: the real Cookie Jar MCP server (dist/mcp.js, built from this
// source) run over stdio by the MCP SDK client, a local fixture site
// ("localhost" on a random port), a fake relay speaking the real wire
// protocol, and a software passkey playing the phone. Signatures are checked
// by the production @simplewebauthn/server code inside the server process.
//
// Every test also checks that no fixture cookie value appears in any tool
// result, the server's stderr, the audit log or what was sent to the relay.

import { execFile } from "node:child_process";
import { randomBytes } from "node:crypto";
import { promises as fs } from "node:fs";
import * as http from "node:http";
import type { AddressInfo } from "node:net";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { getDefaultEnvironment, StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { bytesToBase64Url, computeTermsChallengeBytes } from "cookie-jar-relay/canonical-terms";
import type { DecisionRequest, MacToRelayMessage, RevokeTerms, SitePassTerms } from "cookie-jar-relay/protocol";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { writeJarConfig } from "../jar-config.js";
import { importJarKey } from "../session-crypto.js";
import { loadSiteSession, saveSiteSession, type SiteSessionStoreLocation } from "../site-sessions.js";
import { FakeRelay } from "./helpers/fake-relay.js";
import { SoftwareAuthenticator } from "./helpers/software-authenticator.js";

const execFileAsync = promisify(execFile);

const PACKAGE_DIRECTORY = fileURLToPath(new URL("../../", import.meta.url));
const MCP_SERVER_ENTRY = path.join(PACKAGE_DIRECTORY, "dist", "mcp.js");
const SCRATCH_TEST_ROOT = fileURLToPath(new URL("../../../../.scratch/cookie-jar-tests/", import.meta.url));

// Fixture cookie values: they must never show up anywhere the agent or a log can see.
const IMPORTED_SESSION_VALUE = `imported-${randomBytes(12).toString("hex")}`;
const ROTATED_SESSION_VALUE = `rotated-${randomBytes(12).toString("hex")}`;
const MAC_DEVICE_SECRET = "mac-device-secret-for-tests";
const MCP_CLIENT_NAME = "cookie-jar-test-client";

// Building dist/ with tsc takes ~3 s here; 120 s is a generous ceiling for a
// cold machine so a slow build fails with tsc's own error, not a hook timeout.
const BUILD_TIMEOUT_MS = 120_000;
// The flows below launch Chrome, load pages and wait on a pass expiry; 60 s
// is about 3x the slowest observed run, so a hang still fails clearly.
const FLOW_TEST_TIMEOUT_MS = 60_000;
// Polling the audit log: 20 ms is far below any step in these flows; 10 s
// bounds a broken test (same values as the fake relay's waits).
const POLL_INTERVAL_MS = 20;
const WAIT_FOR_AUDIT_TIMEOUT_MS = 10_000;
// A one_task pass in the expiry test lasts 5 s: long enough to launch Chrome
// and open the site first (about 1 s here), short enough to keep the test quick.
const SHORT_ONE_TASK_LIFETIME_SECONDS = 5;

// ---- fixture site -------------------------------------------------------------------

interface FixtureRequest {
  method: string;
  path: string;
  carriedSessionCookie: boolean;
}

let fixtureServer: http.Server;
let fixturePort: number;
let fixtureRequests: FixtureRequest[] = [];

function siteUrl(pathName: string): string {
  return `http://localhost:${fixturePort}${pathName}`;
}

function handleFixtureRequest(request: http.IncomingMessage, response: http.ServerResponse): void {
  const requestPath = new URL(request.url ?? "/", "http://fixture").pathname;
  const cookieHeader = request.headers.cookie ?? "";
  fixtureRequests.push({
    method: request.method ?? "",
    path: requestPath,
    carriedSessionCookie:
      cookieHeader.includes(`session=${IMPORTED_SESSION_VALUE}`) || cookieHeader.includes(`session=${ROTATED_SESSION_VALUE}`),
  });
  const sendHtml = (html: string, headers: http.OutgoingHttpHeaders = {}) => {
    response.writeHead(200, { "content-type": "text/html", ...headers });
    response.end(html);
  };
  if (requestPath === "/" && request.method === "GET") {
    // The site rotates the session cookie on the first page load.
    sendHtml(
      `<!doctype html><title>Your gists</title><h1>Your gists</h1>
       <a href="/gists/1">Gist one</a>
       <form method="post" action="/gists/1/delete"><button type="submit">Delete this gist</button></form>`,
      { "set-cookie": `session=${ROTATED_SESSION_VALUE}; Path=/; HttpOnly` },
    );
    return;
  }
  if (requestPath === "/gists/1") {
    sendHtml(`<!doctype html><title>Gist one</title><h1>Gist one</h1><p>hello from gist one</p>`);
    return;
  }
  if (requestPath === "/gists/1/delete" && request.method === "POST") {
    sendHtml(`<!doctype html><title>Deleted</title><h1>Gist deleted</h1>`);
    return;
  }
  if (requestPath === "/api/me") {
    response.writeHead(200, {
      "content-type": "application/json",
      "set-cookie": `session=${ROTATED_SESSION_VALUE}; Path=/; HttpOnly`,
    });
    response.end(JSON.stringify({ login: "fixture-user" }));
    return;
  }
  response.writeHead(404, { "content-type": "text/html" }).end("<title>not found</title>");
}

// ---- one MCP server process per test ------------------------------------------------------

interface RunningJarServer {
  client: Client;
  transport: StdioClientTransport;
  relay: FakeRelay;
  phone: SoftwareAuthenticator;
  homeDirectory: string;
  storeLocation: SiteSessionStoreLocation;
  /** Every tool result, serialized as received. */
  toolResultTexts: string[];
  stderrChunks: string[];
  stopped: boolean;
}

const runningServers: RunningJarServer[] = [];

async function startJarServer(extraEnvironment: Record<string, string> = {}): Promise<RunningJarServer> {
  const homeDirectory = await fs.mkdtemp(path.join(SCRATCH_TEST_ROOT, "mcp-"));
  const jarKeyBytes = randomBytes(32);
  const storeLocation: SiteSessionStoreLocation = {
    jarKey: await importJarKey(new Uint8Array(jarKeyBytes)),
    sessionsDirectory: path.join(homeDirectory, "sessions"),
  };
  await saveSiteSession(
    storeLocation,
    {
      id: "fixture-session",
      site: "localhost",
      kind: "clone",
      cookies: [{ name: "session", value: IMPORTED_SESSION_VALUE, domain: "localhost", path: "/", expires: -1, httpOnly: false, secure: false, sameSite: "Lax" }],
      userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36",
      locale: "en-US",
      timezoneId: "America/Los_Angeles",
      created_at: new Date().toISOString(),
    },
    "ready",
  );

  const relay = await FakeRelay.start({ jarId: `jar-${randomBytes(6).toString("hex")}`, macDeviceSecret: MAC_DEVICE_SECRET });
  const phone = new SoftwareAuthenticator();
  await writeJarConfig(path.join(homeDirectory, "jar-config.json"), {
    relay_url: relay.url,
    jar_id: relay.jarId,
    rp_id: new URL(relay.url).hostname,
    expected_origin: relay.url,
    phone_credential: { id: phone.credentialId, public_key_base64url: phone.publicKeyBase64Url, counter: 0, transports: ["internal"] },
    paired_at: new Date().toISOString(),
  });

  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [MCP_SERVER_ENTRY],
    env: {
      ...getDefaultEnvironment(),
      COOKIE_JAR_HOME: homeDirectory,
      COOKIE_JAR_TEST_ONLY_SECRETS: JSON.stringify({ jar_key_base64: jarKeyBytes.toString("base64"), relay_device_secret: MAC_DEVICE_SECRET }),
      ...extraEnvironment,
    },
    stderr: "pipe",
  });
  const server: RunningJarServer = {
    client: new Client({ name: MCP_CLIENT_NAME, version: "0.0.0" }),
    transport,
    relay,
    phone,
    homeDirectory,
    storeLocation,
    toolResultTexts: [],
    stderrChunks: [],
    stopped: false,
  };
  transport.stderr?.on("data", (chunk: Buffer) => server.stderrChunks.push(chunk.toString()));
  runningServers.push(server);
  await server.client.connect(transport);
  await relay.waitForMacConnection();
  return server;
}

async function stopJarServer(server: RunningJarServer): Promise<void> {
  if (server.stopped) return;
  server.stopped = true;
  await server.client.close(); // closes stdin: the server ends every pass and exits
  await server.relay.close();
}

async function callTool(server: RunningJarServer, name: string, args: Record<string, unknown> = {}): Promise<CallToolResult> {
  const result = (await server.client.callTool({ name, arguments: args })) as CallToolResult;
  server.toolResultTexts.push(JSON.stringify(result));
  return result;
}

function textBlocks(result: CallToolResult): string[] {
  return result.content.map((block) => (block.type === "text" ? block.text : ""));
}

/** The JSON status block of a successful result. */
function statusOf(result: CallToolResult): Record<string, unknown> {
  if (result.isError === true) throw new Error(`expected success, got error result: ${textBlocks(result)[0]}`);
  return JSON.parse(textBlocks(result)[0] ?? "{}") as Record<string, unknown>;
}

/** The `{ error, message, ... }` block of an error result. */
function errorOf(result: CallToolResult): Record<string, unknown> {
  if (result.isError !== true) throw new Error(`expected an error result, got: ${textBlocks(result)[0]}`);
  return JSON.parse(textBlocks(result)[0] ?? "{}") as Record<string, unknown>;
}

function snapshotTextOf(result: CallToolResult): string {
  const snapshot = textBlocks(result).find((text) => text.startsWith("Page snapshot"));
  if (snapshot === undefined) throw new Error("the result has no page snapshot");
  return snapshot;
}

function refFor(snapshot: string, role: string, accessibleName: string): string {
  // Refs look like "e5", or "f2e5" after a navigation (frame-prefixed).
  const match = new RegExp(`${role} "${accessibleName}"[^\\n]*\\[ref=([a-z0-9]+)\\]`).exec(snapshot);
  if (match?.[1] === undefined) throw new Error(`no ${role} "${accessibleName}" in the snapshot`);
  return match[1];
}

// ---- playing the phone -----------------------------------------------------------------------

async function waitForDecisionAtRelay(server: RunningJarServer, decisionId: string): Promise<DecisionRequest> {
  const message = await server.relay.waitForMacMessage<Extract<MacToRelayMessage, { type: "decision_create" }>>(
    (candidate) => candidate.type === "decision_create" && candidate.decision.decision_id === decisionId,
  );
  return message.decision;
}

async function challengeFor(terms: SitePassTerms | RevokeTerms | DecisionRequest["terms_variants"][number]["terms"]): Promise<string> {
  return bytesToBase64Url(await computeTermsChallengeBytes(terms));
}

/** Face ID "yes" on one of the offered variants, optionally over altered terms. */
async function approveAsPhone(
  server: RunningJarServer,
  decisionId: string,
  options: { variantId?: string; signTerms?: (offeredTerms: DecisionRequest["terms_variants"][number]["terms"]) => object } = {},
): Promise<void> {
  const decision = await waitForDecisionAtRelay(server, decisionId);
  const variant = decision.terms_variants.find((candidate) => candidate.variant_id === (options.variantId ?? decision.terms_variants[0]!.variant_id));
  if (variant === undefined) throw new Error(`variant ${options.variantId} was not offered`);
  const termsToSign = options.signTerms === undefined ? variant.terms : options.signTerms(variant.terms);
  const challengeBase64Url = await challengeFor(termsToSign as SitePassTerms);
  if (options.signTerms === undefined) expect(challengeBase64Url).toBe(variant.authentication_options.challenge);
  const config = { origin: server.relay.url, rpID: new URL(server.relay.url).hostname };
  server.relay.sendToMac({
    type: "decision_response",
    decision_id: decisionId,
    response: { type: "approve", variant_id: variant.variant_id, authentication_response: server.phone.signAssertion({ challengeBase64Url, ...config }) },
  });
}

async function denyAsPhone(server: RunningJarServer, decisionId: string): Promise<void> {
  await waitForDecisionAtRelay(server, decisionId);
  server.relay.sendToMac({ type: "decision_response", decision_id: decisionId, response: { type: "deny" } });
}

async function signedRevoke(server: RunningJarServer, scope: RevokeTerms["scope"], passId: string | null, signer = server.phone) {
  const terms: RevokeTerms = {
    kind: "revoke",
    decision_id: randomBytes(16).toString("base64url"),
    scope,
    pass_id: passId,
    nonce: randomBytes(16).toString("base64url"),
    // The phone signs revokes that expire 5 minutes later (approver app).
    expires_at: new Date(Date.now() + 5 * 60_000).toISOString(),
  };
  const authenticationResponse = signer.signAssertion({
    challengeBase64Url: await challengeFor(terms),
    origin: server.relay.url,
    rpID: new URL(server.relay.url).hostname,
  });
  return { type: "revoke_request" as const, terms, authentication_response: authenticationResponse };
}

// ---- audit log + leak checks -------------------------------------------------------------------

async function readAuditText(server: RunningJarServer): Promise<string> {
  const auditDirectory = path.join(server.homeDirectory, "audit");
  let fileNames: string[];
  try {
    fileNames = await fs.readdir(auditDirectory);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return "";
    throw error;
  }
  const texts = await Promise.all(fileNames.sort().map((fileName) => fs.readFile(path.join(auditDirectory, fileName), "utf8")));
  return texts.join("");
}

async function readAuditEvents(server: RunningJarServer): Promise<Array<Record<string, unknown>>> {
  return (await readAuditText(server))
    .split("\n")
    .filter((line) => line !== "")
    .map((line) => JSON.parse(line) as Record<string, unknown>);
}

async function waitForAuditEvent(server: RunningJarServer, predicate: (event: Record<string, unknown>) => boolean): Promise<Record<string, unknown>> {
  const deadline = Date.now() + WAIT_FOR_AUDIT_TIMEOUT_MS;
  for (;;) {
    const found = (await readAuditEvents(server)).find(predicate);
    if (found !== undefined) return found;
    if (Date.now() > deadline) throw new Error("the expected audit event was never written");
    await new Promise((resolve) => setTimeout(resolve, POLL_INTERVAL_MS));
  }
}

/** Stop the server (so stderr and the audit log are complete), then search everything the agent or a log saw. */
async function stopAndAssertNoCookieValueLeaked(server: RunningJarServer): Promise<void> {
  await stopJarServer(server);
  const everythingObserved = [
    ...server.toolResultTexts,
    server.stderrChunks.join(""),
    await readAuditText(server),
    JSON.stringify(server.relay.macMessages),
  ].join("\n");
  // Booleans, so a failure never prints the values themselves.
  expect(everythingObserved.includes(IMPORTED_SESSION_VALUE), "imported cookie value leaked").toBe(false);
  expect(everythingObserved.includes(ROTATED_SESSION_VALUE), "rotated cookie value leaked").toBe(false);
  expect(server.toolResultTexts.length).toBeGreaterThan(0);
}

// ---- lifecycle ---------------------------------------------------------------------------------

beforeAll(async () => {
  // The test runs the server exactly as Claude Code would: node dist/mcp.js.
  await execFileAsync(path.join(PACKAGE_DIRECTORY, "node_modules", ".bin", "tsc"), ["-p", PACKAGE_DIRECTORY], { timeout: BUILD_TIMEOUT_MS });
  await fs.mkdir(SCRATCH_TEST_ROOT, { recursive: true });
  fixtureServer = http.createServer(handleFixtureRequest);
  await new Promise<void>((resolve) => fixtureServer.listen(0, resolve));
  fixturePort = (fixtureServer.address() as AddressInfo).port;
}, BUILD_TIMEOUT_MS);

afterAll(async () => {
  await new Promise<void>((resolve) => fixtureServer.close(() => resolve()));
});

beforeEach(() => {
  fixtureRequests = [];
});

afterEach(async () => {
  for (const server of runningServers.splice(0)) {
    await stopJarServer(server);
    await fs.rm(server.homeDirectory, { recursive: true, force: true });
  }
});

// ---- the flows ---------------------------------------------------------------------------------

async function requestAndApprovePass(server: RunningJarServer, access: "read" | "act", duration: "one_task" | "4h" | "day"): Promise<string> {
  const request = statusOf(await callTool(server, "request_site_pass", { site: "localhost", purpose: "tidy up my gists", access, duration }));
  expect(request.status).toBe("waiting_for_approval");
  await approveAsPhone(server, request.decision_id as string);
  const grant = statusOf(await callTool(server, "wait_for_human_decision", { decision_id: request.decision_id, wait_seconds: 10 }));
  expect(grant).toMatchObject({ status: "granted", site: "localhost", access });
  return grant.pass_id as string;
}

describe("cookie-jar MCP server over stdio", () => {
  it(
    "request → approve → open → snapshot → click → held delete → deny → approve → fetch → end, with no cookie value anywhere",
    async () => {
      const server = await startJarServer();

      const listed = await server.client.listTools();
      expect(listed.tools.map((tool) => tool.name).sort()).toEqual(
        [
          "browser_click",
          "browser_fill_form",
          "browser_navigate",
          "browser_network_requests",
          "browser_press_key",
          "browser_select_option",
          "browser_snapshot",
          "browser_tabs",
          "browser_take_screenshot",
          "browser_type",
          "browser_wait_for",
          "end_pass",
          "fetch_with_pass",
          "hand_browser_to_human",
          "list_sites_in_jar",
          "open_site_with_pass",
          "request_site_pass",
          "wait_for_human_decision",
        ].sort(),
      );

      expect(statusOf(await callTool(server, "list_sites_in_jar"))).toMatchObject({ sites: [{ site: "localhost", status: "ready", kind: "clone" }] });

      // Ask; the phone is asked through the relay; nothing is granted yet.
      const request = statusOf(
        await callTool(server, "request_site_pass", { site: "localhost", purpose: "tidy up my gists", access: "act", duration: "one_task" }),
      );
      expect(request).toMatchObject({ status: "waiting_for_approval" });
      const decisionId = request.decision_id as string;
      expect(request.approval_link).toBe(`${server.relay.url}/a/${server.relay.jarId}/${decisionId}`);
      const decision = await waitForDecisionAtRelay(server, decisionId);
      expect(decision.notification.title).toBe(`${MCP_CLIENT_NAME} wants to act localhost`);
      expect(decision.terms_variants.map((variant) => variant.variant_id)).toEqual(["as_requested"]);
      expect(decision.terms_variants[0]!.terms).toMatchObject({ kind: "site_pass", site: "localhost", access: "act", duration: "one_task", purpose: "tidy up my gists" });

      // Not answered yet: a short wait returns `waiting`.
      expect(statusOf(await callTool(server, "wait_for_human_decision", { decision_id: decisionId, wait_seconds: 1 }))).toMatchObject({ status: "waiting" });

      await approveAsPhone(server, decisionId);
      const grant = statusOf(await callTool(server, "wait_for_human_decision", { decision_id: decisionId, wait_seconds: 10 }));
      expect(grant).toMatchObject({ status: "granted", site: "localhost", access: "act" });
      const passId = grant.pass_id as string;
      const livePassesUpdate = await server.relay.waitForMacMessage<Extract<MacToRelayMessage, { type: "live_passes_update" }>>(
        (message) => message.type === "live_passes_update" && message.live_passes.some((livePass) => livePass.pass_id === passId),
      );
      expect(livePassesUpdate.live_passes).toHaveLength(1);

      // A second request for the same site and access is covered by the live pass: no new prompt.
      const covered = statusOf(await callTool(server, "request_site_pass", { site: "localhost", purpose: "one more look", access: "read", duration: "4h" }));
      expect(covered).toMatchObject({ status: "granted", pass_id: passId });

      // Open: the session cookie is attached by the jar's browser.
      const opened = await callTool(server, "open_site_with_pass", { pass_id: passId, url: siteUrl("/") });
      expect(statusOf(opened)).toMatchObject({ status: "opened", tab_id: 0, url: siteUrl("/") });
      expect(fixtureRequests.find((entry) => entry.path === "/")?.carriedSessionCookie).toBe(true);
      const firstSnapshot = snapshotTextOf(opened);
      expect(firstSnapshot).toContain('button "Delete this gist"');

      const snapshot = snapshotTextOf(await callTool(server, "browser_snapshot", { pass_id: passId }));
      expect(snapshot).toContain('heading "Your gists"');

      // An ordinary click goes straight through.
      const clicked = await callTool(server, "browser_click", { pass_id: passId, target: refFor(snapshot, "link", "Gist one") });
      expect(statusOf(clicked)).toMatchObject({ status: "clicked", url: siteUrl("/gists/1") });
      expect(snapshotTextOf(clicked)).toContain("hello from gist one");
      const back = await callTool(server, "browser_navigate", { pass_id: passId, url: siteUrl("/") });
      const deleteRef = refFor(snapshotTextOf(back), "button", "Delete this gist");

      // A click on a hold word is held: nothing is sent until the phone says yes.
      const held = errorOf(await callTool(server, "browser_click", { pass_id: passId, target: deleteRef }));
      expect(held).toMatchObject({ error: "held" });
      const holdDecision = await waitForDecisionAtRelay(server, held.decision_id as string);
      expect(holdDecision.terms_variants[0]!.terms).toMatchObject({ kind: "hold", pass_id: passId, action_label: "Delete this gist", action_role: "button", page_url: siteUrl("/") });
      expect(holdDecision.hold_screenshot_png_base64).toEqual(expect.any(String));
      expect(errorOf(await callTool(server, "browser_type", {
        pass_id: passId, target: deleteRef, text: "change while waiting",
      }))).toMatchObject({ error: "held", decision_id: held.decision_id });
      for (const tool of ["open_site_with_pass", "browser_snapshot"]) {
        expect(errorOf(await callTool(server, tool, { pass_id: passId }))).toMatchObject({
          error: "held", decision_id: held.decision_id,
        });
      }
      await denyAsPhone(server, held.decision_id as string);
      expect(errorOf(await callTool(server, "wait_for_human_decision", { decision_id: held.decision_id, wait_seconds: 10 }))).toMatchObject({
        error: "held_denied",
        decision_id: held.decision_id,
      });
      expect(fixtureRequests.filter((entry) => entry.method === "POST")).toEqual([]);

      // Held again and approved: the click happens and the next snapshot comes back.
      const heldAgain = errorOf(await callTool(server, "browser_click", { pass_id: passId, target: deleteRef }));
      expect(heldAgain).toMatchObject({ error: "held" });
      await approveAsPhone(server, heldAgain.decision_id as string);
      const done = await callTool(server, "wait_for_human_decision", { decision_id: heldAgain.decision_id, wait_seconds: 10 });
      expect(statusOf(done)).toMatchObject({ status: "approved_and_done" });
      expect(snapshotTextOf(done)).toContain("Gist deleted");
      expect(fixtureRequests.filter((entry) => entry.method === "POST").map((entry) => entry.path)).toEqual(["/gists/1/delete"]);

      // fetch_with_pass: session attached, Set-Cookie removed from what the agent sees.
      const fetched = await callTool(server, "fetch_with_pass", { pass_id: passId, url: siteUrl("/api/me") });
      const fetchedStatus = statusOf(fetched);
      expect(fetchedStatus.status).toBe(200);
      expect(Object.keys(fetchedStatus.headers as Record<string, string>).map((name) => name.toLowerCase())).not.toContain("set-cookie");
      expect(textBlocks(fetched)[1]).toBe(JSON.stringify({ login: "fixture-user" }));
      expect(fixtureRequests.find((entry) => entry.path === "/api/me")?.carriedSessionCookie).toBe(true);

      // Network log: method, URL without query, status. No headers.
      const network = statusOf(await callTool(server, "browser_network_requests", { pass_id: passId })) as { requests: Array<Record<string, unknown>> };
      expect(network.requests.length).toBeGreaterThan(0);
      for (const record of network.requests) expect(Object.keys(record).sort()).toEqual(["method", "status", "url"]);

      // Off-site navigation is refused.
      expect(errorOf(await callTool(server, "browser_navigate", { pass_id: passId, url: `http://127.0.0.1:${fixturePort}/` }))).toMatchObject({ error: "out_of_scope" });

      // End: tabs closed, the rotated cookie saved to the jar, the pass unusable.
      expect(statusOf(await callTool(server, "end_pass", { pass_id: passId }))).toMatchObject({ status: "ended", pass_id: passId });
      expect(errorOf(await callTool(server, "browser_snapshot", { pass_id: passId }))).toMatchObject({ error: "out_of_scope" });
      const savedSession = await loadSiteSession(server.storeLocation, "localhost");
      expect(savedSession.cookies.some((cookie) => cookie.name === "session" && cookie.value === ROTATED_SESSION_VALUE)).toBe(true);
      await server.relay.waitForMacMessage(
        (message) => message.type === "live_passes_update" && message.live_passes.length === 0,
      );

      // A pass id from elsewhere is unknown here.
      expect(errorOf(await callTool(server, "browser_snapshot", { pass_id: "not-a-pass-of-this-connection" }))).toMatchObject({ error: "out_of_scope" });

      const auditEvents = await readAuditEvents(server);
      expect(auditEvents.map((event) => event.event)).toEqual(
        expect.arrayContaining(["pass_requested", "pass_granted", "navigated", "hold_requested", "decision_settled", "hold_clicked", "fetched", "pass_ended"]),
      );
      expect(auditEvents.find((event) => event.event === "pass_ended")).toMatchObject({ pass_id: passId, reason: "end_pass" });

      await stopAndAssertNoCookieValueLeaked(server);
    },
    FLOW_TEST_TIMEOUT_MS,
  );

  it(
    "expires a one_task pass after COOKIE_JAR_ONE_TASK_LIFETIME_SECONDS, saving rotated cookies",
    async () => {
      const server = await startJarServer({ COOKIE_JAR_ONE_TASK_LIFETIME_SECONDS: String(SHORT_ONE_TASK_LIFETIME_SECONDS) });
      const passId = await requestAndApprovePass(server, "read", "one_task");
      const opened = statusOf(await callTool(server, "open_site_with_pass", { pass_id: passId, url: siteUrl("/") }));
      expect(opened.status).toBe("opened");

      const ended = await waitForAuditEvent(server, (event) => event.event === "pass_ended" && event.pass_id === passId);
      expect(ended).toMatchObject({ reason: "expired", rotated_cookie_count: 1 });
      expect(errorOf(await callTool(server, "browser_snapshot", { pass_id: passId }))).toMatchObject({ error: "expired" });
      const savedSession = await loadSiteSession(server.storeLocation, "localhost");
      expect(savedSession.cookies.some((cookie) => cookie.value === ROTATED_SESSION_VALUE)).toBe(true);

      await stopAndAssertNoCookieValueLeaked(server);
    },
    FLOW_TEST_TIMEOUT_MS,
  );

  it(
    "ends a pass on a phone-signed revoke; rejects a replayed revoke and a revoke signed by another key",
    async () => {
      const server = await startJarServer();
      const firstPassId = await requestAndApprovePass(server, "act", "4h");
      expect(statusOf(await callTool(server, "open_site_with_pass", { pass_id: firstPassId, url: siteUrl("/") })).status).toBe("opened");

      // A revoke signed by some other passkey changes nothing.
      server.relay.sendToMac(await signedRevoke(server, "all_passes", null, new SoftwareAuthenticator()));
      expect(await waitForAuditEvent(server, (event) => event.event === "revoke_received")).toMatchObject({
        accepted: false,
        reason: "signed by a passkey that is not the paired phone's",
        revoked_pass_ids: [],
      });
      expect(statusOf(await callTool(server, "browser_snapshot", { pass_id: firstPassId })).status).toBe("ok");

      // The paired phone's revoke ends the pass.
      const revoke = await signedRevoke(server, "one_pass", firstPassId);
      server.relay.sendToMac(revoke);
      expect(
        await waitForAuditEvent(server, (event) => event.event === "revoke_received" && event.decision_id === revoke.terms.decision_id),
      ).toMatchObject({ accepted: true, revoked_pass_ids: [firstPassId] });
      expect(errorOf(await callTool(server, "browser_snapshot", { pass_id: firstPassId }))).toMatchObject({ error: "pass_revoked" });
      expect(await waitForAuditEvent(server, (event) => event.event === "pass_ended" && event.pass_id === firstPassId)).toMatchObject({ reason: "revoked" });

      // A new pass, then the same revoke replayed (as the relay does on reconnect): rejected, the new pass lives on.
      const secondPassId = await requestAndApprovePass(server, "act", "4h");
      expect(secondPassId).not.toBe(firstPassId);
      server.relay.sendToMac({ ...revoke, terms: { ...revoke.terms, pass_id: secondPassId } });
      server.relay.sendToMac(revoke);
      const replays = async () =>
        (await readAuditEvents(server)).filter((event) => event.event === "revoke_received" && event.decision_id === revoke.terms.decision_id);
      const deadline = Date.now() + WAIT_FOR_AUDIT_TIMEOUT_MS;
      while ((await replays()).length < 3 && Date.now() < deadline) await new Promise((resolve) => setTimeout(resolve, POLL_INTERVAL_MS));
      const [, retargeted, replayed] = await replays();
      // Re-pointing the signed revoke at the new pass breaks the signature.
      expect(retargeted).toMatchObject({ accepted: false, revoked_pass_ids: [] });
      expect(replayed).toMatchObject({ accepted: false, reason: "nonce already used (replay)", revoked_pass_ids: [] });
      expect(statusOf(await callTool(server, "open_site_with_pass", { pass_id: secondPassId, url: siteUrl("/") })).status).toBe("opened");

      await stopAndAssertNoCookieValueLeaked(server);
    },
    FLOW_TEST_TIMEOUT_MS,
  );

  it(
    "rejects an approval signed over tampered terms, and grants the shorter variant the phone really signed",
    async () => {
      const server = await startJarServer();

      const request = statusOf(await callTool(server, "request_site_pass", { site: "localhost", purpose: "read my gists", access: "read", duration: "4h" }));
      const decision = await waitForDecisionAtRelay(server, request.decision_id as string);
      expect(decision.terms_variants.map((variant) => variant.variant_id)).toEqual(["as_requested", "shorter_1h"]);
      // A relay (or phone page) that got the phone to sign "act" instead of "read".
      await approveAsPhone(server, request.decision_id as string, { signTerms: (offeredTerms) => ({ ...offeredTerms, access: "act" }) });
      const rejected = errorOf(await callTool(server, "wait_for_human_decision", { decision_id: request.decision_id, wait_seconds: 10 }));
      expect(rejected.error).toBe("denied");
      expect(rejected.message).toContain("approval rejected");
      expect(await waitForAuditEvent(server, (event) => event.event === "decision_settled" && event.decision_id === request.decision_id)).toMatchObject({
        outcome: "denied",
      });
      expect((await readAuditEvents(server)).some((event) => event.event === "pass_granted")).toBe(false);

      // A fresh request, approved on the "1 hour only" variant.
      const secondRequest = statusOf(await callTool(server, "request_site_pass", { site: "localhost", purpose: "read my gists", access: "read", duration: "4h" }));
      const approvedAtMs = Date.now();
      await approveAsPhone(server, secondRequest.decision_id as string, { variantId: "shorter_1h" });
      const grant = statusOf(await callTool(server, "wait_for_human_decision", { decision_id: secondRequest.decision_id, wait_seconds: 10 }));
      expect(grant.status).toBe("granted");
      const passLifetimeMs = Date.parse(grant.expires_at as string) - approvedAtMs;
      expect(passLifetimeMs).toBeGreaterThan(59 * 60_000);
      expect(passLifetimeMs).toBeLessThanOrEqual(61 * 60_000);

      await stopAndAssertNoCookieValueLeaked(server);
    },
    FLOW_TEST_TIMEOUT_MS,
  );
});
