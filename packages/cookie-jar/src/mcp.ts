#!/usr/bin/env node
// Cookie Jar MCP server (stdio). The agent asks for a pass, the person
// approves on the phone, and the agent works through wrapped browser tools.
// The cookie never enters a tool result.
//
// @modelcontextprotocol/sdk 1.32.2 APIs used (plan Phase 0; dist/esm/server/mcp.d.ts):
//   new McpServer({ name, version }), server.registerTool(name,
//   { title, description, inputSchema: { field: z.string() }, annotations }, handler),
//   server.connect(new StdioServerTransport()), server.server.getClientVersion().
// Tool names and shapes follow spec §6; browser_* follow Playwright MCP, whose
// element parameter is `target` (a snapshot ref such as "e12").
//
// Install (plan Phase 0, Claude Code docs):
//   claude mcp add --transport stdio --scope user cookie-jar -- node <abs>/dist/mcp.js

import { execFile } from "node:child_process";
import * as os from "node:os";
import { promisify } from "node:util";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import type { RequestingAgent } from "cookie-jar-relay/protocol";
import { z } from "zod";
import { phoneRelyingPartyFromConfig } from "./approvals.js";
import { AuditLog } from "./audit.js";
import { cookieJarPaths, readJarConfig } from "./jar-config.js";
import { getOrCreateJarKey, readKeychainSecret, RELAY_DEVICE_SECRET_KEYCHAIN_LOCATION } from "./keychain.js";
import { JarToolError, ONE_TASK_PASS_LIFETIME_MS, PassManager } from "./passes.js";
import { RelayConnection } from "./relay-client.js";
import { JarBrowserRunner } from "./runner.js";
import { importJarKey } from "./session-crypto.js";

const execFileAsync = promisify(execFile);

// Claude Code's default MCP output limit is 25,000 tokens (MAX_MCP_OUTPUT_TOKENS,
// code.claude.com/docs/en/mcp; spec §15) ≈ 100,000 characters. Larger text
// results fail loudly with their size; nothing is ever truncated.
const LARGEST_TOOL_TEXT_CHARACTERS = 100_000;
// Spec §15: Claude Chat/Cowork's default tool timeout is 180 s; 170 s leaves
// 10 s for the reply's network trip.
const LONGEST_SINGLE_WAIT_SECONDS = 170;
// Push notifications must hold the purpose (see passes.ts display limit), and
// a short purpose keeps the phone prompt readable: 200 characters.
const LONGEST_PURPOSE_CHARACTERS = 200;
// `ps`/`lsof` answer in milliseconds; 5 s only guards against a hang.
const PROCESS_LOOKUP_TIMEOUT_MS = 5_000;

const SERVER_VERSION = "0.1.0";

function tooLargeResult(totalCharacters: number): CallToolResult {
  return {
    isError: true,
    content: [
      {
        type: "text",
        text: JSON.stringify({
          error: "output_too_large",
          message: `This result is ${totalCharacters} characters, above the ${LARGEST_TOOL_TEXT_CHARACTERS}-character limit (Claude Code's 25,000-token MCP output default). Nothing was truncated or returned. Narrow it down: open a more specific page, or use fetch_with_pass on a smaller endpoint.`,
        }),
      },
    ],
  };
}

/** A successful result: a JSON status line plus optional raw text blocks (snapshots). */
function textResult(status: Record<string, unknown>, ...rawTexts: string[]): CallToolResult {
  const texts = [JSON.stringify(status, null, 2), ...rawTexts];
  const totalCharacters = texts.reduce((sum, text) => sum + text.length, 0);
  if (totalCharacters > LARGEST_TOOL_TEXT_CHARACTERS) return tooLargeResult(totalCharacters);
  return { content: texts.map((text) => ({ type: "text" as const, text })) };
}

function snapshotResult(status: Record<string, unknown>, snapshot: { url: string; snapshot: string }): CallToolResult {
  return textResult({ ...status, url: snapshot.url }, `Page snapshot (use [ref=eN] values as \`target\`):\n${snapshot.snapshot}`);
}

/** Run a tool body; agent-actionable errors become `{ error: code, ... }`
 * results (spec §6). Other errors propagate and the SDK reports them. */
async function runTool(body: () => Promise<CallToolResult>): Promise<CallToolResult> {
  try {
    return await body();
  } catch (error) {
    if (!(error instanceof JarToolError)) throw error;
    const text = JSON.stringify({ error: error.code, message: error.message, ...error.details }, null, 2);
    if (text.length > LARGEST_TOOL_TEXT_CHARACTERS) return tooLargeResult(text.length);
    return { isError: true, content: [{ type: "text", text }] };
  }
}

const passIdShape = { pass_id: z.string().describe("The pass_id from request_site_pass / wait_for_human_decision.") };
const targetShape = z.string().describe("Element ref from the latest page snapshot, e.g. \"e12\" for [ref=e12].");

export function createCookieJarMcpServer(passes: PassManager): McpServer {
  const server = new McpServer({ name: "cookie-jar", version: SERVER_VERSION });

  server.registerTool(
    "list_sites_in_jar",
    {
      title: "List sites in the cookie jar",
      description: "Sites with a saved login in the jar: status (ready / signed_out / unchecked), clone or fork, last updated. No secrets.",
      inputSchema: {},
      annotations: { readOnlyHint: true },
    },
    () =>
      runTool(async () => {
        const sites = (await passes.listSites()).map((entry) => ({
          site: entry.site,
          status: entry.status,
          kind: entry.kind,
          updated_at: entry.updated_at,
        }));
        return textResult({ sites });
      }),
  );

  server.registerTool(
    "request_site_pass",
    {
      title: "Request a pass to use a site with the person's login",
      description:
        "Ask the person (Face ID on their phone) for a time-boxed pass to use one site with their saved login. You never get the cookie. Returns granted (a live pass already covers it), or waiting_for_approval with a decision_id and an approval link (always show the link to the person). While waiting, keep working on other parts of the task; call wait_for_human_decision only when you have nothing else to do. access: read = navigate and read only; act = click and type (risky clicks are held for another approval).",
      inputSchema: {
        site: z.string().describe("Site host as saved in the jar, e.g. github.com"),
        purpose: z.string().min(1).max(LONGEST_PURPOSE_CHARACTERS).describe("What you will do, shown to the person, e.g. \"list my 5 newest notifications\""),
        access: z.enum(["read", "act"]),
        duration: z.enum(["one_task", "4h", "day"]).describe("one_task = until end_pass or 1 hour; 4h; day = until local midnight"),
      },
    },
    (args) =>
      runTool(async () => {
        const result = await passes.requestSitePass(args);
        return textResult({ ...result });
      }),
  );

  server.registerTool(
    "wait_for_human_decision",
    {
      title: "Wait for the person's answer",
      description: `Long-poll for a pending pass request or held action. Returns waiting at the deadline (call again), granted (pass), approved_and_done (held click done; includes the next snapshot), or denied / expired / held_denied. wait_seconds at most ${LONGEST_SINGLE_WAIT_SECONDS}.`,
      inputSchema: {
        decision_id: z.string(),
        wait_seconds: z.number().int().min(1).max(LONGEST_SINGLE_WAIT_SECONDS),
      },
    },
    (args) =>
      runTool(async () => {
        const result = await passes.waitForHumanDecision(args.decision_id, args.wait_seconds);
        const { snapshot, ...status } = result;
        return typeof snapshot === "string"
          ? textResult(status, `Page snapshot (use [ref=eN] values as \`target\`):\n${snapshot}`)
          : textResult(result);
      }),
  );

  server.registerTool(
    "open_site_with_pass",
    {
      title: "Open the site in a jar browser tab",
      description: "Opens a tab in the jar's browser, signed in with the saved session, and returns the tab id and the first page snapshot.",
      inputSchema: { ...passIdShape, url: z.string().optional().describe("Page on the pass's site to open; default https://<site>/") },
    },
    (args) =>
      runTool(async () => {
        const opened = await passes.openSiteWithPass(args.pass_id, args.url);
        return snapshotResult({ status: "opened", tab_id: opened.tab_id }, opened);
      }),
  );

  server.registerTool(
    "browser_navigate",
    { title: "Navigate", description: "Open a URL on the pass's site in the current tab.", inputSchema: { ...passIdShape, url: z.string() } },
    (args) => runTool(async () => snapshotResult({ status: "navigated" }, await passes.navigate(args.pass_id, args.url))),
  );

  server.registerTool(
    "browser_snapshot",
    { title: "Page snapshot", description: "Accessibility snapshot of the current tab with [ref=eN] element refs.", inputSchema: passIdShape, annotations: { readOnlyHint: true } },
    (args) => runTool(async () => snapshotResult({ status: "ok" }, await passes.snapshot(args.pass_id))),
  );

  server.registerTool(
    "browser_click",
    {
      title: "Click",
      description: "Click an element. On an act pass, send/post/delete/cancel/confirm-type buttons return held with a decision_id; call wait_for_human_decision for the result.",
      inputSchema: { ...passIdShape, target: targetShape, element: z.string().optional().describe("Human-readable element description (informational)") },
    },
    (args) => runTool(async () => snapshotResult({ status: "clicked" }, await passes.click(args.pass_id, args.target))),
  );

  server.registerTool(
    "browser_type",
    {
      title: "Type text",
      description: "Fill text into an editable element. Password fields are always refused.",
      inputSchema: { ...passIdShape, target: targetShape, text: z.string() },
    },
    (args) =>
      runTool(async () => {
        await passes.typeText(args.pass_id, args.target, args.text);
        return textResult({ status: "typed" });
      }),
  );

  server.registerTool(
    "browser_fill_form",
    {
      title: "Fill form",
      description: "Fill several fields. textbox = text; checkbox/radio = \"true\"/\"false\"; combobox = option label or value. Password fields are always refused.",
      inputSchema: {
        ...passIdShape,
        fields: z.array(
          z.object({
            target: targetShape,
            name: z.string().optional().describe("Human-readable field name (informational)"),
            type: z.enum(["textbox", "checkbox", "radio", "combobox"]),
            value: z.string(),
          }),
        ),
      },
    },
    (args) =>
      runTool(async () => {
        await passes.fillForm(args.pass_id, args.fields);
        return textResult({ status: "filled", fields: args.fields.length });
      }),
  );

  server.registerTool(
    "browser_select_option",
    { title: "Select option", description: "Select option(s) in a dropdown.", inputSchema: { ...passIdShape, target: targetShape, values: z.array(z.string()) } },
    (args) =>
      runTool(async () => {
        await passes.selectOption(args.pass_id, args.target, args.values);
        return textResult({ status: "selected" });
      }),
  );

  server.registerTool(
    "browser_press_key",
    {
      title: "Press key",
      description: "Press a key, e.g. ArrowDown or Control+a. On an act pass, Enter is held for approval like a submit click.",
      inputSchema: { ...passIdShape, key: z.string() },
    },
    (args) => runTool(async () => snapshotResult({ status: "pressed" }, await passes.pressKey(args.pass_id, args.key))),
  );

  server.registerTool(
    "browser_wait_for",
    {
      title: "Wait for",
      description: "Wait for text to appear or disappear (up to 30 s each), or for a number of seconds.",
      inputSchema: {
        ...passIdShape,
        text: z.string().optional(),
        textGone: z.string().optional(),
        // Same ceiling as wait_for_human_decision (spec §15, client tool timeout).
        time: z.number().min(0).max(LONGEST_SINGLE_WAIT_SECONDS).optional().describe("Seconds to wait"),
      },
    },
    (args) =>
      runTool(async () => {
        await passes.waitFor(args.pass_id, { text: args.text, textGone: args.textGone, timeSeconds: args.time });
        return textResult({ status: "done" });
      }),
  );

  server.registerTool(
    "browser_take_screenshot",
    { title: "Screenshot", description: "PNG of the current tab's viewport.", inputSchema: passIdShape, annotations: { readOnlyHint: true } },
    (args) =>
      runTool(async () => ({
        content: [{ type: "image", data: await passes.takeScreenshot(args.pass_id), mimeType: "image/png" }],
      })),
  );

  server.registerTool(
    "browser_tabs",
    {
      title: "Tabs",
      description: "List, open (on the pass's site), select or close this pass's tabs.",
      inputSchema: { ...passIdShape, action: z.enum(["list", "new", "select", "close"]), index: z.number().int().min(0).optional() },
    },
    (args) =>
      runTool(async () => {
        const result = await passes.tabs(args.pass_id, args.action, args.index);
        const { snapshot, ...status } = result;
        return typeof snapshot === "string" ? textResult(status, snapshot) : textResult(result);
      }),
  );

  server.registerTool(
    "browser_network_requests",
    { title: "Network requests", description: "Requests this pass's tabs made: method, URL without query string, status. No headers.", inputSchema: passIdShape, annotations: { readOnlyHint: true } },
    (args) => runTool(async () => textResult({ requests: passes.networkRequests(args.pass_id) })),
  );

  server.registerTool(
    "fetch_with_pass",
    {
      title: "HTTP request with the session",
      description:
        "Plain HTTP request from the jar's browser with the session attached (for JSON endpoints). Same rules as the browser: only the pass's site, read passes cannot write. Redirects are returned, not followed. Cookie, Set-Cookie and Authorization headers are removed from the response.",
      inputSchema: {
        ...passIdShape,
        url: z.string(),
        method: z.string().optional().describe("Default GET"),
        body: z.string().optional(),
        headers: z.record(z.string(), z.string()).optional(),
      },
    },
    (args) =>
      runTool(async () => {
        const response = await passes.fetchWithPass(args.pass_id, {
          url: args.url,
          method: args.method ?? "GET",
          body: args.body ?? null,
          headers: args.headers ?? {},
        });
        return textResult({ status: response.status, headers: response.headers }, response.body);
      }),
  );

  server.registerTool(
    "end_pass",
    { title: "End pass", description: "Close the pass's tabs and save any cookies the site rotated. Call when done.", inputSchema: passIdShape },
    (args) => runTool(async () => textResult(await passes.endPass(args.pass_id))),
  );

  return server;
}

// ---- process wiring -------------------------------------------------------------------

async function runProcessLookup(command: string, args: string[]): Promise<string> {
  try {
    return (await execFileAsync(command, args, { timeout: PROCESS_LOOKUP_TIMEOUT_MS })).stdout.trim();
  } catch (error) {
    return `unknown (${command} failed: ${error instanceof Error ? error.message.split("\n")[0] : String(error)})`;
  }
}

/** Spec §4 "Who's asking": the MCP client's name plus the program and folder
 * of the parent process (the agent that started this server). */
async function describeRequestingAgent(server: McpServer): Promise<RequestingAgent> {
  const parentPid = String(process.ppid);
  const parentCommandPath = await runProcessLookup("ps", ["-o", "comm=", "-p", parentPid]);
  const lsofOutput = await runProcessLookup("lsof", ["-a", "-p", parentPid, "-d", "cwd", "-Fn"]);
  const workingDirectory = lsofOutput.split("\n").find((line) => line.startsWith("n"))?.slice(1) ?? lsofOutput;
  const home = os.homedir();
  return {
    client_name: server.server.getClientVersion()?.name ?? "unknown MCP client",
    command: parentCommandPath.split("/").at(-1) ?? parentCommandPath,
    working_directory: workingDirectory.startsWith(home) ? `~${workingDirectory.slice(home.length)}` : workingDirectory,
  };
}

/** The jar key and relay device secret come from the Keychain. Tests run
 * without the Keychain (and on Linux CI): COOKIE_JAR_TEST_ONLY_SECRETS holds
 * them as JSON, honoured only together with COOKIE_JAR_HOME so it can never
 * apply to the real jar folder. */
async function loadSecrets(): Promise<{ jarKey: CryptoKey; relayDeviceSecret: string | null }> {
  const testOnlySecretsJson = process.env.COOKIE_JAR_TEST_ONLY_SECRETS;
  if (testOnlySecretsJson !== undefined) {
    if (process.env.COOKIE_JAR_HOME === undefined) {
      throw new Error("COOKIE_JAR_TEST_ONLY_SECRETS is only honoured together with COOKIE_JAR_HOME");
    }
    const testOnlySecrets = JSON.parse(testOnlySecretsJson) as { jar_key_base64: string; relay_device_secret: string | null };
    return {
      jarKey: await importJarKey(Buffer.from(testOnlySecrets.jar_key_base64, "base64")),
      relayDeviceSecret: testOnlySecrets.relay_device_secret,
    };
  }
  return {
    jarKey: await getOrCreateJarKey(),
    relayDeviceSecret: await readKeychainSecret(RELAY_DEVICE_SECRET_KEYCHAIN_LOCATION),
  };
}

/** Plan Phase 8 needs short passes to test expiry: COOKIE_JAR_ONE_TASK_LIFETIME_SECONDS
 * replaces the one_task lifetime (default 1 h, spec §5). */
function oneTaskLifetimeMs(): number {
  const overrideSeconds = process.env.COOKIE_JAR_ONE_TASK_LIFETIME_SECONDS;
  if (overrideSeconds === undefined) return ONE_TASK_PASS_LIFETIME_MS;
  const seconds = Number(overrideSeconds);
  if (!Number.isFinite(seconds) || seconds <= 0) throw new Error(`COOKIE_JAR_ONE_TASK_LIFETIME_SECONDS must be a positive number, got ${overrideSeconds}`);
  return seconds * 1000;
}

async function main(): Promise<void> {
  const log = (line: string) => process.stderr.write(`cookie-jar: ${line}\n`);
  const paths = cookieJarPaths();
  const secrets = await loadSecrets();
  const config = await readJarConfig(paths.configFile);
  if (config !== null && secrets.relayDeviceSecret === null) {
    throw new Error("the jar is paired (jar-config.json) but the relay device secret is missing from the Keychain; run cookie-jar pair again");
  }

  let passes: PassManager | null = null;
  const relay =
    config === null || secrets.relayDeviceSecret === null
      ? null
      : new RelayConnection({
          relayUrl: config.relay_url,
          jarId: config.jar_id,
          macDeviceSecret: secrets.relayDeviceSecret,
          onMessage: (message) => void passes?.handleRelayMessage(message).catch((error: unknown) => log(`handling a relay message failed: ${String(error)}`)),
          onConnected: () => void passes?.publishLivePasses(),
          log,
        });
  if (config === null) log("no phone paired yet (run: cookie-jar pair --relay <url>); pass requests will return phone_unreachable");

  let server: McpServer | null = null;
  passes = new PassManager({
    pairing: config === null || relay === null ? null : { config, relyingParty: phoneRelyingPartyFromConfig(config), relay },
    sessionStore: { jarKey: secrets.jarKey, sessionsDirectory: paths.sessionsDirectory },
    audit: new AuditLog(paths.auditDirectory),
    launchRunner: () => JarBrowserRunner.launch(),
    describeRequestingAgent: () => describeRequestingAgent(server!),
    oneTaskLifetimeMs: oneTaskLifetimeMs(),
    log,
  });
  server = createCookieJarMcpServer(passes);
  await server.connect(new StdioServerTransport());
  relay?.start();

  // The stdio transport does not watch for stdin closing; when the client
  // goes away, end every pass (saving rotated cookies) and exit.
  let shuttingDown = false;
  const shutdown = async (why: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    log(`shutting down (${why})`);
    relay?.close();
    await passes.shutdown().catch((error: unknown) => log(`shutdown error: ${String(error)}`));
    process.exit(0);
  };
  process.stdin.on("end", () => void shutdown("stdin closed"));
  process.on("SIGTERM", () => void shutdown("SIGTERM"));
  process.on("SIGINT", () => void shutdown("SIGINT"));
}

main().catch((error: unknown) => {
  process.stderr.write(`cookie-jar: ${error instanceof Error ? error.message : String(error)}\n`);
  process.exit(1);
});
