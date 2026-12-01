// The Cookie Jar MCP tools (spec §6). The agent asks for a pass, the person
// approves on the phone, and the agent works through wrapped browser tools.
// The cookie never enters a tool result. Process wiring is in mcp.ts.
//
// @modelcontextprotocol/sdk 1.32.2 APIs used (plan Phase 0; dist/esm/server/mcp.d.ts,
// dist/esm/server/index.d.ts):
//   new McpServer({ name, version }), server.registerTool(name,
//   { title, description, inputSchema: { field: z.string() }, annotations }, handler),
//   server.server.getClientCapabilities()?.elicitation?.url,
//   server.server.elicitInput({ mode: "url", message, elicitationId, url }, { timeout }).
// Tool names and shapes follow spec §6; browser_* follow Playwright MCP, whose
// element parameter is `target` (a snapshot ref such as "e12").

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { z } from "zod";
import { DECISION_LIFETIME_MS, JarToolError, type PassManager } from "./passes.js";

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

/**
 * Tell the person about a Cookie Jar window through URL-mode elicitation
 * (plan Phase 0, spec §8 route 2) when the client supports it: the client
 * offers to open the local status page. Not awaited: the tool returns at
 * once (the person may be away). Returns false when the client cannot, in
 * which case the tool result's message is the only notice.
 */
function tellPersonByUrlElicitation(server: McpServer, decisionId: string, statusPageUrl: string, message: string): boolean {
  if (server.server.getClientCapabilities()?.elicitation?.url === undefined) return false;
  void server.server
    // Timeout: the status page and window end with the decision (10 min).
    .elicitInput({ mode: "url", message, elicitationId: decisionId, url: statusPageUrl }, { timeout: DECISION_LIFETIME_MS })
    .catch((error: unknown) => process.stderr.write(`cookie-jar: elicitation not shown: ${String(error)}\n`));
  return true;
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
        "Ask the person (Face ID on their phone) for a time-boxed pass to use one site with their saved login. You never get the cookie. Returns granted (a live pass already covers it), waiting_for_approval with a decision_id and an approval link (always show the link to the person), or needs_login with a decision_id when the site has no working login yet (a Cookie Jar window opens on the person's Mac to log in; the same decision_id then becomes the pass request). While waiting, keep working on other parts of the task; call wait_for_human_decision only when you have nothing else to do. access: read = navigate and read only; act = click and type (risky clicks are held for another approval).",
      inputSchema: {
        site: z.string().describe("Site host as saved in the jar, e.g. github.com"),
        purpose: z.string().min(1).max(LONGEST_PURPOSE_CHARACTERS).describe("What you will do, shown to the person, e.g. \"list my 5 newest notifications\""),
        access: z.enum(["read", "act"]),
        duration: z.enum(["one_task", "4h", "day"]).describe("one_task = until end_pass or 1 hour; 4h; day = until local midnight"),
      },
    },
    (args) =>
      runTool(async () => {
        try {
          return textResult({ ...(await passes.requestSitePass(args)) });
        } catch (error) {
          if (!(error instanceof JarToolError) || error.code !== "needs_login") throw error;
          const told = tellPersonByUrlElicitation(
            server,
            error.details.decision_id as string,
            error.details.status_page as string,
            `Log in to ${args.site.toLowerCase()} in the Cookie Jar window on your Mac.`,
          );
          throw new JarToolError(error.code, error.message, { ...error.details, person_told_by_elicitation: told });
        }
      }),
  );

  server.registerTool(
    "wait_for_human_decision",
    {
      title: "Wait for the person's answer",
      description: `Long-poll for a pending pass request, login, held action or hand-off. Returns waiting at the deadline (call again), granted (pass), approved_and_done (held click done; includes the next snapshot), handed_back (includes the next snapshot) / dismissed (hand-off), or denied / expired / held_denied. wait_seconds at most ${LONGEST_SINGLE_WAIT_SECONDS}.`,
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
    "hand_browser_to_human",
    {
      title: "Hand the browser to the person",
      description:
        "For a captcha, a 2FA prompt or another step only the person can do: opens a Cookie Jar window on the person's Mac with this pass's session and current page. Browser tools on this pass return human_has_control until the person finishes. Returns a decision_id; wait_for_human_decision then returns handed_back (with a fresh snapshot) or dismissed.",
      inputSchema: { ...passIdShape, reason: z.string().min(1).max(LONGEST_PURPOSE_CHARACTERS).describe("What the person should do, e.g. \"solve the captcha\"") },
    },
    (args) =>
      runTool(async () => {
        const result = await passes.handBrowserToHuman(args.pass_id, args.reason);
        const told = tellPersonByUrlElicitation(
          server,
          result.decision_id as string,
          result.status_page as string,
          `The agent needs you in the Cookie Jar window on your Mac: ${args.reason}`,
        );
        return textResult({ ...result, person_told_by_elicitation: told });
      }),
  );

  server.registerTool(
    "end_pass",
    { title: "End pass", description: "Close the pass's tabs and save any cookies the site rotated. Call when done.", inputSchema: passIdShape },
    (args) => runTool(async () => textResult(await passes.endPass(args.pass_id))),
  );

  return server;
}

