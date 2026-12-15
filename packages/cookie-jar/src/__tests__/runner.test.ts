// Integration tests for the jar-controlled browser against a local Node http
// fixture server on a random port. "localhost" is the site; "127.0.0.1" (the
// same server) plays the off-site host. Session files go under the repo's
// gitignored .scratch/ folder.

import { execFile } from "node:child_process";
import { promises as fs } from "node:fs";
import * as http from "node:http";
import type { AddressInfo } from "node:net";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import type { SiteRecipe } from "../recipes.js";
import { JarBrowserRunner, JarRefusal, type SiteSessionBrowser } from "../runner.js";
import { importJarKey } from "../session-crypto.js";
import {
  listSiteSessions,
  loadSiteSession,
  saveRotatedSiteCookies,
  saveSiteSession,
  type SiteSessionRecord,
  type SiteSessionStoreLocation,
} from "../site-sessions.js";

const execFileAsync = promisify(execFile);

const IMPORTED_SESSION_VALUE = "imported-session-value";
const ROTATED_SESSION_VALUE = "rotated-session-value";

interface FixtureRequestLogEntry {
  host: string;
  method: string;
  path: string;
  hadImportedSessionCookie: boolean;
}

const FORM_PAGE = `<!doctype html><title>form</title>
<form method="post" action="/submit">
  <label>Username <input name="username" type="text"></label>
  <label>Password <input name="password" type="password"></label>
  <label>Password shown <input name="shown" type="text" autocomplete="current-password"></label>
  <button type="submit">Save</button>
</form>`;

let fixtureServer: http.Server;
let fixturePort: number;
let fixtureRequestLog: FixtureRequestLogEntry[] = [];

function siteUrl(pathWithQuery: string): string {
  return `http://localhost:${fixturePort}${pathWithQuery}`;
}
function offSiteUrl(pathWithQuery: string): string {
  return `http://127.0.0.1:${fixturePort}${pathWithQuery}`;
}

function handleFixtureRequest(request: http.IncomingMessage, response: http.ServerResponse): void {
  const requestPath = new URL(request.url ?? "/", "http://fixture").pathname;
  fixtureRequestLog.push({
    host: (request.headers.host ?? "").split(":")[0] ?? "",
    method: request.method ?? "",
    path: requestPath,
    hadImportedSessionCookie: (request.headers.cookie ?? "").includes(`session=${IMPORTED_SESSION_VALUE}`),
  });
  const sendHtml = (html: string, headers: http.OutgoingHttpHeaders = {}) => {
    response.writeHead(200, { "content-type": "text/html", ...headers });
    // A delayed favicon fetch from the previous page can land after the next
    // test resets its request log. Keep fixture icons entirely in the page.
    response.end(html.replace("<title>", '<link rel="icon" href="data:,"><title>'));
  };
  switch (requestPath) {
    case "/links":
      sendHtml(`<!doctype html><title>links</title>
        <a href="${offSiteUrl("/offsite")}">Elsewhere</a>
        <img src="${offSiteUrl("/pixel.png")}" alt="cdn pixel">`);
      return;
    case "/form":
      sendHtml(FORM_PAGE);
      return;
    case "/rotate":
      sendHtml("<title>rotated</title>", {
        "set-cookie": `session=${ROTATED_SESSION_VALUE}; Path=/; HttpOnly`,
      });
      return;
    case "/go-to-tokens":
      response.writeHead(302, { location: "/settings/tokens" });
      response.end();
      return;
    case "/pixel.png":
      response.writeHead(200, { "content-type": "image/png" });
      response.end();
      return;
    default:
      sendHtml(`<!doctype html><title>${requestPath}</title><p>ok</p>`);
  }
}

const SCRATCH_TEST_ROOT = fileURLToPath(new URL("../../../../.scratch/cookie-jar-tests/", import.meta.url));

let runner: JarBrowserRunner;
let storeLocation: SiteSessionStoreLocation;
let testDirectory: string;
let openedSiteBrowsers: SiteSessionBrowser[] = [];

function fixtureRecipe(): SiteRecipe {
  return {
    check_url: siteUrl("/whoami"),
    login_url: siteUrl("/login"),
    always_blocked: ["/settings/keys"],
    hold_words: [],
    extra_hosts: [],
    cookies_readable_by_page_script: ["theme"],
  };
}

function fixtureSession(): SiteSessionRecord {
  return {
    id: "fixture-session",
    site: "localhost",
    kind: "clone",
    cookies: [
      // httpOnly false on purpose: the runner must force it to true.
      { name: "session", value: IMPORTED_SESSION_VALUE, domain: "localhost", path: "/", expires: -1, httpOnly: false, secure: false, sameSite: "Lax" },
      // Listed in cookies_readable_by_page_script, so it stays page-readable.
      { name: "theme", value: "dark", domain: "localhost", path: "/", expires: -1, httpOnly: false, secure: false, sameSite: "Lax" },
    ],
    userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36",
    locale: "en-US",
    timezoneId: "America/Los_Angeles",
    created_at: new Date().toISOString(),
  };
}

async function openFixtureSite(access: "read" | "act"): Promise<SiteSessionBrowser> {
  const siteBrowser = await runner.openSiteSession({ session: fixtureSession(), recipe: fixtureRecipe(), access });
  openedSiteBrowsers.push(siteBrowser);
  return siteBrowser;
}

function refForTextbox(snapshot: string, accessibleName: string): string {
  const match = new RegExp(`textbox "${accessibleName}" \\[ref=(e\\d+)\\]`).exec(snapshot);
  if (match?.[1] === undefined) throw new Error(`no textbox "${accessibleName}" in snapshot`);
  return match[1];
}

beforeAll(async () => {
  fixtureServer = http.createServer(handleFixtureRequest);
  // No host: Node listens dual-stack, so both "localhost" (::1 or 127.0.0.1) and "127.0.0.1" reach it.
  await new Promise<void>((resolve) => fixtureServer.listen(0, resolve));
  fixturePort = (fixtureServer.address() as AddressInfo).port;
  runner = await JarBrowserRunner.launch();
});

afterAll(async () => {
  await runner.close();
  await new Promise<void>((resolve) => fixtureServer.close(() => resolve()));
});

beforeEach(async () => {
  fixtureRequestLog = [];
  openedSiteBrowsers = [];
  await fs.mkdir(SCRATCH_TEST_ROOT, { recursive: true });
  testDirectory = await fs.mkdtemp(path.join(SCRATCH_TEST_ROOT, "runner-"));
  storeLocation = {
    jarKey: await importJarKey(globalThis.crypto.getRandomValues(new Uint8Array(32))),
    sessionsDirectory: path.join(testDirectory, "sessions"),
  };
});

afterEach(async () => {
  for (const siteBrowser of openedSiteBrowsers) {
    await siteBrowser.closeAndCollectSiteCookies().catch(() => undefined); // already closed by the test
  }
  await fs.rm(testDirectory, { recursive: true, force: true });
});

describe("cookie injection", () => {
  it("sends the cookie to the site but hides it from page JavaScript (HttpOnly forced)", async () => {
    const siteBrowser = await openFixtureSite("read");
    const page = await siteBrowser.newPage();
    await siteBrowser.navigate(page, siteUrl("/whoami"));

    expect(fixtureRequestLog.find((entry) => entry.path === "/whoami")?.hadImportedSessionCookie).toBe(true);
    // Only the recipe's page-readable cookie is visible to the page.
    expect(await page.evaluate(() => document.cookie)).toBe("theme=dark");
  });
});

describe("site lock", () => {
  it("refuses navigate() to another host before any request is sent", async () => {
    const siteBrowser = await openFixtureSite("act");
    const page = await siteBrowser.newPage();
    await expect(siteBrowser.navigate(page, offSiteUrl("/offsite"))).rejects.toMatchObject({ code: "out_of_scope" });
    await expect(siteBrowser.navigate(page, "javascript:document.cookie")).rejects.toMatchObject({ code: "out_of_scope" });
    expect(fixtureRequestLog.filter((entry) => entry.path === "/offsite")).toEqual([]);
  });

  it("aborts a clicked link to another host, but still loads that host's images", async () => {
    const siteBrowser = await openFixtureSite("act");
    const page = await siteBrowser.newPage();
    await siteBrowser.navigate(page, siteUrl("/links"));
    await page.getByRole("link", { name: "Elsewhere" }).click();

    await expect.poll(() => siteBrowser.blockedRequests).toContainEqual({
      reason: "out_of_scope",
      method: "GET",
      url: offSiteUrl("/offsite"),
    });
    expect(fixtureRequestLog.filter((entry) => entry.path === "/offsite")).toEqual([]);
    expect(fixtureRequestLog.some((entry) => entry.host === "127.0.0.1" && entry.path === "/pixel.png")).toBe(true);
  });
});

describe("read access", () => {
  it("blocks a form POST to the site", async () => {
    const siteBrowser = await openFixtureSite("read");
    const page = await siteBrowser.newPage();
    await siteBrowser.navigate(page, siteUrl("/form"));
    await page.getByRole("button", { name: "Save" }).click();

    await expect.poll(() => siteBrowser.blockedRequests).toContainEqual({
      reason: "out_of_scope",
      method: "POST",
      url: siteUrl("/submit"),
    });
    expect(fixtureRequestLog.filter((entry) => entry.method === "POST")).toEqual([]);
  });

  it("allows a GraphQL query body but blocks a mutation", async () => {
    const siteBrowser = await openFixtureSite("read");
    const page = await siteBrowser.newPage();
    await siteBrowser.navigate(page, siteUrl("/form"));
    const postGraphql = (query: string) =>
      page.evaluate(async (graphqlQuery) => {
        try {
          const response = await fetch("/graphql", { method: "POST", body: JSON.stringify({ query: graphqlQuery }) });
          return response.status;
        } catch {
          return "blocked";
        }
      }, query);

    expect(await postGraphql("query { viewer { login } }")).toBe(200);
    expect(await postGraphql("mutation { deleteRepository(id: 1) }")).toBe("blocked");
    expect(fixtureRequestLog.filter((entry) => entry.path === "/graphql")).toHaveLength(1);
  });

  it("lets the same form POST through on an act pass", async () => {
    const siteBrowser = await openFixtureSite("act");
    const page = await siteBrowser.newPage();
    await siteBrowser.navigate(page, siteUrl("/form"));
    await page.getByRole("button", { name: "Save" }).click();
    await expect.poll(() => fixtureRequestLog.some((entry) => entry.method === "POST" && entry.path === "/submit")).toBe(true);
  });
});

describe("always-blocked pages", () => {
  it("refuses /settings/tokens, generic words and recipe paths without loading them", async () => {
    const siteBrowser = await openFixtureSite("act");
    const page = await siteBrowser.newPage();
    for (const blockedPath of ["/settings/tokens", "/account/Two_Factor", "/settings/keys/new"]) {
      await expect(siteBrowser.navigate(page, siteUrl(blockedPath))).rejects.toMatchObject({ code: "blocked_always" });
    }
    expect(fixtureRequestLog).toEqual([]);
  });

  it("replaces a page that redirected to /settings/tokens with about:blank", async () => {
    const siteBrowser = await openFixtureSite("act");
    const page = await siteBrowser.newPage();
    await expect(siteBrowser.navigate(page, siteUrl("/go-to-tokens"))).rejects.toMatchObject({ code: "blocked_always" });
    expect(page.url()).toBe("about:blank");
  });
});

describe("password fields", () => {
  it("refuses to type into a password field and allows other fields", async () => {
    const siteBrowser = await openFixtureSite("act");
    const page = await siteBrowser.newPage();
    await siteBrowser.navigate(page, siteUrl("/form"));
    const snapshot = await siteBrowser.snapshot(page);

    const refusal = await siteBrowser.typeText(page, refForTextbox(snapshot, "Password"), "hunter2").catch((error: unknown) => error);
    expect(refusal).toBeInstanceOf(JarRefusal);
    expect((refusal as JarRefusal).code).toBe("blocked_always");
    await expect(siteBrowser.typeText(page, refForTextbox(snapshot, "Password shown"), "hunter2")).rejects.toMatchObject({
      code: "blocked_always",
    });

    await siteBrowser.typeText(page, refForTextbox(snapshot, "Username"), "octocat");
    expect(await page.locator("input[name=username]").inputValue()).toBe("octocat");
    expect(await page.locator("input[name=password]").inputValue()).toBe("");
  });
});

describe("network results", () => {
  it("records method, URL without query string and status only", async () => {
    const siteBrowser = await openFixtureSite("read");
    const page = await siteBrowser.newPage();
    await siteBrowser.navigate(page, siteUrl("/whoami?token=should-not-appear"));
    const networkRequests = siteBrowser.listNetworkRequests();
    expect(networkRequests).toContainEqual({ method: "GET", url: siteUrl("/whoami"), status: 200 });
    expect(JSON.stringify(networkRequests)).not.toContain("should-not-appear");
  });
});

describe("rotation save", () => {
  it("saves a rotated Set-Cookie when the session ends (never the imported value)", async () => {
    const session = fixtureSession();
    await saveSiteSession(storeLocation, session, "ready");
    const siteBrowser = await openFixtureSite("read");
    const page = await siteBrowser.newPage();
    await siteBrowser.navigate(page, siteUrl("/rotate"));
    const rotatedCookies = await siteBrowser.closeAndCollectSiteCookies();
    await saveRotatedSiteCookies(storeLocation, session, rotatedCookies, "ready");

    const savedSession = await loadSiteSession(storeLocation, "localhost");
    const savedSessionCookie = savedSession.cookies.find((cookie) => cookie.name === "session");
    expect(savedSessionCookie?.value === ROTATED_SESSION_VALUE).toBe(true);
    expect(savedSessionCookie?.httpOnly).toBe(true);
    expect((await listSiteSessions(storeLocation.sessionsDirectory)).map((entry) => entry.site)).toEqual(["localhost"]);
  });
});

describe("no debugging port", () => {
  it("Chrome and its child processes listen on no TCP port", async () => {
    // pgrep and lsof exit 1 when nothing matches; any other failure is a real error.
    const runReturningEmptyWhenNothingMatches = async (command: string, args: string[]): Promise<string> => {
      try {
        return (await execFileAsync(command, args)).stdout;
      } catch (error) {
        if ((error as { code?: unknown }).code === 1) return "";
        throw error;
      }
    };
    // Collect every process under this test worker (Chrome is spawned by it).
    const descendantPids: string[] = [];
    const pidsToVisit = [String(process.pid)];
    while (pidsToVisit.length > 0) {
      const parentPid = pidsToVisit.pop() as string;
      const childPids = (await runReturningEmptyWhenNothingMatches("pgrep", ["-P", parentPid])).split("\n").filter(Boolean);
      descendantPids.push(...childPids);
      pidsToVisit.push(...childPids);
    }
    expect(descendantPids.length).toBeGreaterThan(0);
    const listeningSockets = await runReturningEmptyWhenNothingMatches("lsof", [
      "-a", "-p", descendantPids.join(","), "-iTCP", "-sTCP:LISTEN", "-n", "-P",
    ]);
    expect(listeningSockets).toBe("");
  });
});
