// The jar-controlled browser. The cookie is used here, on the trusted side,
// and never handed to the agent: the agent only ever gets wrapped actions
// (navigate, snapshot, type, ...) through these methods.
//
// Guards (plan Phase 3, spec §5 and §7):
//   - one browser per runner, one context per site session
//   - cookies injected HttpOnly unless the recipe lists them as page-readable
//   - site lock: top-level navigations (incl. form posts) only to the site,
//     its subdomains and the recipe's extra hosts
//   - read access: no POST/PUT/PATCH/DELETE to the site, except GraphQL
//     queries posted to the site’s /graphql endpoint
//   - always-blocked pages (recipe paths + generic words) are never opened
//   - typing into a password field is refused
//   - network results carry method, URL without query and status only
//
// Playwright 1.65.1 APIs used (types: playwright-core/types/types.d.ts):
//   chromium.launch({ channel, headless, chromiumSandbox })  https://playwright.dev/docs/api/class-browsertype#browser-type-launch
//   browser.newContext({ serviceWorkers: 'block', ... })      https://playwright.dev/docs/api/class-browser#browser-new-context
//   context.addCookies / context.cookies                      https://playwright.dev/docs/api/class-browsercontext#browser-context-add-cookies
//   context.route(pattern, handler), route.abort(errorCode)   https://playwright.dev/docs/api/class-browsercontext#browser-context-route
//   page.ariaSnapshot({ mode: 'ai' }), page.getByRef(ref)     https://playwright.dev/docs/api/class-page#page-aria-snapshot
//   chromium.launchPersistentContext(dir, options)            https://playwright.dev/docs/api/class-browsertype#browser-type-launch-persistent-context
//   context.request.get(url) → APIResponse.url()/status()     https://playwright.dev/docs/api/class-apirequestcontext#api-request-context-get
//   context.clearCookies()                                    https://playwright.dev/docs/api/class-browsercontext#browser-context-clear-cookies
// Playwright drives Chrome over a pipe by default (no TCP debugging port);
// this file never passes --remote-debugging-* or --user-data-dir.

import { Kind, parse } from "graphql";
import { chromium, type Browser, type BrowserContext, type Page, type Request, type Route } from "playwright";
import { isLoginPageUrl, type SiteRecipe } from "./recipes.js";
import type { SiteSessionRecord, StoredCookie } from "./site-sessions.js";

export type PassAccess = "read" | "act";
export type RefusalCode = "out_of_scope" | "blocked_always";

/** A guard said no. `code` is the agent-facing error (spec §6). */
export class JarRefusal extends Error {
  constructor(
    readonly code: RefusalCode,
    message: string,
  ) {
    super(message);
  }
}

export interface BlockedRequestRecord {
  reason: RefusalCode;
  method: string;
  url: string; // without query string
}

export interface NetworkRequestRecord {
  method: string;
  url: string; // without query string
  status: number;
}

// Spec §5 "Always blocked on every pass": generic URL words for password,
// 2FA, token/API-key, OAuth consent, account deletion and export pages.
const GENERIC_ALWAYS_BLOCKED_WORDS = [
  "password",
  "2fa",
  "two-factor",
  "security",
  "tokens",
  "api-keys",
  "oauth/authorize",
  "delete account",
  "export",
];

const READ_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

// Spec §7.3: never shown to the agent.
const HEADERS_NEVER_RETURNED = new Set(["cookie", "set-cookie", "authorization"]);

/** `origin + path` for http(s) URLs; only the scheme for anything else. Query
 * strings and fragments can carry tokens, so they are never recorded. */
export function urlWithoutQuery(url: string): string {
  const parsedUrl = new URL(url);
  if (parsedUrl.protocol !== "http:" && parsedUrl.protocol !== "https:") {
    return parsedUrl.protocol;
  }
  return `${parsedUrl.origin}${parsedUrl.pathname}`;
}

export function hostIsOnSite(host: string, site: string): boolean {
  return host === site || host.endsWith(`.${site}`);
}

// Lowercase, percent-decode and fold '-', '_', '+' and whitespace to one
// space, so "two-factor", "two_factor" and "Two%20Factor" all match.
function normalizeForWordMatch(text: string): string {
  let decodedText = text;
  try {
    decodedText = decodeURIComponent(text);
  } catch {
    // Malformed %-escape: match the raw text instead (still lowercased below).
  }
  return decodedText.toLowerCase().replace(/[-_+\s]+/g, " ");
}

const NORMALIZED_GENERIC_ALWAYS_BLOCKED_WORDS = GENERIC_ALWAYS_BLOCKED_WORDS.map(normalizeForWordMatch);

export function isAlwaysBlockedUrl(url: URL, site: string, recipe: SiteRecipe | null): boolean {
  const lowercasePath = url.pathname.toLowerCase();
  if (
    recipe !== null &&
    hostIsOnSite(url.hostname, site) &&
    recipe.always_blocked.some((blockedPathPrefix) => lowercasePath.startsWith(blockedPathPrefix.toLowerCase()))
  ) {
    return true;
  }
  const normalizedPath = normalizeForWordMatch(url.pathname);
  return NORMALIZED_GENERIC_ALWAYS_BLOCKED_WORDS.some((word) => normalizedPath.includes(word));
}

/** Only explicit, query-only GraphQL documents on the site's GraphQL endpoint. */
export function isGraphqlReadOnlyBody(postData: string | null): boolean {
  if (!postData || postData.length > 1_000_000) return false;
  try {
    const parsed: unknown = JSON.parse(postData);
    const operations = Array.isArray(parsed) ? parsed : [parsed];
    return operations.length > 0 && operations.every((operation) => {
      const query = (operation as { query?: unknown } | null)?.query;
      if (typeof query !== "string") return false;
      const { definitions } = parse(query, { noLocation: true, maxTokens: 20000 });
      return definitions.some((d) => d.kind === Kind.OPERATION_DEFINITION) &&
        definitions.every((d) => d.kind === Kind.FRAGMENT_DEFINITION ||
          (d.kind === Kind.OPERATION_DEFINITION && d.operation === "query"));
    });
  } catch {
    return false;
  }
}

export interface RequestFacts {
  url: string;
  method: string;
  isNavigation: boolean;
  isTopLevelFrame: boolean;
  postData: string | null;
}

export interface SiteRules {
  site: string;
  recipe: SiteRecipe | null;
  access: PassAccess;
}

/** Decide one request: null = allowed, otherwise the refusal code. */
export function decideRequest(request: RequestFacts, rules: SiteRules): RefusalCode | null {
  const parsedUrl = new URL(request.url);
  const hostIsAllowed =
    hostIsOnSite(parsedUrl.hostname, rules.site) ||
    (rules.recipe?.extra_hosts.includes(parsedUrl.hostname) ?? false);
  if (request.isNavigation) {
    if (request.isTopLevelFrame && !hostIsAllowed) return "out_of_scope";
    if (isAlwaysBlockedUrl(parsedUrl, rules.site, rules.recipe)) return "blocked_always";
  }
  if (
    rules.access === "read" &&
    hostIsAllowed &&
    !READ_METHODS.has(request.method.toUpperCase()) &&
    !(request.method === "POST" && parsedUrl.hostname === rules.site &&
      parsedUrl.pathname === "/graphql" && !parsedUrl.search && isGraphqlReadOnlyBody(request.postData))
  ) {
    return "out_of_scope";
  }
  return null;
}

type PlaywrightAddCookie = Parameters<BrowserContext["addCookies"]>[0][number];

function toInjectedCookie(cookie: StoredCookie, pageReadableCookieNames: string[]): PlaywrightAddCookie {
  const httpOnly = pageReadableCookieNames.includes(cookie.name) ? cookie.httpOnly : true;
  if (cookie.name.startsWith("__Host-")) {
    // A __Host- cookie must have no Domain attribute, path "/" and Secure, so it
    // is set by URL (rule copied from endless src/box/cookie-inject.mjs toCookieParam).
    return {
      name: cookie.name,
      value: cookie.value,
      url: `https://${cookie.domain.replace(/^\./, "")}/`,
      expires: cookie.expires,
      httpOnly,
      sameSite: cookie.sameSite,
    };
  }
  return { ...cookie, httpOnly };
}

export class JarBrowserRunner {
  private constructor(private readonly browser: Browser) {}

  /** One Chrome per runner. `channel: "chrome"` runs the installed Google
   * Chrome (the same browser the cookies were imported from) instead of
   * Playwright's bundled build. */
  static async launch(): Promise<JarBrowserRunner> {
    const browser = await chromium.launch({ channel: "chrome", headless: true, chromiumSandbox: true });
    return new JarBrowserRunner(browser);
  }

  /** A fresh context holding one site session's cookies and guards. */
  async openSiteSession(options: {
    session: SiteSessionRecord;
    recipe: SiteRecipe | null;
    access: PassAccess;
  }): Promise<SiteSessionBrowser> {
    const context = await this.browser.newContext({
      serviceWorkers: "block",
      userAgent: options.session.userAgent,
      locale: options.session.locale,
      timezoneId: options.session.timezoneId,
    });
    const pageReadableCookieNames = options.recipe?.cookies_readable_by_page_script ?? [];
    await context.addCookies(
      options.session.cookies.map((cookie) => toInjectedCookie(cookie, pageReadableCookieNames)),
    );
    const siteSessionBrowser = new SiteSessionBrowser(context, {
      site: options.session.site,
      recipe: options.recipe,
      access: options.access,
    });
    await siteSessionBrowser.installGuards();
    return siteSessionBrowser;
  }

  async close(): Promise<void> {
    await this.browser.close();
  }
}

/**
 * Chrome started on a profile folder (`launchPersistentContext`) keeps the
 * profile's session cookies (no expiry) after its last tab closes on macOS,
 * where Chrome keeps running with no window. On Linux it does not: the
 * browser keeps running, but once the last tab has closed the profile's
 * session cookies are gone (GitHub Actions ubuntu-latest, installed Chrome,
 * headless: a cookie added before the fork closed its only tab was not sent
 * by the next tab, and a person window whose only tab closed returned no
 * cookies). So a fork session keeps its start tab open, and a person window
 * remembers its cookies while a tab is open (PersonWindow).
 */
const CHROME_KEEPS_SESSION_COOKIES_WITH_NO_TAB_OPEN = process.platform === "darwin";

/** A fork's session (spec §9): its own unpacked profile folder in its own
 * headless Chrome, with the same guards as a clone. The record's cookies are
 * added on top, HttpOnly (spec §7.4) as for a clone: Chrome does not write
 * session cookies (no expiry) into the profile when it exits, and many sites
 * keep the login in one, so the record (collected from the live browser just
 * before the profile was sealed) is the source for cookies and the profile
 * for everything else. Closing the returned context also closes that Chrome. */
export async function openForkSession(options: {
  session: SiteSessionRecord;
  profileFolder: string;
  recipe: SiteRecipe | null;
  access: PassAccess;
}): Promise<SiteSessionBrowser> {
  const context = await chromium.launchPersistentContext(options.profileFolder, {
    channel: "chrome",
    headless: true,
    chromiumSandbox: true,
    serviceWorkers: "block",
    userAgent: options.session.userAgent,
    locale: options.session.locale,
    timezoneId: options.session.timezoneId,
  });
  const pageReadableCookieNames = options.recipe?.cookies_readable_by_page_script ?? [];
  await context.addCookies(options.session.cookies.map((cookie) => toInjectedCookie(cookie, pageReadableCookieNames)));
  // A persistent context starts with one blank tab. It stays open for the
  // whole pass (the pass opens its own tabs) so the profile never has zero
  // tabs: see CHROME_KEEPS_SESSION_COOKIES_WITH_NO_TAB_OPEN.
  const siteSessionBrowser = new SiteSessionBrowser(context, {
    site: options.session.site,
    recipe: options.recipe,
    access: options.access,
  });
  await siteSessionBrowser.installGuards();
  return siteSessionBrowser;
}

/** True when the recipe's check URL loads in this context without landing on
 * the login page (the same test as `cookie-jar add`). The request uses the
 * context's cookies (Playwright APIRequestContext) and follows redirects, so
 * `response.url()` is where the site finally sent it. */
export async function contextIsSignedIn(context: BrowserContext, recipe: SiteRecipe): Promise<boolean> {
  const response = await context.request.get(recipe.check_url, { failOnStatusCode: false });
  return response.ok() && !isLoginPageUrl(response.url(), recipe);
}

/**
 * A Chrome window on the Mac that the person, not the agent, uses: to log in
 * when a site has no session (spec §3c, §8 route 3) or for a captcha/2FA step
 * mid-task (`hand_browser_to_human`). It runs the installed Chrome with its
 * own profile folder and without the automation flag, the way NotebookLM's
 * login does (spec §9): Google's sign-in page often refuses browsers flagged
 * as automated. No site lock: it is the person's own window.
 *
 * `headless` exists for tests only (CI has no screen); the jar passes false.
 */
export class PersonWindow {
  private openPageCount = 0;
  private closedListeners: Array<() => void> = [];
  private contextClosed = false;
  // The window's cookies as last read while a tab was open, for platforms
  // where they are gone once the last tab closes
  // (CHROME_KEEPS_SESSION_COOKIES_WITH_NO_TAB_OPEN). Re-read after each
  // response (that is when Set-Cookie lands) and each top-level page load.
  private cookiesWhileATabWasOpen: PlaywrightCookie[] = [];
  private cookieReadsStarted = 0;
  private newestCookieReadApplied = 0;
  readonly closed: Promise<void>;

  private constructor(
    readonly context: BrowserContext,
    readonly userAgent: string,
  ) {
    this.closed = new Promise((resolve) => this.closedListeners.push(resolve));
    const trackPage = (page: Page) => {
      this.openPageCount += 1;
      page.on("close", () => {
        this.openPageCount -= 1;
        // Closing the window closes its tabs; on macOS Chrome keeps running
        // with no window, so "no tab left" is the person's "I'm done".
        if (this.openPageCount === 0) this.markClosed();
      });
    };
    context.pages().forEach(trackPage);
    context.on("page", trackPage);
    context.on("close", () => {
      this.contextClosed = true;
      this.markClosed();
    });
    this.rememberCookies();
    context.on("response", () => this.rememberCookies());
    this.onPageLoaded(() => this.rememberCookies());
  }

  private rememberCookies(): void {
    if (this.contextClosed || this.openPageCount === 0) return;
    const readNumber = ++this.cookieReadsStarted;
    this.context.cookies().then(
      (cookies) => {
        // Reads can finish out of order; an older read never replaces a newer one.
        if (readNumber < this.newestCookieReadApplied) return;
        this.newestCookieReadApplied = readNumber;
        this.cookiesWhileATabWasOpen = cookies;
      },
      (error: unknown) => {
        // A read still running when Chrome quits fails; that is expected.
        if (!this.contextClosed) throw error;
      },
    );
  }

  static async open(options: {
    profileFolder: string;
    startUrl: string;
    cookies: StoredCookie[];
    headless: boolean;
  }): Promise<PersonWindow> {
    const context = await chromium.launchPersistentContext(options.profileFolder, {
      channel: "chrome",
      headless: options.headless,
      chromiumSandbox: true,
      // Spec §9: drop the automation flag for a person's login.
      ignoreDefaultArgs: ["--enable-automation"],
      args: ["--disable-blink-features=AutomationControlled"],
      // A real window: the page follows the window size instead of a fixed 1280x720.
      viewport: null,
    });
    try {
      if (options.cookies.length > 0) await context.addCookies(options.cookies);
      const page = context.pages()[0] ?? (await context.newPage());
      // Read on about:blank (trusted side, before any site loads): the
      // installed Chrome's real user agent, reused when a fork runs headless.
      const userAgent = await page.evaluate(() => navigator.userAgent);
      const personWindow = new PersonWindow(context, userAgent);
      await page.goto(options.startUrl);
      return personWindow;
    } catch (error) {
      await context.close();
      throw error;
    }
  }

  get isOpen(): boolean {
    return !this.contextClosed;
  }

  private markClosed(): void {
    for (const listener of this.closedListeners.splice(0)) listener();
  }

  /** Calls the listener after each top-level page load in the window. */
  onPageLoaded(listener: () => void): void {
    const watchPage = (page: Page) =>
      page.on("framenavigated", (frame) => {
        if (frame.parentFrame() === null) listener();
      });
    this.context.pages().forEach(watchPage);
    this.context.on("page", watchPage);
  }

  /** The window's cookies for the site. On macOS: read live, and empty once
   * Chrome has quit. Elsewhere, once no tab is open: the cookies last read
   * while one was (CHROME_KEEPS_SESSION_COOKIES_WITH_NO_TAB_OPEN). */
  async collectSiteCookies(site: string): Promise<StoredCookie[]> {
    let cookies: PlaywrightCookie[];
    if (this.isOpen && (this.openPageCount > 0 || CHROME_KEEPS_SESSION_COOKIES_WITH_NO_TAB_OPEN)) cookies = await this.context.cookies();
    else if (CHROME_KEEPS_SESSION_COOKIES_WITH_NO_TAB_OPEN) cookies = [];
    else cookies = this.cookiesWhileATabWasOpen;
    return cookies.filter((cookie) => hostIsOnSite(cookie.domain.replace(/^\./, ""), site)).map(toStoredCookie);
  }

  /** URL of the window's last open tab, or null when none is open. */
  currentUrl(): string | null {
    return this.isOpen ? (this.context.pages().at(-1)?.url() ?? null) : null;
  }

  async close(): Promise<void> {
    if (this.isOpen) await this.context.close();
  }
}

type PlaywrightCookie = Awaited<ReturnType<BrowserContext["cookies"]>>[number];

function toStoredCookie(cookie: PlaywrightCookie): StoredCookie {
  return {
    name: cookie.name,
    value: cookie.value,
    domain: cookie.domain,
    path: cookie.path,
    expires: cookie.expires,
    httpOnly: cookie.httpOnly,
    secure: cookie.secure,
    sameSite: cookie.sameSite,
  };
}

export class SiteSessionBrowser {
  readonly blockedRequests: BlockedRequestRecord[] = [];
  private readonly networkRequests: NetworkRequestRecord[] = [];

  constructor(
    private readonly context: BrowserContext,
    private readonly rules: SiteRules,
  ) {}

  /** @internal called once by JarBrowserRunner.openSiteSession. */
  async installGuards(): Promise<void> {
    this.context.on("response", (response) => {
      this.networkRequests.push({
        method: response.request().method(),
        url: urlWithoutQuery(response.url()),
        status: response.status(),
      });
    });
    await this.context.route("**/*", (route: Route, request: Request) => this.guardRequest(route, request));
  }

  private async guardRequest(route: Route, request: Request): Promise<void> {
    const refusal = decideRequest(
      {
        url: request.url(),
        method: request.method(),
        isNavigation: request.isNavigationRequest(),
        isTopLevelFrame: request.isNavigationRequest() && request.frame().parentFrame() === null,
        postData: request.postData(),
      },
      this.rules,
    );
    if (refusal === null) {
      await route.fallback();
      return;
    }
    this.blockedRequests.push({ reason: refusal, method: request.method(), url: urlWithoutQuery(request.url()) });
    await route.abort("blockedbyclient");
  }

  private refuse(code: RefusalCode, method: string, url: string, message: string): never {
    this.blockedRequests.push({ reason: code, method, url: urlWithoutQuery(url) });
    throw new JarRefusal(code, message);
  }

  async newPage(): Promise<Page> {
    return this.context.newPage();
  }

  /** Open a URL in the page, refusing off-site and always-blocked URLs. */
  async navigate(page: Page, url: string): Promise<void> {
    const parsedUrl = new URL(url);
    if (parsedUrl.protocol !== "http:" && parsedUrl.protocol !== "https:") {
      this.refuse("out_of_scope", "GET", url, `only http(s) URLs can be opened, got ${parsedUrl.protocol}`);
    }
    const refusal = decideRequest(
      { url, method: "GET", isNavigation: true, isTopLevelFrame: true, postData: null },
      this.rules,
    );
    if (refusal !== null) {
      this.refuse(refusal, "GET", url, `${urlWithoutQuery(url)} is ${refusal} for a ${this.rules.site} pass`);
    }
    const blockedCountBeforeNavigation = this.blockedRequests.length;
    try {
      // Playwright's default navigation timeout (30 s) is kept.
      await page.goto(url);
    } catch (error) {
      // A guard aborted the navigation (e.g. a hop the route handler saw):
      // report the guard's reason instead of Chrome's net::ERR_BLOCKED_BY_CLIENT.
      const blockedNavigation = this.blockedRequests.slice(blockedCountBeforeNavigation).find((blocked) => blocked.method === "GET");
      if (blockedNavigation !== undefined) {
        throw new JarRefusal(blockedNavigation.reason, `${blockedNavigation.url} is ${blockedNavigation.reason} for a ${this.rules.site} pass`);
      }
      throw error;
    }
    await this.assertPageIsInScope(page);
  }

  /** Redirects are not routed (Playwright calls a route handler only for the
   * first URL of a redirect chain), so after any navigation the final URL is
   * checked too. An out-of-scope page is replaced with about:blank before
   * anything from it can reach the agent. */
  async assertPageIsInScope(page: Page): Promise<void> {
    const finalUrl = page.url();
    if (finalUrl === "about:blank") return;
    const refusal = decideRequest(
      { url: finalUrl, method: "GET", isNavigation: true, isTopLevelFrame: true, postData: null },
      this.rules,
    );
    if (refusal === null) return;
    await page.goto("about:blank");
    this.refuse(refusal, "GET", finalUrl, `redirected to ${urlWithoutQuery(finalUrl)}, which is ${refusal}`);
  }

  /** Aria snapshot with [ref=eN] element references for the agent. */
  async snapshot(page: Page): Promise<string> {
    return page.ariaSnapshot({ mode: "ai" });
  }

  /** Type into the element with this snapshot ref. Password fields are refused. */
  async typeText(page: Page, ref: string, text: string): Promise<void> {
    const target = page.getByRef(ref);
    const typeAttribute = (await target.getAttribute("type"))?.toLowerCase();
    // autocomplete="current-password"/"new-password" also catches a password
    // field whose "show password" toggle switched it to type="text".
    const autocompleteAttribute = (await target.getAttribute("autocomplete"))?.toLowerCase() ?? "";
    if (typeAttribute === "password" || autocompleteAttribute.includes("password")) {
      throw new JarRefusal("blocked_always", "typing into a password field is never allowed");
    }
    await target.fill(text);
  }

  listNetworkRequests(): NetworkRequestRecord[] {
    return [...this.networkRequests];
  }

  /**
   * fetch_with_pass: an HTTP request sent by this browser context
   * (`context.request`, which "will populate request cookies from the context
   * and update context cookies from the response", Playwright 1.65.1
   * APIRequestContext.fetch). Such requests do not pass through
   * context.route, so the same site lock, always-blocked and read rules are
   * applied here, as for a top-level navigation. Redirects are not followed
   * (`maxRedirects: 0`): each hop would need its own check, so the 3xx is
   * returned and the agent asks again. Cookie, Set-Cookie and Authorization
   * headers are removed from what is returned (spec §7.3).
   */
  async fetchWithSession(request: {
    url: string;
    method: string;
    body: string | null;
    headers: Record<string, string>;
  }): Promise<{ status: number; headers: Record<string, string>; bodyText: string }> {
    const method = request.method.toUpperCase();
    const parsedUrl = new URL(request.url);
    if (parsedUrl.protocol !== "http:" && parsedUrl.protocol !== "https:") {
      this.refuse("out_of_scope", method, request.url, `only http(s) URLs can be fetched, got ${parsedUrl.protocol}`);
    }
    const refusal = decideRequest(
      { url: request.url, method, isNavigation: true, isTopLevelFrame: true, postData: request.body },
      this.rules,
    );
    if (refusal !== null) {
      this.refuse(refusal, method, request.url, `${method} ${urlWithoutQuery(request.url)} is ${refusal} for a ${this.rules.access} pass on ${this.rules.site}`);
    }
    const response = await this.context.request.fetch(request.url, {
      method,
      headers: request.headers,
      maxRedirects: 0,
      failOnStatusCode: false,
      ...(request.body === null ? {} : { data: request.body }),
    });
    const returnedHeaders = Object.fromEntries(
      Object.entries(response.headers()).filter(([headerName]) => !HEADERS_NEVER_RETURNED.has(headerName.toLowerCase())),
    );
    this.networkRequests.push({ method, url: urlWithoutQuery(request.url), status: response.status() });
    return { status: response.status(), headers: returnedHeaders, bodyText: await response.text() };
  }

  /** The site's current cookies (for the rotation save). Cookies of other
   * hosts (CDNs, extra hosts) are not kept. */
  async collectSiteCookies(): Promise<StoredCookie[]> {
    const browserCookies = await this.context.cookies();
    return browserCookies
      .filter((cookie) => hostIsOnSite(cookie.domain.replace(/^\./, ""), this.rules.site))
      .map(toStoredCookie);
  }

  /** After the person used the session in their own window (hand-off), make
   * the pass's browser use the cookies the window ended with. */
  async replaceSiteCookies(cookies: StoredCookie[]): Promise<void> {
    const pageReadableCookieNames = this.rules.recipe?.cookies_readable_by_page_script ?? [];
    await this.context.clearCookies();
    await this.context.addCookies(cookies.map((cookie) => toInjectedCookie(cookie, pageReadableCookieNames)));
  }

  /** Read the site's current cookies, then close the context. */
  async closeAndCollectSiteCookies(): Promise<StoredCookie[]> {
    const siteCookies = await this.collectSiteCookies();
    await this.context.close();
    return siteCookies;
  }
}
