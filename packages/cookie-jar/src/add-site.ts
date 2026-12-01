// `cookie-jar add <site>`: clone one site's login from Chrome into the jar,
// then check in the jar browser whether it is still signed in.

import { randomUUID } from "node:crypto";
import { chromeUserAgent, readSiteCookiesFromChrome } from "./chrome-import.js";
import { loadRecipeForSite, type SiteRecipe } from "./recipes.js";
import { JarBrowserRunner } from "./runner.js";
import {
  findSiteSessionEntry,
  saveRotatedSiteCookies,
  saveSiteSession,
  type SiteSessionRecord,
  type SiteSessionStatus,
  type SiteSessionStoreLocation,
  type StoredCookie,
} from "./site-sessions.js";

export interface SignedInCheckResult {
  status: "ready" | "signed_out";
  /** The site's cookies after the check visit (sites rotate them on every load). */
  rotatedCookies: StoredCookie[];
}

/** Load the recipe's check URL with a read pass. Landing on the login page
 * (e.g. github.com/settings/profile → /login) means signed out. */
export async function checkSiteSignedIn(
  runner: JarBrowserRunner,
  session: SiteSessionRecord,
  recipe: SiteRecipe,
): Promise<SignedInCheckResult> {
  const siteBrowser = await runner.openSiteSession({ session, recipe, access: "read" });
  let status: SignedInCheckResult["status"];
  try {
    const page = await siteBrowser.newPage();
    await siteBrowser.navigate(page, recipe.check_url);
    const finalPath = new URL(page.url()).pathname;
    const loginPath = new URL(recipe.login_url).pathname;
    status = finalPath === loginPath || finalPath.startsWith(`${loginPath}/`) ? "signed_out" : "ready";
  } catch (error) {
    await siteBrowser.closeAndCollectSiteCookies();
    throw error;
  }
  return { status, rotatedCookies: await siteBrowser.closeAndCollectSiteCookies() };
}

export interface AddSiteResult {
  site: string;
  sessionId: string;
  cookieCount: number;
  status: SiteSessionStatus;
}

export async function addSiteFromChrome(options: {
  site: string;
  chromeProfileDirectoryName: string;
  storeLocation: SiteSessionStoreLocation;
}): Promise<AddSiteResult> {
  const recipe = await loadRecipeForSite(options.site);
  const cookies = await readSiteCookiesFromChrome({
    site: options.site,
    chromeProfileDirectoryName: options.chromeProfileDirectoryName,
  });
  const existingEntry = await findSiteSessionEntry(options.storeLocation.sessionsDirectory, options.site);
  const intlOptions = Intl.DateTimeFormat().resolvedOptions();
  const record: SiteSessionRecord = {
    id: existingEntry?.id ?? randomUUID(),
    site: options.site,
    kind: "clone",
    cookies,
    userAgent: await chromeUserAgent(),
    locale: intlOptions.locale,
    timezoneId: intlOptions.timeZone,
    created_at: new Date().toISOString(),
  };
  // Saved before the check so a failed check never loses the import.
  await saveSiteSession(options.storeLocation, record, "unchecked");
  if (recipe === null) {
    return { site: options.site, sessionId: record.id, cookieCount: cookies.length, status: "unchecked" };
  }

  const runner = await JarBrowserRunner.launch();
  try {
    const checkResult = await checkSiteSignedIn(runner, record, recipe);
    const updatedRecord = await saveRotatedSiteCookies(
      options.storeLocation,
      record,
      checkResult.rotatedCookies,
      checkResult.status,
    );
    return {
      site: options.site,
      sessionId: record.id,
      cookieCount: updatedRecord.cookies.length,
      status: checkResult.status,
    };
  } finally {
    await runner.close();
  }
}
