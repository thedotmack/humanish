// Site recipes: per-site knowledge the jar uses for the signed-in check, the
// site lock and the always-blocked list. Files live in
// packages/cookie-jar/recipes/<site>.json (one level above src/ and dist/).

import { promises as fs } from "node:fs";

export interface SiteRecipe {
  /** A page that only loads when signed in (e.g. https://github.com/settings/profile). */
  check_url: string;
  /** Where the site sends signed-out visitors; landing here means signed out. */
  login_url: string;
  /** Path prefixes that are never opened on any pass (account-takeover surfaces). */
  always_blocked: string[];
  /** Site-specific button words that a click must be held for (used by passes). */
  hold_words: string[];
  /** Other hosts the site's pages may navigate to (CDNs, API host). */
  extra_hosts: string[];
  /** Cookie names the site's own JavaScript must read; every other cookie is
   * injected HttpOnly (spec §7.4). Omit when none. */
  cookies_readable_by_page_script?: string[];
}

/** Load recipes/<site>.json, or null when the site has no recipe. */
export async function loadRecipeForSite(site: string): Promise<SiteRecipe | null> {
  if (!/^[a-z0-9.-]+$/.test(site)) {
    throw new Error(`invalid site name: ${JSON.stringify(site)}`);
  }
  const recipeUrl = new URL(`../recipes/${site}.json`, import.meta.url);
  let recipeJson: string;
  try {
    recipeJson = await fs.readFile(recipeUrl, "utf8");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw error;
  }
  return JSON.parse(recipeJson) as SiteRecipe;
}

/** True when a page URL is the recipe's login page (or below it): the site
 * bounced the session to sign-in, i.e. the saved session is signed out. */
export function isLoginPageUrl(pageUrl: string, recipe: SiteRecipe): boolean {
  const pagePath = new URL(pageUrl).pathname;
  const loginPath = new URL(recipe.login_url).pathname;
  return pagePath === loginPath || pagePath.startsWith(`${loginPath}/`);
}
