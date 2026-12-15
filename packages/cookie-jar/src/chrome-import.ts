// Read ONE site's cookies out of the person's Google Chrome profile.
//
// Uses @steipete/sweet-cookie 0.4.5 `getCookies` (README + dist/types.d.ts):
//   - `browsers: ['chrome']` + `chromiumBrowser: 'chrome'`: only Google
//     Chrome's "Chrome Safe Storage" Keychain entry is read (no Brave prompt).
//   - `profile`: the Chrome profile directory name ("Profile 1").
//   - `timeoutMs`: timeout for the `security find-generic-password` call.
//   - It filters by host in SQL (`WHERE host_key ...`), never selecting every row.
// Its warnings never include cookie values (types.d.ts: "Never includes raw
// cookie values"). Cookie values are never printed or logged here.
// Note: sweet-cookie copies the profile's (still encrypted) Cookies DB into
// os.tmpdir() for the read and deletes the copy afterwards.

import { promises as fs } from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { getCookies, type Cookie } from "@steipete/sweet-cookie";
import { hostIsOnSite } from "./runner.js";
import type { StoredCookie } from "./site-sessions.js";

export const DEFAULT_CHROME_USER_DATA_DIRECTORY = path.join(
  os.homedir(),
  "Library",
  "Application Support",
  "Google",
  "Chrome",
);

// The first read shows a macOS Keychain "Allow" prompt for "Chrome Safe
// Storage" and waits for a person to click it. sweet-cookie's 3 s default
// times out before anyone can; 120 s gives a person time to notice and click.
const CHROME_SAFE_STORAGE_KEYCHAIN_TIMEOUT_MS = 120_000;

export interface ChromeProfile {
  directoryName: string; // e.g. "Profile 1"
  displayName: string; // e.g. "Work"
}

/** Profiles listed in Chrome's `Local State` → `profile.info_cache`. */
export async function listChromeProfiles(
  chromeUserDataDirectory: string = DEFAULT_CHROME_USER_DATA_DIRECTORY,
): Promise<ChromeProfile[]> {
  const localState = JSON.parse(
    await fs.readFile(path.join(chromeUserDataDirectory, "Local State"), "utf8"),
  ) as { profile?: { info_cache?: Record<string, { name?: string }> } };
  const profileInfoCache = localState.profile?.info_cache ?? {};
  return Object.entries(profileInfoCache).map(([directoryName, profileInfo]) => ({
    directoryName,
    displayName: profileInfo.name ?? directoryName,
  }));
}

/** Keep only cookies for the site or its subdomains. */
export function keepOnlySiteCookies(cookies: Cookie[], site: string): Cookie[] {
  return cookies.filter(
    (cookie) => cookie.domain !== undefined && hostIsOnSite(cookie.domain.replace(/^\./, "").toLowerCase(), site),
  );
}

/** sweet-cookie → Playwright cookie shape. sweet-cookie strips the leading dot
 * and reports `hostOnly`; Playwright marks a domain cookie with a leading dot. */
export function toStoredCookie(cookie: Cookie): StoredCookie {
  if (cookie.domain === undefined) {
    throw new Error(`cookie ${JSON.stringify(cookie.name)} has no domain`);
  }
  const bareDomain = cookie.domain.replace(/^\./, "");
  return {
    name: cookie.name,
    value: cookie.value,
    domain: cookie.hostOnly === true ? bareDomain : `.${bareDomain}`,
    path: cookie.path ?? "/",
    expires: cookie.expires ?? -1,
    httpOnly: cookie.httpOnly ?? false,
    secure: cookie.secure ?? false,
    // Chrome treats a cookie with no SameSite attribute as Lax.
    sameSite: cookie.sameSite ?? "Lax",
  };
}

/** Read the site's cookies from one Chrome profile. Throws when the profile
 * is unknown or no cookie for the site was found (with sweet-cookie's
 * value-free warnings). */
export async function readSiteCookiesFromChrome(options: {
  site: string;
  chromeProfileDirectoryName: string;
  chromeUserDataDirectory?: string;
}): Promise<StoredCookie[]> {
  const chromeUserDataDirectory = options.chromeUserDataDirectory ?? DEFAULT_CHROME_USER_DATA_DIRECTORY;
  const profiles = await listChromeProfiles(chromeUserDataDirectory);
  if (!profiles.some((profile) => profile.directoryName === options.chromeProfileDirectoryName)) {
    throw new Error(
      `Chrome profile ${JSON.stringify(options.chromeProfileDirectoryName)} not found; profiles: ` +
        profiles.map((profile) => `${JSON.stringify(profile.directoryName)} (${profile.displayName})`).join(", "),
    );
  }
  const { cookies, warnings } = await getCookies({
    url: `https://${options.site}/`,
    browsers: ["chrome"],
    chromiumBrowser: "chrome",
    profile: path.join(chromeUserDataDirectory, options.chromeProfileDirectoryName),
    timeoutMs: CHROME_SAFE_STORAGE_KEYCHAIN_TIMEOUT_MS,
  });
  const siteCookies = keepOnlySiteCookies(cookies, options.site);
  const profileLabel = JSON.stringify(options.chromeProfileDirectoryName);
  if (siteCookies.length === 0 && warnings.length > 0) {
    throw new Error(`could not read ${options.site} cookies from Chrome profile ${profileLabel}: ${warnings.join(" | ")}`);
  }
  if (siteCookies.length === 0) {
    throw new Error(`no ${options.site} cookies in Chrome profile ${profileLabel} (is it signed in to ${options.site}?)`);
  }
  return siteCookies.map(toStoredCookie);
}

/** Chrome's reduced macOS user-agent string for the installed Chrome version
 * (read from `<user data dir>/Last Version`), so the jar browser presents the
 * same identity the cookies were issued to. */
export async function chromeUserAgent(
  chromeUserDataDirectory: string = DEFAULT_CHROME_USER_DATA_DIRECTORY,
): Promise<string> {
  const chromeVersion = (await fs.readFile(path.join(chromeUserDataDirectory, "Last Version"), "utf8")).trim();
  const chromeMajorVersion = chromeVersion.split(".")[0];
  if (chromeMajorVersion === undefined || !/^\d+$/.test(chromeMajorVersion)) {
    throw new Error(`unexpected Chrome version ${JSON.stringify(chromeVersion)}`);
  }
  return (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) " +
    `Chrome/${chromeMajorVersion}.0.0.0 Safari/537.36`
  );
}
