// Chrome import, tested with fixture cookie arrays and a fixture Chrome user
// data folder under the repo's gitignored .scratch/. The real Chrome profile
// and the Keychain are never touched here.

import type { Cookie } from "@steipete/sweet-cookie";
import { promises as fs } from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  chromeUserAgent,
  keepOnlySiteCookies,
  listChromeProfiles,
  readSiteCookiesFromChrome,
  toStoredCookie,
} from "../chrome-import.js";
import { loadRecipeForSite } from "../recipes.js";
import { decideRequest } from "../runner.js";

const SCRATCH_TEST_ROOT = fileURLToPath(new URL("../../../../.scratch/cookie-jar-tests/", import.meta.url));

const FIXTURE_COOKIES: Cookie[] = [
  { name: "user_session", value: "fixture-1", domain: "github.com", hostOnly: true, path: "/", secure: true, httpOnly: true, sameSite: "Lax", expires: 1_900_000_000 },
  { name: "logged_in", value: "fixture-2", domain: "github.com", hostOnly: false, path: "/", secure: true, httpOnly: true, sameSite: "Lax" },
  { name: "gist_session", value: "fixture-3", domain: "gist.github.com", hostOnly: true, path: "/", secure: true, httpOnly: true },
  { name: "other_site", value: "fixture-4", domain: "notgithub.com", hostOnly: false },
  { name: "lookalike", value: "fixture-5", domain: "github.com.evil.example", hostOnly: true },
  { name: "google", value: "fixture-6", domain: "google.com", hostOnly: false },
  { name: "no_domain", value: "fixture-7", url: "https://github.com" },
];

describe("keepOnlySiteCookies", () => {
  it("keeps the site and its subdomains and drops every other site's cookies", () => {
    expect(keepOnlySiteCookies(FIXTURE_COOKIES, "github.com").map((cookie) => cookie.name)).toEqual([
      "user_session",
      "logged_in",
      "gist_session",
    ]);
  });
});

describe("toStoredCookie", () => {
  it("keeps host-only cookies host-only and marks domain cookies with a leading dot", () => {
    const [userSession, loggedIn, gistSession] = keepOnlySiteCookies(FIXTURE_COOKIES, "github.com").map(toStoredCookie);
    expect(userSession).toMatchObject({ domain: "github.com", path: "/", expires: 1_900_000_000, httpOnly: true, secure: true, sameSite: "Lax" });
    expect(loggedIn).toMatchObject({ domain: ".github.com", expires: -1 });
    expect(gistSession).toMatchObject({ domain: "gist.github.com", sameSite: "Lax" });
  });
});

describe("fixture Chrome user data folder", () => {
  let chromeUserDataDirectory: string;

  beforeEach(async () => {
    await fs.mkdir(SCRATCH_TEST_ROOT, { recursive: true });
    chromeUserDataDirectory = await fs.mkdtemp(path.join(SCRATCH_TEST_ROOT, "chrome-"));
    await fs.writeFile(
      path.join(chromeUserDataDirectory, "Local State"),
      JSON.stringify({ profile: { info_cache: { "Profile 1": { name: "Az" }, "Profile 10": { name: "cmem.ai" } } } }),
    );
    await fs.writeFile(path.join(chromeUserDataDirectory, "Last Version"), "159.0.8154.33\n");
  });

  afterEach(async () => {
    await fs.rm(chromeUserDataDirectory, { recursive: true, force: true });
  });

  it("lists profiles with their display names from Local State", async () => {
    expect(await listChromeProfiles(chromeUserDataDirectory)).toEqual([
      { directoryName: "Profile 1", displayName: "Az" },
      { directoryName: "Profile 10", displayName: "cmem.ai" },
    ]);
  });

  it("refuses an unknown profile and names the real ones", async () => {
    await expect(
      readSiteCookiesFromChrome({ site: "github.com", chromeProfileDirectoryName: "Default", chromeUserDataDirectory }),
    ).rejects.toThrow('Chrome profile "Default" not found; profiles: "Profile 1" (Az), "Profile 10" (cmem.ai)');
  });

  it("builds Chrome's reduced user agent from Last Version", async () => {
    expect(await chromeUserAgent(chromeUserDataDirectory)).toBe(
      "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36",
    );
  });
});

describe("github.com recipe", () => {
  it("allows its own check URL and blocks its account-security pages", async () => {
    const recipe = await loadRecipeForSite("github.com");
    expect(recipe).not.toBeNull();
    const rules = { site: "github.com", recipe, access: "read" as const };
    const decideNavigation = (url: string) =>
      decideRequest({ url, method: "GET", isNavigation: true, isTopLevelFrame: true, postData: null }, rules);

    expect(decideNavigation(recipe!.check_url)).toBeNull();
    expect(decideNavigation("https://github.com/notifications")).toBeNull();
    expect(decideNavigation("https://github.com/settings/tokens/new")).toBe("blocked_always");
    expect(decideNavigation("https://github.com/settings/apps/authorizations")).toBe("blocked_always");
    expect(decideNavigation("https://github.com/sessions")).toBe("blocked_always");
    expect(decideNavigation("https://avatars.githubusercontent.com/u/1")).toBeNull();
    expect(decideNavigation("https://example.com/")).toBe("out_of_scope");
  });

  it("has no recipe for an unknown site and rejects path-like site names", async () => {
    expect(await loadRecipeForSite("example.com")).toBeNull();
    await expect(loadRecipeForSite("../package")).rejects.toThrow("invalid site name");
  });
});
