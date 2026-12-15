// The "signed in?" check against a local Node http fixture server: the check
// URL redirects to /login unless the request carries a valid session cookie.

import * as http from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { checkSiteSignedIn } from "../add-site.js";
import type { SiteRecipe } from "../recipes.js";
import { JarBrowserRunner } from "../runner.js";
import type { SiteSessionRecord } from "../site-sessions.js";

let fixtureServer: http.Server;
let fixturePort: number;
let runner: JarBrowserRunner;

beforeAll(async () => {
  fixtureServer = http.createServer((request, response) => {
    const requestPath = new URL(request.url ?? "/", "http://fixture").pathname;
    const signedIn = (request.headers.cookie ?? "").includes("user_session=valid");
    if (requestPath === "/settings/profile" && !signedIn) {
      response.writeHead(302, { location: "/login?return_to=%2Fsettings%2Fprofile" });
      response.end();
      return;
    }
    // Like GitHub, the site rotates its session cookie on every page load.
    response.writeHead(200, { "content-type": "text/html", "set-cookie": "_site_sess=rotated; Path=/; HttpOnly" });
    response.end(`<title>${requestPath}</title>`);
  });
  await new Promise<void>((resolve) => fixtureServer.listen(0, resolve));
  fixturePort = (fixtureServer.address() as AddressInfo).port;
  runner = await JarBrowserRunner.launch();
});

afterAll(async () => {
  await runner.close();
  await new Promise<void>((resolve) => fixtureServer.close(() => resolve()));
});

function fixtureRecipe(): SiteRecipe {
  return {
    check_url: `http://localhost:${fixturePort}/settings/profile`,
    login_url: `http://localhost:${fixturePort}/login`,
    always_blocked: [],
    hold_words: [],
    extra_hosts: [],
  };
}

function fixtureSession(userSessionValue: string): SiteSessionRecord {
  return {
    id: "fixture",
    site: "localhost",
    kind: "clone",
    cookies: [
      { name: "user_session", value: userSessionValue, domain: "localhost", path: "/", expires: -1, httpOnly: true, secure: false, sameSite: "Lax" },
    ],
    userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36",
    locale: "en-US",
    timezoneId: "America/Los_Angeles",
    created_at: new Date().toISOString(),
  };
}

describe("checkSiteSignedIn", () => {
  it("reports ready and returns the rotated cookies when the check URL loads", async () => {
    const result = await checkSiteSignedIn(runner, fixtureSession("valid"), fixtureRecipe());
    expect(result.status).toBe("ready");
    expect(result.rotatedCookies.map((cookie) => cookie.name).sort()).toEqual(["_site_sess", "user_session"]);
  });

  it("reports signed_out when the check URL redirects to the login page", async () => {
    const result = await checkSiteSignedIn(runner, fixtureSession("expired"), fixtureRecipe());
    expect(result.status).toBe("signed_out");
  });
});
