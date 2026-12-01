#!/usr/bin/env node
// cookie-jar CLI.
//   cookie-jar add <site> --chrome-profile "<Chrome profile directory>"
//   cookie-jar list
//   cookie-jar pair --relay <relay url>
// Never prints cookie values or secrets.

import * as readline from "node:readline/promises";
import { parseArgs } from "node:util";
import { addSiteFromChrome } from "./add-site.js";
import { listChromeProfiles } from "./chrome-import.js";
import { cookieJarPaths } from "./jar-config.js";
import { getOrCreateJarKey, RELAY_DEVICE_SECRET_KEYCHAIN_LOCATION, writeKeychainSecret } from "./keychain.js";
import { pairPhone } from "./pair.js";
import { DEFAULT_SESSIONS_DIRECTORY } from "./session-store.js";
import { listSiteSessions } from "./site-sessions.js";

const USAGE = `usage:
  cookie-jar add <site> --chrome-profile "<Chrome profile directory, e.g. Profile 1>"
  cookie-jar list
  cookie-jar pair --relay <relay url, e.g. https://cookie-jar-relay.<account>.workers.dev>`;

async function runAddCommand(positionals: string[], chromeProfileDirectoryName: string | undefined): Promise<number> {
  const site = positionals[0]?.toLowerCase();
  if (site === undefined || positionals.length !== 1) {
    console.error(USAGE);
    return 2;
  }
  if (chromeProfileDirectoryName === undefined) {
    console.error("Choose the Chrome profile to import from with --chrome-profile. Profiles on this Mac:");
    for (const profile of await listChromeProfiles()) {
      console.error(`  --chrome-profile ${JSON.stringify(profile.directoryName)}   (${profile.displayName})`);
    }
    return 2;
  }
  console.error(
    `Reading ${site} cookies from Chrome ${JSON.stringify(chromeProfileDirectoryName)}. ` +
      `macOS may ask to allow access to "Chrome Safe Storage" (waits up to 120 s).`,
  );
  const result = await addSiteFromChrome({
    site,
    chromeProfileDirectoryName,
    storeLocation: { jarKey: await getOrCreateJarKey(), sessionsDirectory: DEFAULT_SESSIONS_DIRECTORY },
  });
  console.log(`${result.site}: ${result.cookieCount} cookies saved (values not shown), status ${result.status}`);
  return result.status === "ready" ? 0 : 1;
}

async function runListCommand(): Promise<number> {
  const entries = await listSiteSessions(DEFAULT_SESSIONS_DIRECTORY);
  if (entries.length === 0) {
    console.log("The jar is empty. Add a site with: cookie-jar add <site> --chrome-profile <profile>");
    return 0;
  }
  for (const entry of entries) {
    console.log(
      `${entry.site}\t${entry.kind}\t${entry.status}\t${entry.cookie_count} cookies\tupdated ${entry.updated_at}`,
    );
  }
  return 0;
}

async function runPairCommand(relayUrl: string | undefined): Promise<number> {
  if (relayUrl === undefined) {
    console.error(USAGE);
    return 2;
  }
  const config = await pairPhone({
    relayUrl,
    configFile: cookieJarPaths().configFile,
    storeRelayDeviceSecret: (secret) => writeKeychainSecret(RELAY_DEVICE_SECRET_KEYCHAIN_LOCATION, secret),
    confirmMatchCode: async (matchCode) => {
      const prompt = readline.createInterface({ input: process.stdin, output: process.stdout });
      try {
        const answer = await prompt.question(`Your phone should show ${matchCode}. Same code? [y/N] `);
        return answer.trim().toLowerCase() === "y";
      } finally {
        prompt.close();
      }
    },
    print: (line) => console.log(line),
  });
  return config === null ? 1 : 0;
}

async function main(): Promise<number> {
  const { positionals, values } = parseArgs({
    allowPositionals: true,
    options: { "chrome-profile": { type: "string" }, relay: { type: "string" } },
  });
  const [command, ...commandArguments] = positionals;
  if (command === "add") return runAddCommand(commandArguments, values["chrome-profile"]);
  if (command === "list") return runListCommand();
  if (command === "pair") return runPairCommand(values.relay);
  console.error(USAGE);
  return 2;
}

main().then(
  (exitCode) => process.exit(exitCode),
  (error: unknown) => {
    console.error(`cookie-jar: ${error instanceof Error ? error.message : String(error)}`);
    process.exit(1);
  },
);
