#!/usr/bin/env node
// cookie-jar CLI.
//   cookie-jar add <site> --chrome-profile "<Chrome profile directory>"
//   cookie-jar list
//   cookie-jar pair --relay <relay url>
//   cookie-jar print-permission-rules
//   cookie-jar install-mcp
// Never prints cookie values or secrets.

import * as readline from "node:readline/promises";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { addSiteFromChrome } from "./add-site.js";
import { listChromeProfiles } from "./chrome-import.js";
import { cookieJarPaths } from "./jar-config.js";
import { getOrCreateJarKey, readKeychainSecret, RELAY_DEVICE_SECRET_KEYCHAIN_LOCATION, writeKeychainSecret } from "./keychain.js";
import { pairPhone } from "./pair.js";
import { DEFAULT_SESSIONS_DIRECTORY } from "./session-store.js";
import { listSiteSessions } from "./site-sessions.js";

const USAGE = `usage:
  cookie-jar add <site> --chrome-profile "<Chrome profile directory, e.g. Profile 1>"
  cookie-jar list
  cookie-jar pair --relay <relay url, e.g. https://cookie-jar-relay.<account>.workers.dev>
  cookie-jar print-permission-rules
  cookie-jar install-mcp`;

// Spec §7 "An agent with an open shell can go around the jar": Claude Code
// deny rules for the known side doors (Chrome's cookie store, the jar's own
// folder, NotebookLM's saved login, the Keychain item reader, and Paradev's
// cookie import / raw CDP commands). Offered, never applied by the jar.
const SUGGESTED_DENY_RULES = [
  "Read(~/Library/Application Support/Google/Chrome/**)",
  "Read(~/Library/Application Support/Cookie Jar/**)",
  "Read(~/.notebooklm/**)",
  "Bash(security find-generic-password *)",
  "Bash(paradev browser import-login *)",
  "Bash(paradev browser cdp *)",
];

function runPrintPermissionRulesCommand(): number {
  console.log(JSON.stringify({ permissions: { deny: SUGGESTED_DENY_RULES } }, null, 2));
  console.error(
    [
      "",
      "Suggested Claude Code deny rules (not applied). To use them, merge the",
      `"deny" list into "permissions" in ~/.claude/settings.json yourself.`,
      "Bash rules are not a security boundary: an agent with a shell can run the",
      "same thing another way. They stop the obvious paths, nothing more.",
    ].join("\n"),
  );
  return 0;
}

/** Single-quote for a POSIX shell (the path may contain spaces). */
function shellQuote(text: string): string {
  return /^[A-Za-z0-9_./-]+$/.test(text) ? text : `'${text.replace(/'/g, `'\\''`)}'`;
}

function runInstallMcpCommand(): number {
  // dist/cli.js and dist/mcp.js sit side by side after `pnpm build`.
  const mcpEntryPath = fileURLToPath(new URL("./mcp.js", import.meta.url));
  console.log(`claude mcp add --transport stdio --scope user cookie-jar -- node ${shellQuote(mcpEntryPath)}`);
  console.error("\nRun the line above to add Cookie Jar to Claude Code (all projects), then check with: claude mcp list");
  return 0;
}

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
    readRelayDeviceSecret: () => readKeychainSecret(RELAY_DEVICE_SECRET_KEYCHAIN_LOCATION),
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
  if (command === "print-permission-rules" && commandArguments.length === 0) return runPrintPermissionRulesCommand();
  if (command === "install-mcp" && commandArguments.length === 0) return runInstallMcpCommand();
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
