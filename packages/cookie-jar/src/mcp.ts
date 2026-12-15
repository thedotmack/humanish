#!/usr/bin/env node
// Cookie Jar MCP server (stdio) process: reads the jar key and pairing,
// connects to the relay and serves the tools from mcp-tools.ts.
//
// @modelcontextprotocol/sdk 1.32.2 APIs used (plan Phase 0):
//   server.connect(new StdioServerTransport()), server.server.getClientVersion().
//
// Install (plan Phase 0, Claude Code docs; `cookie-jar install-mcp` prints it):
//   claude mcp add --transport stdio --scope user cookie-jar -- node <abs>/dist/mcp.js

import { execFile } from "node:child_process";
import * as os from "node:os";
import { promisify } from "node:util";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import type { RequestingAgent } from "cookie-jar-relay/protocol";
import { phoneRelyingPartyFromConfig } from "./approvals.js";
import { AuditLog } from "./audit.js";
import { removeAbandonedForkWorkFolders } from "./fork-profile.js";
import { cookieJarPaths, readJarConfig } from "./jar-config.js";
import { getOrCreateJarKey, readKeychainSecret, RELAY_DEVICE_SECRET_KEYCHAIN_LOCATION } from "./keychain.js";
import { createCookieJarMcpServer } from "./mcp-tools.js";
import { ONE_TASK_PASS_LIFETIME_MS, PassManager } from "./passes.js";
import { loadRecipeForSite } from "./recipes.js";
import { RelayConnection } from "./relay-client.js";
import { JarBrowserRunner, PersonWindow } from "./runner.js";
import { importJarKey } from "./session-crypto.js";

const execFileAsync = promisify(execFile);

// `ps`/`lsof` answer in milliseconds; 5 s only guards against a hang.
const PROCESS_LOOKUP_TIMEOUT_MS = 5_000;

// ---- process wiring -------------------------------------------------------------------

async function runProcessLookup(command: string, args: string[]): Promise<string> {
  try {
    return (await execFileAsync(command, args, { timeout: PROCESS_LOOKUP_TIMEOUT_MS })).stdout.trim();
  } catch (error) {
    return `unknown (${command} failed: ${error instanceof Error ? error.message.split("\n")[0] : String(error)})`;
  }
}

/** Spec §4 "Who's asking": the MCP client's name plus the program and folder
 * of the parent process (the agent that started this server). */
async function describeRequestingAgent(server: McpServer): Promise<RequestingAgent> {
  const parentPid = String(process.ppid);
  const parentCommandPath = await runProcessLookup("ps", ["-o", "comm=", "-p", parentPid]);
  const lsofOutput = await runProcessLookup("lsof", ["-a", "-p", parentPid, "-d", "cwd", "-Fn"]);
  const workingDirectory = lsofOutput.split("\n").find((line) => line.startsWith("n"))?.slice(1) ?? lsofOutput;
  const home = os.homedir();
  return {
    client_name: server.server.getClientVersion()?.name ?? "unknown MCP client",
    command: parentCommandPath.split("/").at(-1) ?? parentCommandPath,
    working_directory: workingDirectory.startsWith(home) ? `~${workingDirectory.slice(home.length)}` : workingDirectory,
  };
}

/** The jar key and relay device secret come from the Keychain. Tests run
 * without the Keychain (and on Linux CI): COOKIE_JAR_TEST_ONLY_SECRETS holds
 * them as JSON, honoured only together with COOKIE_JAR_HOME so it can never
 * apply to the real jar folder. */
async function loadSecrets(): Promise<{ jarKey: CryptoKey; relayDeviceSecret: string | null }> {
  const testOnlySecretsJson = process.env.COOKIE_JAR_TEST_ONLY_SECRETS;
  if (testOnlySecretsJson !== undefined) {
    if (process.env.COOKIE_JAR_HOME === undefined) {
      throw new Error("COOKIE_JAR_TEST_ONLY_SECRETS is only honoured together with COOKIE_JAR_HOME");
    }
    const testOnlySecrets = JSON.parse(testOnlySecretsJson) as { jar_key_base64: string; relay_device_secret: string | null };
    return {
      jarKey: await importJarKey(Buffer.from(testOnlySecrets.jar_key_base64, "base64")),
      relayDeviceSecret: testOnlySecrets.relay_device_secret,
    };
  }
  return {
    jarKey: await getOrCreateJarKey(),
    relayDeviceSecret: await readKeychainSecret(RELAY_DEVICE_SECRET_KEYCHAIN_LOCATION),
  };
}

/** Plan Phase 8 needs short passes to test expiry: COOKIE_JAR_ONE_TASK_LIFETIME_SECONDS
 * replaces the one_task lifetime (default 1 h, spec §5). */
function oneTaskLifetimeMs(): number {
  const overrideSeconds = process.env.COOKIE_JAR_ONE_TASK_LIFETIME_SECONDS;
  if (overrideSeconds === undefined) return ONE_TASK_PASS_LIFETIME_MS;
  const seconds = Number(overrideSeconds);
  if (!Number.isFinite(seconds) || seconds <= 0) throw new Error(`COOKIE_JAR_ONE_TASK_LIFETIME_SECONDS must be a positive number, got ${overrideSeconds}`);
  return seconds * 1000;
}

async function main(): Promise<void> {
  const log = (line: string) => process.stderr.write(`cookie-jar: ${line}\n`);
  const paths = cookieJarPaths();
  const secrets = await loadSecrets();
  const config = await readJarConfig(paths.configFile);
  if (config !== null && secrets.relayDeviceSecret === null) {
    throw new Error("the jar is paired (jar-config.json) but the relay device secret is missing from the Keychain; run cookie-jar pair again");
  }

  let passes: PassManager | null = null;
  const relay =
    config === null || secrets.relayDeviceSecret === null
      ? null
      : new RelayConnection({
          relayUrl: config.relay_url,
          jarId: config.jar_id,
          macDeviceSecret: secrets.relayDeviceSecret,
          onMessage: (message) => void passes?.handleRelayMessage(message).catch((error: unknown) => log(`handling a relay message failed: ${String(error)}`)),
          onConnected: () => void passes?.publishLivePasses(),
          log,
        });
  if (config === null) log("no phone paired yet (run: cookie-jar pair --relay <url>); pass requests will return phone_unreachable");

  let server: McpServer | null = null;
  const removedFolders = await removeAbandonedForkWorkFolders(paths.openForksDirectory);
  if (removedFolders.length > 0) log(`deleted ${removedFolders.length} unpacked fork profile folder(s) left by a stopped Cookie Jar process`);
  passes = new PassManager({
    pairing: config === null || relay === null ? null : { config, relyingParty: phoneRelyingPartyFromConfig(config), relay },
    sessionStore: { jarKey: secrets.jarKey, sessionsDirectory: paths.sessionsDirectory },
    openForksDirectory: paths.openForksDirectory,
    audit: new AuditLog(paths.auditDirectory),
    launchRunner: () => JarBrowserRunner.launch(),
    // A real window on the Mac; tests inject a headless one (login.test.ts).
    openPersonWindow: (options) => PersonWindow.open({ ...options, headless: false }),
    loadRecipe: loadRecipeForSite,
    describeRequestingAgent: () => describeRequestingAgent(server!),
    oneTaskLifetimeMs: oneTaskLifetimeMs(),
    log,
  });
  server = createCookieJarMcpServer(passes);
  await server.connect(new StdioServerTransport());
  relay?.start();

  // The stdio transport does not watch for stdin closing; when the client
  // goes away, end every pass (saving rotated cookies) and exit.
  let shuttingDown = false;
  const shutdown = async (why: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    log(`shutting down (${why})`);
    relay?.close();
    await passes.shutdown().catch((error: unknown) => log(`shutdown error: ${String(error)}`));
    process.exit(0);
  };
  process.stdin.on("end", () => void shutdown("stdin closed"));
  process.on("SIGTERM", () => void shutdown("SIGTERM"));
  process.on("SIGINT", () => void shutdown("SIGINT"));
}

main().catch((error: unknown) => {
  process.stderr.write(`cookie-jar: ${error instanceof Error ? error.message : String(error)}\n`);
  process.exit(1);
});
