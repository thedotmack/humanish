// The jar key: 32 random bytes kept in the macOS login Keychain as a
// generic password (service "Cookie Jar", account "jar-key"), base64-encoded.
// The key is never written to a file or an environment variable.
//
// Uses the macOS `security` CLI. The new key is written through stdin
// (`add-generic-password ... -w` with no value prompts for it twice) so it
// never appears in the process list the way a `-w <value>` argument would.

import { spawn } from "node:child_process";
import { importJarKey, JAR_KEY_LENGTH_BYTES } from "./session-crypto.js";

export interface KeychainItemLocation {
  service: string;
  account: string;
}

export const JAR_KEY_KEYCHAIN_LOCATION: KeychainItemLocation = {
  service: "Cookie Jar",
  account: "jar-key",
};

/** The relay's Mac device secret (from POST /api/jars), next to the jar key. */
export const RELAY_DEVICE_SECRET_KEYCHAIN_LOCATION: KeychainItemLocation = {
  service: "Cookie Jar",
  account: "relay-device-secret",
};

// `security` exit codes (Security framework OSStatus values, truncated).
const SECURITY_EXIT_ITEM_NOT_FOUND = 44; // errSecItemNotFound
const SECURITY_EXIT_DUPLICATE_ITEM = 45; // errSecDuplicateItem

// A locked Keychain makes `security` wait for a person to unlock it or click
// "Allow"; 120 s gives a person time to do that (same budget the plan uses for
// the Chrome Safe Storage prompt). Past that we fail loudly instead of hanging.
const SECURITY_COMMAND_TIMEOUT_MS = 120_000;

interface SecurityCommandResult {
  exitCode: number | null;
  stdout: string;
  stderr: string;
}

function runSecurityCommand(
  args: string[],
  stdinText?: string,
): Promise<SecurityCommandResult> {
  return new Promise((resolve, reject) => {
    const child = spawn("security", args, {
      stdio: ["pipe", "pipe", "pipe"],
      timeout: SECURITY_COMMAND_TIMEOUT_MS,
    });
    let stdout = "";
    let stderr = "";
    child.stdout.setEncoding("utf8").on("data", (chunk: string) => (stdout += chunk));
    child.stderr.setEncoding("utf8").on("data", (chunk: string) => (stderr += chunk));
    child.on("error", (error) => {
      reject(
        new Error(
          `macOS Keychain unavailable: could not run \`security\` (${error.message})`,
        ),
      );
    });
    child.on("close", (exitCode, signal) => {
      if (signal !== null) {
        reject(
          new Error(
            `macOS Keychain unavailable: \`security ${args[0]}\` was killed by ${signal}` +
              ` (timeout ${SECURITY_COMMAND_TIMEOUT_MS} ms; is the Keychain locked?)`,
          ),
        );
        return;
      }
      resolve({ exitCode, stdout, stderr });
    });
    child.stdin.end(stdinText ?? "");
  });
}

/** Read a generic-password item's value, or null when there is none. */
export async function readKeychainSecret(location: KeychainItemLocation): Promise<string | null> {
  const result = await runSecurityCommand([
    "find-generic-password",
    "-s",
    location.service,
    "-a",
    location.account,
    "-w",
  ]);
  if (result.exitCode === SECURITY_EXIT_ITEM_NOT_FOUND) return null;
  if (result.exitCode !== 0) {
    throw new Error(
      `macOS Keychain read failed (exit ${result.exitCode}): ${result.stderr.trim()}`,
    );
  }
  return result.stdout.trim();
}

/**
 * Return the jar key from the login Keychain, creating it on first use.
 * Throws if the Keychain cannot be read or written, or holds a malformed key.
 */
export async function getOrCreateJarKey(
  location: KeychainItemLocation = JAR_KEY_KEYCHAIN_LOCATION,
): Promise<CryptoKey> {
  const existingKeyBase64 = await readKeychainSecret(location);
  if (existingKeyBase64 !== null) {
    return importJarKey(Buffer.from(existingKeyBase64, "base64"));
  }

  const newKeyBase64 = Buffer.from(
    globalThis.crypto.getRandomValues(new Uint8Array(JAR_KEY_LENGTH_BYTES)),
  ).toString("base64");
  const addResult = await runSecurityCommand(
    ["add-generic-password", "-s", location.service, "-a", location.account, "-w"],
    `${newKeyBase64}\n${newKeyBase64}\n`,
  );
  const anotherProcessCreatedItFirst = addResult.exitCode === SECURITY_EXIT_DUPLICATE_ITEM;
  if (addResult.exitCode !== 0 && !anotherProcessCreatedItFirst) {
    throw new Error(
      `macOS Keychain write failed (exit ${addResult.exitCode}): ${addResult.stderr.trim()}`,
    );
  }

  const storedKeyBase64 = await readKeychainSecret(location);
  if (storedKeyBase64 === null) {
    throw new Error("macOS Keychain write reported success but the jar key is not there");
  }
  // `security` exits 0 even when the two prompted values differ (it then
  // stores an empty password), so confirm the stored value is ours.
  if (!anotherProcessCreatedItFirst && storedKeyBase64 !== newKeyBase64) {
    throw new Error("macOS Keychain stored a different jar key than the one written");
  }
  return importJarKey(Buffer.from(storedKeyBase64, "base64"));
}

/**
 * Create or replace (`-U`) a generic-password item. The value goes through
 * stdin, never argv. Reads it back to confirm, because `security` exits 0 even
 * when the two prompted values differ.
 */
export async function writeKeychainSecret(location: KeychainItemLocation, secret: string): Promise<void> {
  if (secret.includes("\n")) throw new Error("a Keychain secret must be one line");
  const result = await runSecurityCommand(
    ["add-generic-password", "-U", "-s", location.service, "-a", location.account, "-w"],
    `${secret}\n${secret}\n`,
  );
  if (result.exitCode !== 0) {
    throw new Error(`macOS Keychain write failed (exit ${result.exitCode}): ${result.stderr.trim()}`);
  }
  if ((await readKeychainSecret(location)) !== secret) {
    throw new Error(`macOS Keychain stored a different value than the one written for ${location.account}`);
  }
}
