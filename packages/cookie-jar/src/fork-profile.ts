// A fork's browser profile folder (spec §9): kept whole, not just a cookie
// file, so anything the site stores in the profile survives. At rest it is
// one tar archive encrypted with the jar key (session-crypto.ts); it is
// unpacked to a 0700 folder only while a login window or a pass uses it, and
// that plaintext folder is deleted as soon as it is sealed again.
//
//   <sessions dir>/<session id>.profile.bin    encrypted tar of the profile folder
//   <jar home>/open-forks/<pid>-<random>/      plaintext folder, only while in use
//
// Chrome under Playwright keeps cookies in the profile without Keychain
// protection (`--use-mock-keychain`, `--password-store=basic` are Playwright
// defaults), which is why the folder itself is encrypted here.
//
// Archiving uses the system `tar` (bsdtar on macOS, GNU tar on Linux CI):
// Node has no built-in tar and the plan adds no new dependencies.

import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { promises as fs } from "node:fs";
import * as path from "node:path";
import { decryptSessionBytes, encryptSessionBytes } from "./session-crypto.js";
import type { SiteSessionStoreLocation } from "./site-sessions.js";

// Folders Chrome rebuilds by itself. Leaving them out keeps the encrypted
// archive small (caches can grow to hundreds of MB; the owner asked to keep
// disk use down). Singleton* are lock files of the Chrome that just exited.
// Measured on a fresh Chrome profile here: 8.3 MB folder → 1.3 MB tar without
// these → 60 KB gzipped (`-z`; the profile's SQLite files are mostly empty pages).
const PROFILE_PATHS_NOT_ARCHIVED = [
  "Cache",
  "Code Cache",
  "GPUCache",
  "GrShaderCache",
  "GraphiteDawnCache",
  "DawnGraphiteCache",
  "DawnWebGPUCache",
  "ShaderCache",
  "component_crx_cache",
  "Singleton*",
];

/** The archive gets its own AAD (`<id>/profile`), so a profile blob can never
 * be swapped in for the session record blob or for another session's profile. */
function profileAdditionalDataId(sessionId: string): string {
  return `${sessionId}/profile`;
}

function profileArchivePath(sessionsDirectory: string, sessionId: string): string {
  // Session ids are checked by session-store.ts (letters, digits, _ and -).
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(sessionId)) throw new Error(`invalid session id: ${JSON.stringify(sessionId)}`);
  return path.join(sessionsDirectory, `${sessionId}.profile.bin`);
}

function runTar(args: string[], stdinBytes: Uint8Array | null): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const tar = spawn("tar", args, { stdio: ["pipe", "pipe", "pipe"] });
    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    tar.stdout.on("data", (chunk: Buffer) => stdoutChunks.push(chunk));
    tar.stderr.on("data", (chunk: Buffer) => stderrChunks.push(chunk));
    tar.on("error", reject);
    tar.on("close", (exitCode) => {
      if (exitCode === 0) resolve(Buffer.concat(stdoutChunks));
      else reject(new Error(`tar ${args[0]} failed (exit ${exitCode}): ${Buffer.concat(stderrChunks).toString().trim()}`));
    });
    tar.stdin.end(stdinBytes ?? undefined);
  });
}

/** A new, empty 0700 folder for a profile. The name starts with this
 * process id so leftovers of a crashed process can be found and removed. */
export async function createForkWorkFolder(openForksDirectory: string): Promise<string> {
  await fs.mkdir(openForksDirectory, { recursive: true, mode: 0o700 });
  await fs.chmod(openForksDirectory, 0o700);
  // 8 random bytes: unique among this process's folders.
  const folder = path.join(openForksDirectory, `${process.pid}-${randomBytes(8).toString("hex")}`);
  await fs.mkdir(folder, { mode: 0o700 });
  return folder;
}

export async function removeForkWorkFolder(folder: string): Promise<void> {
  await fs.rm(folder, { recursive: true, force: true });
}

/** Delete plaintext folders left by Cookie Jar processes that are no longer
 * running (a crash skips the normal delete). Folders of live processes, such
 * as another Claude Code session's jar, are left alone. */
export async function removeAbandonedForkWorkFolders(openForksDirectory: string): Promise<string[]> {
  let folderNames: string[];
  try {
    folderNames = await fs.readdir(openForksDirectory);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return [];
    throw error;
  }
  const removed: string[] = [];
  for (const folderName of folderNames) {
    const ownerPid = Number(folderName.split("-")[0]);
    if (!Number.isInteger(ownerPid) || ownerPid <= 0 || processIsRunning(ownerPid)) continue;
    await removeForkWorkFolder(path.join(openForksDirectory, folderName));
    removed.push(folderName);
  }
  return removed;
}

function processIsRunning(pid: number): boolean {
  try {
    process.kill(pid, 0); // signal 0 only checks that the process exists
    return true;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === "EPERM";
  }
}

/** Tar the (closed) profile folder, encrypt it and write it atomically. */
export async function sealForkProfile(
  location: SiteSessionStoreLocation,
  session: { id: string; site: string },
  profileFolder: string,
): Promise<{ bytes: number }> {
  const excludeArgs = PROFILE_PATHS_NOT_ARCHIVED.flatMap((pattern) => ["--exclude", pattern]);
  const tarBytes = await runTar(["-c", "-z", "-f", "-", ...excludeArgs, "-C", profileFolder, "."], null);
  const ciphertext = await encryptSessionBytes(location.jarKey, profileAdditionalDataId(session.id), session.site, tarBytes);
  const finalPath = profileArchivePath(location.sessionsDirectory, session.id);
  await fs.mkdir(location.sessionsDirectory, { recursive: true, mode: 0o700 });
  await fs.chmod(location.sessionsDirectory, 0o700);
  const tmpPath = `${finalPath}.${globalThis.crypto.randomUUID()}.tmp`;
  await fs.writeFile(tmpPath, ciphertext, { mode: 0o600 });
  await fs.rename(tmpPath, finalPath);
  return { bytes: ciphertext.length };
}

/** Decrypt a fork's profile into a new 0700 work folder and return its path. */
export async function unsealForkProfile(
  location: SiteSessionStoreLocation,
  session: { id: string; site: string },
  openForksDirectory: string,
): Promise<string> {
  const blob = await fs.readFile(profileArchivePath(location.sessionsDirectory, session.id));
  const tarBytes = await decryptSessionBytes(location.jarKey, profileAdditionalDataId(session.id), session.site, blob);
  const folder = await createForkWorkFolder(openForksDirectory);
  try {
    await runTar(["-x", "-z", "-f", "-", "-C", folder], tarBytes);
  } catch (error) {
    await removeForkWorkFolder(folder);
    throw error;
  }
  return folder;
}
