// Encrypted session files on disk.
//
//   <sessionsDirectory>/<sessionId>.bin      AES-GCM blob (see session-crypto.ts)
//   <sessionsDirectory>/<sessionId>.bin.<uuid>.tmp  only present during an atomic write
//
// Plaintext is never written to disk. The atomic write is copied from
// packages/box/action-runner/src/profile-store.ts (that module is not
// imported: it pulls in the box env.ts, which validates box env vars).
//
// The directory is a required argument so tests never touch the real
// ~/Library folder; production callers pass DEFAULT_SESSIONS_DIRECTORY.

import { promises as fs } from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { decryptSession, encryptSession } from "./session-crypto.js";

export const DEFAULT_SESSIONS_DIRECTORY = path.join(
  os.homedir(),
  "Library",
  "Application Support",
  "Cookie Jar",
  "sessions",
);

// Letters, digits, '_' and '-' only: no '/', '.' or '..', so an id can never
// escape the sessions directory. 64 chars fits any id format we generate and
// stays far below macOS's 255-byte filename limit.
const SESSION_ID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;

export class InvalidSessionId extends Error {
  code = "invalid_session_id" as const;
  constructor(sessionId: string) {
    super(`invalid session id: ${JSON.stringify(sessionId)}`);
  }
}

function sessionFilePath(sessionsDirectory: string, sessionId: string): string {
  if (!SESSION_ID_PATTERN.test(sessionId)) {
    throw new InvalidSessionId(sessionId);
  }
  return path.join(sessionsDirectory, `${sessionId}.bin`);
}

export interface SessionFileOptions {
  jarKey: CryptoKey;
  sessionsDirectory: string;
  sessionId: string;
  site: string;
}

/**
 * Encrypt and write a session atomically:
 *   1. write <id>.bin.<uuid>.tmp (mode 0600)
 *   2. rename to <id>.bin (atomic on the same filesystem)
 * The sessions directory is created with mode 0700.
 */
export async function writeSessionAtomic(
  options: SessionFileOptions & { plaintextJson: string },
): Promise<{ bytes: number }> {
  const finalPath = sessionFilePath(options.sessionsDirectory, options.sessionId);
  const ciphertext = await encryptSession(
    options.jarKey,
    options.sessionId,
    options.site,
    options.plaintextJson,
  );
  await fs.mkdir(options.sessionsDirectory, { recursive: true, mode: 0o700 });
  // mkdir's mode does not apply to a directory that already exists.
  await fs.chmod(options.sessionsDirectory, 0o700);
  const tmpPath = `${finalPath}.${globalThis.crypto.randomUUID()}.tmp`;
  await fs.writeFile(tmpPath, ciphertext, { mode: 0o600 });
  await fs.rename(tmpPath, finalPath);
  return { bytes: ciphertext.length };
}

/** Read and decrypt a session. Throws on a missing or unauthenticated blob. */
export async function readSession(options: SessionFileOptions): Promise<string> {
  const filePath = sessionFilePath(options.sessionsDirectory, options.sessionId);
  const blob = await fs.readFile(filePath);
  return decryptSession(options.jarKey, options.sessionId, options.site, blob);
}
