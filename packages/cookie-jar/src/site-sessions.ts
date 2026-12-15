// Saved site sessions: the cookies for one site plus the browser identity they
// were captured with, encrypted at rest (session-store.ts), and a plaintext
// index of non-secret facts (site, kind, status, dates) so `cookie-jar list`
// can show what is in the jar without decrypting anything.
//
//   <sessionsDirectory>/<sessionId>.bin   encrypted SiteSessionRecord JSON
//   <sessionsDirectory>/index.json        SiteSessionIndexEntry[] (no cookie names or values)
//
// v0.1 keeps one session per site: saving a site that is already in the jar
// reuses its session id and replaces it.

import { createRequire } from "node:module";
import { promises as fs } from "node:fs";
import * as path from "node:path";
import { readSession, writeSessionAtomic } from "./session-store.js";

/** A cookie in Playwright's `context.cookies()` / `addCookies()` shape.
 * `domain` keeps the leading dot for domain cookies (".github.com"); a domain
 * without a dot is a host-only cookie (Playwright 1.65.1 behaviour, checked
 * with context.addCookies + context.cookies). `expires` is unix seconds, -1
 * for a session cookie. */
export interface StoredCookie {
  name: string;
  value: string;
  domain: string;
  path: string;
  expires: number;
  httpOnly: boolean;
  secure: boolean;
  sameSite: "Strict" | "Lax" | "None";
}

export type SiteSessionStatus = "unchecked" | "ready" | "signed_out";

/** clone = imported from the person's Chrome; fork = logged in fresh inside
 * the jar (spec §9). A fork also keeps its whole browser profile folder,
 * encrypted next to the record (fork-profile.ts). */
export type SiteSessionKind = "clone" | "fork";

export interface SiteSessionRecord {
  id: string;
  site: string;
  kind: SiteSessionKind;
  cookies: StoredCookie[];
  userAgent: string;
  locale: string;
  timezoneId: string;
  created_at: string;
}

export interface SiteSessionIndexEntry {
  id: string;
  site: string;
  kind: SiteSessionKind;
  status: SiteSessionStatus;
  cookie_count: number;
  created_at: string;
  updated_at: string;
}

export interface SiteSessionStoreLocation {
  jarKey: CryptoKey;
  sessionsDirectory: string;
}

const INDEX_FILE_NAME = "index.json";

/** Read the plaintext index. A missing index means an empty jar. */
export async function listSiteSessions(sessionsDirectory: string): Promise<SiteSessionIndexEntry[]> {
  const indexPath = path.join(sessionsDirectory, INDEX_FILE_NAME);
  let indexJson: string;
  try {
    indexJson = await fs.readFile(indexPath, "utf8");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return [];
    throw error;
  }
  return JSON.parse(indexJson) as SiteSessionIndexEntry[];
}

async function writeIndexAtomic(
  sessionsDirectory: string,
  entries: SiteSessionIndexEntry[],
): Promise<void> {
  await fs.mkdir(sessionsDirectory, { recursive: true, mode: 0o700 });
  await fs.chmod(sessionsDirectory, 0o700);
  const indexPath = path.join(sessionsDirectory, INDEX_FILE_NAME);
  const tmpPath = `${indexPath}.${globalThis.crypto.randomUUID()}.tmp`;
  await fs.writeFile(tmpPath, `${JSON.stringify(entries, null, 2)}\n`, { mode: 0o600 });
  await fs.rename(tmpPath, indexPath);
}

export async function findSiteSessionEntry(
  sessionsDirectory: string,
  site: string,
): Promise<SiteSessionIndexEntry | undefined> {
  return (await listSiteSessions(sessionsDirectory)).find((entry) => entry.site === site);
}

/** Encrypt and save a session, then update its index entry. */
export async function saveSiteSession(
  location: SiteSessionStoreLocation,
  record: SiteSessionRecord,
  status: SiteSessionStatus,
): Promise<void> {
  // Serialize locally before taking the cross-process lock. Otherwise a
  // second synchronous BEGIN could block the first writer's async I/O.
  const previous = saves;
  let release!: () => void;
  saves = new Promise<void>((resolve) => { release = resolve; });
  await previous;
  try {
    await fs.mkdir(location.sessionsDirectory, { recursive: true, mode: 0o700 });
    await fs.chmod(location.sessionsDirectory, 0o700);
    // Empty database, used for its OS-backed lock only. A crash releases
    // the transaction automatically. Never store cookie material here.
    const { DatabaseSync } = createRequire(import.meta.url)("node:sqlite") as typeof import("node:sqlite");
    const guard = new DatabaseSync(path.join(location.sessionsDirectory, ".save-lock.sqlite"));
    try {
      guard.exec("PRAGMA busy_timeout=5000; BEGIN IMMEDIATE");
      await saveUnderLock(location, record, status);
    } finally {
      guard.close();
    }
  } finally {
    release();
  }
}

let saves: Promise<void> = Promise.resolve();

async function saveUnderLock(location: SiteSessionStoreLocation, record: SiteSessionRecord, status: SiteSessionStatus): Promise<void> {
  await writeSessionAtomic({
    jarKey: location.jarKey,
    sessionsDirectory: location.sessionsDirectory,
    sessionId: record.id,
    site: record.site,
    plaintextJson: JSON.stringify(record),
  });
  const otherEntries = (await listSiteSessions(location.sessionsDirectory)).filter(
    (entry) => entry.id !== record.id && entry.site !== record.site,
  );
  otherEntries.push({
    id: record.id,
    site: record.site,
    kind: record.kind,
    status,
    cookie_count: record.cookies.length,
    created_at: record.created_at,
    updated_at: new Date().toISOString(),
  });
  await writeIndexAtomic(location.sessionsDirectory, otherEntries);
}

/** Load and decrypt the session saved for a site. Throws if there is none. */
export async function loadSiteSession(
  location: SiteSessionStoreLocation,
  site: string,
): Promise<SiteSessionRecord> {
  const entry = await findSiteSessionEntry(location.sessionsDirectory, site);
  if (entry === undefined) {
    throw new Error(`no session for ${site} in the jar`);
  }
  const plaintextJson = await readSession({
    jarKey: location.jarKey,
    sessionsDirectory: location.sessionsDirectory,
    sessionId: entry.id,
    site,
  });
  return JSON.parse(plaintextJson) as SiteSessionRecord;
}

/** Rotation save: replace a session's cookies with the browser's current
 * ones (never roll back to the imported values) and record its status. */
export async function saveRotatedSiteCookies(
  location: SiteSessionStoreLocation,
  record: SiteSessionRecord,
  rotatedCookies: StoredCookie[],
  status: SiteSessionStatus,
): Promise<SiteSessionRecord> {
  const updatedRecord: SiteSessionRecord = { ...record, cookies: rotatedCookies };
  await saveSiteSession(location, updatedRecord, status);
  return updatedRecord;
}
