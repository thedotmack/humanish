// Where the jar keeps its files, and the paired-phone config.
//
//   <jar home>/jar-config.json   JarConfig (mode 0600): relay URL, jar id, the
//                                 phone passkey's PUBLIC key. No secrets: the
//                                 relay device secret is in the Keychain.
//   <jar home>/sessions/         encrypted site sessions (site-sessions.ts)
//   <jar home>/audit/            JSONL audit log (audit.ts)
//   <jar home>/open-forks/       fork profiles unpacked while in use (fork-profile.ts)
//
// <jar home> is ~/Library/Application Support/Cookie Jar. COOKIE_JAR_HOME
// points it elsewhere (tests use a folder under the repo's .scratch/).

import { promises as fs } from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

export function cookieJarHomeDirectory(): string {
  return process.env.COOKIE_JAR_HOME ?? path.join(os.homedir(), "Library", "Application Support", "Cookie Jar");
}

export interface CookieJarPaths {
  homeDirectory: string;
  configFile: string;
  sessionsDirectory: string;
  auditDirectory: string;
  openForksDirectory: string;
}

export function cookieJarPaths(homeDirectory: string = cookieJarHomeDirectory()): CookieJarPaths {
  return {
    homeDirectory,
    configFile: path.join(homeDirectory, "jar-config.json"),
    sessionsDirectory: path.join(homeDirectory, "sessions"),
    auditDirectory: path.join(homeDirectory, "audit"),
    openForksDirectory: path.join(homeDirectory, "open-forks"),
  };
}

/** The phone passkey the Mac accepts approvals from (from verifyRegistrationResponse). */
export interface PairedPhoneCredential {
  /** base64url credential id */
  id: string;
  /** base64url COSE public key: isoBase64URL.fromBuffer(registrationInfo.credential.publicKey) */
  public_key_base64url: string;
  counter: number;
  transports: string[];
}

export interface JarConfig {
  /** e.g. https://cookie-jar-relay.example.workers.dev */
  relay_url: string;
  jar_id: string;
  /** Passkey RP ID = the relay host. */
  rp_id: string;
  /** Origin the phone's WebAuthn ceremonies run on = the relay origin. */
  expected_origin: string;
  phone_credential: PairedPhoneCredential;
  paired_at: string;
}

/** The jar config, or null when no phone has been paired yet. */
export async function readJarConfig(configFile: string): Promise<JarConfig | null> {
  let configJson: string;
  try {
    configJson = await fs.readFile(configFile, "utf8");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw error;
  }
  return JSON.parse(configJson) as JarConfig;
}

/** Atomic write (tmp + rename), file mode 0600, folder mode 0700. */
export async function writeJarConfig(configFile: string, config: JarConfig): Promise<void> {
  const directory = path.dirname(configFile);
  await fs.mkdir(directory, { recursive: true, mode: 0o700 });
  await fs.chmod(directory, 0o700);
  const tmpPath = `${configFile}.tmp`;
  await fs.writeFile(tmpPath, `${JSON.stringify(config, null, 2)}\n`, { mode: 0o600 });
  await fs.rename(tmpPath, configFile);
}
