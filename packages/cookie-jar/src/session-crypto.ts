// AES-256-GCM encryption for saved site sessions.
//
// Layout copied from packages/box/action-runner/src/crypto.ts:
//   [12-byte random IV][AES-GCM ciphertext + 16-byte tag]
//
// AAD (additionalData) is `${sessionId}\n${site}`. A blob saved for one
// session/site cannot be renamed to another session id or relabelled as a
// different site: the GCM tag fails to verify because the AAD differs.
//
// Unlike the box module, the key is a parameter (the jar key comes from the
// macOS Keychain, see keychain.ts), never an environment variable.

const IV_LENGTH_BYTES = 12;
// AES-GCM authentication tag length used by WebCrypto's default.
const GCM_TAG_LENGTH_BYTES = 16;
// AES-256 needs a 32-byte key.
export const JAR_KEY_LENGTH_BYTES = 32;

/** Import raw jar key bytes as a non-extractable AES-GCM CryptoKey. */
export async function importJarKey(rawKeyBytes: Uint8Array): Promise<CryptoKey> {
  if (rawKeyBytes.length !== JAR_KEY_LENGTH_BYTES) {
    throw new Error(
      `jar key must be exactly ${JAR_KEY_LENGTH_BYTES} bytes, got ${rawKeyBytes.length}`,
    );
  }
  return globalThis.crypto.subtle.importKey(
    "raw",
    new Uint8Array(rawKeyBytes),
    { name: "AES-GCM" },
    false,
    ["encrypt", "decrypt"],
  );
}

function additionalDataFor(sessionId: string, site: string): Uint8Array<ArrayBuffer> {
  // A newline in the id would make the AAD ambiguous: ("a", "b\nc") and
  // ("a\nb", "c") would bind to the same bytes.
  if (sessionId.includes("\n")) {
    throw new Error("session id must not contain a newline");
  }
  // Copied into a fresh ArrayBuffer-backed array so WebCrypto accepts it.
  return new Uint8Array(new TextEncoder().encode(`${sessionId}\n${site}`));
}

/**
 * Encrypt a UTF-8 plaintext into a self-describing blob:
 *   [12B random IV][AES-GCM ciphertext+tag]
 */
export async function encryptSession(
  jarKey: CryptoKey,
  sessionId: string,
  site: string,
  plaintext: string,
): Promise<Buffer> {
  return encryptSessionBytes(jarKey, sessionId, site, new TextEncoder().encode(plaintext));
}

/** Same layout as {@link encryptSession}, for binary plaintext (a fork's
 * tarred browser profile folder, spec §9). */
export async function encryptSessionBytes(
  jarKey: CryptoKey,
  sessionId: string,
  site: string,
  plaintextBytes: Uint8Array,
): Promise<Buffer> {
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(IV_LENGTH_BYTES));
  const ciphertext = new Uint8Array(
    await globalThis.crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: additionalDataFor(sessionId, site) },
      jarKey,
      new Uint8Array(plaintextBytes),
    ),
  );
  const out = new Uint8Array(IV_LENGTH_BYTES + ciphertext.length);
  out.set(iv, 0);
  out.set(ciphertext, IV_LENGTH_BYTES);
  return Buffer.from(out);
}

/**
 * Decrypt a blob produced by {@link encryptSession}. Throws if the key, AAD
 * or ciphertext does not authenticate; callers MUST treat any throw as a hard
 * authentication failure.
 */
export async function decryptSession(
  jarKey: CryptoKey,
  sessionId: string,
  site: string,
  blob: Buffer,
): Promise<string> {
  return new TextDecoder().decode(await decryptSessionBytes(jarKey, sessionId, site, blob));
}

/** Binary counterpart of {@link decryptSession}; same failure rules. */
export async function decryptSessionBytes(
  jarKey: CryptoKey,
  sessionId: string,
  site: string,
  blob: Buffer,
): Promise<Uint8Array> {
  if (blob.length < IV_LENGTH_BYTES + GCM_TAG_LENGTH_BYTES) {
    throw new Error("session blob too short to be valid AES-GCM ciphertext");
  }
  // Copy into plain Uint8Arrays (not the Node Buffer pool) so WebCrypto's
  // BufferSource accepts them.
  const iv = new Uint8Array(blob.subarray(0, IV_LENGTH_BYTES));
  const ciphertext = new Uint8Array(blob.subarray(IV_LENGTH_BYTES));
  return new Uint8Array(
    await globalThis.crypto.subtle.decrypt(
      { name: "AES-GCM", iv, additionalData: additionalDataFor(sessionId, site) },
      jarKey,
      ciphertext,
    ),
  );
}
