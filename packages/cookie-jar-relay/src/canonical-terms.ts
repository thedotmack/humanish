// Canonical JSON + WebAuthn challenge helpers, shared by the Mac (which builds
// and later verifies the terms) and the phone (which checks the terms it shows
// are the terms it signs). One implementation on both sides, so a byte-level
// disagreement can never turn into a "valid signature over different terms".
//
// Dependency-free and erasable TypeScript only (no enums, namespaces or
// parameter properties): it runs unchanged in Workers, browsers (via esbuild),
// and Node 22 (tsc or type stripping). Uses only globals all three have:
// crypto.subtle, TextEncoder, btoa, atob.
//
// CANONICAL JSON RULE (RFC 8785 "JCS", as JavaScript produces it):
//   - objects: keys sorted by UTF-16 code units (JavaScript's default
//     Array.prototype.sort order, which is what RFC 8785 §3.2.3 specifies),
//     written as "key":value with no whitespace;
//   - arrays keep their order;
//   - strings, finite numbers, booleans and null are written exactly as
//     JSON.stringify writes them (RFC 8785 §3.2.2 adopts ECMAScript's
//     JSON.stringify serialization for primitives);
//   - anything JSON cannot represent exactly is rejected with an error instead
//     of being silently dropped or changed: undefined (JSON.stringify drops
//     it from objects), NaN/Infinity (JSON.stringify turns them into null),
//     BigInt, functions, symbols, and non-plain objects such as Date or Map.
// The challenge is SHA-256 over the UTF-8 bytes of that string: 32 raw bytes,
// passed as Uint8Array to @simplewebauthn/server generateAuthenticationOptions
// ({ challenge }) and compared, base64url-encoded, with
// verifyAuthenticationResponse({ expectedChallenge }) (plan Phase 0, Passkeys).

export type CanonicalJsonValue =
  | null
  | boolean
  | number
  | string
  | readonly CanonicalJsonValue[]
  | { readonly [key: string]: CanonicalJsonValue };

export function canonicalJson(value: CanonicalJsonValue): string {
  if (value === null) return "null";
  switch (typeof value) {
    case "boolean":
      return value ? "true" : "false";
    case "string":
      return JSON.stringify(value);
    case "number":
      if (!Number.isFinite(value)) {
        throw new TypeError(`canonicalJson: ${value} has no exact JSON form`);
      }
      return JSON.stringify(value);
    case "object":
      break;
    default:
      throw new TypeError(`canonicalJson: a ${typeof value} has no JSON form`);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item: CanonicalJsonValue) => canonicalJson(item)).join(",")}]`;
  }
  const prototype = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) {
    throw new TypeError("canonicalJson: only plain objects are allowed");
  }
  const objectValue = value as { readonly [key: string]: CanonicalJsonValue };
  const sortedKeys = Object.keys(objectValue).sort();
  const members = sortedKeys.map((key) => {
    const memberValue = objectValue[key];
    if (memberValue === undefined) {
      throw new TypeError(`canonicalJson: key "${key}" is undefined; omit it or use null`);
    }
    return `${JSON.stringify(key)}:${canonicalJson(memberValue)}`;
  });
  return `{${members.join(",")}}`;
}

export async function sha256Bytes(text: string): Promise<Uint8Array<ArrayBuffer>> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return new Uint8Array(digest);
}

/** The WebAuthn challenge for a set of terms: raw sha256(canonicalJson(terms)). */
export async function computeTermsChallengeBytes(
  terms: CanonicalJsonValue,
): Promise<Uint8Array<ArrayBuffer>> {
  return sha256Bytes(canonicalJson(terms));
}

/** Unpadded base64url (RFC 4648 §5), the encoding WebAuthn JSON uses for `challenge`. */
export function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function base64UrlToBytes(base64Url: string): Uint8Array<ArrayBuffer> {
  if (!/^[A-Za-z0-9_-]*$/.test(base64Url)) {
    throw new TypeError("base64UrlToBytes: not a base64url string");
  }
  const base64 = base64Url.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(base64.padEnd(Math.ceil(base64.length / 4) * 4, "="));
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index++) bytes[index] = binary.charCodeAt(index);
  return bytes;
}

/**
 * True when `challengeBase64Url` (from WebAuthn authentication options) is
 * exactly sha256(canonicalJson(terms)). The phone runs this before it asks for
 * Face ID, so a relay that shows one set of terms and asks for a signature over
 * another is caught on the phone, not only on the Mac.
 */
export async function doesChallengeMatchTerms(
  terms: CanonicalJsonValue,
  challengeBase64Url: string,
): Promise<boolean> {
  return bytesToBase64Url(await computeTermsChallengeBytes(terms)) === challengeBase64Url;
}

/**
 * The short code both screens show during pairing (plan Phase 4 item 3: "the
 * same 6-digit code derived from sha256(registration response)"), so Alex can
 * see the relay did not swap in its own passkey.
 *
 * Input: the registration response exactly as it travels as JSON (pass
 * JSON.parse(JSON.stringify(response)) on the phone so both sides hash the
 * same object). Output: first 4 bytes of sha256(canonicalJson(response)) as a
 * big-endian unsigned integer, modulo 1,000,000, zero-padded to 6 digits.
 * 6 digits: the plan's choice. The modulo bias (2^32 is not a multiple of
 * 10^6) is under 0.03% and does not matter for a human comparison.
 */
export async function computePairingMatchCode(
  registrationResponseAsJson: CanonicalJsonValue,
): Promise<string> {
  const digest = await sha256Bytes(canonicalJson(registrationResponseAsJson));
  const firstFourBytesAsInteger = new DataView(digest.buffer).getUint32(0, false);
  return String(firstFourBytesAsInteger % 1_000_000).padStart(6, "0");
}
