# cookie-jar-relay

The phone side of Cookie Jar: a Cloudflare Worker that carries messages between
the Mac (`packages/cookie-jar`) and a home-screen web app on your phone, so a
Face ID tap on the phone can approve a pass the Mac then checks itself.

**The relay never decides anything.** It stores and forwards. Every approval is
a passkey signature over exact terms built by the Mac, and the Mac verifies it
(`verifyAuthenticationResponse`, `requireUserVerification: true`) and checks the
nonce and expiry. A hacked relay can drop or delay messages; it cannot forge an
approval. It never sees cookies or session data.

## Pieces

| File | What |
|---|---|
| `src/worker.ts` | Routes; static app first, `/api/*` and `/ws/*` to the Worker |
| `src/relay-durable-object.ts` | `Relay`: one SQLite Durable Object per jar, hibernating Mac WebSocket |
| `src/protocol.ts` | Every message and HTTP body as TypeScript types + path builders. No imports. |
| `src/canonical-terms.ts` | Canonical JSON, challenge bytes, base64url, pairing match code. No imports. |
| `src/approver/app.ts` | Phone page script (pairing, decision, live passes, revoke) |
| `public/` | `index.html`, `manifest.webmanifest` (`display: standalone`), `sw.js` |
| `scripts/build-approver.mjs` | esbuild bundle of `app.ts` → `public/build/approver.js` (gitignored) |
| `scripts/generate-vapid-keys.mjs` | VAPID key pair for Web Push |

`protocol.ts` and `canonical-terms.ts` are exported (`cookie-jar-relay/protocol`,
`cookie-jar-relay/canonical-terms`) for the Mac to import. Both use erasable
TypeScript only, so tsc, esbuild, wrangler, and Node type stripping all load them.

## Routes

| Route | Who | Auth |
|---|---|---|
| `POST /api/jars` | Mac, once | none → `{ jar_id, mac_device_secret }` (relay keeps only its sha256) |
| `GET /ws/mac/<jar>` | Mac | `Authorization: Bearer <mac_device_secret>` |
| `GET /api/push/vapid-public-key` | phone | none |
| `GET /api/jars/<jar>/pairings/<code>` | phone | the pairing code (≥128 bits, single use) |
| `POST /api/jars/<jar>/pairings/<code>/response` | phone | pairing code → `{ phone_secret }` (relay keeps only its sha256) |
| `GET /api/jars/<jar>/phone` | phone | `Bearer <phone_secret>` (pending or paired) |
| `POST /api/jars/<jar>/push-subscription` | phone | phone secret (pending or paired) |
| `GET /api/jars/<jar>/decisions/<id>` | phone | phone secret (paired); 410 after expiry |
| `POST /api/jars/<jar>/decisions/<id>/response` | phone | phone secret (paired); 409 if answered, 410 if expired |
| `POST /api/jars/<jar>/revocations` | phone | phone secret (paired) |
| `GET /api/jars/<jar>/live-passes` | phone | phone secret (paired) |
| `GET /`, `/pair/<jar>/<code>`, `/a/<jar>/<id>`, `/manifest.webmanifest`, `/sw.js` | phone | static |

Page paths carry the jar id because the Worker needs it to find the jar's
Durable Object (`env.RELAY.getByName(jarId)`) without a global index.

## Protocol (summary of `src/protocol.ts`)

Mac → relay (WebSocket, one JSON object per text frame):

- `pairing_start { pairing_code, registration_options, expires_at }` — options from `generateRegistrationOptions` on the Mac
- `pairing_finish { pairing_code, confirmed }` — after the Mac verified the registration and you compared the 6-digit codes; `true` makes this phone the jar's only approver
- `decision_create { decision: DecisionRequest }` — relay stores it and sends a push
- `live_passes_update { live_passes }` — full list the phone shows

Relay → Mac:

- `pairing_response { pairing_code, registration_response }`
- `decision_response { decision_id, response: { type: "approve", variant_id, authentication_response } | { type: "deny" } }`
- `revoke_request { terms: RevokeTerms, authentication_response }`
- `push_delivery_report { decision_id, deliveries: [{ push_service_status, error }] }`
- `relay_error { error, rejected_message_type }`

Phone-originated messages wait in an outbox until they expire and are re-sent,
oldest first, every time the Mac connects. The Mac must ignore duplicates (it
already rejects reused nonces and finished pairings).

`DecisionRequest = { decision_id, expires_at, notification: { title, body }, terms_variants: TermsVariant[], hold_screenshot_png_base64 }`
and `TermsVariant = { variant_id, label, terms, authentication_options }`. v0.1
sends the requested terms plus a "shorter (1h)" variant; each has its own
challenge because its terms differ.

Signed terms (every field required; `null`, never omitted):

- `SitePassTerms { kind: "site_pass", decision_id, site, access, duration, purpose, requested_by, nonce, expires_at }`
- `HoldTerms { kind: "hold", decision_id, pass_id, site, action_label, action_role, page_url, screenshot_sha256_hex, requested_by, nonce, expires_at }`
- `RevokeTerms { kind: "revoke", decision_id, scope: "all_passes" | "one_pass", pass_id, nonce, expires_at }` — built and signed on the phone

Timestamps are ISO 8601 UTC strings. Ids are URL-safe (`A-Z a-z 0-9 _ -`).

## Canonical JSON and the challenge

`challenge = sha256(UTF-8(canonicalJson(terms)))`, 32 raw bytes. The Mac passes
them as a `Uint8Array` to `generateAuthenticationOptions({ challenge })` and
later checks `verifyAuthenticationResponse({ expectedChallenge: bytesToBase64Url(challenge) })`.

`canonicalJson` is RFC 8785 (JCS) as JavaScript produces it: object keys sorted
by UTF-16 code units, no whitespace, arrays in order, strings/numbers/booleans/null
exactly as `JSON.stringify` writes them. It throws on anything JSON cannot hold
exactly (`undefined`, `NaN`, `Infinity`, BigInt, functions, `Date`/`Map`/class
instances) instead of dropping or changing it.

Before asking for Face ID, the phone recomputes every variant's challenge from
the terms it displays (and the screenshot hash for holds) and refuses to sign
on a mismatch, so a relay cannot show one thing and ask for a signature over
another.

Pairing match code: first 4 bytes of `sha256(canonicalJson(registration_response))`
as a big-endian integer, mod 1,000,000, zero-padded to 6 digits. Both sides hash
the response as it travels (JSON round trip).

## Setup

```sh
pnpm generate-vapid-keys        # prints .dev.vars lines + wrangler secret commands
npx wrangler secret put VAPID_PUBLIC_KEY
npx wrangler secret put VAPID_PRIVATE_KEY
npx wrangler secret put VAPID_SUBJECT   # mailto:you@example.com
npx wrangler deploy
```

The relay host (`cookie-jar-relay.<account>.workers.dev`) becomes the passkey
RP ID forever: moving domains later means pairing the phone again.

## Phone web app notes

- The page script is TypeScript bundled with esbuild, because it imports
  `@simplewebauthn/browser` 14.0.0 and the shared `canonical-terms.ts` (one
  implementation of the hashing on both sides). Wrangler's `[build]` command
  runs the bundle before every `dev`/`deploy`, so the output is never committed
  and never stale.
- iOS: push only works in the home-screen app, and that app has storage
  separate from Safari. The manifest has no `start_url`, so the icon opens the
  page it was added from (`/pair/<jar>/<code>`) and pairing finishes inside the
  app. Check this on the real phone (plan Phase 8).
- `sw.js` shows a notification for every push (iOS requires it); tapping opens
  `/a/<jar>/<decision>`. Push TTL = seconds until the decision expires; urgency
  high. A 404/410 from the push service deletes the subscription; the app
  re-sends its subscription on every open.
- WebAuthn and `PushManager.subscribe` are called first thing inside tap
  handlers; options and checks are loaded before the buttons appear.

## Tests

```sh
pnpm test        # vitest 5 + @cloudflare/vitest-plugin 1.10.1, runs in workerd
pnpm typecheck   # worker + tests, then the phone app (DOM lib)
npx wrangler deploy --dry-run --outdir=.wrangler/dry-out
```

Covered: jar creation and Mac auth (wrong/missing secret, unknown jar,
non-upgrade), pairing relay + single-use code + reject, decision stored +
pushed (request shape checked against a mocked push service) + approval
forwarded + second answer refused, offline answer replayed on reconnect,
expiry (410), phone auth, gone push subscription, revoke + live passes,
WebSocket hibernation via `evictDurableObject(stub, { webSockets: "hibernate" })`,
malformed Mac messages, and the canonical JSON / challenge / match-code helpers
against vectors computed with Node's `crypto`.
