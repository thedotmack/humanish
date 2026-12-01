import type { Relay } from "./relay-durable-object.js";

export interface RelayEnv {
  RELAY: DurableObjectNamespace<Relay>;
  /** Static approver app in public/ (wrangler.toml [assets]). */
  ASSETS: Fetcher;
  /** Worker secrets; generate with `pnpm generate-vapid-keys`. */
  VAPID_PUBLIC_KEY: string;
  VAPID_PRIVATE_KEY: string;
  /** "mailto:..." contact the push services see (RFC 8292 §2.1). */
  VAPID_SUBJECT: string;
}
