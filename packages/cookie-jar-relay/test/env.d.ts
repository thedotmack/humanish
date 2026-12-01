import type { RelayEnv } from "../src/relay-env.js";

declare global {
  namespace Cloudflare {
    interface Env extends RelayEnv {}
  }
}
