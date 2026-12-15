import { it, expect } from "vitest";
import { choicesMatch } from "../src/choices";
import type { TermsVariant } from "../src/protocol";

it("renders only one set of terms with matching optional shorter duration", () => {
  const base = { kind: "site_pass", site: "example.test", purpose: "Review", access: "read",
    requested_by: { client_name: "demo" }, decision_id: "id", expires_at: "expiry" };
  const valid = (overrides = {}) => choicesMatch([
    { variant_id: "as_requested", terms: { ...base, duration: "4h", nonce: "a" } },
    { variant_id: "shorter_1h", terms: { ...base, duration: "1h", nonce: "b", ...overrides } },
  ] as unknown as TermsVariant[], "id", "expiry");
  expect(valid()).toBe(true);
  for (const field of Object.keys(base).concat("duration")) expect(valid({ [field]: "different" })).toBe(false);
  expect(choicesMatch([], "id", "expiry")).toBe(false);
});
