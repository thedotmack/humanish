import type { TermsVariant } from "./protocol";

// Every button is displayed under one description. Only the duration and nonce may vary.
export function choicesMatch(choices: readonly TermsVariant[], id: string, expires: string): boolean {
  const first = choices[0];
  if (!first || first.terms.decision_id !== id || first.terms.expires_at !== expires) return false;
  const a = first.terms;
  if (a.kind === "hold") return choices.length === 1 && first.variant_id === "approve";
  if (a.kind !== "site_pass" || first.variant_id !== "as_requested" ||
      !["one_task", "1h", "4h", "day"].includes(a.duration) || !["act", "read"].includes(a.access)) return false;
  if (choices.length === 1) return true;
  const other = choices[1];
  if (!other || choices.length !== 2 || other.variant_id !== "shorter_1h" ||
      (a.duration !== "4h" && a.duration !== "day")) return false;
  const b = other.terms;
  return b.kind === "site_pass" && b.duration === "1h" && b.site === a.site && b.purpose === a.purpose &&
    b.access === a.access && b.decision_id === id && b.expires_at === expires &&
    JSON.stringify(b.requested_by) === JSON.stringify(a.requested_by);
}
