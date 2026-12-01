// Audit log (spec §6 "Audit", plan Phase 5): one JSON object per line in
// <audit dir>/YYYY-MM-DD.jsonl (UTC date), file mode 0600, folder 0700.
// Records pass start/end, approvals, holds and their decisions, and URLs
// visited with the query string and fragment removed (they can carry tokens).
// Never request/response bodies, cookie values or typed text.

import { promises as fs } from "node:fs";
import * as path from "node:path";

export type AuditEvent =
  | { event: "pass_requested"; decision_id: string; site: string; access: string; duration: string; purpose: string; requested_by: string }
  | { event: "pass_granted"; pass_id: string; site: string; access: string; duration: string; expires_at: string; how: "phone_approval" | "covered_by_live_pass"; decision_id: string | null }
  | { event: "decision_settled"; decision_id: string; kind: "site_pass" | "hold" | "login" | "handoff"; outcome: "approved" | "denied" | "expired" | "handed_back"; reason: string | null }
  | { event: "pass_ended"; pass_id: string; site: string; reason: "end_pass" | "expired" | "revoked" | "server_shutdown"; rotated_cookie_count: number | null }
  | { event: "navigated"; pass_id: string; url: string }
  | { event: "request_refused"; pass_id: string; code: string; method: string; url: string }
  | { event: "hold_requested"; pass_id: string; decision_id: string; action_label: string; action_role: string; page_url: string }
  | { event: "hold_clicked"; pass_id: string; decision_id: string }
  | { event: "fetched"; pass_id: string; method: string; url: string; status: number }
  | { event: "login_started"; decision_id: string; site: string }
  | { event: "login_saved"; decision_id: string; site: string; kind: "fork"; status: string; cookie_count: number; profile_archive_bytes: number }
  | { event: "handoff_started"; pass_id: string; decision_id: string; reason: string }
  | { event: "revoke_received"; decision_id: string; scope: string; accepted: boolean; reason: string | null; revoked_pass_ids: string[] };

export class AuditLog {
  private pendingWrite: Promise<void> = Promise.resolve();

  constructor(private readonly auditDirectory: string) {}

  /** Append one line. Writes are chained so lines keep their order. A failed
   * write is reported to the caller (never swallowed). */
  record(auditEvent: AuditEvent): Promise<void> {
    const at = new Date().toISOString();
    const line = `${JSON.stringify({ at, ...auditEvent })}\n`;
    const filePath = path.join(this.auditDirectory, `${at.slice(0, 10)}.jsonl`);
    const write = this.pendingWrite.then(async () => {
      await fs.mkdir(this.auditDirectory, { recursive: true, mode: 0o700 });
      await fs.appendFile(filePath, line, { mode: 0o600 });
    });
    // Keep the chain alive after a failure; this call's caller still sees it.
    this.pendingWrite = write.catch(() => undefined);
    return write;
  }
}
