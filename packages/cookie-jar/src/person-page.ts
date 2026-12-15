// A small local status page for the person while they use a Cookie Jar
// window (log in, or a captcha/2FA step handed over by the agent). It gives
// URL-mode elicitation a URL to open (plan Phase 0: elicitInput needs one) and
// gives the person two buttons: "Done" (also: just close the window) and
// "Cancel". Bound to 127.0.0.1 only, on a random free port.
//
// Each page's path holds the decision id (128 random bits, passes.ts), so a
// web page or local process that does not know it cannot press a button. The
// Host header must be 127.0.0.1:<port>, so a DNS-rebinding page cannot read
// a status page either. Pressing "Done" never grants anything: a login still
// needs the phone's Face ID approval for the pass.

import * as http from "node:http";
import type { AddressInfo } from "node:net";

export interface PersonTaskView {
  site: string;
  title: string;
  instructions: string;
  finished: boolean;
}

export type PersonAnswer = "done" | "cancel";

export interface PersonPageHandlers {
  describe(decisionId: string): PersonTaskView | null;
  answer(decisionId: string, answer: PersonAnswer): void;
}

function escapeHtml(text: string): string {
  return text.replace(/[&<>"']/g, (character) => `&#${character.charCodeAt(0)};`);
}

function renderPage(decisionId: string, view: PersonTaskView): string {
  const buttons = view.finished
    ? "<p><strong>Finished.</strong> You can close this page.</p>"
    : `<form method="post" action="/person/${decisionId}/done"><button>Done</button></form>
       <form method="post" action="/person/${decisionId}/cancel"><button>Cancel</button></form>`;
  return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Cookie Jar · ${escapeHtml(view.site)}</title>
<style>body{font:16px/1.5 -apple-system,system-ui,sans-serif;max-width:32rem;margin:2rem auto;padding:0 1rem}form{display:inline-block;margin-right:.5rem}button{font:inherit;padding:.4rem 1rem}</style>
</head><body><h1>${escapeHtml(view.title)}</h1><p>${escapeHtml(view.instructions)}</p>${buttons}</body></html>`;
}

export class PersonStatusPage {
  private constructor(
    private readonly server: http.Server,
    readonly origin: string,
  ) {}

  static async start(handlers: PersonPageHandlers): Promise<PersonStatusPage> {
    let expectedHost = "";
    const server = http.createServer((request, response) => {
      if (request.headers.host !== expectedHost) {
        response.writeHead(421, { "content-type": "text/plain" }).end("wrong host");
        return;
      }
      const match = /^\/person\/([A-Za-z0-9_-]+)(?:\/(done|cancel))?$/.exec(new URL(request.url ?? "/", "http://local").pathname);
      const decisionId = match?.[1];
      const view = decisionId === undefined ? null : handlers.describe(decisionId);
      if (decisionId === undefined || view === null) {
        response.writeHead(404, { "content-type": "text/plain" }).end("not found");
        return;
      }
      const answer = match?.[2] as PersonAnswer | undefined;
      if (answer !== undefined) {
        if (request.method !== "POST") {
          response.writeHead(405, { allow: "POST" }).end();
          return;
        }
        handlers.answer(decisionId, answer);
        response.writeHead(303, { location: `/person/${decisionId}` }).end();
        return;
      }
      response.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
      response.end(renderPage(decisionId, view));
    });
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(0, "127.0.0.1", resolve);
    });
    const port = (server.address() as AddressInfo).port;
    expectedHost = `127.0.0.1:${port}`;
    return new PersonStatusPage(server, `http://${expectedHost}`);
  }

  urlFor(decisionId: string): string {
    return `${this.origin}/person/${decisionId}`;
  }

  async close(): Promise<void> {
    this.server.closeAllConnections();
    await new Promise<void>((resolve) => this.server.close(() => resolve()));
  }
}
