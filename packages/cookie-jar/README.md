# Cookie Jar

> **Developer preview.** Use a test account. The Mac Keychain, iPhone push and Face ID round trip still need verification on physical devices. The relay requires separate configuration and deployment. Keep the originating MCP process running. Pending approvals expire after ten minutes.

Cookie Jar lets your AI agent use a website you are logged in to. The browser keeps the session cookie separate from the agent tools.

The agent asks for a pass. Your phone buzzes. You approve with Face ID. The agent then works in a browser the jar controls, for one site, for a set time. Risky clicks wait for another Face ID. You can end the pass from your phone at any time.

It runs on your Mac. It works with Claude Code (and any MCP client) as a local MCP server.

## The one rule

Cookie values never enter the agent's context, tool results, logs or transcript.

The agent holds a pass id. The jar's own browser attaches the cookie at the last step, and only for the pass's site.

## How it works

1. The agent calls `request_site_pass` with a site, a purpose, an access level (`read` or `act`) and a duration.
2. Your phone shows who is asking, the site, the access and the purpose. You approve with Face ID, or deny.
3. The agent calls `open_site_with_pass`, then the usual `browser_*` tools (navigate, snapshot, click, type and so on). There is no tool that runs page JavaScript, opens a debugging connection or reads cookies.
4. On an `act` pass, clicks on buttons like send, post, delete, merge or place order are held. Your phone shows a screenshot with the button outlined. Nothing happens until you approve.
5. The pass ends when the agent calls `end_pass`, when it expires, or when you end it from your phone. Cookies the site changed during the pass are saved back to the jar.

No saved login yet? The agent's request opens a Chrome window on your Mac at the site's login page. You log in there. The jar saves that login as its own separate session (a "fork"). Then your phone asks for the pass as usual.

Stuck on a captcha or a 2FA prompt mid-task? The agent calls `hand_browser_to_human`. A Chrome window opens on your Mac with the same session. You do the step and close the window. The agent continues.

## Setup

You need: a Mac, Google Chrome, Node 22.13+ (22.x), 23.4+ (23.x) or 24+ with built-in SQLite, pnpm, a Cloudflare account, and an iPhone with Face ID.

### 1. Build

From the repo root:

```sh
pnpm install
pnpm --filter cookie-jar build
alias cookie-jar="node $PWD/packages/cookie-jar/dist/cli.js"
```

### 2. Add a site (optional)

This copies one site's login from your Chrome. It never copies other sites' cookies.

```sh
cookie-jar add github.com                              # lists your Chrome profiles
cookie-jar add github.com --chrome-profile "Profile 1"
cookie-jar list                                        # shows sites, never values
```

The first time, macOS asks you to allow access to "Chrome Safe Storage". Click Allow.

You can skip this step. When the agent first asks for a site that is not in the jar, a login window opens instead.

### 3. Deploy the relay

The relay is a small Cloudflare Worker. It carries messages between your Mac and your phone. It never sees cookies and cannot approve anything by itself. See [`../cookie-jar-relay/README.md`](../cookie-jar-relay/README.md).

```sh
cd packages/cookie-jar-relay
pnpm generate-vapid-keys
npx wrangler secret put VAPID_PUBLIC_KEY
npx wrangler secret put VAPID_PRIVATE_KEY
npx wrangler secret put VAPID_SUBJECT
npx wrangler deploy
```

The relay's address becomes your passkey's home. If you move it later, pair the phone again.

### 4. Pair your phone

```sh
cookie-jar pair --relay https://cookie-jar-relay.<your-account>.workers.dev
```

Open the printed link on your iPhone. Add it to the Home Screen. Open it from the Home Screen. Create the passkey and allow notifications. Check that the phone and the Mac show the same 6-digit code, then confirm on the Mac.

### 5. Add the MCP server to Claude Code

```sh
cookie-jar install-mcp
```

This prints one `claude mcp add ...` line. Run it. Then check with `claude mcp list`.

### 6. Close the side doors (recommended)

```sh
cookie-jar print-permission-rules
```

This prints suggested Claude Code deny rules: no reading Chrome's cookie store or the jar's folder, no Keychain reads, and no other cookie-reading tools. The jar does not apply them. Merge them into `~/.claude/settings.json` yourself.

## Tools

| Tool | What it does |
|---|---|
| `list_sites_in_jar` | Sites in the jar, their status, clone or fork. No secrets. |
| `request_site_pass` | Asks your phone for a pass. Returns `granted`, `waiting_for_approval` or `needs_login`. |
| `wait_for_human_decision` | Waits up to 170 seconds for your answer, then says `waiting` so the agent can ask again. |
| `open_site_with_pass` | Opens the site in the jar's browser. Returns a page snapshot. |
| `browser_*` | navigate, snapshot, click, type, fill_form, select_option, press_key, wait_for, take_screenshot, tabs, network_requests. Same names as Playwright MCP. |
| `fetch_with_pass` | A plain HTTP request with the session, same rules. Cookie headers are removed from the reply. |
| `hand_browser_to_human` | Opens a window on your Mac for a step only you can do. Returns `handed_back` or `dismissed`. |
| `end_pass` | Closes the tabs and saves rotated cookies. |

Errors the agent can act on: `needs_login`, `waiting_for_approval`, `denied`, `expired`, `pass_revoked`, `out_of_scope`, `held`, `held_denied`, `blocked_always`, `site_signed_out`, `human_has_control`, `phone_unreachable`, `runner_offline`.

## What is always blocked

On every pass, whatever you approve:

- Typing into a password field.
- Pages for passwords, 2FA, security, tokens and API keys, OAuth "authorize this app", account deletion and data export. These are matched by address. A site's recipe adds its own list (for GitHub: sessions, SSH keys, developer settings and more).
- Opening other sites. Only the pass's site, its subdomains and the hosts its recipe lists can load as a page.

## Where things are kept

- The jar key is in your macOS login Keychain, under "Cookie Jar".
- Saved logins are encrypted in `~/Library/Application Support/Cookie Jar/sessions/`.
- A fork's browser profile is kept as one encrypted archive. It is unpacked only while a login window or a pass uses it, and deleted right after.
- The audit log is in `~/Library/Application Support/Cookie Jar/audit/`, one file per day. It records passes, approvals, holds and the pages visited (without query strings). It never records cookie values or page contents.

## Limits

- **Bash deny rules are not a security boundary.** An agent with a shell can run the same thing another way. The rules close the obvious doors only.
- **Malware on your Mac is out of scope.** It can already read Chrome's cookies directly.
- **Read-only is best effort without a recipe.** A `read` pass blocks form posts and other writes to the site. A site that changes things with a plain page load is not caught. Today only github.com has a recipe (`recipes/github.com.json`), which also lists its sensitive pages.
- **Google needs a fresh login about every 6 months.** One observed Google login lasted exactly 6 months while in use.
- **The agent sees what the page shows.** Known secret pages are blocked by address. A page that shows a secret anywhere else would leak it.
- **The jar protects the login, not the content.** What the agent reads can go wherever the agent sends it.
- **A clone shares your Chrome session.** If the jar's copy gets signed out, so do you. A fork is a separate session.
- **The login and hand-off windows are yours.** They have no site lock and no holds.
- **Sites may notice.** A site can lock an account it thinks was taken over. Start with sites where that is cheap to fix. Use it on your own accounts only, and check each site's terms.
- **macOS only.**

## Tests

```sh
pnpm --filter cookie-jar test
```

The tests use a local web server as the site, a fake relay and a software passkey. Windows that are headed in real use run headless in the tests.
