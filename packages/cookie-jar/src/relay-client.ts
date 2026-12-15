// The Mac's outbound WebSocket to the relay: GET <relay>/ws/mac/<jar> with
// `Authorization: Bearer <mac_device_secret>` (cookie-jar-relay README,
// "Routes"). One JSON object per text frame (protocol.ts). Only outbound
// connections; the Mac opens no ports.
//
// ws 8.23.0 API used (https://github.com/websockets/ws/blob/8.23.0/doc/ws.md):
//   new WebSocket(address, { headers })   events: open, message(data, isBinary),
//   close(code, reason), error, pong      ws.send(data, callback), ws.ping(),
//   ws.close(), ws.terminate(), ws.readyState / WebSocket.OPEN

import WebSocket from "ws";
import type { MacToRelayMessage, RelayToMacMessage } from "cookie-jar-relay/protocol";
import { relayPaths } from "cookie-jar-relay/protocol";

// First retry after 1 s: a relay redeploy drops every WebSocket, and a person
// waiting on the phone should not notice the reconnect. Doubling after each
// failure keeps a relay that is down from being hammered.
const FIRST_RECONNECT_DELAY_MS = 1_000;
// Longest wait between attempts: 30 s, the spec's worst-case time for an
// approval to reach the Mac (spec §4 and §15, "≤ ~30 s worst case").
const LONGEST_RECONNECT_DELAY_MS = 30_000;
// The relay keeps one Mac socket per jar and closes the older one with 4000
// when another cookie-jar process connects (relay-durable-object.ts
// CLOSE_CODE_REPLACED_BY_NEWER_MAC_CONNECTION). Waiting the same 30 s before
// taking it back lets two processes take turns (the relay re-sends unanswered
// phone messages on every connect) instead of evicting each other in a loop.
const CLOSE_CODE_REPLACED_BY_NEWER_MAC_CONNECTION = 4000;
// A ping every 30 s (same spec §4/§15 latency budget): a socket that died
// silently (Mac slept, Wi-Fi changed) is replaced within about a minute,
// when the next ping finds the previous one unanswered.
const PING_INTERVAL_MS = 30_000;
// send() waits this long for a connection before failing: the first three
// reconnect attempts (1 s + 2 s + 4 s) plus handshakes fit inside 10 s, so a
// brief blip is ridden out while a relay that is really down is reported to
// the agent as phone_unreachable instead of hanging the tool call.
const SEND_WAIT_FOR_CONNECTION_MS = 10_000;

export class RelayUnreachable extends Error {}

export interface RelayConnectionOptions {
  relayUrl: string;
  jarId: string;
  macDeviceSecret: string;
  onMessage: (message: RelayToMacMessage) => void;
  /** Called after every successful (re)connect. */
  onConnected?: () => void;
  /** Diagnostics go to stderr (stdout is the MCP channel). Never secrets. */
  log: (line: string) => void;
}

export function relayWebSocketUrl(relayUrl: string, jarId: string): string {
  const url = new URL(relayPaths.macWebSocket(jarId), relayUrl);
  url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
  return url.toString();
}

export class RelayConnection {
  private readonly connectionId = globalThis.crypto.randomUUID();
  private socket: WebSocket | null = null;
  private nextReconnectDelayMs = FIRST_RECONNECT_DELAY_MS;
  private reconnectTimer: NodeJS.Timeout | null = null;
  private pingTimer: NodeJS.Timeout | null = null;
  private stopped = false;
  private connectedWaiters: Array<() => void> = [];

  constructor(private readonly options: RelayConnectionOptions) {}

  start(): void {
    this.stopped = false;
    this.connect();
  }

  isConnected(): boolean {
    return this.socket?.readyState === WebSocket.OPEN;
  }

  private connect(): void {
    const socket = new WebSocket(relayWebSocketUrl(this.options.relayUrl, this.options.jarId), {
      headers: { Authorization: `Bearer ${this.options.macDeviceSecret}`, "X-Jar-Connection": this.connectionId },
    });
    this.socket = socket;
    let pongReceivedSinceLastPing = true;

    socket.on("open", () => {
      this.nextReconnectDelayMs = FIRST_RECONNECT_DELAY_MS;
      this.pingTimer = setInterval(() => {
        if (!pongReceivedSinceLastPing) {
          this.options.log("relay: no pong for a whole ping interval; replacing the connection");
          socket.terminate();
          return;
        }
        pongReceivedSinceLastPing = false;
        socket.ping();
      }, PING_INTERVAL_MS);
      this.pingTimer.unref();
      for (const resolveWaiter of this.connectedWaiters.splice(0)) resolveWaiter();
      this.options.onConnected?.();
    });
    socket.on("pong", () => {
      pongReceivedSinceLastPing = true;
    });
    socket.on("message", (data, isBinary) => {
      if (isBinary) {
        this.options.log("relay: ignored a binary frame (protocol is JSON text frames)");
        return;
      }
      let message: RelayToMacMessage;
      try {
        message = JSON.parse(data.toString()) as RelayToMacMessage;
      } catch {
        this.options.log("relay: ignored a frame that is not JSON");
        return;
      }
      this.options.onMessage(message);
    });
    socket.on("error", (error) => {
      // A 'close' event always follows; reconnecting happens there.
      this.options.log(`relay: connection error: ${error.message}`);
    });
    socket.on("close", (code) => {
      if (this.pingTimer !== null) clearInterval(this.pingTimer);
      this.pingTimer = null;
      if (this.socket === socket) this.socket = null;
      if (this.stopped) return;
      const delayMs =
        code === CLOSE_CODE_REPLACED_BY_NEWER_MAC_CONNECTION ? LONGEST_RECONNECT_DELAY_MS : this.nextReconnectDelayMs;
      this.nextReconnectDelayMs = Math.min(this.nextReconnectDelayMs * 2, LONGEST_RECONNECT_DELAY_MS);
      this.options.log(`relay: connection closed (${code}); reconnecting in ${delayMs} ms`);
      this.reconnectTimer = setTimeout(() => {
        this.reconnectTimer = null;
        this.connect();
      }, delayMs);
      this.reconnectTimer.unref();
    });
  }

  private waitForConnection(): Promise<void> {
    if (this.isConnected()) return Promise.resolve();
    return new Promise((resolve, reject) => {
      const timeout = setTimeout(() => {
        this.connectedWaiters = this.connectedWaiters.filter((waiter) => waiter !== onConnected);
        reject(new RelayUnreachable(`the relay did not accept a connection within ${SEND_WAIT_FOR_CONNECTION_MS} ms`));
      }, SEND_WAIT_FOR_CONNECTION_MS);
      const onConnected = () => {
        clearTimeout(timeout);
        resolve();
      };
      this.connectedWaiters.push(onConnected);
    });
  }

  /** Send one message, waiting briefly for a connection. Throws RelayUnreachable. */
  async send(message: MacToRelayMessage): Promise<void> {
    await this.waitForConnection();
    const socket = this.socket;
    if (socket === null) throw new RelayUnreachable("the relay connection closed before the message was sent");
    await new Promise<void>((resolve, reject) => {
      socket.send(JSON.stringify(message), (error) => (error ? reject(new RelayUnreachable(error.message)) : resolve()));
    });
  }

  close(): void {
    this.stopped = true;
    if (this.reconnectTimer !== null) clearTimeout(this.reconnectTimer);
    this.socket?.close();
  }
}
