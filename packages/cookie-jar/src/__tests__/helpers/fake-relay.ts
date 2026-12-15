// A local stand-in for the Cloudflare relay that speaks the real wire
// protocol (cookie-jar-relay src/protocol.ts): POST /api/jars and the Mac
// WebSocket at /ws/mac/<jar> with `Authorization: Bearer <secret>`. The test
// plays the phone through it (signing with SoftwareAuthenticator).

import * as http from "node:http";
import type { AddressInfo } from "node:net";
import type { MacToRelayMessage, RelayToMacMessage } from "cookie-jar-relay/protocol";
import { WebSocketServer, type WebSocket } from "ws";

// Polling interval for waitForMacMessage: 20 ms is far below any step in the
// flows under test and costs nothing.
const POLL_INTERVAL_MS = 20;
// Mac messages follow a tool call within milliseconds; 10 s only bounds a
// broken test so it fails with a clear message instead of vitest's timeout.
const WAIT_FOR_MESSAGE_TIMEOUT_MS = 10_000;

export class FakeRelay {
  readonly macMessages: MacToRelayMessage[] = [];
  macConnectionCount = 0;
  private macSocket: WebSocket | null = null;

  private constructor(
    private readonly server: http.Server,
    private readonly webSocketServer: WebSocketServer,
    readonly url: string,
    readonly jarId: string,
    readonly macDeviceSecret: string,
  ) {}

  static async start(options: { jarId: string; macDeviceSecret: string }): Promise<FakeRelay> {
    const webSocketServer = new WebSocketServer({ noServer: true });
    const server = http.createServer((request, response) => {
      if (request.method === "POST" && request.url === "/api/jars") {
        response.writeHead(201, { "content-type": "application/json" });
        response.end(JSON.stringify({ jar_id: options.jarId, mac_device_secret: options.macDeviceSecret }));
        return;
      }
      response.writeHead(404).end();
    });
    await new Promise<void>((resolve) => server.listen(0, resolve));
    const fakeRelay = new FakeRelay(
      server,
      webSocketServer,
      `http://localhost:${(server.address() as AddressInfo).port}`,
      options.jarId,
      options.macDeviceSecret,
    );
    server.on("upgrade", (request, socket, head) => {
      const authorized =
        request.url === `/ws/mac/${options.jarId}` && request.headers.authorization === `Bearer ${options.macDeviceSecret}`;
      if (!authorized) {
        socket.end("HTTP/1.1 401 Unauthorized\r\n\r\n");
        return;
      }
      webSocketServer.handleUpgrade(request, socket, head, (macSocket) => fakeRelay.acceptMac(macSocket));
    });
    return fakeRelay;
  }

  private acceptMac(macSocket: WebSocket): void {
    this.macSocket?.close(4000, "replaced by a newer Mac connection");
    this.macSocket = macSocket;
    this.macConnectionCount++;
    macSocket.on("message", (data) => this.macMessages.push(JSON.parse(data.toString()) as MacToRelayMessage));
  }

  sendToMac(message: RelayToMacMessage): void {
    if (this.macSocket === null) throw new Error("no Mac is connected to the fake relay");
    this.macSocket.send(JSON.stringify(message));
  }

  async waitForMacMessage<T extends MacToRelayMessage>(predicate: (message: MacToRelayMessage) => boolean): Promise<T> {
    const deadline = Date.now() + WAIT_FOR_MESSAGE_TIMEOUT_MS;
    for (;;) {
      const found = this.macMessages.find(predicate);
      if (found !== undefined) return found as T;
      if (Date.now() > deadline) throw new Error("the Mac never sent the expected message to the fake relay");
      await new Promise((resolve) => setTimeout(resolve, POLL_INTERVAL_MS));
    }
  }

  async waitForMacConnection(): Promise<void> {
    const deadline = Date.now() + WAIT_FOR_MESSAGE_TIMEOUT_MS;
    while (this.macSocket === null) {
      if (Date.now() > deadline) throw new Error("the Mac never connected to the fake relay");
      await new Promise((resolve) => setTimeout(resolve, POLL_INTERVAL_MS));
    }
  }

  async close(): Promise<void> {
    for (const client of this.webSocketServer.clients) client.terminate();
    this.webSocketServer.close();
    await new Promise<void>((resolve) => this.server.close(() => resolve()));
  }
}
