import assert from "node:assert/strict";
import { once } from "node:events";
import { createServer, type IncomingHttpHeaders, type Server } from "node:http";
import { after, describe, it } from "node:test";

import { inline, toMarkdown } from "../src/core/reporter.js";
import type { RunReport } from "../src/core/types.js";
import { fetchChallenge, sendPayment } from "../src/merchant/client.js";
import { bodyOf, fetchLimited, MAX_BODY_BYTES } from "../src/merchant/safe-fetch.js";
import { sendPaymentV2 } from "../src/merchant/scheme/v2-transport.js";

const servers: Server[] = [];
after(async () => {
  await Promise.all(servers.map((s) => new Promise<void>((resolve) => s.close(() => resolve()))));
});

async function listen(handler: Parameters<typeof createServer>[1]): Promise<string> {
  const server = createServer(handler);
  servers.push(server);
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  return `http://127.0.0.1:${(server.address() as { port: number }).port}`;
}

const signal = (): AbortSignal => AbortSignal.timeout(10_000);

describe("redirects are never followed", () => {
  it("does not send the payment or the operator's headers to another origin", async () => {
    let seen: IncomingHttpHeaders | undefined;
    const other = await listen((req, res) => {
      seen = req.headers;
      res.end("{}");
    });
    const origin = await listen((_req, res) => {
      res.writeHead(302, { location: `${other}/elsewhere` });
      res.end();
    });
    const target = { name: "t", baseUrl: origin, resourcePath: "/weather", headers: { "X-Api-Key": "operator-secret" } };

    const v2 = await sendPaymentV2(target, "SIGNED-PAYMENT", signal());
    assert.equal(v2.status, 302);
    assert.deepEqual(v2.body, { error: "redirect-not-followed", location: `${other}/elsewhere` });
    const v1 = await sendPayment(target, "SIGNED-PAYMENT", signal());
    assert.equal(v1.status, 302);

    assert.equal(seen, undefined, "the other origin must never be contacted");
  });

  it("a redirect is not a payment requirement", async () => {
    const origin = await listen((_req, res) => {
      res.writeHead(307, { location: "http://127.0.0.1:1/x" });
      res.end();
    });
    const challenge = await fetchChallenge({ name: "t", baseUrl: origin, resourcePath: "/" }, signal());
    assert.equal(challenge.status, 307);
    assert.equal(challenge.requirement, undefined);
  });
});

describe("response bodies are capped", () => {
  it("stops reading at the cap and says so", async () => {
    const origin = await listen((_req, res) => {
      res.writeHead(200, { "content-type": "text/plain" });
      res.write(Buffer.alloc(4096, 97));
      res.end(Buffer.alloc(4096, 98));
    });
    const reply = await fetchLimited(new URL("/", origin), { signal: signal() }, 1000);
    assert.equal(reply.truncated, true);
    assert.ok(reply.text.startsWith("a".repeat(1000)));
    assert.ok(reply.text.endsWith("…[truncated at 1000 bytes]"));
    assert.ok(!reply.text.slice(0, 1000).includes("b"), "nothing past the cap is kept");
  });

  it("does not drain a body that never ends", async () => {
    let closedEarly = false;
    const origin = await listen((req, res) => {
      res.writeHead(200);
      const timer = setInterval(() => res.write(Buffer.alloc(65536, 97)), 1);
      req.socket.once("close", () => {
        closedEarly = true;
        clearInterval(timer);
      });
    });
    const reply = await fetchLimited(new URL("/", origin), { signal: signal() }, 100_000);
    assert.equal(reply.truncated, true);
    await new Promise((resolve) => setTimeout(resolve, 100));
    assert.equal(closedEarly, true, "the connection must be dropped once the cap is reached");
  });

  it("a normal small reply is untouched and parsed as JSON", async () => {
    const origin = await listen((_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true }));
    });
    const reply = await fetchLimited(new URL("/", origin), { signal: signal() });
    assert.equal(reply.truncated, false);
    assert.deepEqual(bodyOf(reply), { ok: true });
  });

  it("the transports use the default cap", async () => {
    const origin = await listen((_req, res) => {
      res.writeHead(200);
      res.end(Buffer.alloc(MAX_BODY_BYTES + 5000, 97));
    });
    const reply = await sendPaymentV2({ name: "t", baseUrl: origin, resourcePath: "/" }, "x", signal());
    assert.equal(typeof reply.body, "string");
    assert.ok((reply.body as string).length < MAX_BODY_BYTES + 100);
  });
});

describe("report text from a target cannot become Markdown or HTML", () => {
  const hostile = '![x](http://evil.example/p.png)\n# Fake heading\n<img src=x onerror=alert(1)> `code` [link](javascript:1) | col';

  it("inline() leaves no link, image, tag, heading or table break", () => {
    const out = inline(hostile);
    assert.ok(!out.includes("\n"));
    assert.ok(!out.includes("<"));
    assert.ok(!/(?<!\\)\[/.test(out), "every [ is escaped");
    assert.ok(!/(?<!\\)`/.test(out), "every backtick is escaped");
    assert.ok(!/(?<!\\)\|/.test(out), "every | is escaped");
  });

  it("toMarkdown applies it to the summary and to error messages", () => {
    const report: RunReport = {
      schemaVersion: 1,
      runId: "00000000-0000-4000-8000-000000000000",
      toolVersion: "test",
      target: { name: "t", baseUrl: "http://x", resourcePath: "/" },
      startedAt: "2026-01-01T00:00:00.000Z",
      finishedAt: "2026-01-01T00:00:01.000Z",
      results: [
        {
          attackId: "merchant-underpay",
          title: "t",
          category: "merchant",
          severity: "high",
          verdict: "inconclusive",
          summary: hostile,
          evidence: [],
          startedAt: "2026-01-01T00:00:00.000Z",
          durationMs: 1,
          error: { name: "Error", message: hostile },
        },
      ],
      summary: { vulnerable: 0, resilient: 0, inconclusive: 1, skipped: 0, error: 0, total: 1 },
    } as RunReport;
    const md = toMarkdown(report);
    assert.ok(!md.includes("<img"), md);
    assert.ok(!md.includes("\n# Fake heading"), md);
    assert.ok(!/^!\[/m.test(md));
    // the table row for the attack stays on one line
    assert.equal(md.split("\n").filter((l) => l.startsWith("| `merchant-underpay`")).length, 1);
  });
});
