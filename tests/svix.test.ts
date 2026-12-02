import { describe, expect, it } from "vitest";
import { loadConfig } from "../src/config.js";
import { createEmailConnectorHttpHandler } from "../src/server.js";
import { signSvixWebhook, verifySvixWebhookSignature } from "../src/svix.js";

const TEST_SECRET = ["whsec", Buffer.from("mnevie-test-svix-key-123456").toString("base64")].join("_");

describe("Svix HMAC verification & HTTP health/security gates", () => {
  it("accepts a valid Svix HMAC-SHA256 signature and rejects invalid/expired signatures", () => {
    const nowSec = 1_764_672_000;
    const rawBody = JSON.stringify({ type: "email.received", data: { email_id: "em_1" } });
    const sig = signSvixWebhook({
      secret: TEST_SECRET,
      svixId: "msg_001",
      svixTimestamp: nowSec,
      rawBody,
    });

    expect(
      verifySvixWebhookSignature({
        secret: TEST_SECRET,
        svixId: "msg_001",
        svixTimestamp: String(nowSec),
        svixSignature: `v1,invalidSig== ${sig}`,
        rawBody,
        nowSec,
      }),
    ).toEqual({ ok: true, svixId: "msg_001", timestampSec: nowSec });

    expect(
      verifySvixWebhookSignature({
        secret: TEST_SECRET,
        svixId: "msg_001",
        svixTimestamp: String(nowSec),
        svixSignature: "v1,wrongsig",
        rawBody,
        nowSec,
      }),
    ).toMatchObject({ ok: false, status: 401, code: "invalid_signature" });

    expect(
      verifySvixWebhookSignature({
        secret: TEST_SECRET,
        svixId: "msg_001",
        svixTimestamp: String(nowSec - 301),
        svixSignature: sig,
        rawBody,
        nowSec,
      }),
    ).toMatchObject({ ok: false, status: 401, code: "timestamp_out_of_range" });

    expect(
      verifySvixWebhookSignature({
        secret: TEST_SECRET,
        svixId: undefined,
        svixTimestamp: String(nowSec),
        svixSignature: sig,
        rawBody,
        nowSec,
      }),
    ).toMatchObject({ ok: false, status: 401, code: "missing_signature" });
  });

  it("keeps /health and /healthz at 200 while failing closed 503 on /webhooks/resend when secret is unset", async () => {
    const config = loadConfig({});
    const handler = createEmailConnectorHttpHandler({ config });

    const { createServer } = await import("node:http");
    const server = createServer((req, res) => void handler(req, res));
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address();
    if (!addr || typeof addr === "string") throw new Error("Expected TCP address");
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    try {
      const healthRes = await fetch(`${baseUrl}/health`);
      expect(healthRes.status).toBe(200);
      expect(await healthRes.json()).toEqual({
        ok: true,
        status: "ok",
        service: "mnevie-email-connector",
      });

      const healthzRes = await fetch(`${baseUrl}/healthz`);
      expect(healthzRes.status).toBe(200);

      const readyzRes = await fetch(`${baseUrl}/readyz`);
      expect(readyzRes.status).toBe(503);

      const webhookRes = await fetch(`${baseUrl}/webhooks/resend`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{}",
      });
      expect(webhookRes.status).toBe(503);
    } finally {
      await new Promise<void>((resolve, reject) =>
        server.close((err) => (err ? reject(err) : resolve())),
      );
    }
  });

  it("treats empty decoded Svix secret (whsec_) as unconfigured on BOTH /readyz and /webhooks/resend", async () => {
    const config = {
      ...loadConfig({}),
      resendWebhookSecret: "whsec_",
      resendApiKey: "test-api-key",
    };
    const handler = createEmailConnectorHttpHandler({ config });

    const { createServer } = await import("node:http");
    const server = createServer((req, res) => void handler(req, res));
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address();
    if (!addr || typeof addr === "string") throw new Error("Expected TCP address");
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    try {
      const readyzRes = await fetch(`${baseUrl}/readyz`);
      expect(readyzRes.status).toBe(503);

      const webhookRes = await fetch(`${baseUrl}/webhooks/resend`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{}",
      });
      expect(webhookRes.status).toBe(503);
      expect(await webhookRes.json()).toMatchObject({ error: "webhook_not_configured" });
    } finally {
      await new Promise<void>((resolve, reject) =>
        server.close((err) => (err ? reject(err) : resolve())),
      );
    }
  });

  it("verifies Svix signature BEFORE JSON parsing and enforces 413 body size bounds", async () => {
    const nowSec = 1_764_672_000;
    const config = {
      ...loadConfig({}),
      resendWebhookSecret: TEST_SECRET,
      resendApiKey: "test-api-key",
      maxWebhookBodyBytes: 64,
    };
    const handler = createEmailConnectorHttpHandler({
      config,
      nowSec: () => nowSec,
    });

    const { createServer } = await import("node:http");
    const server = createServer((req, res) => void handler(req, res));
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address();
    if (!addr || typeof addr === "string") throw new Error("Expected TCP address");
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    try {
      // Malformed JSON + invalid signature MUST return 401 (not 400 JSON parse error)
      const invalidSigRes = await fetch(`${baseUrl}/webhooks/resend`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "svix-id": "msg_bad",
          "svix-timestamp": String(nowSec),
          "svix-signature": "v1,invalidsig",
        },
        body: "{not-json",
      });
      expect(invalidSigRes.status).toBe(401);

      // Oversized payload returns 413
      const hugeRes = await fetch(`${baseUrl}/webhooks/resend`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "x".repeat(128),
      });
      expect(hugeRes.status).toBe(413);
    } finally {
      await new Promise<void>((resolve, reject) =>
        server.close((err) => (err ? reject(err) : resolve())),
      );
    }
  });
});
