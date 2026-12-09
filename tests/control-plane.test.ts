import { describe, expect, it } from "vitest";
import { loadConfig } from "../src/config.js";
import {
  ControlPlaneClient,
  createGcpMetadataWorkloadTokenProvider,
} from "../src/control-plane.js";
import { createEmailConnectorHttpHandler } from "../src/server.js";
import { signSvixWebhook } from "../src/svix.js";

const TEST_SECRET = [
  "whsec",
  Buffer.from("mnevie-ctrl-svix-secret-key-01").toString("base64"),
].join("_");

describe("Workload Identity metadata token provider & control-plane edge cases", () => {
  it("fetches OIDC ID token from GCP Metadata Server and caches until near expiry", async () => {
    let nowMs = 1_796_200_000_000;
    let metadataCalls = 0;

    const makeJwt = (expSec: number) => {
      const header = Buffer.from(JSON.stringify({ alg: "RS256" })).toString("base64url");
      const payload = Buffer.from(JSON.stringify({ exp: expSec })).toString("base64url");
      return `${header}.${payload}.sig`;
    };

    const fetchImpl: typeof fetch = async (input, init) => {
      metadataCalls += 1;
      const url = String(input);
      expect(url).toContain("metadata.google.internal");
      expect(url).toContain("audience=https%3A%2F%2Fingest.mnevie.com%2Fv1");
      expect((init?.headers as Record<string, string>)["Metadata-Flavor"]).toBe("Google");
      return new Response(makeJwt(Math.floor(nowMs / 1000) + 3600), { status: 200 });
    };

    const provider = createGcpMetadataWorkloadTokenProvider({
      fetchImpl,
      now: () => nowMs,
    });

    const t1 = await provider("https://ingest.mnevie.com/v1");
    const t2 = await provider("https://ingest.mnevie.com/v1");
    expect(t1).toBe(t2);
    expect(metadataCalls).toBe(1);

    // Advance within 60s of exp -> triggers refresh
    nowMs += 3550 * 1000;
    const t3 = await provider("https://ingest.mnevie.com/v1");
    expect(t3).not.toBe(t1);
    expect(metadataCalls).toBe(2);
  });

  it("handles unknown token, paused/disabled forwarding, and 403 tenant_deleted without fetching raw MIME", async () => {
    const nowSec = Math.floor(Date.now() / 1000);
    let resendFetched = false;
    let mode: "unknown" | "disabled" | "tenant_deleted" = "unknown";

    const handler = createEmailConnectorHttpHandler({
      config: {
        ...loadConfig({}),
        resendWebhookSecret: TEST_SECRET,
        resendApiKey: "test-key",
      },
      resendClient: {
        async getReceivingEmail() {
          resendFetched = true;
          throw new Error("Should not fetch Resend email");
        },
        async downloadRawEmail() {
          resendFetched = true;
          throw new Error("Should not download raw email");
        },
      },
      controlPlane: {
        async resolveForwardingToken() {
          if (mode === "unknown") return { found: false };
          if (mode === "disabled") {
            return {
              found: true,
              installationId: "11111111-1111-4111-8111-111111111111",
              forwardingAddressId: "22222222-2222-4222-8222-222222222222",
              status: "disabled",
              paused: false,
              brainAuthorityMode: "cloud_legacy" as const,
              activeVaultId: null,
              inboxPublicKeyBase64: null,
              recipientKeyFingerprint: null,
              verifiedAccountEmails: ["owner@example.com"],
              excludedSenders: [],
              dailyCap: 150,
              processedCountToday: 0,
              processedCountDate: null,
            };
          }
          const cp = new ControlPlaneClient({
            baseUrl: "https://ingest.mnevie.com/v1",
            workloadAudience: "https://ingest.mnevie.com/v1",
            clientVersion: "0.1.0",
            getWorkloadToken: async () => "wif",
            fetchImpl: async () =>
              new Response(
                JSON.stringify({
                  error: { code: "tenant_deleted", message: "Tenant deleted" },
                }),
                { status: 403, headers: { "Content-Type": "application/json" } },
              ),
          });
          return cp.resolveForwardingToken("abcdef0123456789abcdef01");
        },
        async recordDisposition() {
          throw new Error("Should not record disposition");
        },
        createInstallationClient() {
          throw new Error("Should not mint installation client");
        },
        invalidateInstallationToken() {},
      },
      nowSec: () => nowSec,
      log: () => {},
    });

    const { createServer } = await import("node:http");
    const server = createServer((req, res) => void handler(req, res));
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address();
    if (!addr || typeof addr === "string") throw new Error("Expected TCP address");
    const url = `http://127.0.0.1:${addr.port}/webhooks/resend`;

    const post = async () => {
      const payload = JSON.stringify({
        type: "email.received",
        data: {
          email_id: "em_ctrl_1",
          to: ["inbox+abcdef0123456789abcdef01@in.mnevie.com"],
        },
      });
      const sig = signSvixWebhook({
        secret: TEST_SECRET,
        svixId: "svix_ctrl_1",
        svixTimestamp: nowSec,
        rawBody: payload,
      });
      return fetch(url, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "svix-id": "svix_ctrl_1",
          "svix-timestamp": String(nowSec),
          "svix-signature": sig,
        },
        body: payload,
      });
    };

    try {
      mode = "unknown";
      const r1 = await post();
      expect(r1.status).toBe(200);
      expect(await r1.json()).toEqual({ ok: true, status: "ignored_unknown_recipient" });

      mode = "disabled";
      const r2 = await post();
      expect(r2.status).toBe(200);
      expect(await r2.json()).toEqual({ ok: true, status: "forwarding_disabled" });

      mode = "tenant_deleted";
      const r3 = await post();
      expect(r3.status).toBe(200);
      expect(await r3.json()).toEqual({ ok: true, status: "tenant_deleted" });

      expect(resendFetched).toBe(false);
    } finally {
      await new Promise<void>((resolve, reject) =>
        server.close((err) => (err ? reject(err) : resolve())),
      );
    }
  });
});
