import crypto from "node:crypto";
import http from "node:http";
import { describe, expect, it } from "vitest";
import { loadConfig } from "../src/config.js";
import { createEmailConnectorServer } from "../src/server.js";
import { signSvixWebhook } from "../src/svix.js";
import {
  GCM_TAG_BYTES,
  HKDF_INFO_ATTACHMENT,
  HKDF_INFO_PAYLOAD,
  computePublicKeyFingerprint,
} from "../src/vault-seal.js";

const TEST_SECRET = [
  "whsec",
  Buffer.from("mnevie-pending-inbox-svix-key-01").toString("base64"),
].join("_");
const FORWARD_TOKEN = "abcdef0123456789abcdef01";
const FORWARD_ADDR = `inbox+${FORWARD_TOKEN}@in.mnevie.com`;
const VERIFIED_EMAIL = "owner.verified@example.com";
const INSTALLATION_ID = "11111111-1111-4111-8111-111111111111";
const FORWARDING_ADDRESS_ID = "22222222-2222-4222-8222-222222222222";
const WIF_TOKEN = "oidc-wif-pending-inbox-test";

function buildMultipartMime(params: {
  headers: Record<string, string | string[]>;
  textBody?: string;
  attachments?: Array<{
    fileName: string;
    mimeType: string;
    content: Buffer | string;
  }>;
}): Buffer {
  const boundary = "----=_MneviePendingInboxBoundary_9876";
  const headerLines: string[] = [];
  for (const [k, v] of Object.entries(params.headers)) {
    const vals = Array.isArray(v) ? v : [v];
    for (const val of vals) {
      headerLines.push(`${k}: ${val}`);
    }
  }
  headerLines.push("MIME-Version: 1.0");
  headerLines.push(`Content-Type: multipart/mixed; boundary="${boundary}"`);
  const parts: Buffer[] = [Buffer.from(`${headerLines.join("\r\n")}\r\n\r\n`, "utf8")];
  if (params.textBody !== undefined) {
    parts.push(
      Buffer.from(
        `--${boundary}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n${params.textBody}\r\n`,
        "utf8",
      ),
    );
  }
  for (const att of params.attachments ?? []) {
    const buf = Buffer.isBuffer(att.content) ? att.content : Buffer.from(att.content, "utf8");
    parts.push(
      Buffer.from(
        `--${boundary}\r\nContent-Type: ${att.mimeType}; name="${att.fileName}"\r\nContent-Disposition: attachment; filename="${att.fileName}"\r\nContent-Transfer-Encoding: base64\r\n\r\n${buf.toString("base64")}\r\n`,
        "utf8",
      ),
    );
  }
  parts.push(Buffer.from(`--${boundary}--\r\n`, "utf8"));
  return Buffer.concat(parts);
}

function decryptPayload(
  sealed: {
    ciphertextB64: string;
    wrappedDek: string;
    ephemeralPublicKey?: string | null;
    nonce: string;
  },
  privateKeyPem: string,
): Record<string, unknown> {
  const privKey = crypto.createPrivateKey(privateKeyPem);
  const parsed = JSON.parse(Buffer.from(sealed.wrappedDek, "base64").toString("utf8")) as {
    epk: string;
    iv: string;
    ct: string;
  };
  const shared = crypto.diffieHellman({
    privateKey: privKey,
    publicKey: crypto.createPublicKey(sealed.ephemeralPublicKey ?? parsed.epk),
  });
  const kek = Buffer.from(crypto.hkdfSync("sha256", shared, Buffer.alloc(0), HKDF_INFO_PAYLOAD, 32));
  const ctWithTag = Buffer.from(parsed.ct, "base64");
  const wrapDecipher = crypto.createDecipheriv("aes-256-gcm", kek, Buffer.from(parsed.iv, "base64"));
  wrapDecipher.setAuthTag(ctWithTag.subarray(ctWithTag.length - GCM_TAG_BYTES));
  const dek = Buffer.concat([
    wrapDecipher.update(ctWithTag.subarray(0, ctWithTag.length - GCM_TAG_BYTES)),
    wrapDecipher.final(),
  ]);

  const combined = Buffer.from(sealed.ciphertextB64, "base64");
  const decipher = crypto.createDecipheriv("aes-256-gcm", dek, Buffer.from(sealed.nonce, "base64"));
  decipher.setAuthTag(combined.subarray(combined.length - GCM_TAG_BYTES));
  return JSON.parse(
    Buffer.concat([
      decipher.update(combined.subarray(0, combined.length - GCM_TAG_BYTES)),
      decipher.final(),
    ]).toString("utf8"),
  ) as Record<string, unknown>;
}

function decryptAttachment(
  att: { ciphertextB64: string; wrappedObjectKey: string; nonce: string },
  privateKeyPem: string,
): Buffer {
  const privKey = crypto.createPrivateKey(privateKeyPem);
  const parsed = JSON.parse(Buffer.from(att.wrappedObjectKey, "base64").toString("utf8")) as {
    epk: string;
    iv: string;
    ct: string;
  };
  const shared = crypto.diffieHellman({
    privateKey: privKey,
    publicKey: crypto.createPublicKey(parsed.epk),
  });
  const kek = Buffer.from(
    crypto.hkdfSync("sha256", shared, Buffer.alloc(0), HKDF_INFO_ATTACHMENT, 32),
  );
  const ctWithTag = Buffer.from(parsed.ct, "base64");
  const wrapDecipher = crypto.createDecipheriv("aes-256-gcm", kek, Buffer.from(parsed.iv, "base64"));
  wrapDecipher.setAuthTag(ctWithTag.subarray(ctWithTag.length - GCM_TAG_BYTES));
  const dek = Buffer.concat([
    wrapDecipher.update(ctWithTag.subarray(0, ctWithTag.length - GCM_TAG_BYTES)),
    wrapDecipher.final(),
  ]);

  const combined = Buffer.from(att.ciphertextB64, "base64");
  const decipher = crypto.createDecipheriv("aes-256-gcm", dek, Buffer.from(att.nonce, "base64"));
  decipher.setAuthTag(combined.subarray(combined.length - GCM_TAG_BYTES));
  return Buffer.concat([
    decipher.update(combined.subarray(0, combined.length - GCM_TAG_BYTES)),
    decipher.final(),
  ]);
}

describe("MNE-673 desktop_primary sealed pending inbox routing & always-ingest", () => {
  it("fails closed 503 on missing key, respects paused, seals body+headers+.ics/PDF in-memory, and always ingests past dailyCap", async () => {
    const nowSec = Math.floor(Date.now() / 1000);
    const kp = crypto.generateKeyPairSync("x25519");
    const pubDerB64 = kp.publicKey.export({ type: "spki", format: "der" }).toString("base64");
    const privPem = kp.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
    const fingerprint = computePublicKeyFingerprint(pubDerB64);

    let resolveState: {
      status: "active" | "paused" | "disabled";
      paused: boolean;
      inboxPublicKeyBase64: string | null;
      recipientKeyFingerprint: string | null;
    } = {
      status: "active",
      paused: false,
      inboxPublicKeyBase64: null,
      recipientKeyFingerprint: null,
    };

    const rawEmails = new Map<string, { subject: string; raw: Buffer }>();
    const pendingSubmissions: Array<Record<string, unknown>> = [];
    const dailyCountsByDate = new Map<string, number>([["2026-12-02", 149]]);
    let legacyIngestCalls = 0;

    const mockBackend = http.createServer(async (req, res) => {
      const url = new URL(req.url ?? "/", "http://127.0.0.1");
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
      const bodyBuf = Buffer.concat(chunks);

      if (req.method === "GET" && url.pathname.startsWith("/resend/emails/receiving/")) {
        const emailId = decodeURIComponent(
          url.pathname.slice("/resend/emails/receiving/".length),
        );
        const entry = rawEmails.get(emailId);
        if (!entry) {
          res.writeHead(404);
          res.end();
          return;
        }
        const port = (mockBackend.address() as { port: number }).port;
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            id: emailId,
            to: [FORWARD_ADDR],
            subject: entry.subject,
            created_at: "2026-12-02T10:00:00.000Z",
            raw: { download_url: `http://127.0.0.1:${port}/resend/raw/${encodeURIComponent(emailId)}` },
          }),
        );
        return;
      }

      if (req.method === "GET" && url.pathname.startsWith("/resend/raw/")) {
        const emailId = decodeURIComponent(url.pathname.slice("/resend/raw/".length));
        const entry = rawEmails.get(emailId);
        res.writeHead(entry ? 200 : 404);
        res.end(entry?.raw);
        return;
      }

      if (req.method === "POST" && url.pathname === "/v1/connector/email/resolve") {
        expect(req.headers.authorization).toBe(`Bearer ${WIF_TOKEN}`);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            found: true,
            installationId: INSTALLATION_ID,
            forwardingAddressId: FORWARDING_ADDRESS_ID,
            status: resolveState.status,
            paused: resolveState.paused,
            verifiedAccountEmails: [VERIFIED_EMAIL],
            excludedSenders: [],
            dailyCap: 150,
            processedCountToday: dailyCountsByDate.get("2026-12-02") ?? 0,
            processedCountDate: "2026-12-02",
            brainAuthorityMode: "desktop_primary",
            activeVaultId: "vault-desktop-1",
            inboxPublicKeyBase64: resolveState.inboxPublicKeyBase64,
            recipientKeyFingerprint: resolveState.recipientKeyFingerprint,
          }),
        );
        return;
      }

      if (req.method === "POST" && url.pathname === "/v1/connector/email/pending-inbox") {
        expect(req.headers.authorization).toBe(`Bearer ${WIF_TOKEN}`);
        const parsed = JSON.parse(bodyBuf.toString("utf8")) as {
          installationId: string;
          forwardingAddressId: string;
          item: { occurredAt: string };
        };
        pendingSubmissions.push(parsed as unknown as Record<string, unknown>);
        const dateStr = new Date(parsed.item.occurredAt).toISOString().slice(0, 10);
        const nextCount = (dailyCountsByDate.get(dateStr) ?? 0) + 1;
        dailyCountsByDate.set(dateStr, nextCount);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            itemId: crypto.randomUUID(),
            organizerEventSeq: pendingSubmissions.length,
            deduplicated: false,
            attachmentIds: [],
            dateStr,
            processedCountForDate: nextCount,
            dailyCap: 150,
            quotaWarning: nextCount > 150,
          }),
        );
        return;
      }

      if (req.method === "POST" && url.pathname === "/v1/ingest/events") {
        legacyIngestCalls += 1;
        res.writeHead(500);
        res.end();
        return;
      }

      res.writeHead(404);
      res.end();
    });

    await new Promise<void>((resolve) => mockBackend.listen(0, "127.0.0.1", resolve));
    const mockPort = (mockBackend.address() as { port: number }).port;

    const connectorServer = createEmailConnectorServer({
      config: {
        ...loadConfig({}),
        resendWebhookSecret: TEST_SECRET,
        resendApiKey: "test-resend-key",
        resendApiBaseUrl: `http://127.0.0.1:${mockPort}/resend`,
        ingestionApiBaseUrl: `http://127.0.0.1:${mockPort}/v1`,
        ingestionWorkloadAudience: `http://127.0.0.1:${mockPort}/v1`,
      },
      getWorkloadToken: async () => WIF_TOKEN,
      nowSec: () => nowSec,
      log: () => {},
    });
    await new Promise<void>((resolve) => connectorServer.listen(0, "127.0.0.1", resolve));
    const connectorPort = (connectorServer.address() as { port: number }).port;
    const webhookUrl = `http://127.0.0.1:${connectorPort}/webhooks/resend`;

    const postWebhook = async (emailId: string) => {
      const payload = JSON.stringify({
        type: "email.received",
        created_at: "2026-12-02T10:00:00.000Z",
        data: { email_id: emailId, to: [FORWARD_ADDR] },
      });
      const svixId = `svix_${emailId}`;
      const sig = signSvixWebhook({
        secret: TEST_SECRET,
        svixId,
        svixTimestamp: nowSec,
        rawBody: payload,
      });
      return fetch(webhookUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "svix-id": svixId,
          "svix-timestamp": String(nowSec),
          "svix-signature": sig,
        },
        body: payload,
      });
    };

    const icsContent =
      "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nSUMMARY:Flight\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";

    rawEmails.set("em_dp_150", {
      subject: "Flight Itinerary",
      raw: buildMultipartMime({
        headers: {
          "Authentication-Results": `mx.resend.com; spf=pass smtp.mailfrom=${VERIFIED_EMAIL}; dkim=pass header.d=example.com`,
          From: `Owner <${VERIFIED_EMAIL}>`,
          "Return-Path": `<${VERIFIED_EMAIL}>`,
          To: FORWARD_ADDR,
          Subject: "Flight Itinerary",
          "Message-ID": "<flight-150@example.com>",
          "X-Custom-Header": "preserve-me-encrypted",
          Date: "Wed, 02 Dec 2026 10:00:00 +0000",
        },
        textBody: "Confidential flight details for Dec 10.",
        attachments: [
          { fileName: "flight.ics", mimeType: "text/calendar", content: icsContent },
          { fileName: "ticket.pdf", mimeType: "application/pdf", content: Buffer.from("%PDF-1.4\n") },
        ],
      }),
    });

    rawEmails.set("em_dp_151", {
      subject: "Over Quota Email",
      raw: buildMultipartMime({
        headers: {
          "Authentication-Results": `mx.resend.com; spf=pass smtp.mailfrom=${VERIFIED_EMAIL}; dkim=pass header.d=example.com`,
          From: `Owner <${VERIFIED_EMAIL}>`,
          "Return-Path": `<${VERIFIED_EMAIL}>`,
          To: FORWARD_ADDR,
          Subject: "Over Quota Email",
          "Message-ID": "<over-151@example.com>",
          Date: "Wed, 02 Dec 2026 11:00:00 +0000",
        },
        textBody: "Never drop me past 150/day!",
      }),
    });

    try {
      // 1. Missing inboxPublicKey in desktop_primary -> fail closed 503 (zero plaintext fallback)
      const resMissingKey = await postWebhook("em_dp_150");
      expect(resMissingKey.status).toBe(503);
      expect(legacyIngestCalls).toBe(0);
      expect(pendingSubmissions).toHaveLength(0);

      // 2. Paused -> returns 200 forwarding_paused without submitting
      resolveState = {
        status: "paused",
        paused: true,
        inboxPublicKeyBase64: pubDerB64,
        recipientKeyFingerprint: fingerprint,
      };
      const resPaused = await postWebhook("em_dp_150");
      expect(resPaused.status).toBe(200);
      expect(await resPaused.json()).toEqual({ ok: true, status: "forwarding_paused" });
      expect(pendingSubmissions).toHaveLength(0);

      // 3. Active with key -> seals body + headers + .ics/PDF and submits to pending-inbox
      resolveState = {
        status: "active",
        paused: false,
        inboxPublicKeyBase64: pubDerB64,
        recipientKeyFingerprint: fingerprint,
      };
      const res150 = await postWebhook("em_dp_150");
      expect(res150.status).toBe(200);
      expect(await res150.json()).toMatchObject({
        ok: true,
        status: "processed",
        deliveryTarget: "pending_inbox",
        processedCountToday: 150,
        dailyCap: 150,
        quotaWarning: false,
      });

      // 4. 151st email on same UTC day -> STILL INGESTED with quotaWarning: true
      const res151 = await postWebhook("em_dp_151");
      expect(res151.status).toBe(200);
      expect(await res151.json()).toMatchObject({
        ok: true,
        status: "processed",
        deliveryTarget: "pending_inbox",
        processedCountToday: 151,
        dailyCap: 150,
        quotaWarning: true,
      });

      expect(legacyIngestCalls).toBe(0);
      expect(pendingSubmissions).toHaveLength(2);

      // Verify submitted payload contains zero plaintext and decrypts cleanly
      const sub150Raw = JSON.stringify(pendingSubmissions[0]);
      expect(sub150Raw).not.toContain("Confidential flight details");
      expect(sub150Raw).not.toContain("preserve-me-encrypted");
      expect(sub150Raw).not.toContain("BEGIN:VCALENDAR");

      const item150 = pendingSubmissions[0]!.item as {
        ciphertextB64: string;
        wrappedDek: string;
        ephemeralPublicKey: string;
        nonce: string;
        attachments: Array<{
          mimeType: string;
          ciphertextB64: string;
          wrappedObjectKey: string;
          nonce: string;
        }>;
      };
      const dec150 = decryptPayload(item150, privPem);
      expect(dec150.subject).toBe("Flight Itinerary");
      expect(dec150.textBody).toBe("Confidential flight details for Dec 10.");
      expect((dec150.headers as Record<string, string[]>)["x-custom-header"]).toEqual([
        "preserve-me-encrypted",
      ]);
      expect(item150.attachments).toHaveLength(2);
      expect(item150.attachments[0]?.mimeType).toBe("text/calendar");
      expect(decryptAttachment(item150.attachments[0]!, privPem).toString("utf8")).toBe(icsContent);
      expect(decryptAttachment(item150.attachments[1]!, privPem).toString("utf8")).toBe(
        "%PDF-1.4\n",
      );
    } finally {
      await new Promise<void>((resolve, reject) =>
        connectorServer.close((e) => (e ? reject(e) : resolve())),
      );
      await new Promise<void>((resolve, reject) =>
        mockBackend.close((e) => (e ? reject(e) : resolve())),
      );
    }
  });
});
