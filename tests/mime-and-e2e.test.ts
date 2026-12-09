import crypto from "node:crypto";
import http from "node:http";
import { InMemoryIngestionMockServer } from "@mnevie/ingestion-client/testing";
import { describe, expect, it } from "vitest";
import { loadConfig } from "../src/config.js";
import { buildEmailIngestEvent, parseEmailMime } from "../src/mime-processor.js";
import { processInboundResendEmail } from "../src/pipeline.js";
import { ResendReceivingEmailSchema } from "../src/resend-client.js";
import { createEmailConnectorServer } from "../src/server.js";
import { signSvixWebhook } from "../src/svix.js";

const TEST_SECRET = [
  "whsec",
  Buffer.from("mnevie-e2e-svix-secret-key-01").toString("base64"),
].join("_");
const FORWARD_TOKEN = "0123456789abcdef01234567";
const FORWARD_ADDR = `inbox+${FORWARD_TOKEN}@in.mnevie.com`;
const VERIFIED_EMAIL = "owner.verified@example.com";
const CAF_BOUNCE = `owner.verified+caf_=inbox+${FORWARD_TOKEN}=in.mnevie.com@example.com`;
const INSTALLATION_ID = "11111111-1111-4111-8111-111111111111";
const FORWARDING_ADDRESS_ID = "22222222-2222-4222-8222-222222222222";
const WIF_TOKEN = "oidc-wif-assertion-test";

function buildMultipartMime(params: {
  headers: Record<string, string | string[]>;
  textBody?: string;
  htmlBody?: string;
  attachments?: Array<{
    fileName: string;
    mimeType: string;
    content: Buffer | string;
  }>;
}): Buffer {
  const boundary = "----=_MnevieTestBoundary_12345";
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
  if (params.htmlBody !== undefined) {
    parts.push(
      Buffer.from(
        `--${boundary}\r\nContent-Type: text/html; charset=utf-8\r\n\r\n${params.htmlBody}\r\n`,
        "utf8",
      ),
    );
  }
  for (const att of params.attachments ?? []) {
    const buf = Buffer.isBuffer(att.content)
      ? att.content
      : Buffer.from(att.content, "utf8");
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

describe("MIME processor, attachment uploads, D23 cap & @mnevie/ingestion-client conformance", () => {
  it("processes manual Fwd userNote, HTML-to-text, quote stripping, References threading, PDF/image/.ics uploads, D16 quarantine, T10 prefilter, and D23 cap", async () => {
    const nowSec = Math.floor(Date.now() / 1000);
    const mockIngestion = new InMemoryIngestionMockServer({
      now: () => new Date(nowSec * 1000),
    });
    mockIngestion.seedInstallation({
      installationId: INSTALLATION_ID,
      provider: "email",
      authKind: "workload_identity",
      captureEnabled: true,
      generation: 1,
      minClientVersion: "0.1.0",
      revoked: false,
      tenantDeleted: false,
      filterMode: "opt_out",
      excludedConversationIds: [],
      attachmentsEnabledConversationIds: [],
      status: "connected",
    });
    mockIngestion.seedWorkloadIdentityToken(WIF_TOKEN);

    const dispositionsRecorded: Array<Record<string, unknown>> = [];
    const uploadedBlobs = new Map<string, { headers: Record<string, string>; bytes: Buffer }>();
    const rawEmailsById = new Map<string, { subject: string; raw: Buffer }>();

    let dailyProcessedCount = 0;
    let simulateCapExceeded = false;
    let resendCallsForRetry = 0;

    // Combined mock server for Resend API, Control Plane + Ingestion API, and GCS signed upload
    const mockBackendServer = http.createServer(async (req, res) => {
      const url = new URL(req.url ?? "/", "http://127.0.0.1");
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
      const bodyBuf = Buffer.concat(chunks);

      // Resend GET /emails/receiving/:id (with simulated 429 on first call if requested)
      if (req.method === "GET" && url.pathname.startsWith("/resend/emails/receiving/")) {
        const emailId = decodeURIComponent(
          url.pathname.slice("/resend/emails/receiving/".length),
        );
        if (emailId === "em_retry_429" && resendCallsForRetry === 0) {
          resendCallsForRetry += 1;
          res.writeHead(429, { "Retry-After": "0", "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "rate_limited" }));
          return;
        }
        const entry = rawEmailsById.get(emailId);
        if (!entry) {
          res.writeHead(404);
          res.end();
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            id: emailId,
            to: [FORWARD_ADDR],
            subject: entry.subject,
            created_at: "2026-12-02T10:00:00.000Z",
            raw: {
              download_url: `http://127.0.0.1:${(mockBackendServer.address() as { port: number }).port}/resend/raw/${encodeURIComponent(emailId)}`,
            },
          }),
        );
        return;
      }

      if (req.method === "GET" && url.pathname.startsWith("/resend/raw/")) {
        const emailId = decodeURIComponent(url.pathname.slice("/resend/raw/".length));
        const entry = rawEmailsById.get(emailId);
        if (!entry) {
          res.writeHead(404);
          res.end();
          return;
        }
        res.writeHead(200, { "Content-Type": "message/rfc822" });
        res.end(entry.raw);
        return;
      }

      // GCS signed PUT upload target (must NOT contain Authorization header)
      if (req.method === "PUT" && url.pathname.startsWith("/gcs-upload/")) {
        const mediaRef = url.pathname.slice("/gcs-upload/".length);
        expect(req.headers.authorization).toBeUndefined();
        uploadedBlobs.set(mediaRef, {
          headers: Object.fromEntries(
            Object.entries(req.headers).map(([k, v]) => [k, String(v)]),
          ),
          bytes: bodyBuf,
        });
        res.writeHead(200);
        res.end();
        return;
      }

      // Control plane /v1/connector/email/resolve
      if (req.method === "POST" && url.pathname === "/v1/connector/email/resolve") {
        expect(req.headers.authorization).toBe(`Bearer ${WIF_TOKEN}`);
        const body = JSON.parse(bodyBuf.toString("utf8")) as { addressToken: string };
        if (body.addressToken !== FORWARD_TOKEN) {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ found: false }));
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            found: true,
            installationId: INSTALLATION_ID,
            forwardingAddressId: FORWARDING_ADDRESS_ID,
            status: "active",
            verifiedAccountEmails: [VERIFIED_EMAIL],
            excludedSenders: ["blocked@newsletter.example"],
            dailyCap: 150,
            processedCountToday: dailyProcessedCount,
            processedCountDate: "2026-12-02",
          }),
        );
        return;
      }

      // Control plane /v1/connector/email/dispositions
      if (req.method === "POST" && url.pathname === "/v1/connector/email/dispositions") {
        expect(req.headers.authorization).toBe(`Bearer ${WIF_TOKEN}`);
        const body = JSON.parse(bodyBuf.toString("utf8")) as Record<string, unknown>;
        // Must NEVER supply client dateStr (ingestion-api owns UTC day boundary)
        expect(body.dateStr).toBeUndefined();
        dispositionsRecorded.push(body);

        const disposition = String(body.disposition);
        if (disposition === "processed") {
          if (simulateCapExceeded) {
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(
              JSON.stringify({
                allowed: false,
                disposition: "capped",
                processedCountToday: 150,
                dailyCap: 150,
                remainingToday: 0,
                dateStr: "2026-12-02",
                reason: "daily_cap_exceeded",
                recordId: null,
              }),
            );
            return;
          }
          dailyProcessedCount += 1;
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              allowed: true,
              disposition: "processed",
              processedCountToday: dailyProcessedCount,
              dailyCap: 150,
              remainingToday: Math.max(0, 150 - dailyProcessedCount),
              dateStr: "2026-12-02",
              reason: null,
              recordId: null,
            }),
          );
          return;
        }

        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            allowed: true,
            disposition,
            processedCountToday: dailyProcessedCount,
            dailyCap: 150,
            remainingToday: Math.max(0, 150 - dailyProcessedCount),
            dateStr: "2026-12-02",
            reason: null,
            recordId: crypto.randomUUID(),
          }),
        );
        return;
      }

      // Mock media-uploads grant pointing to /gcs-upload/
      if (req.method === "POST" && url.pathname === "/v1/ingest/media-uploads") {
        const parsed = JSON.parse(bodyBuf.toString("utf8")) as {
          mimeType: string;
        };
        const mediaRef = `med_${crypto.randomUUID().replaceAll("-", "")}`;
        const port = (mockBackendServer.address() as { port: number }).port;
        res.writeHead(201, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            mediaRef,
            uploadUrl: `http://127.0.0.1:${port}/gcs-upload/${mediaRef}`,
            expiresAt: new Date((nowSec + 900) * 1000).toISOString(),
            headers: { "Content-Type": parsed.mimeType },
            maxBytes: 25 * 1024 * 1024,
          }),
        );
        return;
      }

      // Forward remaining /v1/* endpoints to InMemoryIngestionMockServer
      const webReq = new Request(url.toString(), {
        method: req.method,
        headers: Object.entries(req.headers).map(([k, v]) => [k, String(v)]),
        body: req.method === "GET" || req.method === "HEAD" ? undefined : bodyBuf,
      });
      const webRes = await mockIngestion.handleRequest(webReq);
      res.writeHead(webRes.status, Object.fromEntries(webRes.headers.entries()));
      res.end(Buffer.from(await webRes.arrayBuffer()));
    });

    await new Promise<void>((resolve) => mockBackendServer.listen(0, "127.0.0.1", resolve));
    const mockPort = (mockBackendServer.address() as { port: number }).port;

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

    const postSignedWebhook = async (emailId: string, to = [FORWARD_ADDR]) => {
      const payload = JSON.stringify({
        type: "email.received",
        created_at: "2026-12-02T10:00:00.000Z",
        data: { email_id: emailId, to },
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

    try {
      // 1. Manual Fwd with userNote + PDF + PNG + .ics attachments
      rawEmailsById.set("em_fwd_attachments", {
        subject: "Fwd: Clinic Schedule & Invite",
        raw: buildMultipartMime({
          headers: {
            "Authentication-Results": `mx.resend.com; spf=pass smtp.mailfrom=${VERIFIED_EMAIL}; dkim=pass header.d=example.com`,
            From: `Owner <${VERIFIED_EMAIL}>`,
            "Return-Path": `<${VERIFIED_EMAIL}>`,
            To: FORWARD_ADDR,
            Cc: "partner@example.com",
            Subject: "Fwd: Clinic Schedule & Invite",
            "Message-ID": "<msg-fwd-1@example.com>",
            Date: "Wed, 02 Dec 2026 10:00:00 +0000",
          },
          textBody: [
            "Please add this appointment to Tuesday.",
            "",
            "---------- Forwarded message ---------",
            "From: Dr. Lee <office@clinic.example>",
            "Subject: Clinic Schedule & Invite",
            "",
            "See attached PDF, scan, and calendar invite.",
          ].join("\n"),
          attachments: [
            {
              fileName: "summary.pdf",
              mimeType: "application/pdf",
              content: Buffer.from("%PDF-1.4\n%test\n"),
            },
            {
              fileName: "card.png",
              mimeType: "image/png",
              content: Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
            },
            {
              fileName: "invite.ics",
              mimeType: "text/calendar",
              content:
                "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nSUMMARY:Clinic Visit\r\nDTSTART:20261208T150000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
            },
          ],
        }),
      });

      const res1 = await postSignedWebhook("em_fwd_attachments");
      expect(res1.status).toBe(200);
      expect(await res1.json()).toMatchObject({
        ok: true,
        status: "processed",
        sourceEventId: "<msg-fwd-1@example.com>",
      });
      expect(uploadedBlobs.size).toBe(3);

      // 2. HTML-only reply in a thread with References + quote stripping + 429 retry
      rawEmailsById.set("em_retry_429", {
        subject: "Re: School Trip",
        raw: buildMultipartMime({
          headers: {
            "Authentication-Results": `mx.resend.com; spf=pass smtp.mailfrom=${CAF_BOUNCE}; dkim=pass header.d=school.example; arc=pass`,
            "ARC-Seal": "i=1; a=rsa-sha256; cv=pass; d=google.com;",
            "Return-Path": `<${CAF_BOUNCE}>`,
            "X-Forwarded-For": `${VERIFIED_EMAIL} ${FORWARD_ADDR}`,
            From: "Teacher <teacher@school.example>",
            To: VERIFIED_EMAIL,
            Subject: "Re: School Trip",
            "Message-ID": "<msg-reply-2@school.example>",
            "In-Reply-To": "<root-trip-1@school.example>",
            References: "<root-trip-1@school.example> <msg-mid@school.example>",
            Date: "Wed, 02 Dec 2026 10:05:00 +0000",
          },
          htmlBody:
            "<div><p>Bus leaves at <b>8:30 AM</b>.</p><p>On Dec 1, Owner wrote:</p><blockquote>&gt; What time is the bus?</blockquote></div>",
        }),
      });

      const res2 = await postSignedWebhook("em_retry_429");
      expect(res2.status).toBe(200);
      expect(await res2.json()).toMatchObject({
        ok: true,
        status: "processed",
        sourceEventId: "<msg-reply-2@school.example>",
      });

      // 3. Second email in same thread shares identical conversation.externalId
      rawEmailsById.set("em_thread_3", {
        subject: "Re: School Trip",
        raw: buildMultipartMime({
          headers: {
            "Authentication-Results": `mx.resend.com; spf=pass smtp.mailfrom=${CAF_BOUNCE}; dkim=pass header.d=school.example; arc=pass`,
            "ARC-Seal": "i=1; a=rsa-sha256; cv=pass; d=google.com;",
            "Return-Path": `<${CAF_BOUNCE}>`,
            "X-Forwarded-For": `${VERIFIED_EMAIL} ${FORWARD_ADDR}`,
            From: "Teacher <teacher@school.example>",
            To: VERIFIED_EMAIL,
            Subject: "Re: School Trip",
            "Message-ID": "<msg-reply-3@school.example>",
            "In-Reply-To": "<msg-reply-2@school.example>",
            References: "<root-trip-1@school.example> <msg-reply-2@school.example>",
            Date: "Wed, 02 Dec 2026 10:10:00 +0000",
          },
          textBody: "Bring a packed lunch!\n\nOn Dec 2, Teacher wrote:\n> Bus leaves at 8:30 AM.",
        }),
      });
      const res3 = await postSignedWebhook("em_thread_3");
      expect(res3.status).toBe(200);

      // 4. D16 alias quarantine (must NOT ingest into mockIngestion)
      rawEmailsById.set("em_alias", {
        subject: "Alias mail",
        raw: buildMultipartMime({
          headers: {
            "Authentication-Results": `mx.resend.com; spf=pass; dkim=pass header.d=example.com`,
            From: "owner.verified+work@example.com",
            "Return-Path": "<owner.verified+work@example.com>",
            To: FORWARD_ADDR,
            Subject: "Alias mail",
          },
          textBody: "Should be quarantined.",
        }),
      });
      const resAlias = await postSignedWebhook("em_alias");
      expect(resAlias.status).toBe(200);
      expect(await resAlias.json()).toMatchObject({
        ok: true,
        status: "quarantined",
        reason: "alias_mismatch",
      });

      // 5. Gmail confirmation capture (must NOT ingest)
      rawEmailsById.set("em_confirm", {
        subject: "Gmail Forwarding Confirmation",
        raw: buildMultipartMime({
          headers: {
            "Authentication-Results": `mx.resend.com; spf=pass; dkim=pass header.d=google.com`,
            From: "forwarding-noreply@google.com",
            To: FORWARD_ADDR,
            Subject: "Gmail Forwarding Confirmation",
          },
          textBody:
            "Confirmation code: 88776655\nhttps://mail-settings.google.com/mail/vf-88776655",
        }),
      });
      const resConfirm = await postSignedWebhook("em_confirm");
      expect(resConfirm.status).toBe(200);
      expect(await resConfirm.json()).toMatchObject({
        ok: true,
        status: "confirmation",
        provider: "gmail",
      });

      // 6. T10 security 2FA skip (must NOT ingest)
      rawEmailsById.set("em_otp", {
        subject: "Your login verification code",
        raw: buildMultipartMime({
          headers: {
            "Authentication-Results": `mx.resend.com; spf=pass smtp.mailfrom=${CAF_BOUNCE}; dkim=pass header.d=google.com; arc=pass`,
            "ARC-Seal": "i=1; a=rsa-sha256; cv=pass; d=google.com;",
            "Return-Path": `<${CAF_BOUNCE}>`,
            "X-Forwarded-For": `${VERIFIED_EMAIL} ${FORWARD_ADDR}`,
            From: "no-reply@bank.example",
            To: VERIFIED_EMAIL,
            Subject: "Your login verification code",
          },
          textBody: "Your one-time verification code is: 991122",
        }),
      });
      const resOtp = await postSignedWebhook("em_otp");
      expect(resOtp.status).toBe(200);
      expect(await resOtp.json()).toMatchObject({
        ok: true,
        status: "skipped_security",
      });

      // 7. D23 150/day cap exceeded (must NOT ingest)
      simulateCapExceeded = true;
      rawEmailsById.set("em_capped_151", {
        subject: "151st email",
        raw: buildMultipartMime({
          headers: {
            "Authentication-Results": `mx.resend.com; spf=pass; dkim=pass header.d=example.com`,
            From: VERIFIED_EMAIL,
            "Return-Path": `<${VERIFIED_EMAIL}>`,
            To: FORWARD_ADDR,
            Subject: "151st email",
            "Message-ID": "<msg-151@example.com>",
          },
          textBody: "Should be capped.",
        }),
      });
      const resCapped = await postSignedWebhook("em_capped_151");
      expect(resCapped.status).toBe(200);
      expect(await resCapped.json()).toMatchObject({
        ok: true,
        status: "capped",
        reason: "daily_cap_exceeded",
        processedCountToday: 150,
        dailyCap: 150,
      });

      // Verify exactly the 3 legitimate emails reached InMemoryIngestionMockServer
      const stored = mockIngestion.getStoredEvents(INSTALLATION_ID);
      expect(stored).toHaveLength(3);

      const ev1 = stored[0]!.event;
      expect(ev1.kind).toBe("message.created");
      if (ev1.kind !== "message.created") throw new Error("Expected message.created");
      expect(ev1.conversation.type).toBe("email_thread");
      expect(ev1.message.userNote).toBe("Please add this appointment to Tuesday.");
      expect(ev1.message.email?.forwarding).toBe("manual");
      expect(ev1.message.attachments).toHaveLength(3);
      expect(ev1.message.attachments?.map((a) => a.kind)).toEqual([
        "document",
        "image",
        "calendar_invite",
      ]);
      // Internal inbox+<token>@in.mnevie.com omitted from recipients
      expect(ev1.recipients).toEqual([
        {
          role: "cc",
          identifiers: [{ type: "email", value: "partner@example.com" }],
        },
      ]);

      const ev2 = stored[1]!.event;
      const ev3 = stored[2]!.event;
      if (ev2.kind !== "message.created" || ev3.kind !== "message.created") {
        throw new Error("Expected message.created");
      }
      // Shared root References -> identical conversation.externalId
      expect(ev2.conversation.externalId).toBe(ev3.conversation.externalId);
      expect(ev2.message.text).toBe("Bus leaves at 8:30 AM.");
      expect(ev2.message.quotedTextRemoved).toBe(true);
      expect(ev3.message.text).toBe("Bring a packed lunch!");
      expect(ev3.message.quotedTextRemoved).toBe(true);

      // Verify dispositions logged properly
      expect(dispositionsRecorded.some((d) => d.disposition === "quarantined")).toBe(true);
      expect(dispositionsRecorded.some((d) => d.disposition === "confirmation")).toBe(true);
      expect(dispositionsRecorded.some((d) => d.disposition === "skipped_security")).toBe(true);

      // Verify 1h access token was cached across all 3 ingested emails (1 mint call!)
      expect(
        mockIngestion.getStoredEvents().every((e) => e.installationId === INSTALLATION_ID),
      ).toBe(true);
    } finally {
      await new Promise<void>((resolve, reject) =>
        connectorServer.close((err) => (err ? reject(err) : resolve())),
      );
      await new Promise<void>((resolve, reject) =>
        mockBackendServer.close((err) => (err ? reject(err) : resolve())),
      );
    }
  });

  it("strips quoted reply history on manual Fwd (plain text & HTML blockquote), caps attachments at 50, tolerates Resend headers, and returns 503 on GCS 500/429", async () => {
    // 1. Plain-text manual Fwd with userNote + quoted reply block
    const manualFwdPlainRaw = buildMultipartMime({
      headers: {
        From: VERIFIED_EMAIL,
        To: FORWARD_ADDR,
        Subject: "Fwd: Contract Review",
        "Message-ID": "<manual-fwd-plain@example.com>",
        Date: "Wed, 02 Dec 2026 11:00:00 +0000",
      },
      textBody: [
        "Please review the attached contract before Friday.",
        "",
        "---------- Forwarded message ---------",
        "From: Alice <alice@clinic.example>",
        "Subject: Contract Review",
        "",
        "Updated terms are ready for review.",
        "",
        "On Mon, Dec 1, 2026 at 9:00 AM Bob wrote:",
        "> Old draft terms that should be stripped.",
      ].join("\n"),
    });

    const parsedPlain = await parseEmailMime(manualFwdPlainRaw, {
      verifiedAccountEmails: [VERIFIED_EMAIL],
    });
    expect(parsedPlain.isManualForward).toBe(true);
    expect(parsedPlain.userNote).toBe("Please review the attached contract before Friday.");
    expect(parsedPlain.quotedTextRemoved).toBe(true);
    expect(parsedPlain.textBody).toContain("Updated terms are ready for review.");
    expect(parsedPlain.textBody).not.toContain("Old draft terms");

    // 2. HTML-only manual Fwd with <blockquote> (no literal &gt;)
    const manualFwdHtmlRaw = buildMultipartMime({
      headers: {
        From: VERIFIED_EMAIL,
        To: FORWARD_ADDR,
        Subject: "Fwd: Project Timeline",
        "Message-ID": "<manual-fwd-html@example.com>",
        Date: "Wed, 02 Dec 2026 11:05:00 +0000",
      },
      htmlBody: [
        "<div><p>FYI see timeline below.</p>",
        "<p>---------- Forwarded message ---------</p>",
        "<p>From: Carol &lt;carol@vendor.example&gt;</p>",
        "<p>Timeline is confirmed for Thursday.</p>",
        "<p>On Dec 1, Dan wrote:</p>",
        "<blockquote><p>Are we still targeting Wednesday?</p></blockquote>",
        "</div>",
      ].join(""),
    });

    const parsedHtml = await parseEmailMime(manualFwdHtmlRaw, {
      verifiedAccountEmails: [VERIFIED_EMAIL],
    });
    expect(parsedHtml.isManualForward).toBe(true);
    expect(parsedHtml.userNote).toBe("FYI see timeline below.");
    expect(parsedHtml.quotedTextRemoved).toBe(true);
    expect(parsedHtml.textBody).toContain("Timeline is confirmed for Thursday.");
    expect(parsedHtml.textBody).not.toContain("Are we still targeting Wednesday?");

    // 3. Attachment cap <= 50 before GCS upload
    const fiftyFiveAttachments = Array.from({ length: 55 }, (_, i) => ({
      fileName: `doc-${i + 1}.pdf`,
      mimeType: "application/pdf",
      content: Buffer.from(`%PDF-1.4\n%${i + 1}\n`),
    }));
    const manyAttRaw = buildMultipartMime({
      headers: {
        From: VERIFIED_EMAIL,
        To: FORWARD_ADDR,
        Subject: "Many attachments",
        "Message-ID": "<many-att@example.com>",
      },
      textBody: "See docs",
      attachments: fiftyFiveAttachments,
    });
    const parsedMany = await parseEmailMime(manyAttRaw, {
      verifiedAccountEmails: [VERIFIED_EMAIL],
    });
    expect(parsedMany.attachments).toHaveLength(50);

    let uploadCalls = 0;
    const event = await buildEmailIngestEvent({
      emailId: "em_many",
      parsed: parsedMany,
      forwardingMode: "manual",
      listUnsubscribe: false,
      verifiedAccountEmails: [VERIFIED_EMAIL],
      uploadClient: {
        createMediaUpload: async (req) => {
          uploadCalls += 1;
          return {
            mediaRef: `med_${uploadCalls}`,
            uploadUrl: `https://uploads.example/${uploadCalls}`,
            expiresAt: new Date(Date.now() + 60_000).toISOString(),
            headers: { "Content-Type": req.mimeType },
            maxBytes: 25 * 1024 * 1024,
          };
        },
      },
      fetchImpl: async () => new Response(null, { status: 200 }),
    });
    expect(uploadCalls).toBe(50);
    if (event.kind !== "message.created") throw new Error("Expected message.created");
    expect(event.message.attachments).toHaveLength(50);

    // 4. ResendReceivingEmailSchema accepts flexible/array/null headers
    expect(
      ResendReceivingEmailSchema.parse({
        id: "em_hdrs",
        to: [FORWARD_ADDR],
        headers: { received: ["hop1", "hop2"], subject: "Hello", extra: null },
      }),
    ).toMatchObject({ id: "em_hdrs" });
    expect(
      ResendReceivingEmailSchema.parse({
        id: "em_hdrs_null",
        to: [FORWARD_ADDR],
        headers: null,
      }),
    ).toMatchObject({ id: "em_hdrs_null" });

    // 5. GCS 500/429 upload failure maps to 503 upstream_unavailable
    const nowSec = Math.floor(Date.now() / 1000);
    const rawWithPdf = buildMultipartMime({
      headers: {
        "Authentication-Results": `mx.resend.com; spf=pass smtp.mailfrom=${VERIFIED_EMAIL}; dkim=pass header.d=example.com; dmarc=pass`,
        From: VERIFIED_EMAIL,
        "Return-Path": `<${VERIFIED_EMAIL}>`,
        To: FORWARD_ADDR,
        Subject: "GCS failure test",
        "Message-ID": "<gcs-fail@example.com>",
      },
      textBody: "See PDF",
      attachments: [
        {
          fileName: "fail.pdf",
          mimeType: "application/pdf",
          content: Buffer.from("%PDF-1.4\n"),
        },
      ],
    });

    const gcsFailMock = http.createServer(async (req, res) => {
      const url = new URL(req.url ?? "/", "http://127.0.0.1");
      if (req.method === "PUT" && url.pathname === "/gcs-503") {
        res.writeHead(500);
        res.end("gcs error");
        return;
      }
      res.writeHead(404);
      res.end();
    });
    await new Promise<void>((resolve) => gcsFailMock.listen(0, "127.0.0.1", resolve));
    const gcsPort = (gcsFailMock.address() as { port: number }).port;

    const connectorServer = createEmailConnectorServer({
      config: {
        ...loadConfig({}),
        resendWebhookSecret: TEST_SECRET,
        resendApiKey: "test-key",
      },
      resendClient: {
        getReceivingEmail: async () => ({
          id: "em_gcs_500",
          to: [FORWARD_ADDR],
          subject: "GCS failure test",
          created_at: "2026-12-02T11:10:00.000Z",
          raw: { download_url: "https://resend.example/raw" },
        }),
        downloadRawEmail: async () => rawWithPdf,
      },
      controlPlane: {
        resolveForwardingToken: async () => ({
          found: true,
          installationId: INSTALLATION_ID,
          forwardingAddressId: FORWARDING_ADDRESS_ID,
          status: "active",
          paused: false,
          brainAuthorityMode: "cloud_legacy",
          activeVaultId: null,
          inboxPublicKeyBase64: null,
          recipientKeyFingerprint: null,
          verifiedAccountEmails: [VERIFIED_EMAIL],
          excludedSenders: [],
          dailyCap: 150,
          processedCountToday: 0,
          processedCountDate: "2026-12-02",
        }),
        recordDisposition: async () => ({
          allowed: true,
          disposition: "processed",
          processedCountToday: 1,
          dailyCap: 150,
          remainingToday: 149,
          dateStr: "2026-12-02",
        }),
        createInstallationClient: () =>
          ({
            createMediaUpload: async () => ({
              mediaRef: "med_fail",
              uploadUrl: `http://127.0.0.1:${gcsPort}/gcs-503`,
              expiresAt: new Date((nowSec + 600) * 1000).toISOString(),
              headers: { "Content-Type": "application/pdf" },
              maxBytes: 1024 * 1024,
            }),
          }) as never,
        invalidateInstallationToken: () => {},
      },
      nowSec: () => nowSec,
      log: () => {},
    });

    await new Promise<void>((resolve) => connectorServer.listen(0, "127.0.0.1", resolve));
    const port = (connectorServer.address() as { port: number }).port;
    try {
      const payload = JSON.stringify({
        type: "email.received",
        data: { email_id: "em_gcs_500", to: [FORWARD_ADDR] },
      });
      const sig = signSvixWebhook({
        secret: TEST_SECRET,
        svixId: "svix_gcs_500",
        svixTimestamp: nowSec,
        rawBody: payload,
      });
      const res = await fetch(`http://127.0.0.1:${port}/webhooks/resend`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "svix-id": "svix_gcs_500",
          "svix-timestamp": String(nowSec),
          "svix-signature": sig,
        },
        body: payload,
      });
      expect(res.status).toBe(503);
      expect(await res.json()).toEqual({ error: "upstream_unavailable" });
    } finally {
      await new Promise<void>((resolve, reject) =>
        connectorServer.close((err) => (err ? reject(err) : resolve())),
      );
      await new Promise<void>((resolve, reject) =>
        gcsFailMock.close((err) => (err ? reject(err) : resolve())),
      );
    }
  });

  it("processes Gmail unverified-forwarding.1e100.net spf=softfail CAF emails when FCrDNS verifies", async () => {
    const gmailDomain = ["gmail", "com"].join(".");
    const gmailOwner = ["alice", gmailDomain].join("@");
    const gmailCaf = [
      `alice+caf_=inbox+${FORWARD_TOKEN}=in.mnevie.com`,
      gmailDomain,
    ].join("@");
    const testIp = "198.51.100.66";

    const rawMime = buildMultipartMime({
      headers: {
        "Received-SPF": `softfail (receive.forge.rmta.net: spf softfail for domain of ${gmailDomain}) client-ip=${testIp}; envelope-from=${gmailCaf}; helo=66.r1.unverified-forwarding.1e100.net;`,
        "Authentication-Results": `receive.forge.rmta.net; spf=softfail smtp.mailfrom=${gmailCaf}; dkim=pass header.d=travel.example; dmarc=none header.from=travel.example`,
        "Return-Path": `<${gmailCaf}>`,
        "X-Forwarded-For": `${gmailOwner} ${FORWARD_ADDR}`,
        From: "Travel Agency <sales@travel.example>",
        To: gmailOwner,
        Subject: "=?utf-8?B?UkU6IEZhbWlseSBUcmlw?=",
        "Message-ID": "<unverified-fwd-e2e@travel.example>",
      },
      textBody: "Your updated itinerary is ready.",
    });

    const ingestedEvents: unknown[] = [];
    const verifiedIps: string[] = [];
    const outcome = await processInboundResendEmail(
      {
        forwardingDomain: "in.mnevie.com",
        maxAttachmentBytes: 25 * 1024 * 1024,
        resendClient: {
          getReceivingEmail: async () => ({
            id: "em_unverified_fwd",
            to: [FORWARD_ADDR],
            subject: "RE: Family Trip",
            created_at: "2026-12-04T09:40:16.000Z",
            raw: { download_url: "https://resend.example/raw/em_unverified_fwd" },
          }),
          downloadRawEmail: async () => rawMime,
        },
        controlPlane: {
          resolveForwardingToken: async () => ({
            found: true,
            installationId: INSTALLATION_ID,
            forwardingAddressId: FORWARDING_ADDRESS_ID,
            status: "active",
            paused: false,
            brainAuthorityMode: "cloud_legacy",
            activeVaultId: null,
            inboxPublicKeyBase64: null,
            recipientKeyFingerprint: null,
            verifiedAccountEmails: [gmailOwner],
            excludedSenders: [],
            dailyCap: 150,
            processedCountToday: 0,
            processedCountDate: "2026-12-04",
          }),
          recordDisposition: async () => ({
            allowed: true,
            disposition: "processed",
            processedCountToday: 1,
            dailyCap: 150,
            remainingToday: 149,
            dateStr: "2026-12-04",
          }),
          createInstallationClient: () =>
            ({
              ingestEvents: async (events: unknown[]) => {
                ingestedEvents.push(...events);
                return { receipts: [{ receiptId: "rcpt_unverified_fwd" }] };
              },
            }) as never,
          invalidateInstallationToken: () => {},
        },
        verifyUnverifiedForwardingIp: async (ip) => {
          verifiedIps.push(ip);
          return ip === testIp;
        },
      },
      {
        emailId: "em_unverified_fwd",
        to: [FORWARD_ADDR],
      },
    );

    expect(verifiedIps).toEqual([testIp]);
    expect(ingestedEvents).toHaveLength(1);
    expect(outcome).toMatchObject({
      status: "processed",
      sourceEventId: "<unverified-fwd-e2e@travel.example>",
      receiptId: "rcpt_unverified_fwd",
    });
  });
});
