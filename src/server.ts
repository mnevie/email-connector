import http, { type IncomingMessage, type ServerResponse } from "node:http";
import { IngestionApiClientError } from "@mnevie/ingestion-client";
import type { EmailConnectorConfig } from "./config.js";
import {
  ResendEmailReceivedDataSchema,
  ResendWebhookEventSchema,
} from "./contracts.js";
import {
  ControlPlaneBlockedError,
  ControlPlaneClient,
  ControlPlaneTransientError,
  type WorkloadTokenProvider,
} from "./control-plane.js";
import { processInboundResendEmail } from "./pipeline.js";
import { MediaUploadError } from "./media-upload.js";
import {
  RawEmailTooLargeError,
  ResendApiError,
  ResendReceivingClient,
} from "./resend-client.js";
import {
  isSvixSecretConfigured,
  verifySvixWebhookSignature,
} from "./svix.js";

export const SERVICE_NAME = "mnevie-email-connector";

export function getHealthStatus() {
  return { ok: true, status: "ok", service: SERVICE_NAME };
}

class PayloadTooLargeError extends Error {
  constructor(maxBytes: number) {
    super(`Webhook payload exceeds ${maxBytes} byte limit`);
    this.name = "PayloadTooLargeError";
  }
}

async function readRawBodyBounded(
  req: IncomingMessage,
  maxBytes: number,
): Promise<Buffer> {
  const contentLengthHeader = req.headers["content-length"];
  const contentLengthRaw = Array.isArray(contentLengthHeader)
    ? contentLengthHeader[0]
    : contentLengthHeader;
  if (contentLengthRaw !== undefined) {
    const declared = Number(contentLengthRaw.trim());
    if (Number.isFinite(declared) && declared > maxBytes) {
      req.resume();
      throw new PayloadTooLargeError(maxBytes);
    }
  }

  return new Promise<Buffer>((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;

    const fail = (err: Error) => {
      if (settled) return;
      settled = true;
      reject(err);
    };

    req.on("data", (chunk: Buffer | string) => {
      if (settled) return;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      total += buf.byteLength;
      if (total > maxBytes) {
        req.pause();
        fail(new PayloadTooLargeError(maxBytes));
        return;
      }
      chunks.push(buf);
    });

    req.on("end", () => {
      if (settled) return;
      settled = true;
      resolve(Buffer.concat(chunks, total));
    });

    req.on("error", (err) => {
      fail(err);
    });
  });
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "Content-Length": Buffer.byteLength(payload),
  });
  res.end(payload);
}

function headerFirst(
  headers: IncomingMessage["headers"],
  name: string,
): string | undefined {
  const value = headers[name.toLowerCase()];
  if (Array.isArray(value)) return value[0];
  return value;
}

export interface EmailConnectorServerDeps {
  config: EmailConnectorConfig;
  fetchImpl?: typeof fetch;
  getWorkloadToken?: WorkloadTokenProvider;
  resendClient?: Pick<ResendReceivingClient, "getReceivingEmail" | "downloadRawEmail">;
  controlPlane?: Pick<
    ControlPlaneClient,
    | "resolveForwardingToken"
    | "recordDisposition"
    | "createInstallationClient"
    | "invalidateInstallationToken"
  > &
    Partial<Pick<ControlPlaneClient, "submitPendingInboxEmail">>;
  nowSec?: () => number;
  log?: (entry: Record<string, unknown>) => void;
}

export function createEmailConnectorHttpHandler(deps: EmailConnectorServerDeps) {
  const { config } = deps;
  const fetchImpl = deps.fetchImpl ?? fetch;
  const nowSec = deps.nowSec ?? (() => Math.floor(Date.now() / 1000));
  const log =
    deps.log ??
    ((entry) => {
      console.log(JSON.stringify(entry));
    });

  const controlPlane =
    deps.controlPlane ??
    new ControlPlaneClient({
      baseUrl: config.ingestionApiBaseUrl,
      workloadAudience: config.ingestionWorkloadAudience,
      clientVersion: config.clientVersion,
      getWorkloadToken: deps.getWorkloadToken,
      fetchImpl,
    });

  const getResendClient = () => {
    if (deps.resendClient) return deps.resendClient;
    if (!config.resendApiKey) return null;
    return new ResendReceivingClient({
      apiKey: config.resendApiKey,
      baseUrl: config.resendApiBaseUrl,
      maxRawEmailBytes: config.maxRawEmailBytes,
      fetchImpl,
    });
  };

  return async function handleRequest(
    req: IncomingMessage,
    res: ServerResponse,
  ): Promise<void> {
    const startedMs = Date.now();
    const method = (req.method ?? "GET").toUpperCase();
    const rawUrl = req.url ?? "/";
    const pathname = rawUrl.split("?")[0] || "/";

    if (pathname === "/health" || pathname === "/healthz") {
      if (method !== "GET") {
        sendJson(res, 405, { error: "method_not_allowed" });
        return;
      }
      sendJson(res, 200, getHealthStatus());
      return;
    }

    if (pathname === "/readyz") {
      if (method !== "GET") {
        sendJson(res, 405, { error: "method_not_allowed" });
        return;
      }
      const ready = Boolean(
        isSvixSecretConfigured(config.resendWebhookSecret) &&
          (deps.resendClient || config.resendApiKey),
      );
      sendJson(
        res,
        ready ? 200 : 503,
        ready
          ? { ok: true, status: "ready", service: SERVICE_NAME }
          : { ok: false, status: "unavailable", service: SERVICE_NAME },
      );
      return;
    }

    if (pathname === "/webhooks/resend") {
      if (method !== "POST") {
        sendJson(res, 405, { error: "method_not_allowed" });
        return;
      }

      if (!isSvixSecretConfigured(config.resendWebhookSecret)) {
        sendJson(res, 503, { error: "webhook_not_configured" });
        return;
      }

      let rawBody: Buffer;
      try {
        rawBody = await readRawBodyBounded(req, config.maxWebhookBodyBytes);
      } catch (err) {
        if (err instanceof PayloadTooLargeError) {
          sendJson(res, 413, { error: "payload_too_large" });
          return;
        }
        sendJson(res, 400, { error: "invalid_request_body" });
        return;
      }

      // Verify Svix HMAC signature BEFORE parsing JSON (F10-T2-04)
      const sigResult = verifySvixWebhookSignature({
        secret: config.resendWebhookSecret,
        svixId: headerFirst(req.headers, "svix-id"),
        svixTimestamp: headerFirst(req.headers, "svix-timestamp"),
        svixSignature: headerFirst(req.headers, "svix-signature"),
        rawBody,
        nowSec: nowSec(),
        toleranceSec: config.svixToleranceSec,
      });

      if (!sigResult.ok) {
        log({
          event: "email_connector.webhook.auth_rejected",
          code: sigResult.code,
          status: sigResult.status,
          durationMs: Date.now() - startedMs,
        });
        sendJson(res, sigResult.status, {
          error: sigResult.code,
          message: sigResult.message,
        });
        return;
      }

      let parsedJson: unknown;
      try {
        parsedJson = JSON.parse(rawBody.toString("utf8"));
      } catch {
        sendJson(res, 400, { error: "invalid_json" });
        return;
      }

      const webhookEvent = ResendWebhookEventSchema.safeParse(parsedJson);
      if (!webhookEvent.success) {
        sendJson(res, 400, { error: "invalid_webhook_payload" });
        return;
      }

      if (webhookEvent.data.type !== "email.received") {
        sendJson(res, 200, {
          ok: true,
          status: "ignored_event_type",
          type: webhookEvent.data.type,
        });
        return;
      }

      const receivedData = ResendEmailReceivedDataSchema.safeParse(
        webhookEvent.data.data,
      );
      if (!receivedData.success) {
        sendJson(res, 400, { error: "invalid_email_received_payload" });
        return;
      }

      const resendClient = getResendClient();
      if (!resendClient) {
        sendJson(res, 503, { error: "resend_api_key_not_configured" });
        return;
      }

      try {
        const outcome = await processInboundResendEmail(
          {
            forwardingDomain: config.forwardingDomain,
            trustedAuthResultsServId: config.trustedAuthResultsServId,
            maxAttachmentBytes: config.maxAttachmentBytes,
            resendClient,
            controlPlane,
            fetchImpl,
          },
          {
            emailId: receivedData.data.email_id,
            to: receivedData.data.to,
            cc: receivedData.data.cc,
            bcc: receivedData.data.bcc,
            subject: receivedData.data.subject,
            createdAt:
              receivedData.data.created_at ?? webhookEvent.data.created_at,
          },
        );

        log({
          event: "email_connector.webhook.handled",
          svixId: sigResult.svixId,
          emailId: receivedData.data.email_id,
          status: outcome.status,
          durationMs: Date.now() - startedMs,
        });

        sendJson(res, 200, { ok: true, ...outcome });
        return;
      } catch (err) {
        if (err instanceof ControlPlaneBlockedError) {
          log({
            event: "email_connector.webhook.blocked",
            emailId: receivedData.data.email_id,
            code: err.code,
            status: err.status,
            durationMs: Date.now() - startedMs,
          });
          sendJson(res, 200, {
            ok: true,
            status: err.code,
          });
          return;
        }
        if (err instanceof RawEmailTooLargeError) {
          sendJson(res, 200, {
            ok: true,
            status: "ignored_raw_email_too_large",
          });
          return;
        }
        if (
          err instanceof IngestionApiClientError &&
          (err.status === 403 || err.status === 409 || err.status === 426)
        ) {
          log({
            event: "email_connector.webhook.ingestion_rejected",
            emailId: receivedData.data.email_id,
            code: err.code,
            status: err.status,
            durationMs: Date.now() - startedMs,
          });
          sendJson(res, 200, {
            ok: true,
            status: err.code,
          });
          return;
        }
        if (
          err instanceof ControlPlaneTransientError ||
          err instanceof ResendApiError ||
          (err instanceof IngestionApiClientError &&
            (err.status >= 500 || err.status === 429)) ||
          (err instanceof MediaUploadError &&
            err.httpStatus !== undefined &&
            (err.httpStatus >= 500 || err.httpStatus === 429))
        ) {
          log({
            event: "email_connector.webhook.transient_error",
            emailId: receivedData.data.email_id,
            errorClass: err.constructor.name,
            durationMs: Date.now() - startedMs,
          });
          sendJson(res, 503, { error: "upstream_unavailable" });
          return;
        }

        log({
          event: "email_connector.webhook.internal_error",
          emailId: receivedData.data.email_id,
          errorClass: err instanceof Error ? err.constructor.name : "Unknown",
          durationMs: Date.now() - startedMs,
        });
        sendJson(res, 500, { error: "internal_error" });
        return;
      }
    }

    sendJson(res, 404, { error: "not_found" });
  };
}

export function createEmailConnectorServer(
  deps: EmailConnectorServerDeps,
): http.Server {
  const handler = createEmailConnectorHttpHandler(deps);
  return http.createServer((req, res) => {
    void handler(req, res);
  });
}
