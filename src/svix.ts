import crypto from "node:crypto";

export type SvixVerificationResult =
  | { ok: true; svixId: string; timestampSec: number }
  | {
      ok: false;
      status: 401 | 503;
      code:
        | "webhook_not_configured"
        | "missing_signature"
        | "timestamp_out_of_range"
        | "invalid_signature";
      message: string;
    };

function decodeSvixSecret(secret: string): Buffer {
  const trimmed = secret.trim();
  const base64Part = trimmed.startsWith("whsec_") ? trimmed.slice(6) : trimmed;
  return Buffer.from(base64Part, "base64");
}

export function isSvixSecretConfigured(secret: string | undefined): boolean {
  if (!secret || !secret.trim()) return false;
  return decodeSvixSecret(secret).byteLength > 0;
}

export function signSvixWebhook(params: {
  secret: string;
  svixId: string;
  svixTimestamp: string | number;
  rawBody: string | Buffer;
}): string {
  const key = decodeSvixSecret(params.secret);
  const timestampStr = String(params.svixTimestamp);
  const bodyStr = Buffer.isBuffer(params.rawBody)
    ? params.rawBody.toString("utf8")
    : params.rawBody;
  const signedPayload = `${params.svixId}.${timestampStr}.${bodyStr}`;
  const sigBase64 = crypto.createHmac("sha256", key).update(signedPayload).digest("base64");
  return `v1,${sigBase64}`;
}

export function verifySvixWebhookSignature(params: {
  secret: string | undefined;
  svixId: string | null | undefined;
  svixTimestamp: string | null | undefined;
  svixSignature: string | null | undefined;
  rawBody: string | Buffer;
  nowSec?: number;
  toleranceSec?: number;
}): SvixVerificationResult {
  if (!params.secret || !params.secret.trim()) {
    return {
      ok: false,
      status: 503,
      code: "webhook_not_configured",
      message: "Webhook verification secret is not configured",
    };
  }

  const svixId = params.svixId?.trim();
  const svixTimestamp = params.svixTimestamp?.trim();
  const svixSignature = params.svixSignature?.trim();

  if (!svixId || !svixTimestamp || !svixSignature) {
    return {
      ok: false,
      status: 401,
      code: "missing_signature",
      message: "Missing required Svix webhook signature headers",
    };
  }

  if (!/^\d+$/.test(svixTimestamp)) {
    return {
      ok: false,
      status: 401,
      code: "timestamp_out_of_range",
      message: "Invalid Svix webhook timestamp",
    };
  }

  const timestampSec = Number.parseInt(svixTimestamp, 10);
  const nowSec = params.nowSec ?? Math.floor(Date.now() / 1000);
  const toleranceSec = params.toleranceSec ?? 300;
  if (!Number.isFinite(timestampSec) || Math.abs(nowSec - timestampSec) > toleranceSec) {
    return {
      ok: false,
      status: 401,
      code: "timestamp_out_of_range",
      message: "Svix webhook timestamp outside tolerance window",
    };
  }

  const key = decodeSvixSecret(params.secret);
  if (key.byteLength === 0) {
    return {
      ok: false,
      status: 503,
      code: "webhook_not_configured",
      message: "Webhook verification secret is empty",
    };
  }

  const bodyStr = Buffer.isBuffer(params.rawBody)
    ? params.rawBody.toString("utf8")
    : params.rawBody;
  const expectedBase64 = crypto
    .createHmac("sha256", key)
    .update(`${svixId}.${svixTimestamp}.${bodyStr}`)
    .digest("base64");
  const expectedBuf = Buffer.from(expectedBase64, "utf8");

  const candidates = svixSignature.split(/\s+/).filter(Boolean);
  for (const candidate of candidates) {
    const commaIdx = candidate.indexOf(",");
    if (commaIdx <= 0) continue;
    const version = candidate.slice(0, commaIdx);
    const sig = candidate.slice(commaIdx + 1);
    if (version !== "v1" || !sig) continue;

    const sigBuf = Buffer.from(sig, "utf8");
    if (
      sigBuf.byteLength === expectedBuf.byteLength &&
      crypto.timingSafeEqual(sigBuf, expectedBuf)
    ) {
      return { ok: true, svixId, timestampSec };
    }
  }

  return {
    ok: false,
    status: 401,
    code: "invalid_signature",
    message: "Invalid Svix webhook signature",
  };
}
