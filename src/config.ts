import { INGESTION_API_BASE_URL } from "@mnevie/ingestion-protocol";

export interface EmailConnectorConfig {
  port: number;
  host: string;
  clientVersion: string;
  resendWebhookSecret?: string;
  resendApiKey?: string;
  resendApiBaseUrl: string;
  ingestionApiBaseUrl: string;
  ingestionWorkloadAudience: string;
  forwardingDomain: string;
  trustedAuthResultsServId?: string;
  maxWebhookBodyBytes: number;
  maxRawEmailBytes: number;
  maxAttachmentBytes: number;
  svixToleranceSec: number;
}

function parsePositiveInt(raw: string | undefined, fallback: number): number {
  if (!raw) return fallback;
  const parsed = Number.parseInt(raw.trim(), 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

function optionalNonEmpty(raw: string | undefined): string | undefined {
  const trimmed = raw?.trim();
  return trimmed && trimmed.length > 0 ? trimmed : undefined;
}

export function loadConfig(
  env: Record<string, string | undefined> = process.env,
): EmailConnectorConfig {
  const ingestionApiBaseUrl = (
    optionalNonEmpty(env.INGESTION_API_BASE_URL) ?? INGESTION_API_BASE_URL
  ).replace(/\/+$/, "");

  const ingestionWorkloadAudience =
    optionalNonEmpty(env.INGESTION_WORKLOAD_AUDIENCE) ?? ingestionApiBaseUrl;

  return {
    port: parsePositiveInt(env.PORT, 3007),
    host: optionalNonEmpty(env.HOST) ?? "0.0.0.0",
    clientVersion: optionalNonEmpty(env.CLIENT_VERSION) ?? "0.1.0",
    resendWebhookSecret: optionalNonEmpty(env.RESEND_WEBHOOK_SECRET),
    resendApiKey: optionalNonEmpty(env.RESEND_API_KEY),
    resendApiBaseUrl: (
      optionalNonEmpty(env.RESEND_API_BASE_URL) ?? "https://api.resend.com"
    ).replace(/\/+$/, ""),
    ingestionApiBaseUrl,
    ingestionWorkloadAudience,
    forwardingDomain: (
      optionalNonEmpty(env.FORWARDING_DOMAIN) ?? "in.mnevie.com"
    ).toLowerCase(),
    trustedAuthResultsServId: optionalNonEmpty(
      env.TRUSTED_AUTH_RESULTS_SERV_ID,
    )?.toLowerCase(),
    maxWebhookBodyBytes: parsePositiveInt(env.MAX_WEBHOOK_BODY_BYTES, 256 * 1024),
    maxRawEmailBytes: parsePositiveInt(env.MAX_RAW_EMAIL_BYTES, 30 * 1024 * 1024),
    maxAttachmentBytes: parsePositiveInt(env.MAX_ATTACHMENT_BYTES, 25 * 1024 * 1024),
    svixToleranceSec: parsePositiveInt(env.SVIX_TOLERANCE_SEC, 300),
  };
}
