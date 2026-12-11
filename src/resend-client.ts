import { z } from "zod";

export const ResendReceivingEmailSchema = z.object({
  id: z.string().min(1),
  to: z.array(z.string()).default([]),
  from: z.string().optional(),
  created_at: z.string().optional(),
  subject: z.string().nullable().optional(),
  message_id: z.string().nullable().optional(),
  headers: z.record(z.string(), z.unknown()).nullable().optional(),
  raw: z
    .object({
      download_url: z.string().url(),
      expires_at: z.string().optional(),
    })
    .nullable()
    .optional(),
});
export type ResendReceivingEmail = z.infer<typeof ResendReceivingEmailSchema>;

export class ResendApiError extends Error {
  public readonly status: number;
  public readonly retryable: boolean;

  constructor(status: number, message: string, retryable = false) {
    super(message);
    this.name = "ResendApiError";
    this.status = status;
    this.retryable = retryable;
  }
}

export class RawEmailTooLargeError extends Error {
  constructor(maxBytes: number) {
    super(`Raw email payload exceeds ${maxBytes} byte limit`);
    this.name = "RawEmailTooLargeError";
  }
}

export interface ResendReceivingClientOptions {
  apiKey: string;
  baseUrl?: string;
  maxRawEmailBytes?: number;
  minRequestIntervalMs?: number;
  maxRetries?: number;
  fetchImpl?: typeof fetch;
  sleep?: (ms: number) => Promise<void>;
}

const defaultSleep = (ms: number) =>
  new Promise<void>((resolve) => {
    setTimeout(resolve, ms);
  });

function parseRetryAfterMs(headerVal: string | null): number | null {
  if (!headerVal) return null;
  const trimmed = headerVal.trim();
  if (/^\d+$/.test(trimmed)) {
    return Number.parseInt(trimmed, 10) * 1000;
  }
  const dateMs = Date.parse(trimmed);
  if (Number.isFinite(dateMs)) {
    return Math.max(0, dateMs - Date.now());
  }
  return null;
}

async function readResponseBytesBounded(
  response: Response,
  maxBytes: number,
): Promise<Buffer> {
  const contentLengthRaw = response.headers.get("content-length");
  if (contentLengthRaw !== null) {
    const declared = Number(contentLengthRaw.trim());
    if (Number.isFinite(declared) && declared > maxBytes) {
      await response.body?.cancel().catch(() => {});
      throw new RawEmailTooLargeError(maxBytes);
    }
  }

  if (!response.body) {
    const arr = new Uint8Array(await response.arrayBuffer());
    if (arr.byteLength > maxBytes) {
      throw new RawEmailTooLargeError(maxBytes);
    }
    return Buffer.from(arr);
  }

  const reader = response.body.getReader();
  const chunks: Buffer[] = [];
  let total = 0;

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (!value || value.byteLength === 0) continue;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => {});
      throw new RawEmailTooLargeError(maxBytes);
    }
    chunks.push(Buffer.from(value));
  }

  return Buffer.concat(chunks, total);
}

export class ResendReceivingClient {
  private readonly apiKey: string;
  private readonly baseUrl: string;
  private readonly maxRawEmailBytes: number;
  private readonly minRequestIntervalMs: number;
  private readonly maxRetries: number;
  private readonly fetchImpl: typeof fetch;
  private readonly sleep: (ms: number) => Promise<void>;
  private lastRequestAtMs = 0;
  private queueChain: Promise<void> = Promise.resolve();

  constructor(options: ResendReceivingClientOptions) {
    this.apiKey = options.apiKey;
    this.baseUrl = (options.baseUrl ?? "https://api.resend.com").replace(/\/+$/, "");
    this.maxRawEmailBytes = options.maxRawEmailBytes ?? 30 * 1024 * 1024;
    this.minRequestIntervalMs = options.minRequestIntervalMs ?? 110;
    this.maxRetries = options.maxRetries ?? 3;
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.sleep = options.sleep ?? defaultSleep;
  }

  private async enqueueRateLimited<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.queueChain.then(async () => {
      if (this.minRequestIntervalMs > 0 && this.lastRequestAtMs > 0) {
        const elapsed = Date.now() - this.lastRequestAtMs;
        if (elapsed < this.minRequestIntervalMs) {
          await this.sleep(this.minRequestIntervalMs - elapsed);
        }
      }
      this.lastRequestAtMs = Date.now();
      return fn();
    });
    this.queueChain = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  private async fetchWithRetry(
    url: string,
    init: RequestInit,
  ): Promise<Response> {
    let attempt = 0;
    while (true) {
      const response = await this.enqueueRateLimited(() => this.fetchImpl(url, init));
      if (response.ok) {
        return response;
      }

      const retryable =
        response.status === 429 ||
        response.status === 502 ||
        response.status === 503 ||
        response.status === 504;

      if (!retryable || attempt >= this.maxRetries) {
        throw new ResendApiError(
          response.status,
          `Resend API request failed with HTTP ${response.status}`,
          retryable,
        );
      }

      const retryAfterMs = parseRetryAfterMs(response.headers.get("retry-after"));
      const backoffMs = retryAfterMs ?? Math.min(2000, 200 * 2 ** attempt);
      attempt += 1;
      await this.sleep(backoffMs);
    }
  }

  async getReceivingEmail(emailId: string): Promise<ResendReceivingEmail> {
    const url = `${this.baseUrl}/emails/receiving/${encodeURIComponent(emailId)}`;
    const response = await this.fetchWithRetry(url, {
      method: "GET",
      headers: {
        Authorization: `Bearer ${this.apiKey}`,
        Accept: "application/json",
      },
    });
    const json = (await response.json()) as unknown;
    return ResendReceivingEmailSchema.parse(json);
  }

  async downloadRawEmail(downloadUrl: string): Promise<Buffer> {
    const response = await this.fetchWithRetry(downloadUrl, {
      method: "GET",
      headers: {
        Accept: "message/rfc822, */*",
      },
    });
    return readResponseBytesBounded(response, this.maxRawEmailBytes);
  }
}
