import { IngestionApiClientError, IngestionClient } from "@mnevie/ingestion-client";
import { IngestionApiErrorResponseSchema } from "@mnevie/ingestion-protocol";
import {
  type EmailDispositionRequest,
  EmailDispositionRequestSchema,
  type EmailDispositionResponse,
  EmailDispositionResponseSchema,
  type EmailPendingInboxSubmitRequest,
  EmailPendingInboxSubmitRequestSchema,
  type EmailPendingInboxSubmitResponse,
  EmailPendingInboxSubmitResponseSchema,
  type EmailResolveResponse,
  EmailResolveResponseSchema,
} from "./contracts.js";

export type WorkloadTokenProvider = (audience: string) => Promise<string>;

export class ControlPlaneBlockedError extends Error {
  public readonly status: number;
  public readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = "ControlPlaneBlockedError";
    this.status = status;
    this.code = code;
  }
}

export class ControlPlaneTransientError extends Error {
  public readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = "ControlPlaneTransientError";
    this.status = status;
  }
}

const GCP_METADATA_IDENTITY_URL =
  "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity";

function decodeJwtExpMs(token: string): number | null {
  const parts = token.split(".");
  if (parts.length !== 3 || !parts[1]) return null;
  try {
    const payload = JSON.parse(
      Buffer.from(parts[1], "base64url").toString("utf8"),
    ) as { exp?: unknown };
    if (typeof payload.exp === "number" && Number.isFinite(payload.exp)) {
      return payload.exp * 1000;
    }
  } catch {
    return null;
  }
  return null;
}

export function createGcpMetadataWorkloadTokenProvider(options: {
  fetchImpl?: typeof fetch;
  now?: () => number;
} = {}): WorkloadTokenProvider {
  const fetchImpl = options.fetchImpl ?? fetch;
  const now = options.now ?? (() => Date.now());
  const cache = new Map<string, { token: string; refreshAtMs: number }>();

  return async (audience: string): Promise<string> => {
    const currentMs = now();
    const cached = cache.get(audience);
    if (cached && currentMs < cached.refreshAtMs) {
      return cached.token;
    }

    const url = `${GCP_METADATA_IDENTITY_URL}?audience=${encodeURIComponent(audience)}&format=full`;
    const response = await fetchImpl(url, {
      method: "GET",
      headers: {
        "Metadata-Flavor": "Google",
      },
    });
    if (!response.ok) {
      throw new ControlPlaneTransientError(
        response.status,
        `Failed to fetch GCP Workload Identity OIDC token (HTTP ${response.status})`,
      );
    }

    const token = (await response.text()).trim();
    if (!token) {
      throw new ControlPlaneTransientError(
        503,
        "GCP Metadata Server returned an empty identity token",
      );
    }

    const expMs = decodeJwtExpMs(token);
    const refreshAtMs = expMs ? expMs - 60_000 : currentMs + 45 * 60_000;
    cache.set(audience, { token, refreshAtMs });
    return token;
  };
}

export interface ControlPlaneClientOptions {
  baseUrl: string;
  workloadAudience: string;
  clientVersion: string;
  getWorkloadToken?: WorkloadTokenProvider;
  fetchImpl?: typeof fetch;
  now?: () => number;
}

interface CachedInstallationToken {
  accessToken: string;
  refreshAtMs: number;
}

export class ControlPlaneClient {
  private readonly baseUrl: string;
  private readonly workloadAudience: string;
  private readonly clientVersion: string;
  private readonly getWorkloadToken: WorkloadTokenProvider;
  private readonly fetchImpl: typeof fetch;
  private readonly now: () => number;
  private readonly installationTokenCache = new Map<string, CachedInstallationToken>();
  private readonly inflightMints = new Map<string, Promise<string>>();

  constructor(options: ControlPlaneClientOptions) {
    this.baseUrl = options.baseUrl.replace(/\/+$/, "");
    this.workloadAudience = options.workloadAudience;
    this.clientVersion = options.clientVersion;
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.now = options.now ?? (() => Date.now());
    this.getWorkloadToken =
      options.getWorkloadToken ??
      createGcpMetadataWorkloadTokenProvider({
        fetchImpl: this.fetchImpl,
        now: this.now,
      });
  }

  private async postControlPlaneJson<T>(
    path: string,
    body: unknown,
    parseResponse: (json: unknown) => T,
  ): Promise<T> {
    const wifToken = await this.getWorkloadToken(this.workloadAudience);
    const response = await this.fetchImpl(`${this.baseUrl}${path}`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${wifToken}`,
        "Content-Type": "application/json",
        Accept: "application/json",
        "X-Mnevie-Client-Version": this.clientVersion,
      },
      body: JSON.stringify(body),
    });

    const rawText = await response.text();
    let parsedJson: unknown = null;
    if (rawText.length > 0) {
      try {
        parsedJson = JSON.parse(rawText);
      } catch {
        throw new ControlPlaneTransientError(
          response.status,
          `Non-JSON response from ${path} (HTTP ${response.status})`,
        );
      }
    }

    if (!response.ok) {
      const parsedErr = IngestionApiErrorResponseSchema.safeParse(parsedJson);
      if (parsedErr.success) {
        const err = parsedErr.data.error;
        if (
          response.status === 403 ||
          response.status === 400 ||
          response.status === 404
        ) {
          throw new ControlPlaneBlockedError(response.status, err.code, err.message);
        }
        throw new ControlPlaneTransientError(response.status, err.message);
      }
      if (response.status >= 400 && response.status < 500 && response.status !== 429) {
        throw new ControlPlaneBlockedError(
          response.status,
          "request_rejected",
          `Control plane rejected ${path} with HTTP ${response.status}`,
        );
      }
      throw new ControlPlaneTransientError(
        response.status,
        `Control plane error on ${path} (HTTP ${response.status})`,
      );
    }

    return parseResponse(parsedJson);
  }

  async resolveForwardingToken(addressToken: string): Promise<EmailResolveResponse> {
    return this.postControlPlaneJson(
      "/connector/email/resolve",
      { addressToken },
      (json) => EmailResolveResponseSchema.parse(json),
    );
  }

  async recordDisposition(
    request: EmailDispositionRequest,
  ): Promise<EmailDispositionResponse> {
    // Never supply dateStr from email-connector: ingestion-api owns the authoritative UTC day boundary.
    const validated = EmailDispositionRequestSchema.parse(request);
    return this.postControlPlaneJson(
      "/connector/email/dispositions",
      validated,
      (json) => EmailDispositionResponseSchema.parse(json),
    );
  }

  async submitPendingInboxEmail(
    request: EmailPendingInboxSubmitRequest,
  ): Promise<EmailPendingInboxSubmitResponse> {
    const validated = EmailPendingInboxSubmitRequestSchema.parse(request);
    return this.postControlPlaneJson(
      "/connector/email/pending-inbox",
      validated,
      (json) => EmailPendingInboxSubmitResponseSchema.parse(json),
    );
  }

  invalidateInstallationToken(installationId: string): void {
    this.installationTokenCache.delete(installationId);
  }

  async getInstallationAccessToken(installationId: string): Promise<string> {
    const currentMs = this.now();
    const cached = this.installationTokenCache.get(installationId);
    if (cached && currentMs < cached.refreshAtMs) {
      return cached.accessToken;
    }

    const inflight = this.inflightMints.get(installationId);
    if (inflight) {
      return inflight;
    }

    const mintPromise = (async () => {
      try {
        const wifToken = await this.getWorkloadToken(this.workloadAudience);
        const client = new IngestionClient({
          baseUrl: this.baseUrl,
          clientVersion: this.clientVersion,
          getAccessToken: () => wifToken,
          fetchImpl: this.fetchImpl,
        });
        const minted = await client.mintAccessToken(installationId, wifToken, {
          clientVersion: this.clientVersion,
        });
        const expiresAtMs = Date.parse(minted.expiresAt);
        const refreshAtMs = Number.isFinite(expiresAtMs)
          ? expiresAtMs - 120_000
          : this.now() + 50 * 60_000;
        this.installationTokenCache.set(installationId, {
          accessToken: minted.accessToken,
          refreshAtMs,
        });
        return minted.accessToken;
      } catch (err) {
        if (
          err instanceof IngestionApiClientError &&
          (err.status === 403 || err.status === 426 || err.status === 404)
        ) {
          throw new ControlPlaneBlockedError(err.status, err.code, err.message);
        }
        throw err;
      } finally {
        this.inflightMints.delete(installationId);
      }
    })();

    this.inflightMints.set(installationId, mintPromise);
    return mintPromise;
  }

  createInstallationClient(installationId: string): IngestionClient {
    return new IngestionClient({
      baseUrl: this.baseUrl,
      clientVersion: this.clientVersion,
      getAccessToken: () => this.getInstallationAccessToken(installationId),
      fetchImpl: this.fetchImpl,
    });
  }
}
