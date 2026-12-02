import crypto from "node:crypto";
import type { IngestionClient } from "@mnevie/ingestion-client";
import {
  MessageAttachmentSchema,
  type AttachmentKind,
  type MessageAttachment,
} from "@mnevie/ingestion-protocol";

export type UploadClientLike = Pick<IngestionClient, "createMediaUpload">;

export class MediaUploadError extends Error {
  public readonly code:
    | "empty_file"
    | "invalid_file_name"
    | "payload_too_large"
    | "unsupported_mime_type"
    | "upload_url_expired"
    | "gcs_upload_failed";
  public readonly httpStatus?: number;

  constructor(
    code:
      | "empty_file"
      | "invalid_file_name"
      | "payload_too_large"
      | "unsupported_mime_type"
      | "upload_url_expired"
      | "gcs_upload_failed",
    message: string,
    httpStatus?: number,
  ) {
    super(message);
    this.name = "MediaUploadError";
    this.code = code;
    this.httpStatus = httpStatus;
  }
}

export async function uploadAttachmentMedia(params: {
  client: UploadClientLike;
  conversationExternalId: string;
  kind: AttachmentKind;
  fileName: string;
  mimeType: string;
  bytes: Uint8Array;
  maxAttachmentBytes?: number;
  fetchImpl?: typeof fetch;
  now?: () => number;
}): Promise<MessageAttachment> {
  const fileName = params.fileName.trim();
  if (!fileName || fileName.length > 256) {
    throw new MediaUploadError(
      "invalid_file_name",
      "Attachment fileName must be between 1 and 256 characters",
    );
  }

  const sizeBytes = params.bytes.byteLength;
  if (sizeBytes <= 0) {
    throw new MediaUploadError("empty_file", "Attachment bytes cannot be empty");
  }

  const limitBytes = params.maxAttachmentBytes ?? 25 * 1024 * 1024;
  if (sizeBytes > limitBytes) {
    throw new MediaUploadError(
      "payload_too_large",
      `Attachment size ${sizeBytes} exceeds limit ${limitBytes}`,
      413,
    );
  }

  const sha256 = crypto.createHash("sha256").update(params.bytes).digest("hex");
  const grant = await params.client.createMediaUpload({
    fileName,
    mimeType: params.mimeType,
    sizeBytes,
    sha256,
    conversationExternalId: params.conversationExternalId,
  });

  const nowMs = (params.now ?? (() => Date.now()))();
  const expiresAtMs = Date.parse(grant.expiresAt);
  if (!Number.isFinite(expiresAtMs) || nowMs >= expiresAtMs) {
    throw new MediaUploadError(
      "upload_url_expired",
      `Media upload grant expired at ${grant.expiresAt}`,
    );
  }

  const uploadFetch = params.fetchImpl ?? fetch;
  // Send ONLY grant.headers on the signed GCS PUT (never attach Authorization).
  const uploadResponse = await uploadFetch(grant.uploadUrl, {
    method: "PUT",
    headers: { ...grant.headers },
    body: Buffer.from(
      params.bytes.buffer,
      params.bytes.byteOffset,
      params.bytes.byteLength,
    ),
  });

  if (!uploadResponse.ok) {
    throw new MediaUploadError(
      "gcs_upload_failed",
      `Signed media PUT failed with HTTP ${uploadResponse.status}`,
      uploadResponse.status,
    );
  }

  return MessageAttachmentSchema.parse({
    kind: params.kind,
    uploaded: true,
    mediaRef: grant.mediaRef,
    mimeType: params.mimeType,
    fileName,
    sizeBytes,
    sha256,
  });
}
