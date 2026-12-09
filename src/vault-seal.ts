import {
  createCipheriv,
  createHash,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  hkdfSync,
  publicEncrypt,
  randomBytes,
  randomUUID,
  constants as cryptoConstants,
  type KeyObject,
} from "node:crypto";
import {
  PendingInboxEnqueueRequestSchema,
  type PendingInboxAttachmentUpload,
  type PendingInboxEnqueueRequest,
} from "./contracts.js";
import type { ParsedRawHeaders } from "./d16-gate.js";
import {
  computeThreadExternalId,
  type ParsedEmailContent,
} from "./mime-processor.js";

export const GCM_NONCE_BYTES = 12;
export const GCM_TAG_BYTES = 16;
export const DEK_BYTES = 32;
export const HKDF_INFO_PAYLOAD = Buffer.from("mnevie:pending-inbox:payload:v1", "utf8");
export const HKDF_INFO_ATTACHMENT = Buffer.from("mnevie:pending-inbox:attachment:v1", "utf8");
export const PENDING_INBOX_MAX_ATTACHMENT_BYTES = 25 * 1024 * 1024;
export const PENDING_INBOX_MAX_ATTACHMENTS = 20;

export class VaultSealError extends Error {
  public readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "VaultSealError";
    this.code = code;
  }
}

export function parseInboxPublicKey(rawKey: string): KeyObject {
  const trimmed = rawKey.trim();
  if (!trimmed) {
    throw new VaultSealError("invalid_inbox_public_key", "Inbox public key is empty");
  }
  try {
    if (trimmed.includes("-----BEGIN ")) {
      return createPublicKey(trimmed);
    }
    const decoded = Buffer.from(trimmed, "base64");
    const asUtf8 = decoded.toString("utf8");
    if (asUtf8.includes("-----BEGIN ")) {
      return createPublicKey(asUtf8);
    }
    return createPublicKey({
      key: decoded,
      format: "der",
      type: "spki",
    });
  } catch (err) {
    if (err instanceof VaultSealError) throw err;
    throw new VaultSealError(
      "invalid_inbox_public_key",
      "Recipient inboxPublicKey is not a valid PEM or SPKI public key",
    );
  }
}

export function computePublicKeyFingerprint(rawKeyOrObject: string | KeyObject): string {
  const pub =
    typeof rawKeyOrObject === "string"
      ? parseInboxPublicKey(rawKeyOrObject)
      : rawKeyOrObject;
  const der = pub.export({ type: "spki", format: "der" });
  return createHash("sha256").update(der).digest("hex");
}

function wrapDekForPublicKey(params: {
  dek: Buffer;
  recipientPublicKey: KeyObject;
  hkdfInfo: Buffer;
}): {
  wrappedDek: string;
  ephemeralPublicKey: string | null;
  algorithm: string;
} {
  const keyType = params.recipientPublicKey.asymmetricKeyType;
  if (keyType === "x25519") {
    const eph = generateKeyPairSync("x25519");
    const shared = diffieHellman({
      privateKey: eph.privateKey,
      publicKey: params.recipientPublicKey,
    });
    const kek = Buffer.from(
      hkdfSync("sha256", shared, Buffer.alloc(0), params.hkdfInfo, DEK_BYTES),
    );
    const wrapNonce = randomBytes(GCM_NONCE_BYTES);
    const cipher = createCipheriv("aes-256-gcm", kek, wrapNonce);
    const wrapped = Buffer.concat([cipher.update(params.dek), cipher.final()]);
    const tag = cipher.getAuthTag();
    const ephPem = eph.publicKey.export({ type: "spki", format: "pem" }).toString();
    const packedWrap = JSON.stringify({
      epk: ephPem,
      iv: wrapNonce.toString("base64"),
      ct: Buffer.concat([wrapped, tag]).toString("base64"),
    });
    return {
      wrappedDek: Buffer.from(packedWrap, "utf8").toString("base64"),
      ephemeralPublicKey: ephPem,
      algorithm: "x25519-hkdf-sha256-aes-256-gcm",
    };
  }

  if (keyType === "ec") {
    const curve = params.recipientPublicKey.asymmetricKeyDetails?.namedCurve ?? "prime256v1";
    const eph = generateKeyPairSync("ec", { namedCurve: curve });
    const shared = diffieHellman({
      privateKey: eph.privateKey,
      publicKey: params.recipientPublicKey,
    });
    const kek = Buffer.from(
      hkdfSync("sha256", shared, Buffer.alloc(0), params.hkdfInfo, DEK_BYTES),
    );
    const wrapNonce = randomBytes(GCM_NONCE_BYTES);
    const cipher = createCipheriv("aes-256-gcm", kek, wrapNonce);
    const wrapped = Buffer.concat([cipher.update(params.dek), cipher.final()]);
    const tag = cipher.getAuthTag();
    const ephPem = eph.publicKey.export({ type: "spki", format: "pem" }).toString();
    const packedWrap = JSON.stringify({
      epk: ephPem,
      iv: wrapNonce.toString("base64"),
      ct: Buffer.concat([wrapped, tag]).toString("base64"),
    });
    return {
      wrappedDek: Buffer.from(packedWrap, "utf8").toString("base64"),
      ephemeralPublicKey: ephPem,
      algorithm: "ecdh-p256-hkdf-sha256-aes-256-gcm",
    };
  }

  if (keyType === "rsa") {
    const wrapped = publicEncrypt(
      {
        key: params.recipientPublicKey,
        padding: cryptoConstants.RSA_PKCS1_OAEP_PADDING,
        oaepHash: "sha256",
      },
      params.dek,
    );
    return {
      wrappedDek: wrapped.toString("base64"),
      ephemeralPublicKey: null,
      algorithm: "rsa-oaep-256-aes-256-gcm",
    };
  }

  throw new VaultSealError(
    "unsupported_inbox_public_key",
    `Unsupported inbox public key algorithm: ${String(keyType)}`,
  );
}

export interface SealedPendingInboxPayload {
  encryptionAlgorithm: string;
  ciphertextB64: string;
  ephemeralPublicKey: string | null;
  wrappedDek: string;
  nonce: string;
  payloadSha256: string;
  recipientKeyFingerprint: string;
}

export function sealPendingInboxPayload(params: {
  payload: Record<string, unknown>;
  recipientPublicKey: string;
}): SealedPendingInboxPayload {
  const pubKey = parseInboxPublicKey(params.recipientPublicKey);
  const plaintext = Buffer.from(JSON.stringify(params.payload), "utf8");
  const dek = randomBytes(DEK_BYTES);
  const nonce = randomBytes(GCM_NONCE_BYTES);
  const cipher = createCipheriv("aes-256-gcm", dek, nonce);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  const combined = Buffer.concat([ciphertext, tag]);

  const wrapped = wrapDekForPublicKey({
    dek,
    recipientPublicKey: pubKey,
    hkdfInfo: HKDF_INFO_PAYLOAD,
  });

  const ciphertextB64 = combined.toString("base64");
  const payloadSha256 = createHash("sha256").update(combined).digest("hex");
  const recipientKeyFingerprint = computePublicKeyFingerprint(pubKey);

  return {
    encryptionAlgorithm: wrapped.algorithm,
    ciphertextB64,
    ephemeralPublicKey: wrapped.ephemeralPublicKey,
    wrappedDek: wrapped.wrappedDek,
    nonce: nonce.toString("base64"),
    payloadSha256,
    recipientKeyFingerprint,
  };
}

export interface SealedPendingInboxAttachment extends PendingInboxAttachmentUpload {
  ciphertext: Buffer;
}

export function sealAttachmentWithRandomDek(params: {
  attachmentId?: string;
  plaintext: Buffer;
  mimeType: string;
  recipientPublicKey: string;
}): SealedPendingInboxAttachment {
  const pubKey = parseInboxPublicKey(params.recipientPublicKey);
  const dek = randomBytes(DEK_BYTES);
  const nonce = randomBytes(GCM_NONCE_BYTES);
  const cipher = createCipheriv("aes-256-gcm", dek, nonce);
  const ciphertext = Buffer.concat([cipher.update(params.plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  const combined = Buffer.concat([ciphertext, tag]);

  const wrapped = wrapDekForPublicKey({
    dek,
    recipientPublicKey: pubKey,
    hkdfInfo: HKDF_INFO_ATTACHMENT,
  });

  return {
    ...(params.attachmentId ? { attachmentId: params.attachmentId } : {}),
    mimeType: params.mimeType,
    byteLength: combined.byteLength,
    ciphertext: combined,
    ciphertextB64: combined.toString("base64"),
    ciphertextSha256: createHash("sha256").update(combined).digest("hex"),
    wrappedObjectKey: wrapped.wrappedDek,
    keyWrapAlgorithm: wrapped.algorithm,
    nonce: nonce.toString("base64"),
  };
}

function buildSourceRefId(sourceEventId: string): string {
  const prefixed = `email:${sourceEventId}`;
  if (prefixed.length <= 256) {
    return prefixed;
  }
  const digest = createHash("sha256").update(sourceEventId, "utf8").digest("hex");
  return `email:sha256:${digest}`;
}

export function buildSealedEmailPendingInboxItem(params: {
  emailId: string;
  parsed: ParsedEmailContent;
  rawHeaders: ParsedRawHeaders;
  forwardingMode: "auto" | "manual";
  listUnsubscribe: boolean;
  verifiedAccountEmails: readonly string[];
  recipientPublicKey: string;
  expectedKeyFingerprint?: string | null;
  maxAttachmentBytes?: number;
}): {
  sourceEventId: string;
  item: PendingInboxEnqueueRequest;
} {
  const pubKey = parseInboxPublicKey(params.recipientPublicKey);
  const actualFingerprint = computePublicKeyFingerprint(pubKey);
  if (
    params.expectedKeyFingerprint &&
    params.expectedKeyFingerprint.toLowerCase() !== actualFingerprint.toLowerCase()
  ) {
    throw new VaultSealError(
      "inbox_key_fingerprint_mismatch",
      "Resolved recipientKeyFingerprint does not match inboxPublicKeyBase64",
    );
  }

  const { parsed } = params;
  const sourceEventId = parsed.messageId ?? `resend:${params.emailId}`;
  const conversationExternalId = computeThreadExternalId({
    references: parsed.references,
    inReplyTo: parsed.inReplyTo,
    messageId: parsed.messageId,
    fallbackId: sourceEventId,
  });

  const maxCipherBytes = Math.min(
    params.maxAttachmentBytes ?? PENDING_INBOX_MAX_ATTACHMENT_BYTES,
    PENDING_INBOX_MAX_ATTACHMENT_BYTES,
  );
  const maxPlaintextBytes = Math.max(0, maxCipherBytes - GCM_TAG_BYTES);

  const sealedAttachments: PendingInboxAttachmentUpload[] = [];
  const attachmentMeta: Array<{
    attachmentId: string;
    kind: string;
    fileName: string;
    mimeType: string;
    plainByteLength: number;
    cipherByteLength: number;
  }> = [];

  for (const att of parsed.attachments.slice(0, PENDING_INBOX_MAX_ATTACHMENTS)) {
    if (att.bytes.byteLength <= 0 || att.bytes.byteLength > maxPlaintextBytes) {
      continue;
    }
    const attachmentId = randomUUID();
    const sealed = sealAttachmentWithRandomDek({
      attachmentId,
      plaintext: att.bytes,
      mimeType: att.mimeType,
      recipientPublicKey: params.recipientPublicKey,
    });
    const uploadRecord: PendingInboxAttachmentUpload = {
      ...(sealed.attachmentId ? { attachmentId: sealed.attachmentId } : {}),
      mimeType: sealed.mimeType,
      byteLength: sealed.byteLength,
      ciphertextB64: sealed.ciphertextB64,
      ciphertextSha256: sealed.ciphertextSha256,
      wrappedObjectKey: sealed.wrappedObjectKey,
      keyWrapAlgorithm: sealed.keyWrapAlgorithm,
      nonce: sealed.nonce,
    };
    sealedAttachments.push(uploadRecord);
    attachmentMeta.push({
      attachmentId,
      kind: att.kind,
      fileName: att.fileName,
      mimeType: att.mimeType,
      plainByteLength: att.bytes.byteLength,
      cipherByteLength: sealed.byteLength,
    });
  }

  const headersRecord: Record<string, string[]> = {};
  for (const [name, values] of params.rawHeaders.all.entries()) {
    headersRecord[name] = [...values];
  }

  const effectiveForwarding: "auto" | "manual" =
    parsed.isManualForward || parsed.userNote ? "manual" : params.forwardingMode;

  const sealedPayload = sealPendingInboxPayload({
    payload: {
      schemaVersion: "email_forward_sealed_v1",
      emailId: params.emailId,
      sourceEventId,
      conversationExternalId,
      occurredAt: parsed.occurredAt,
      forwardingMode: effectiveForwarding,
      listUnsubscribe: params.listUnsubscribe,
      verifiedAccountEmails: [...params.verifiedAccountEmails],
      subject: parsed.subject,
      from: parsed.from,
      recipients: parsed.recipients,
      textBody: parsed.textBody,
      htmlBody: parsed.htmlBody,
      userNote: parsed.userNote,
      quotedTextRemoved: parsed.quotedTextRemoved,
      isManualForward: parsed.isManualForward,
      messageId: parsed.messageId,
      inReplyTo: parsed.inReplyTo,
      references: parsed.references,
      hasCalendarAttachment: parsed.hasCalendarAttachment,
      headers: headersRecord,
      attachments: attachmentMeta,
    },
    recipientPublicKey: params.recipientPublicKey,
  });

  const item = PendingInboxEnqueueRequestSchema.parse({
    kind: "email_forward",
    sourceDomain: "Communication",
    sourceRefId: buildSourceRefId(sourceEventId),
    encryptionAlgorithm: sealedPayload.encryptionAlgorithm,
    ciphertextB64: sealedPayload.ciphertextB64,
    ephemeralPublicKey: sealedPayload.ephemeralPublicKey,
    wrappedDek: sealedPayload.wrappedDek,
    nonce: sealedPayload.nonce,
    payloadSha256: sealedPayload.payloadSha256,
    recipientKeyFingerprint: sealedPayload.recipientKeyFingerprint,
    occurredAt: parsed.occurredAt,
    attachments: sealedAttachments,
  });

  return { sourceEventId, item };
}
