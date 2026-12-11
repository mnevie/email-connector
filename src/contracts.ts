import { z } from "zod";

export const EMAIL_QUARANTINE_REASONS = [
  "foreign_sender",
  "alias_mismatch",
  "auth_failed",
  "spoof",
] as const;
export type EmailQuarantineReason = (typeof EMAIL_QUARANTINE_REASONS)[number];
export const EmailQuarantineReasonSchema = z.enum(EMAIL_QUARANTINE_REASONS);

export const EMAIL_FORWARDING_PROVIDERS = [
  "gmail",
  "icloud",
  "m365",
  "other",
] as const;
export type EmailForwardingProvider = (typeof EMAIL_FORWARDING_PROVIDERS)[number];
export const EmailForwardingProviderSchema = z.enum(EMAIL_FORWARDING_PROVIDERS);

export const EMAIL_DISPOSITIONS = [
  "processed",
  "skipped_security",
  "skipped_newsletter",
  "skipped_excluded",
  "quarantined",
  "capped",
  "confirmation",
] as const;
export type EmailDisposition = (typeof EMAIL_DISPOSITIONS)[number];
export const EmailDispositionSchema = z.enum(EMAIL_DISPOSITIONS);

export const EmailResolveRequestSchema = z
  .object({
    addressToken: z
      .string()
      .trim()
      .min(8)
      .max(128)
      .regex(/^[a-z0-9_-]+$/i, "Invalid addressToken format"),
  })
  .strict();
export type EmailResolveRequest = z.infer<typeof EmailResolveRequestSchema>;

export const EmailResolveResponseSchema = z.discriminatedUnion("found", [
  z.object({
    found: z.literal(false),
  }),
  z.object({
    found: z.literal(true),
    installationId: z.string().uuid(),
    forwardingAddressId: z.string().uuid(),
    status: z.enum(["active", "paused", "disabled"]),
    paused: z.boolean().default(false),
    verifiedAccountEmails: z.array(z.string().email()),
    excludedSenders: z.array(z.string()),
    dailyCap: z.number().int().positive(),
    processedCountToday: z.number().int().nonnegative(),
    processedCountDate: z.string().nullable(),
    brainAuthorityMode: z.enum(["cloud_legacy", "desktop_primary"]).default("cloud_legacy"),
    activeVaultId: z.string().nullable().default(null),
    inboxPublicKeyBase64: z.string().nullable().default(null),
    recipientKeyFingerprint: z.string().nullable().default(null),
  }),
]);
export type EmailResolveResponse = z.infer<typeof EmailResolveResponseSchema>;

export const PendingInboxAttachmentUploadSchema = z
  .object({
    attachmentId: z.string().uuid().optional(),
    mimeType: z.string().min(1).max(255),
    byteLength: z.number().int().positive().max(25 * 1024 * 1024),
    ciphertextSha256: z.string().regex(/^[a-f0-9]{64}$/i),
    wrappedObjectKey: z.string().min(1),
    keyWrapAlgorithm: z.string().min(1).max(128),
    nonce: z.string().min(1),
    ciphertextB64: z.string().min(1),
  })
  .strict();
export type PendingInboxAttachmentUpload = z.infer<typeof PendingInboxAttachmentUploadSchema>;

export const PendingInboxEnqueueRequestSchema = z
  .object({
    kind: z.enum([
      "ai_capture",
      "email_forward",
      "organizer_activity",
      "calendar_change",
      "contacts_change",
      "profile_correction",
    ]),
    sourceDomain: z.enum([
      "Communication",
      "Actions & Coordination",
      "Integrations",
      "Interaction",
    ]),
    sourceRefId: z.string().min(1).max(256).optional(),
    encryptionAlgorithm: z.string().min(1).max(128),
    ciphertextB64: z.string().min(1),
    ephemeralPublicKey: z.string().min(1).nullable().optional(),
    wrappedDek: z.string().min(1).nullable().optional(),
    nonce: z.string().min(1),
    payloadSha256: z.string().regex(/^[a-f0-9]{64}$/i),
    recipientKeyFingerprint: z.string().min(1).max(128).optional(),
    occurredAt: z.string().datetime({ offset: true }),
    attachments: z.array(PendingInboxAttachmentUploadSchema).max(20).default([]),
  })
  .strict();
export type PendingInboxEnqueueRequest = z.input<typeof PendingInboxEnqueueRequestSchema>;
export type PendingInboxEnqueueRequestOutput = z.output<typeof PendingInboxEnqueueRequestSchema>;

export const EmailPendingInboxSubmitRequestSchema = z
  .object({
    installationId: z.string().uuid(),
    forwardingAddressId: z.string().uuid(),
    item: PendingInboxEnqueueRequestSchema,
  })
  .strict()
  .superRefine((val, ctx) => {
    if (val.item.kind !== "email_forward") {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["item", "kind"],
        message: "Email pending inbox submission requires item.kind = 'email_forward'",
      });
    }
    if (val.item.sourceDomain !== "Communication") {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["item", "sourceDomain"],
        message: "Email pending inbox submission requires item.sourceDomain = 'Communication'",
      });
    }
  });
export type EmailPendingInboxSubmitRequest = z.input<typeof EmailPendingInboxSubmitRequestSchema>;

export const EmailPendingInboxSubmitResponseSchema = z
  .object({
    itemId: z.string().uuid(),
    organizerEventSeq: z.number().int().positive(),
    deduplicated: z.boolean(),
    attachmentIds: z.array(z.string().uuid()),
    dateStr: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
    processedCountForDate: z.number().int().nonnegative(),
    dailyCap: z.number().int().positive(),
    quotaWarning: z.boolean(),
  })
  .strict();
export type EmailPendingInboxSubmitResponse = z.infer<typeof EmailPendingInboxSubmitResponseSchema>;

export const EmailDispositionRequestSchema = z
  .object({
    installationId: z.string().uuid(),
    forwardingAddressId: z.string().uuid(),
    disposition: EmailDispositionSchema,
    senderEmail: z.string().trim().min(1).max(320).optional(),
    reason: EmailQuarantineReasonSchema.optional(),
    subjectPreview: z.string().max(240).optional(),
    authSummary: z.record(z.string(), z.unknown()).optional(),
    provider: EmailForwardingProviderSchema.optional(),
    confirmationCode: z.string().trim().min(1).max(128).optional(),
    confirmationUrl: z
      .string()
      .url()
      .max(2048)
      .refine((url) => /^https?:\/\//i.test(url), "confirmationUrl must use http or https")
      .optional(),
  })
  .strict();
export type EmailDispositionRequest = z.infer<typeof EmailDispositionRequestSchema>;

export const EmailDispositionResponseSchema = z.object({
  allowed: z.boolean(),
  disposition: EmailDispositionSchema,
  processedCountToday: z.number().int().nonnegative(),
  dailyCap: z.number().int().positive(),
  remainingToday: z.number().int().nonnegative(),
  dateStr: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
  reason: z.string().nullable().optional(),
  recordId: z.string().uuid().nullable().optional(),
});
export type EmailDispositionResponse = z.infer<typeof EmailDispositionResponseSchema>;

export const ResendEmailReceivedDataSchema = z.object({
  email_id: z.string().min(1),
  created_at: z.string().optional(),
  from: z.string().optional(),
  to: z.array(z.string()).default([]),
  cc: z.array(z.string()).optional(),
  bcc: z.array(z.string()).optional(),
  subject: z.string().optional(),
  message_id: z.string().optional(),
});

export const ResendWebhookEventSchema = z.object({
  type: z.string().min(1),
  created_at: z.string().optional(),
  data: z.record(z.string(), z.unknown()),
});
export type ResendWebhookEvent = z.infer<typeof ResendWebhookEventSchema>;

function decodeRfc2047EncodedWords(input: string): string {
  // Collapse linear whitespace between adjacent RFC 2047 encoded-words (RFC 2047 §6.2)
  const collapsed = input.replace(/\?=\s+=\?/g, "?==?");
  return collapsed.replace(
    /=\?([^?]+)\?([BbQq])\?([^?]*)\?=/g,
    (fullMatch, rawCharset: string, rawEncoding: string, rawPayload: string) => {
      try {
        const charset = rawCharset.trim().toLowerCase();
        const encoding = rawEncoding.toUpperCase();
        let bytes: Uint8Array;
        if (encoding === "B") {
          const buf = Buffer.from(rawPayload, "base64");
          bytes = new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
        } else {
          // Q-encoding: '_' represents space, '=XX' represents a hex byte
          const byteList: number[] = [];
          for (let i = 0; i < rawPayload.length; i += 1) {
            const ch = rawPayload[i]!;
            if (ch === "_") {
              byteList.push(0x20);
            } else if (ch === "=" && i + 2 < rawPayload.length) {
              const hex = rawPayload.slice(i + 1, i + 3);
              if (/^[0-9a-fA-F]{2}$/.test(hex)) {
                byteList.push(Number.parseInt(hex, 16));
                i += 2;
                continue;
              }
              byteList.push(ch.charCodeAt(0));
            } else {
              byteList.push(ch.charCodeAt(0));
            }
          }
          bytes = new Uint8Array(byteList);
        }
        return new TextDecoder(charset, { fatal: false }).decode(bytes);
      } catch {
        return fullMatch;
      }
    },
  );
}

export function sanitizeEmailSubjectPreview(
  subject: string | null | undefined,
): string | undefined {
  if (typeof subject !== "string") return undefined;
  const decoded = decodeRfc2047EncodedWords(subject);
  const cleaned = Array.from(decoded)
    .map((ch) => {
      const code = ch.charCodeAt(0);
      return code < 32 || code === 127 ? " " : ch;
    })
    .join("")
    .replace(/\s+/g, " ")
    .trim();
  if (!cleaned) return undefined;
  return cleaned.slice(0, 160);
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export function extractBareEmailAddress(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const angleMatch = /<([^<>@\s]+@[^<>@\s]+)>/.exec(trimmed);
  const candidate = (angleMatch?.[1] ?? trimmed).trim().toLowerCase();
  if (!/^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/.test(candidate)) {
    return null;
  }
  return candidate;
}

export function extractForwardingAddressToken(
  recipients: readonly string[],
  forwardingDomain = "in.mnevie.com",
): string | null {
  const domainRegex = escapeRegExp(forwardingDomain.trim().toLowerCase());
  const tokenRegex = new RegExp(`^inbox\\+([a-z0-9_-]{8,128})@${domainRegex}$`, "i");
  for (const recipient of recipients) {
    const email = extractBareEmailAddress(recipient);
    if (!email) continue;
    const match = tokenRegex.exec(email);
    if (match?.[1]) {
      return match[1].toLowerCase();
    }
  }
  return null;
}
