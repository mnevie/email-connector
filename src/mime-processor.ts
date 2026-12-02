import crypto from "node:crypto";
import { simpleParser, type AddressObject } from "mailparser";
import {
  IngestEventSchema,
  type AttachmentKind,
  type EmailRecipient,
  type IngestEvent,
  type MessageAttachment,
} from "@mnevie/ingestion-protocol";
import {
  uploadAttachmentMedia,
  type UploadClientLike,
} from "./media-upload.js";

export interface EligibleEmailAttachment {
  kind: AttachmentKind;
  fileName: string;
  mimeType: string;
  bytes: Buffer;
}

export interface ParsedEmailContent {
  messageId: string | null;
  inReplyTo: string | null;
  references: string[];
  subject: string | null;
  occurredAt: string;
  from: { email: string; displayName?: string } | null;
  recipients: EmailRecipient[];
  textBody: string;
  htmlBody: string | null;
  userNote: string | null;
  quotedTextRemoved: boolean;
  isManualForward: boolean;
  attachments: EligibleEmailAttachment[];
  hasCalendarAttachment: boolean;
}

const MAX_EMAIL_ATTACHMENTS = 50;

const ALLOWED_EMAIL_MIME_TYPES = new Set([
  "application/pdf",
  "image/png",
  "image/jpeg",
  "image/webp",
  "image/heic",
  "text/calendar",
]);

function normalizeMimeType(rawMime: string, fileName?: string): string {
  const base = (rawMime.split(";")[0] ?? "").trim().toLowerCase();
  if (base === "image/heif") return "image/heic";
  if (base === "application/ics") return "text/calendar";
  if (
    (!base || base === "application/octet-stream") &&
    fileName?.toLowerCase().endsWith(".ics")
  ) {
    return "text/calendar";
  }
  if (
    (!base || base === "application/octet-stream") &&
    fileName?.toLowerCase().endsWith(".pdf")
  ) {
    return "application/pdf";
  }
  return base;
}

function classifyEmailAttachmentKind(mimeType: string): AttachmentKind {
  if (mimeType === "text/calendar") return "calendar_invite";
  if (mimeType.startsWith("image/")) return "image";
  if (mimeType === "application/pdf") return "document";
  return "other";
}

export function htmlToPlainText(html: string): string {
  let out = html
    .replace(/<head[\s\S]*?<\/head>/gi, "")
    .replace(/<style[\s\S]*?<\/style>/gi, "")
    .replace(/<script[\s\S]*?<\/script>/gi, "");

  // Convert innermost <blockquote>...</blockquote> blocks first so nested replies preserve > quoting
  const innermostBlockquote = /<blockquote\b[^>]*>((?:(?!<blockquote\b)[\s\S])*?)<\/blockquote>/gi;
  while (innermostBlockquote.test(out)) {
    innermostBlockquote.lastIndex = 0;
    out = out.replace(innermostBlockquote, (_, inner: string) => {
      const innerText = htmlToPlainText(inner);
      if (!innerText) return "\n";
      const quoted = innerText
        .split("\n")
        .map((line) => (line.length > 0 ? `> ${line}` : ">"))
        .join("\n");
      return `\n${quoted}\n`;
    });
  }

  out = out
    .replace(/<br\s*\/?>/gi, "\n")
    .replace(/<\/(?:p|div|li|tr|h[1-6]|blockquote|section|article)>/gi, "\n")
    .replace(/<li\b[^>]*>/gi, "• ")
    .replace(/<[^>]+>/g, "");

  out = out
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&#(\d+);/g, (_, num: string) => {
      const code = Number.parseInt(num, 10);
      return Number.isFinite(code) && code > 0 ? String.fromCodePoint(code) : "";
    });

  return out
    .replace(/\r\n/g, "\n")
    .replace(/[ \t]+\n/g, "\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

const FORWARD_MARKERS = [
  /^-{5,}\s*Forwarded message\s*-{5,}$/im,
  /^-{3,}\s*Forwarded message\s*-{3,}$/im,
  /^Begin forwarded message:\s*$/im,
  /^-{5,}\s*Original Message\s*-{5,}$/im,
];

export function extractManualForwardUserNote(params: {
  text: string;
  subject?: string | null;
}): {
  userNote: string | null;
  bodyText: string;
  isManualForward: boolean;
} {
  const normalized = params.text.replace(/\r\n/g, "\n");
  const subjectIsForward = Boolean(
    params.subject && /^\s*(?:fwd|fw)\s*:/i.test(params.subject),
  );

  let earliestIdx = -1;
  let markerLength = 0;

  for (const regex of FORWARD_MARKERS) {
    const match = regex.exec(normalized);
    if (match && (earliestIdx === -1 || match.index < earliestIdx)) {
      // Only treat "-----Original Message-----" as manual forward when subject is Fwd:/Fw:
      if (
        /Original Message/i.test(match[0]) &&
        !subjectIsForward
      ) {
        continue;
      }
      earliestIdx = match.index;
      markerLength = match[0].length;
    }
  }

  if (earliestIdx >= 0) {
    const preamble = normalized.slice(0, earliestIdx).trim();
    const forwardedBody = normalized.slice(earliestIdx + markerLength).trim();
    return {
      userNote: preamble.length > 0 ? preamble.slice(0, 20000) : null,
      bodyText: forwardedBody || normalized.trim(),
      isManualForward: true,
    };
  }

  return {
    userNote: null,
    bodyText: normalized.trim(),
    isManualForward: subjectIsForward,
  };
}

export function stripQuotedReplyHistory(bodyText: string): {
  cleanedText: string;
  quotedTextRemoved: boolean;
} {
  const normalized = bodyText.replace(/\r\n/g, "\n");
  const lines = normalized.split("\n");
  let cutIndex = lines.length;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i] ?? "";
    const nextLine = lines[i + 1] ?? "";

    // Gmail / Apple Mail reply header: "On Tue, Dec 2, 2026 at 10:00 AM Alice wrote:"
    if (
      /^On\s+.+\s+wrote:\s*$/i.test(line.trim()) &&
      (nextLine.trim().startsWith(">") || nextLine.trim() === "")
    ) {
      cutIndex = i;
      break;
    }

    // Outlook reply header: "-----Original Message-----" or "From: ... \nSent: ..."
    if (/^-{5,}\s*Original Message\s*-{5,}$/i.test(line.trim())) {
      cutIndex = i;
      break;
    }
    if (
      /^From:\s+.+$/i.test(line.trim()) &&
      /^Sent:\s+.+$/i.test(nextLine.trim()) &&
      i > 0
    ) {
      cutIndex = i;
      break;
    }
  }

  let kept = lines.slice(0, cutIndex);

  // Strip trailing > quoted block if present at the end
  let trailingQuoteStart = kept.length;
  for (let i = kept.length - 1; i >= 0; i -= 1) {
    const trimmed = (kept[i] ?? "").trim();
    if (trimmed === "" || trimmed.startsWith(">")) {
      if (trimmed.startsWith(">")) {
        trailingQuoteStart = i;
      }
      continue;
    }
    break;
  }
  if (trailingQuoteStart < kept.length) {
    kept = kept.slice(0, trailingQuoteStart);
  }

  const candidate = kept.join("\n").trim();
  const originalTrimmed = normalized.trim();
  const quotedTextRemoved =
    candidate.length < originalTrimmed.length &&
    (cutIndex < lines.length || trailingQuoteStart < lines.length);

  if (!candidate && originalTrimmed.length > 0) {
    // Keep non-empty content if everything was inside a quote block (e.g. forwarded quoted reply)
    return { cleanedText: originalTrimmed, quotedTextRemoved: false };
  }

  return {
    cleanedText: candidate,
    quotedTextRemoved,
  };
}

function normalizeMessageIdToken(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const angleMatch = /<([^<>\s]+)>/.exec(trimmed);
  const val = angleMatch ? `<${angleMatch[1]}>` : trimmed;
  return val.slice(0, 512);
}

export function normalizeReferencesList(
  references: string | string[] | undefined,
): string[] {
  if (!references) return [];
  const rawList = Array.isArray(references) ? references : [references];
  const seen = new Set<string>();
  const out: string[] = [];

  for (const item of rawList) {
    for (const token of item.split(/\s+/)) {
      const normalized = normalizeMessageIdToken(token);
      if (normalized && !seen.has(normalized)) {
        seen.add(normalized);
        out.push(normalized);
        if (out.length >= 200) return out;
      }
    }
  }
  return out;
}

export function computeThreadExternalId(params: {
  references: readonly string[];
  inReplyTo: string | null;
  messageId: string | null;
  fallbackId: string;
}): string {
  const rootId =
    params.references[0] ??
    params.inReplyTo ??
    params.messageId ??
    params.fallbackId;
  const digest = crypto
    .createHash("sha256")
    .update(rootId.trim().toLowerCase())
    .digest("hex")
    .slice(0, 32);
  return `thread:${digest}`;
}

function cleanThreadTitle(subject: string | null): string | undefined {
  if (!subject) return undefined;
  const stripped = subject
    .replace(/^(?:\s*(?:re|fwd|fw)\s*:\s*)+/i, "")
    .trim();
  const value = stripped || subject.trim();
  return value ? value.slice(0, 512) : undefined;
}

function extractAddressEntries(
  addrObj: AddressObject | AddressObject[] | undefined,
): Array<{ email: string; displayName?: string }> {
  if (!addrObj) return [];
  const list = Array.isArray(addrObj) ? addrObj : [addrObj];
  const out: Array<{ email: string; displayName?: string }> = [];
  for (const item of list) {
    for (const val of item.value ?? []) {
      const email = val.address?.trim().toLowerCase();
      if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) continue;
      const displayName = val.name?.trim();
      out.push({
        email,
        ...(displayName ? { displayName: displayName.slice(0, 256) } : {}),
      });
    }
  }
  return out;
}

function isLikelyAutomatedSender(email: string): boolean {
  const local = email.split("@")[0]?.toLowerCase() ?? "";
  return /^(?:no-?reply|donotreply|do-not-reply|mailer-daemon|notifications?|bounce|automated)/.test(
    local,
  );
}

export async function parseEmailMime(
  rawMime: Buffer,
  options: {
    forwardingDomain?: string;
    verifiedAccountEmails: readonly string[];
    maxAttachmentBytes?: number;
    fallbackOccurredAt?: string;
  },
): Promise<ParsedEmailContent> {
  const parsed = await simpleParser(rawMime);
  const forwardingDomain = (options.forwardingDomain ?? "in.mnevie.com").toLowerCase();
  const verifiedSet = new Set(
    options.verifiedAccountEmails.map((e) => e.trim().toLowerCase()),
  );
  const maxAttachmentBytes = options.maxAttachmentBytes ?? 25 * 1024 * 1024;

  const messageId = normalizeMessageIdToken(parsed.messageId ?? "");
  const inReplyTo = normalizeMessageIdToken(parsed.inReplyTo ?? "");
  const references = normalizeReferencesList(parsed.references);
  const subject = parsed.subject?.trim() ? parsed.subject.trim() : null;
  const occurredAt =
    parsed.date instanceof Date && Number.isFinite(parsed.date.getTime())
      ? parsed.date.toISOString()
      : (options.fallbackOccurredAt ?? new Date().toISOString());

  const fromEntries = extractAddressEntries(parsed.from);
  const from = fromEntries[0] ?? null;

  const recipients: EmailRecipient[] = [];
  const mapRecipients = (
    addrObj: AddressObject | AddressObject[] | undefined,
    role: "to" | "cc" | "bcc",
  ) => {
    for (const entry of extractAddressEntries(addrObj)) {
      if (recipients.length >= 500) break;
      // Omit internal forwarding dropbox recipient (inbox+<tok>@in.mnevie.com)
      if (entry.email.endsWith(`@${forwardingDomain}`) && entry.email.startsWith("inbox+")) {
        continue;
      }
      recipients.push({
        role,
        ...(entry.displayName ? { displayName: entry.displayName } : {}),
        ...(verifiedSet.has(entry.email) ? { isSelf: true } : {}),
        identifiers: [{ type: "email", value: entry.email }],
      });
    }
  };
  mapRecipients(parsed.to, "to");
  mapRecipients(parsed.cc, "cc");
  mapRecipients(parsed.bcc, "bcc");

  const htmlBody = typeof parsed.html === "string" && parsed.html.trim() ? parsed.html : null;
  const rawText =
    typeof parsed.text === "string" && parsed.text.trim()
      ? parsed.text
      : htmlBody
        ? htmlToPlainText(htmlBody)
        : "";

  const forwardSplit = extractManualForwardUserNote({
    text: rawText,
    subject,
  });

  const stripResult = stripQuotedReplyHistory(forwardSplit.bodyText);

  const attachments: EligibleEmailAttachment[] = [];
  let hasCalendarAttachment = false;

  for (const att of parsed.attachments ?? []) {
    const fileName =
      att.filename?.trim() ||
      (att.contentType?.toLowerCase().includes("calendar") ? "invite.ics" : "attachment");
    const mimeType = normalizeMimeType(att.contentType ?? "", fileName);
    if (mimeType === "text/calendar") {
      hasCalendarAttachment = true;
    }
    if (attachments.length >= MAX_EMAIL_ATTACHMENTS) {
      continue;
    }
    if (!ALLOWED_EMAIL_MIME_TYPES.has(mimeType)) {
      continue;
    }
    const bytes = Buffer.isBuffer(att.content)
      ? att.content
      : Buffer.from(att.content);
    if (bytes.byteLength <= 0 || bytes.byteLength > maxAttachmentBytes) {
      continue;
    }
    attachments.push({
      kind: classifyEmailAttachmentKind(mimeType),
      fileName: fileName.slice(0, 256),
      mimeType,
      bytes,
    });
  }

  return {
    messageId,
    inReplyTo,
    references,
    subject,
    occurredAt,
    from,
    recipients,
    textBody: stripResult.cleanedText,
    htmlBody,
    userNote: forwardSplit.userNote,
    quotedTextRemoved: stripResult.quotedTextRemoved,
    isManualForward: forwardSplit.isManualForward,
    attachments,
    hasCalendarAttachment,
  };
}

export async function buildEmailIngestEvent(params: {
  emailId: string;
  parsed: ParsedEmailContent;
  forwardingMode: "auto" | "manual";
  listUnsubscribe: boolean;
  verifiedAccountEmails: readonly string[];
  uploadClient: UploadClientLike;
  maxAttachmentBytes?: number;
  fetchImpl?: typeof fetch;
}): Promise<IngestEvent> {
  const { parsed } = params;
  const verifiedSet = new Set(
    params.verifiedAccountEmails.map((e) => e.trim().toLowerCase()),
  );

  const sourceEventId = parsed.messageId ?? `resend:${params.emailId}`;
  const conversationExternalId = computeThreadExternalId({
    references: parsed.references,
    inReplyTo: parsed.inReplyTo,
    messageId: parsed.messageId,
    fallbackId: sourceEventId,
  });

  const senderEmail = parsed.from?.email ?? verifiedSet.values().next().value ?? "unknown@invalid.local";
  const isSelf = verifiedSet.has(senderEmail);

  const uploadedAttachments: MessageAttachment[] = [];
  for (const att of parsed.attachments.slice(0, MAX_EMAIL_ATTACHMENTS)) {
    const uploaded = await uploadAttachmentMedia({
      client: params.uploadClient,
      conversationExternalId,
      kind: att.kind,
      fileName: att.fileName,
      mimeType: att.mimeType,
      bytes: att.bytes,
      maxAttachmentBytes: params.maxAttachmentBytes,
      fetchImpl: params.fetchImpl,
    });
    uploadedAttachments.push(uploaded);
  }

  const effectiveForwarding: "auto" | "manual" =
    parsed.isManualForward || parsed.userNote ? "manual" : params.forwardingMode;

  const rawTextValue = parsed.textBody.trim().slice(0, 100000);
  const textValue =
    rawTextValue.length > 0 || parsed.userNote || uploadedAttachments.length > 0
      ? rawTextValue
      : (parsed.subject?.trim().slice(0, 1000) || "(empty email body)");
  const title = cleanThreadTitle(parsed.subject);

  const event: IngestEvent = IngestEventSchema.parse({
    sourceEventId,
    kind: "message.created",
    occurredAt: parsed.occurredAt,
    mode: "live",
    conversation: {
      externalId: conversationExternalId,
      type: "email_thread",
      ...(title ? { title } : {}),
    },
    direction: isSelf ? "outbound" : "inbound",
    sender: {
      externalId: `email:${senderEmail}`,
      ...(parsed.from?.displayName ? { displayName: parsed.from.displayName } : {}),
      ...(isSelf ? { isSelf: true } : {}),
      ...(isLikelyAutomatedSender(senderEmail) ? { isAutomated: true } : {}),
      identifiers: [{ type: "email", value: senderEmail }],
    },
    ...(parsed.recipients.length > 0 ? { recipients: parsed.recipients } : {}),
    message: {
      transport: "email",
      contentType: "email",
      ...(parsed.subject ? { subject: parsed.subject.slice(0, 1000) } : {}),
      ...(textValue.length > 0 ? { text: textValue } : {}),
      ...(parsed.userNote ? { userNote: parsed.userNote } : {}),
      ...(parsed.quotedTextRemoved ? { quotedTextRemoved: true } : {}),
      ...(parsed.inReplyTo ? { replyToSourceEventId: parsed.inReplyTo } : {}),
      email: {
        inReplyTo: parsed.inReplyTo,
        references: parsed.references,
        forwarding: effectiveForwarding,
        listUnsubscribe: params.listUnsubscribe,
      },
      ...(uploadedAttachments.length > 0 ? { attachments: uploadedAttachments } : {}),
    },
  });

  return event;
}
