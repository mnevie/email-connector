import type { EmailForwardingProvider } from "./contracts.js";

export interface ExtractedConfirmation {
  matched: true;
  provider: EmailForwardingProvider;
  senderEmail: string;
  confirmationCode?: string;
  confirmationUrl?: string;
}

export type ConfirmationExtractResult = ExtractedConfirmation | { matched: false };

const GOOGLE_CONFIRM_URL_REGEX =
  /(?:^|[\s<>"'(])(https:\/\/mail(?:-settings)?\.google\.com\/mail\/[^\s<>"')]+)/i;

const GENERIC_CONFIRM_URL_REGEX =
  /(?:^|[\s<>"'(])(https:\/\/(?:[a-z0-9-]+\.)*(?:apple\.com|icloud\.com|microsoft\.com|office\.com|live\.com|outlook\.com)\/[^\s<>"')]+)/i;

const CONFIRMATION_CODE_PATTERNS = [
  /confirmation\s+code\s*[:#-]?\s*(\d{6,12})\b/i,
  /verification\s+code\s*[:#-]?\s*(\d{6,12})\b/i,
  /confirm\s+with\s+code\s*[:#-]?\s*(\d{6,12})\b/i,
  /\bcode\s*:\s*(\d{6,12})\b/i,
];

function stripHtmlTags(html: string): string {
  return html
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&quot;/gi, '"')
    .replace(/\s+/g, " ")
    .trim();
}

export function extractForwardingConfirmation(params: {
  provider: EmailForwardingProvider;
  senderEmail: string;
  subject?: string | null;
  text?: string | null;
  html?: string | null;
}): ConfirmationExtractResult {
  const combinedText = [
    params.subject ?? "",
    params.text ?? "",
    params.html ? stripHtmlTags(params.html) : "",
    params.html ?? "",
  ]
    .filter(Boolean)
    .join("\n");

  let confirmationCode: string | undefined;
  for (const regex of CONFIRMATION_CODE_PATTERNS) {
    const match = regex.exec(combinedText);
    if (match?.[1]) {
      confirmationCode = match[1];
      break;
    }
  }

  let confirmationUrl: string | undefined;
  if (params.provider === "gmail") {
    const match = GOOGLE_CONFIRM_URL_REGEX.exec(combinedText);
    if (match?.[1]) {
      confirmationUrl = match[1].replace(/[.,;]+$/, "");
    }
  } else {
    const match = GENERIC_CONFIRM_URL_REGEX.exec(combinedText);
    if (match?.[1]) {
      confirmationUrl = match[1].replace(/[.,;]+$/, "");
    }
  }

  if (!confirmationCode && !confirmationUrl) {
    return { matched: false };
  }

  return {
    matched: true,
    provider: params.provider,
    senderEmail: params.senderEmail,
    ...(confirmationCode ? { confirmationCode } : {}),
    ...(confirmationUrl ? { confirmationUrl } : {}),
  };
}
