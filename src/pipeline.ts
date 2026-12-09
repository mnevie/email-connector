import { IngestionApiClientError } from "@mnevie/ingestion-client";
import { extractForwardingConfirmation } from "./confirmations.js";
import {
  extractForwardingAddressToken,
  sanitizeEmailSubjectPreview,
  type EmailForwardingProvider,
  type EmailQuarantineReason,
} from "./contracts.js";
import {
  ControlPlaneTransientError,
  type ControlPlaneClient,
} from "./control-plane.js";
import {
  evaluateD16Gate,
  extractGoogleUnverifiedForwardingCandidateIp,
  parseRawRfc5322Headers,
  verifyGoogleUnverifiedForwardingIp,
} from "./d16-gate.js";
import { buildEmailIngestEvent, parseEmailMime } from "./mime-processor.js";
import { evaluateEmailPrefilter } from "./prefilter.js";
import type { ResendReceivingClient } from "./resend-client.js";
import {
  VaultSealError,
  buildSealedEmailPendingInboxItem,
} from "./vault-seal.js";

export type ProcessEmailOutcome =
  | { status: "ignored_no_forwarding_recipient" }
  | { status: "ignored_unknown_recipient" }
  | { status: "forwarding_disabled" }
  | { status: "forwarding_paused" }
  | { status: "quarantined"; reason: EmailQuarantineReason }
  | { status: "confirmation"; provider: EmailForwardingProvider }
  | { status: "skipped_security"; reason: string }
  | { status: "skipped_newsletter"; reason: string }
  | { status: "skipped_excluded"; reason: string }
  | {
      status: "capped";
      reason: string;
      processedCountToday: number;
      dailyCap: number;
    }
  | {
      status: "processed";
      deliveryTarget?: "ingest_events" | "pending_inbox";
      sourceEventId: string;
      receiptId: string;
      itemId?: string;
      organizerEventSeq?: number;
      processedCountToday: number;
      dailyCap: number;
      quotaWarning?: boolean;
      dateStr?: string;
    };

export interface InboundEmailPipelineDeps {
  forwardingDomain: string;
  trustedAuthResultsServId?: string;
  maxAttachmentBytes: number;
  resendClient: Pick<ResendReceivingClient, "getReceivingEmail" | "downloadRawEmail">;
  controlPlane: Pick<
    ControlPlaneClient,
    | "resolveForwardingToken"
    | "recordDisposition"
    | "createInstallationClient"
    | "invalidateInstallationToken"
  > &
    Partial<Pick<ControlPlaneClient, "submitPendingInboxEmail">>;
  fetchImpl?: typeof fetch;
  verifyUnverifiedForwardingIp?: (ip: string) => Promise<boolean>;
}

export async function processInboundResendEmail(
  deps: InboundEmailPipelineDeps,
  webhookData: {
    emailId: string;
    to: readonly string[];
    cc?: readonly string[];
    bcc?: readonly string[];
    subject?: string;
    createdAt?: string;
  },
): Promise<ProcessEmailOutcome> {
  const allWebhookRecipients = [
    ...webhookData.to,
    ...(webhookData.cc ?? []),
    ...(webhookData.bcc ?? []),
  ];

  let addressToken = extractForwardingAddressToken(
    allWebhookRecipients,
    deps.forwardingDomain,
  );

  // Fallback: inspect Resend receiving email metadata if webhook envelope omitted recipient
  let emailDetail = null as Awaited<
    ReturnType<InboundEmailPipelineDeps["resendClient"]["getReceivingEmail"]>
  > | null;
  if (!addressToken) {
    emailDetail = await deps.resendClient.getReceivingEmail(webhookData.emailId);
    addressToken = extractForwardingAddressToken(
      emailDetail.to,
      deps.forwardingDomain,
    );
  }

  if (!addressToken) {
    return { status: "ignored_no_forwarding_recipient" };
  }

  const resolved = await deps.controlPlane.resolveForwardingToken(addressToken);
  if (!resolved.found) {
    return { status: "ignored_unknown_recipient" };
  }
  if (resolved.status === "disabled") {
    return { status: "forwarding_disabled" };
  }
  if (resolved.status === "paused" || resolved.paused) {
    return { status: "forwarding_paused" };
  }
  if (
    resolved.brainAuthorityMode === "desktop_primary" &&
    !resolved.inboxPublicKeyBase64?.trim()
  ) {
    throw new ControlPlaneTransientError(
      503,
      "inbox_key_unavailable: desktop_primary account has no registered inboxPublicKey",
    );
  }

  if (!emailDetail) {
    emailDetail = await deps.resendClient.getReceivingEmail(webhookData.emailId);
  }
  if (!emailDetail.raw?.download_url) {
    throw new Error(`Resend receiving email ${webhookData.emailId} is missing raw.download_url`);
  }

  const rawMime = await deps.resendClient.downloadRawEmail(emailDetail.raw.download_url);
  const headers = parseRawRfc5322Headers(rawMime);
  const subjectPreview = sanitizeEmailSubjectPreview(
    emailDetail.subject ?? webhookData.subject ?? headers.getFirst("subject"),
  );

  // 1. D16 strict verified-mailbox + cryptographic auth gate
  const candidateUnverifiedIp = extractGoogleUnverifiedForwardingCandidateIp(headers, {
    verifiedAccountEmails: resolved.verifiedAccountEmails,
    forwardingDomain: deps.forwardingDomain,
    addressToken,
    trustedAuthResultsServId: deps.trustedAuthResultsServId,
  });
  let verifiedGoogleUnverifiedForwardingIps: Set<string> | undefined;
  if (candidateUnverifiedIp !== null) {
    const verifyIp = deps.verifyUnverifiedForwardingIp ?? verifyGoogleUnverifiedForwardingIp;
    if (await verifyIp(candidateUnverifiedIp)) {
      verifiedGoogleUnverifiedForwardingIps = new Set([candidateUnverifiedIp]);
    }
  }

  const d16 = evaluateD16Gate(rawMime, {
    verifiedAccountEmails: resolved.verifiedAccountEmails,
    forwardingDomain: deps.forwardingDomain,
    addressToken,
    trustedAuthResultsServId: deps.trustedAuthResultsServId,
    ...(verifiedGoogleUnverifiedForwardingIps
      ? { verifiedGoogleUnverifiedForwardingIps }
      : {}),
  });

  if (!d16.allowed) {
    await deps.controlPlane.recordDisposition({
      installationId: resolved.installationId,
      forwardingAddressId: resolved.forwardingAddressId,
      disposition: "quarantined",
      senderEmail: d16.senderEmail,
      reason: d16.reason,
      ...(subjectPreview ? { subjectPreview } : {}),
      authSummary: d16.authSummary,
    });
    return { status: "quarantined", reason: d16.reason };
  }

  // 2. Parse MIME (needed both for confirmation extraction and T10 prefilter / ingestion)
  const parsed = await parseEmailMime(rawMime, {
    forwardingDomain: deps.forwardingDomain,
    verifiedAccountEmails: resolved.verifiedAccountEmails,
    maxAttachmentBytes: deps.maxAttachmentBytes,
    fallbackOccurredAt: emailDetail.created_at ?? webhookData.createdAt,
  });

  // 3. Provider forwarding confirmation capture (never creates evidence)
  if (d16.kind === "provider_confirmation") {
    const confirmation = extractForwardingConfirmation({
      provider: d16.provider,
      senderEmail: d16.senderEmail,
      subject: parsed.subject,
      text: parsed.textBody,
      html: parsed.htmlBody,
    });
    if (!confirmation.matched) {
      await deps.controlPlane.recordDisposition({
        installationId: resolved.installationId,
        forwardingAddressId: resolved.forwardingAddressId,
        disposition: "quarantined",
        senderEmail: d16.senderEmail,
        reason: "foreign_sender",
        ...(subjectPreview ? { subjectPreview } : {}),
        authSummary: d16.authSummary,
      });
      return { status: "quarantined", reason: "foreign_sender" };
    }

    await deps.controlPlane.recordDisposition({
      installationId: resolved.installationId,
      forwardingAddressId: resolved.forwardingAddressId,
      disposition: "confirmation",
      provider: confirmation.provider,
      senderEmail: confirmation.senderEmail,
      ...(confirmation.confirmationCode
        ? { confirmationCode: confirmation.confirmationCode }
        : {}),
      ...(confirmation.confirmationUrl
        ? { confirmationUrl: confirmation.confirmationUrl }
        : {}),
    });
    return { status: "confirmation", provider: confirmation.provider };
  }

  // 4. T10 Rule-based security / excluded / newsletter pre-filter (zero LLM calls)
  const prefilter = evaluateEmailPrefilter({
    headers,
    fromEmail: d16.fromEmail,
    subject: parsed.subject,
    text: parsed.textBody,
    excludedSenders: resolved.excludedSenders,
    hasCalendarAttachment: parsed.hasCalendarAttachment,
  });

  if (prefilter.decision === "skip") {
    await deps.controlPlane.recordDisposition({
      installationId: resolved.installationId,
      forwardingAddressId: resolved.forwardingAddressId,
      disposition: prefilter.disposition,
    });
    return { status: prefilter.disposition, reason: prefilter.reason };
  }

  // 5. Authority-aware routing (desktop_primary -> Encrypted Pending Inbox + Always-Ingest; cloud_legacy -> ingest/events)
  if (resolved.brainAuthorityMode === "desktop_primary") {
    const publicKey = resolved.inboxPublicKeyBase64?.trim();
    if (!publicKey) {
      throw new ControlPlaneTransientError(
        503,
        "inbox_key_unavailable: desktop_primary account has no registered inboxPublicKey",
      );
    }
    if (!deps.controlPlane.submitPendingInboxEmail) {
      throw new ControlPlaneTransientError(
        503,
        "ControlPlaneClient does not implement submitPendingInboxEmail",
      );
    }

    let sealed: ReturnType<typeof buildSealedEmailPendingInboxItem>;
    try {
      sealed = buildSealedEmailPendingInboxItem({
        emailId: webhookData.emailId,
        parsed,
        rawHeaders: headers,
        forwardingMode: d16.forwardingMode,
        listUnsubscribe: prefilter.listUnsubscribe,
        verifiedAccountEmails: resolved.verifiedAccountEmails,
        recipientPublicKey: publicKey,
        expectedKeyFingerprint: resolved.recipientKeyFingerprint,
        maxAttachmentBytes: deps.maxAttachmentBytes,
      });
    } catch (err) {
      if (err instanceof VaultSealError) {
        throw new ControlPlaneTransientError(503, err.message);
      }
      throw err;
    }

    const submitRes = await deps.controlPlane.submitPendingInboxEmail({
      installationId: resolved.installationId,
      forwardingAddressId: resolved.forwardingAddressId,
      item: sealed.item,
    });

    return {
      status: "processed",
      deliveryTarget: "pending_inbox",
      sourceEventId: sealed.sourceEventId,
      receiptId: submitRes.itemId,
      itemId: submitRes.itemId,
      organizerEventSeq: submitRes.organizerEventSeq,
      processedCountToday: submitRes.processedCountForDate,
      dailyCap: submitRes.dailyCap,
      quotaWarning: submitRes.quotaWarning,
      dateStr: submitRes.dateStr,
    };
  }

  // 5b. cloud_legacy: D23 150/day cap check (omit dateStr so ingestion-api owns UTC day boundary)
  const capCheck = await deps.controlPlane.recordDisposition({
    installationId: resolved.installationId,
    forwardingAddressId: resolved.forwardingAddressId,
    disposition: "processed",
  });

  if (!capCheck.allowed) {
    return {
      status: "capped",
      reason: capCheck.reason ?? "daily_cap_exceeded",
      processedCountToday: capCheck.processedCountToday,
      dailyCap: capCheck.dailyCap,
    };
  }

  // 6. Mint 1h installation token, upload attachments, and submit message.created
  const submit = async () => {
    const client = deps.controlPlane.createInstallationClient(
      resolved.installationId,
    );
    const event = await buildEmailIngestEvent({
      emailId: webhookData.emailId,
      parsed,
      forwardingMode: d16.forwardingMode,
      listUnsubscribe: prefilter.listUnsubscribe,
      verifiedAccountEmails: resolved.verifiedAccountEmails,
      uploadClient: client,
      maxAttachmentBytes: deps.maxAttachmentBytes,
      fetchImpl: deps.fetchImpl,
    });
    const batchResult = await client.ingestEvents([event]);
    return {
      sourceEventId: event.sourceEventId,
      receiptId: batchResult.receipts[0]?.receiptId ?? "",
    };
  };

  try {
    const result = await submit();
    return {
      status: "processed",
      sourceEventId: result.sourceEventId,
      receiptId: result.receiptId,
      processedCountToday: capCheck.processedCountToday,
      dailyCap: capCheck.dailyCap,
    };
  } catch (err) {
    if (err instanceof IngestionApiClientError && err.status === 401) {
      deps.controlPlane.invalidateInstallationToken(resolved.installationId);
      const retryResult = await submit();
      return {
        status: "processed",
        sourceEventId: retryResult.sourceEventId,
        receiptId: retryResult.receiptId,
        processedCountToday: capCheck.processedCountToday,
        dailyCap: capCheck.dailyCap,
      };
    }
    throw err;
  }
}
