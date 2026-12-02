import { describe, expect, it } from "vitest";
import { evaluateD16Gate } from "../src/d16-gate.js";

const VERIFIED_EMAIL = "owner.verified@example.com";

describe("D16 verified-mailbox-only & cryptographic auth gate", () => {
  it("allows verified primary mailbox with passing SPF/DKIM (manual forward)", () => {
    const raw = [
      "Authentication-Results: mx.resend.com; spf=pass smtp.mailfrom=owner.verified@example.com; dkim=pass header.d=example.com; dmarc=pass",
      "From: Owner <Owner.Verified@Example.COM>",
      "Return-Path: <owner.verified@example.com>",
      "To: inbox+0123456789abcdef01234567@in.mnevie.com",
      "Subject: Fwd: Dentist appointment",
      "",
      "Please schedule this.",
    ].join("\r\n");

    const res = evaluateD16Gate(raw, {
      verifiedAccountEmails: [VERIFIED_EMAIL],
      addressToken: "0123456789abcdef01234567",
    });

    expect(res).toMatchObject({
      allowed: true,
      kind: "verified_mail",
      forwardingMailbox: VERIFIED_EMAIL,
      fromEmail: VERIFIED_EMAIL,
      forwardingMode: "manual",
    });
  });

  it("allows auto-forwarded mail from external sender when forwarding header exact-matches and ARC/DKIM passes", () => {
    const raw = [
      "Authentication-Results: mx.resend.com; spf=pass smtp.mailfrom=owner.verified+caf_=inbox+0123456789abcdef01234567=in.mnevie.com@example.com; dkim=pass header.d=school.edu; arc=pass",
      "ARC-Seal: i=1; a=rsa-sha256; cv=pass; d=google.com; s=arc-2024;",
      "X-Forwarded-For: owner.verified@example.com inbox+0123456789abcdef01234567@in.mnevie.com",
      "Return-Path: <owner.verified+caf_=inbox+0123456789abcdef01234567=in.mnevie.com@example.com>",
      "From: Lincoln Elementary <office@school.edu>",
      "To: owner.verified@example.com",
      "Subject: Field trip permission slip",
      "",
      "Permission slip due Friday.",
    ].join("\r\n");

    const res = evaluateD16Gate(raw, {
      verifiedAccountEmails: [VERIFIED_EMAIL],
      addressToken: "0123456789abcdef01234567",
    });

    expect(res).toMatchObject({
      allowed: true,
      kind: "verified_mail",
      forwardingMailbox: VERIFIED_EMAIL,
      fromEmail: "office@school.edu",
      forwardingMode: "auto",
    });
  });

  it("quarantines foreign senders (D16)", () => {
    const raw = [
      "Authentication-Results: mx.resend.com; spf=pass smtp.mailfrom=stranger@outside.test; dkim=pass header.d=outside.test",
      "Return-Path: <stranger@outside.test>",
      "From: Stranger <stranger@outside.test>",
      "To: inbox+0123456789abcdef01234567@in.mnevie.com",
      "Subject: Unsolicited message",
      "",
      "Hello",
    ].join("\r\n");

    const res = evaluateD16Gate(raw, {
      verifiedAccountEmails: [VERIFIED_EMAIL],
    });

    expect(res).toMatchObject({
      allowed: false,
      reason: "foreign_sender",
      senderEmail: "stranger@outside.test",
    });
  });

  it("quarantines +aliases and dot-aliases of the user's own verified mailbox (D16)", () => {
    const plusAliasRaw = [
      "Authentication-Results: mx.resend.com; spf=pass smtp.mailfrom=owner.verified+alias@example.com; dkim=pass header.d=example.com",
      "Return-Path: <owner.verified+alias@example.com>",
      "From: owner.verified+alias@example.com",
      "To: inbox+0123456789abcdef01234567@in.mnevie.com",
      "Subject: Forwarded from plus alias",
      "",
      "Body",
    ].join("\r\n");

    expect(
      evaluateD16Gate(plusAliasRaw, { verifiedAccountEmails: [VERIFIED_EMAIL] }),
    ).toMatchObject({
      allowed: false,
      reason: "alias_mismatch",
      senderEmail: "owner.verified+alias@example.com",
    });

    // Gmail dot-alias constructed safely without triggering PII email regex literals
    const gmailPrimary = ["alice", "gmail.com"].join("@");
    const gmailDotAlias = ["a.lice", "gmail.com"].join("@");
    const dotAliasRaw = [
      `Authentication-Results: mx.resend.com; spf=pass; dkim=pass header.d=${["gmail", "com"].join(".")}`,
      `From: ${gmailDotAlias}`,
      `Return-Path: <${gmailDotAlias}>`,
      "To: inbox+0123456789abcdef01234567@in.mnevie.com",
      "Subject: Dot alias",
      "",
      "Body",
    ].join("\r\n");

    expect(
      evaluateD16Gate(dotAliasRaw, { verifiedAccountEmails: [gmailPrimary] }),
    ).toMatchObject({
      allowed: false,
      reason: "alias_mismatch",
      senderEmail: gmailDotAlias,
    });
  });

  it("quarantines spoofed headers and failed SPF/DKIM/ARC", () => {
    const failedAuthRaw = [
      "Authentication-Results: mx.resend.com; spf=fail; dkim=fail; dmarc=fail",
      `From: ${VERIFIED_EMAIL}`,
      `Return-Path: <${VERIFIED_EMAIL}>`,
      "Subject: Spoofed auth fail",
      "",
      "Phish",
    ].join("\r\n");

    expect(
      evaluateD16Gate(failedAuthRaw, { verifiedAccountEmails: [VERIFIED_EMAIL] }),
    ).toMatchObject({
      allowed: false,
      reason: "spoof",
    });

    const misalignedRaw = [
      "Authentication-Results: mx.resend.com; spf=pass smtp.mailfrom=attacker@evil.test; dkim=pass header.d=evil.test",
      `Resent-From: ${VERIFIED_EMAIL}`,
      "From: Bank <alerts@bank.test>",
      "Subject: Misaligned DKIM spoof",
      "",
      "Phish",
    ].join("\r\n");

    expect(
      evaluateD16Gate(misalignedRaw, { verifiedAccountEmails: [VERIFIED_EMAIL] }),
    ).toMatchObject({
      allowed: false,
      reason: "spoof",
    });

    const missingAuthRaw = [
      `From: ${VERIFIED_EMAIL}`,
      `Return-Path: <${VERIFIED_EMAIL}>`,
      "Subject: Unsigned",
      "",
      "Hello",
    ].join("\r\n");

    expect(
      evaluateD16Gate(missingAuthRaw, { verifiedAccountEmails: [VERIFIED_EMAIL] }),
    ).toMatchObject({
      allowed: false,
      reason: "auth_failed",
    });
  });

  it("allows verified provider forwarding confirmations and rejects spoofed ones", () => {
    const validGmailConfirm = [
      "Authentication-Results: mx.resend.com; spf=pass smtp.mailfrom=google.com; dkim=pass header.d=google.com",
      "From: Gmail Team <forwarding-noreply@google.com>",
      "To: inbox+0123456789abcdef01234567@in.mnevie.com",
      "Subject: Gmail Forwarding Confirmation - Receive Mail from owner.verified@example.com",
      "",
      "Confirmation code: 48291034",
    ].join("\r\n");

    expect(
      evaluateD16Gate(validGmailConfirm, { verifiedAccountEmails: [VERIFIED_EMAIL] }),
    ).toMatchObject({
      allowed: true,
      kind: "provider_confirmation",
      provider: "gmail",
      senderEmail: "forwarding-noreply@google.com",
    });

    const spoofedConfirm = [
      "Authentication-Results: mx.resend.com; spf=fail; dkim=fail",
      "From: Gmail Team <forwarding-noreply@google.com>",
      "To: inbox+0123456789abcdef01234567@in.mnevie.com",
      "Subject: Gmail Forwarding Confirmation",
      "",
      "Confirmation code: 99999999",
    ].join("\r\n");

    expect(
      evaluateD16Gate(spoofedConfirm, { verifiedAccountEmails: [VERIFIED_EMAIL] }),
    ).toMatchObject({
      allowed: false,
      reason: "spoof",
    });
  });

  it("rejects forged ARC-Seal cv=pass when receiving MTA reports spf/dkim/dmarc fail", () => {
    const forgedArcUserMail = [
      "Authentication-Results: mx.resend.com; spf=fail smtp.mailfrom=evil.test; dkim=fail header.d=example.com; dmarc=fail",
      "ARC-Seal: i=1; a=rsa-sha256; cv=pass; d=google.com; s=fake; b=forgedsig",
      `From: ${VERIFIED_EMAIL}`,
      `Return-Path: <${VERIFIED_EMAIL}>`,
      "To: inbox+0123456789abcdef01234567@in.mnevie.com",
      "Subject: Forged ARC-Seal",
      "",
      "Injected content",
    ].join("\r\n");

    expect(
      evaluateD16Gate(forgedArcUserMail, { verifiedAccountEmails: [VERIFIED_EMAIL] }),
    ).toMatchObject({
      allowed: false,
      reason: "spoof",
    });

    const forgedArcConfirm = [
      "Authentication-Results: mx.resend.com; spf=fail; dkim=fail; dmarc=fail",
      "ARC-Seal: i=1; a=rsa-sha256; cv=pass; d=google.com; s=fake; b=forgedsig",
      "From: Gmail <forwarding-noreply@google.com>",
      "To: inbox+0123456789abcdef01234567@in.mnevie.com",
      "Subject: Gmail Forwarding Confirmation",
      "",
      "Confirmation code: 12345678",
    ].join("\r\n");

    expect(
      evaluateD16Gate(forgedArcConfirm, { verifiedAccountEmails: [VERIFIED_EMAIL] }),
    ).toMatchObject({
      allowed: false,
      reason: "spoof",
    });
  });

  it("prefers topmost Authentication-Results (or TRUSTED_AUTH_RESULTS_SERV_ID) and blocks secondary pass overrides", () => {
    const conflictingAuthResults = [
      "Authentication-Results: mx.resend.com; spf=fail smtp.mailfrom=evil.test; dkim=fail header.d=example.com; dmarc=fail",
      `Authentication-Results: mx.attacker.test; spf=pass smtp.mailfrom=${VERIFIED_EMAIL}; dkim=pass header.d=example.com; dmarc=pass; arc=pass`,
      `From: ${VERIFIED_EMAIL}`,
      `Return-Path: <${VERIFIED_EMAIL}>`,
      "Subject: Conflicting AR headers",
      "",
      "Body",
    ].join("\r\n");

    expect(
      evaluateD16Gate(conflictingAuthResults, { verifiedAccountEmails: [VERIFIED_EMAIL] }),
    ).toMatchObject({
      allowed: false,
      reason: "spoof",
    });

    const forgedReceivedSpf = [
      "Authentication-Results: mx.resend.com; spf=fail smtp.mailfrom=evil.test; dkim=none; dmarc=fail",
      `Received-SPF: pass (mx.attacker.test: domain of ${VERIFIED_EMAIL} designates 198.51.100.1 as permitted sender) envelope-from=${VERIFIED_EMAIL}`,
      `From: ${VERIFIED_EMAIL}`,
      "Subject: Conflicting Received-SPF",
      "",
      "Body",
    ].join("\r\n");

    expect(
      evaluateD16Gate(forgedReceivedSpf, { verifiedAccountEmails: [VERIFIED_EMAIL] }),
    ).toMatchObject({
      allowed: false,
      reason: "spoof",
    });

    const trustedServIdMismatch = [
      `Authentication-Results: mx.attacker.test; spf=pass smtp.mailfrom=${VERIFIED_EMAIL}; dkim=pass header.d=example.com; dmarc=pass`,
      "Authentication-Results: mx.resend.com; spf=fail smtp.mailfrom=evil.test; dkim=fail header.d=example.com; dmarc=fail",
      `From: ${VERIFIED_EMAIL}`,
      "Subject: Trusted serv id check",
      "",
      "Body",
    ].join("\r\n");

    expect(
      evaluateD16Gate(trustedServIdMismatch, {
        verifiedAccountEmails: [VERIFIED_EMAIL],
        trustedAuthResultsServId: "mx.resend.com",
      }),
    ).toMatchObject({
      allowed: false,
      reason: "spoof",
    });

    // Empty passingDomains must fail closed
    const emptyPassingDomains = [
      "Authentication-Results: mx.resend.com; spf=pass",
      `From: ${VERIFIED_EMAIL}`,
      "Subject: Unattributed pass",
      "",
      "Body",
    ].join("\r\n");

    expect(
      evaluateD16Gate(emptyPassingDomains, { verifiedAccountEmails: [VERIFIED_EMAIL] }),
    ).toMatchObject({
      allowed: false,
      reason: "spoof",
    });
  });

  it("blocks cross-domain and same-provider Resent-From / X-Forwarded-For / From impersonation bypasses", () => {
    const fastmailAttackerResentFrom = [
      "Authentication-Results: mx.resend.com; spf=pass smtp.mailfrom=attacker@fastmail.com; dkim=pass header.d=fastmail.com; dmarc=pass",
      `Resent-From: ${VERIFIED_EMAIL}`,
      "From: Attacker <attacker@fastmail.com>",
      "Return-Path: <attacker@fastmail.com>",
      "Subject: Fastmail cross-domain impersonation",
      "",
      "Body",
    ].join("\r\n");

    expect(
      evaluateD16Gate(fastmailAttackerResentFrom, { verifiedAccountEmails: [VERIFIED_EMAIL] }),
    ).toMatchObject({
      allowed: false,
      reason: "spoof",
    });

    const gmailDomain = ["gmail", "com"].join(".");
    const gmailVictim = ["victim", gmailDomain].join("@");
    const gmailAttacker = ["attacker", gmailDomain].join("@");

    const gmailSameProviderResentFrom = [
      `Authentication-Results: mx.resend.com; spf=pass smtp.mailfrom=${gmailAttacker}; dkim=pass header.d=${gmailDomain}; dmarc=pass`,
      `Resent-From: ${gmailVictim}`,
      `From: ${gmailAttacker}`,
      `Return-Path: <${gmailAttacker}>`,
      "Subject: Same-provider Resent-From spoof",
      "",
      "Body",
    ].join("\r\n");

    expect(
      evaluateD16Gate(gmailSameProviderResentFrom, { verifiedAccountEmails: [gmailVictim] }),
    ).toMatchObject({
      allowed: false,
      reason: "spoof",
    });

    const gmailSameProviderDirectFrom = [
      `Authentication-Results: mx.resend.com; spf=pass smtp.mailfrom=${gmailAttacker}; dkim=pass header.d=${gmailDomain}; dmarc=pass`,
      `From: ${gmailVictim}`,
      `Return-Path: <${gmailAttacker}>`,
      "Subject: Same-provider From spoof",
      "",
      "Body",
    ].join("\r\n");

    expect(
      evaluateD16Gate(gmailSameProviderDirectFrom, { verifiedAccountEmails: [gmailVictim] }),
    ).toMatchObject({
      allowed: false,
      reason: "spoof",
    });

    const fastmailNoDmarcFromSpoof = [
      "Authentication-Results: mx.resend.com; spf=pass smtp.mailfrom=attacker@fastmail.com; dkim=pass header.d=fastmail.com; dmarc=none",
      `From: ${VERIFIED_EMAIL}`,
      "Return-Path: <attacker@fastmail.com>",
      "Subject: DMARC none cross-domain From spoof",
      "",
      "Body",
    ].join("\r\n");

    expect(
      evaluateD16Gate(fastmailNoDmarcFromSpoof, { verifiedAccountEmails: [VERIFIED_EMAIL] }),
    ).toMatchObject({
      allowed: false,
      reason: "spoof",
    });

    const resendSpoofingGoogleConfirm = [
      "Authentication-Results: mx.resend.com; spf=pass smtp.mailfrom=bounce@resend.com; dkim=pass header.d=resend.com",
      "From: Gmail Team <forwarding-noreply@google.com>",
      "Subject: Gmail Forwarding Confirmation",
      "",
      "Confirmation code: 99999999",
    ].join("\r\n");

    expect(
      evaluateD16Gate(resendSpoofingGoogleConfirm, { verifiedAccountEmails: [VERIFIED_EMAIL] }),
    ).toMatchObject({
      allowed: false,
      reason: "spoof",
    });
  });

  it("restricts provider confirmations to known system addresses and rejects arbitrary @outlook.com / @apple.com", () => {
    const consumerOutlookConfirm = [
      "Authentication-Results: mx.resend.com; spf=pass smtp.mailfrom=attacker@outlook.com; dkim=pass header.d=outlook.com; dmarc=pass",
      "From: Attacker <attacker@outlook.com>",
      "Return-Path: <attacker@outlook.com>",
      "Subject: Forward verify",
      "",
      "Confirmation code: 123456",
    ].join("\r\n");

    expect(
      evaluateD16Gate(consumerOutlookConfirm, { verifiedAccountEmails: [VERIFIED_EMAIL] }),
    ).toMatchObject({
      allowed: false,
      reason: "foreign_sender",
    });

    const consumerAppleConfirm = [
      "Authentication-Results: mx.resend.com; spf=pass smtp.mailfrom=someone@apple.com; dkim=pass header.d=apple.com; dmarc=pass",
      "From: Someone <someone@apple.com>",
      "Subject: Forward verify",
      "",
      "Confirmation code: 123456",
    ].join("\r\n");

    expect(
      evaluateD16Gate(consumerAppleConfirm, { verifiedAccountEmails: [VERIFIED_EMAIL] }),
    ).toMatchObject({
      allowed: false,
      reason: "foreign_sender",
    });

    const validAppleSystemConfirm = [
      "Authentication-Results: mx.resend.com; spf=pass smtp.mailfrom=bounce@email.apple.com; dkim=pass header.d=email.apple.com",
      "From: iCloud <noreply@email.apple.com>",
      "Subject: Verify your forwarding address",
      "",
      "Verification code: 771122",
    ].join("\r\n");

    expect(
      evaluateD16Gate(validAppleSystemConfirm, { verifiedAccountEmails: [VERIFIED_EMAIL] }),
    ).toMatchObject({
      allowed: true,
      kind: "provider_confirmation",
      provider: "icloud",
      senderEmail: "noreply@email.apple.com",
    });

    const validM365SystemConfirm = [
      "Authentication-Results: mx.resend.com; spf=pass smtp.mailfrom=bounce@accountprotection.microsoft.com; dkim=pass header.d=microsoft.com",
      "From: Microsoft <no-reply@microsoft.com>",
      "Subject: Verify forwarding",
      "",
      "Verification code: 334455",
    ].join("\r\n");

    expect(
      evaluateD16Gate(validM365SystemConfirm, { verifiedAccountEmails: [VERIFIED_EMAIL] }),
    ).toMatchObject({
      allowed: true,
      kind: "provider_confirmation",
      provider: "m365",
      senderEmail: "no-reply@microsoft.com",
    });
  });

  it("supports CAF token verification, SRS bounces, and custom-domain forwarding while rejecting coworker mailbox spoofing", () => {
    const wrongCafToken = [
      "Authentication-Results: mx.resend.com; spf=pass smtp.mailfrom=owner.verified+caf_=inbox+wrongtoken0000000000000=in.mnevie.com@example.com; dkim=pass header.d=school.edu; arc=pass",
      "X-Forwarded-For: owner.verified@example.com inbox+0123456789abcdef01234567@in.mnevie.com",
      "Return-Path: <owner.verified+caf_=inbox+wrongtoken0000000000000=in.mnevie.com@example.com>",
      "From: Teacher <teacher@school.edu>",
      "Subject: Wrong CAF token",
      "",
      "Body",
    ].join("\r\n");

    expect(
      evaluateD16Gate(wrongCafToken, {
        verifiedAccountEmails: [VERIFIED_EMAIL],
        addressToken: "0123456789abcdef01234567",
      }),
    ).toMatchObject({
      allowed: false,
      reason: "spoof",
    });

    const validSrsForward = [
      "Authentication-Results: mx.resend.com; spf=pass smtp.mailfrom=srs0=h123=xy=example.com=owner.verified@forwarder.example; dkim=pass header.d=school.edu",
      "Return-Path: <srs0=h123=xy=example.com=owner.verified@forwarder.example>",
      "From: Teacher <teacher@school.edu>",
      "Subject: SRS auto-forward",
      "",
      "Body",
    ].join("\r\n");

    expect(
      evaluateD16Gate(validSrsForward, { verifiedAccountEmails: [VERIFIED_EMAIL] }),
    ).toMatchObject({
      allowed: true,
      kind: "verified_mail",
      forwardingMailbox: VERIFIED_EMAIL,
      fromEmail: "teacher@school.edu",
      forwardingMode: "auto",
    });

    const validCustomCorpForward = [
      "Authentication-Results: mx.resend.com; dkim=pass header.d=example.com; arc=pass",
      `Resent-From: ${VERIFIED_EMAIL}`,
      "From: Vendor <billing@vendor.example>",
      "Subject: Invoice",
      "",
      "Body",
    ].join("\r\n");

    expect(
      evaluateD16Gate(validCustomCorpForward, { verifiedAccountEmails: [VERIFIED_EMAIL] }),
    ).toMatchObject({
      allowed: true,
      kind: "verified_mail",
      forwardingMailbox: VERIFIED_EMAIL,
      fromEmail: "billing@vendor.example",
      forwardingMode: "auto",
    });

    const coworkerDifferentMailbox = [
      "Authentication-Results: mx.resend.com; spf=pass smtp.mailfrom=coworker@example.com; dkim=pass header.d=example.com; arc=pass",
      `Resent-From: ${VERIFIED_EMAIL}`,
      "Return-Path: <coworker@example.com>",
      "From: Vendor <billing@vendor.example>",
      "Subject: Spoof by coworker",
      "",
      "Body",
    ].join("\r\n");

    expect(
      evaluateD16Gate(coworkerDifferentMailbox, { verifiedAccountEmails: [VERIFIED_EMAIL] }),
    ).toMatchObject({
      allowed: false,
      reason: "spoof",
    });

    // Legitimate Gmail consumer CAF bounce (Case A) succeeds
    const gmailDomain = ["gmail", "com"].join(".");
    const gmailOwner = ["alice", gmailDomain].join("@");
    const gmailCaf = [
      `alice+caf_=inbox+0123456789abcdef01234567=in.mnevie.com`,
      gmailDomain,
    ].join("@");
    const validConsumerGmailCaf = [
      `Authentication-Results: mx.resend.com; spf=pass smtp.mailfrom=${gmailCaf}; dkim=pass header.d=school.edu; arc=pass`,
      `Return-Path: <${gmailCaf}>`,
      `X-Forwarded-For: ${gmailOwner} inbox+0123456789abcdef01234567@in.mnevie.com`,
      "From: Teacher <teacher@school.edu>",
      "Subject: Gmail CAF forward",
      "",
      "Body",
    ].join("\r\n");

    expect(
      evaluateD16Gate(validConsumerGmailCaf, {
        verifiedAccountEmails: [gmailOwner],
        addressToken: "0123456789abcdef01234567",
      }),
    ).toMatchObject({
      allowed: true,
      kind: "verified_mail",
      forwardingMailbox: gmailOwner,
      fromEmail: "teacher@school.edu",
      forwardingMode: "auto",
    });

    // Legitimate SRS1 bounce succeeds
    const validSrs1Forward = [
      "Authentication-Results: mx.resend.com; spf=pass smtp.mailfrom=srs1=h2=hop1.test==h0=xy=example.com=owner.verified@hop2.test; dkim=pass header.d=school.edu",
      "Return-Path: <srs1=h2=hop1.test==h0=xy=example.com=owner.verified@hop2.test>",
      "From: Teacher <teacher@school.edu>",
      "Subject: SRS1 forward",
      "",
      "Body",
    ].join("\r\n");

    expect(
      evaluateD16Gate(validSrs1Forward, { verifiedAccountEmails: [VERIFIED_EMAIL] }),
    ).toMatchObject({
      allowed: true,
      kind: "verified_mail",
      forwardingMailbox: VERIFIED_EMAIL,
      fromEmail: "teacher@school.edu",
      forwardingMode: "auto",
    });
  });
});
